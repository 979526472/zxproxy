use crate::config::SubscriptionUserInfo;
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

const MAX_SUB_BYTES: usize = 8 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const FETCH_TIMEOUT_SECS: u64 = 15;

pub struct FetchedSubscription {
    pub text: String,
    pub userinfo: Option<SubscriptionUserInfo>,
}

fn parse_userinfo_u64(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') {
        return None;
    }
    if let Ok(v) = s.parse::<u64>() {
        return Some(v);
    }
    if let Ok(f) = s.parse::<f64>() {
        if f.is_finite() && f >= 0.0 && f <= (u64::MAX as f64) {
            return Some(f as u64);
        }
    }
    None
}

/// Parse standard `Subscription-Userinfo` header value:
/// e.g. `upload=1234; download=5678; total=10737418240; expire=1735689600`.
pub fn parse_subscription_userinfo(raw: &str) -> Option<SubscriptionUserInfo> {
    let mut info = SubscriptionUserInfo {
        upload: 0,
        download: 0,
        total: 0,
        expire: 0,
    };
    let mut has_any = false;
    for part in raw.split(';').take(32) {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let Some(val) = parse_userinfo_u64(v) else {
            continue;
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "upload" => {
                info.upload = val;
                has_any = true;
            }
            "download" => {
                info.download = val;
                has_any = true;
            }
            "total" => {
                info.total = val;
                has_any = true;
            }
            "expire" => {
                info.expire = val;
                has_any = true;
            }
            _ => {}
        }
    }
    if !has_any || (info.upload == 0 && info.download == 0 && info.total == 0 && info.expire == 0) {
        return None;
    }
    Some(info)
}

fn build_tls_connector() -> TlsConnector {
    TlsConnector::from(crate::protocol::vless::shared_tls_config(false))
}

struct ParsedHttpUrl {
    is_https: bool,
    host: String,
    port: u16,
    path_query: String,
}

fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl, String> {
    let trimmed = raw.trim();
    let (is_https, default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, 80u16, r)
    } else {
        return Err("订阅地址必须以 http:// 或 https:// 开头".to_string());
    };

    let (authority, path_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => match rest.find('?') {
            Some(idx) => (&rest[..idx], format!("/{}", &rest[idx..])),
            None => (rest, "/".to_string()),
        },
    };
    let authority = authority.split('@').next_back().unwrap_or(authority);
    let (host, port) = if authority.starts_with('[') {
        if let Some(end) = authority.find(']') {
            let h = &authority[1..end];
            let p = authority[end + 1..]
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(default_port);
            (h.to_string(), p)
        } else {
            return Err("无效的 IPv6 地址".to_string());
        }
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str.parse::<u16>().unwrap_or(default_port);
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };

    if host.is_empty() {
        return Err("订阅地址缺少主机名".to_string());
    }
    Ok(ParsedHttpUrl {
        is_https,
        host,
        port,
        path_query,
    })
}

fn resolve_redirect_url(base: &ParsedHttpUrl, location: &str) -> String {
    let loc = location.trim();
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return loc.to_string();
    }
    let scheme = if base.is_https { "https" } else { "http" };
    let default_port = if base.is_https { 443 } else { 80 };
    let host_part = if base.host.contains(':') {
        format!("[{}]", base.host)
    } else {
        base.host.clone()
    };
    let port_part = if base.port == default_port {
        String::new()
    } else {
        format!(":{}", base.port)
    };
    if loc.starts_with('/') {
        format!("{}://{}{}{}", scheme, host_part, port_part, loc)
    } else {
        format!("{}://{}{}/{}", scheme, host_part, port_part, loc)
    }
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let line_end = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "chunked 响应格式不完整".to_string())?;
        let size_str = std::str::from_utf8(&raw[pos..pos + line_end])
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len =
            usize::from_str_radix(size_str, 16).map_err(|_| "chunked 长度解析失败".to_string())?;
        pos += line_end + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > raw.len() {
            return Err("chunked 数据截断".to_string());
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
        if out.len() > MAX_SUB_BYTES {
            return Err("订阅响应体积超过 8MB 限制".to_string());
        }
    }
    Ok(out)
}

async fn read_http_response<S: AsyncReadExt + Unpin>(
    stream: &mut S,
) -> Result<(u16, HashMap<String, String>, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(16 * 1024);
    let mut tmp = [0u8; 8192];
    loop {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("读取响应失败: {}", e))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > MAX_SUB_BYTES {
            return Err("订阅响应体积超过 8MB 限制".to_string());
        }
    }
    let header_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "HTTP 响应头不完整".to_string())?;
    let head_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("无效 HTTP 状态行: {}", status_line))?;

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let raw_body = &buf[header_end + 4..];
    let body = if headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        decode_chunked_body(raw_body)?
    } else if let Some(cl) = headers
        .get("content-length")
        .and_then(|s| s.parse::<usize>().ok())
    {
        raw_body[..raw_body.len().min(cl)].to_vec()
    } else {
        raw_body.to_vec()
    };

    Ok((status_code, headers, body))
}

pub async fn fetch_subscription(url: &str) -> Result<FetchedSubscription, String> {
    let mut current_url = url.trim().to_string();
    let tls_connector = build_tls_connector();

    for _ in 0..=MAX_REDIRECTS {
        let parsed = parse_http_url(&current_url)?;
        let addr = format!("{}:{}", parsed.host, parsed.port);
        let host_header =
            if (parsed.is_https && parsed.port == 443) || (!parsed.is_https && parsed.port == 80) {
                parsed.host.clone()
            } else {
                format!("{}:{}", parsed.host, parsed.port)
            };
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: sing-box/1.10.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            parsed.path_query, host_header
        );

        let fut = async {
            let tcp = TcpStream::connect(&addr)
                .await
                .map_err(|e| format!("连接 {} 失败: {}", addr, e))?;
            if parsed.is_https {
                let server_name = ServerName::try_from(parsed.host.clone())
                    .map_err(|_| format!("无效 TLS 域名: {}", parsed.host))?;
                let mut tls = tls_connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| format!("TLS 握手失败: {}", e))?;
                tls.write_all(req.as_bytes())
                    .await
                    .map_err(|e| format!("发送请求失败: {}", e))?;
                tls.flush()
                    .await
                    .map_err(|e| format!("刷新请求失败: {}", e))?;
                read_http_response(&mut tls).await
            } else {
                let mut tcp = tcp;
                tcp.write_all(req.as_bytes())
                    .await
                    .map_err(|e| format!("发送请求失败: {}", e))?;
                tcp.flush()
                    .await
                    .map_err(|e| format!("刷新请求失败: {}", e))?;
                read_http_response(&mut tcp).await
            }
        };

        let (status, headers, body) =
            tokio::time::timeout(Duration::from_secs(FETCH_TIMEOUT_SECS), fut)
                .await
                .map_err(|_| format!("拉取订阅超时 ({}s)", FETCH_TIMEOUT_SECS))??;

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = headers.get("location") {
                current_url = resolve_redirect_url(&parsed, loc);
                continue;
            }
        }

        if !(200..300).contains(&status) {
            return Err(format!("订阅服务器返回 HTTP {}", status));
        }

        let userinfo = headers
            .get("subscription-userinfo")
            .and_then(|v| parse_subscription_userinfo(v));

        return Ok(FetchedSubscription {
            text: String::from_utf8_lossy(&body).into_owned(),
            userinfo,
        });
    }

    Err("订阅重定向次数过多".to_string())
}

pub async fn fetch_subscription_text(url: &str) -> Result<String, String> {
    fetch_subscription(url).await.map(|f| f.text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_http_url_and_redirect() {
        let u = parse_http_url("https://sub.example.com:8443/api/v1?token=abc").unwrap();
        assert!(u.is_https);
        assert_eq!(u.host, "sub.example.com");
        assert_eq!(u.port, 8443);
        assert_eq!(u.path_query, "/api/v1?token=abc");

        let v6 = parse_http_url("http://[::1]:8080/sub").unwrap();
        assert!(!v6.is_https);
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 8080);

        assert_eq!(
            resolve_redirect_url(&u, "/new/path"),
            "https://sub.example.com:8443/new/path"
        );
        assert_eq!(
            resolve_redirect_url(&u, "https://other.example/sub"),
            "https://other.example/sub"
        );
        assert!(parse_http_url("ftp://example.com").is_err());
    }

    #[test]
    fn test_decode_chunked_body() {
        let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(raw).unwrap(), b"hello world");
    }

    #[test]
    fn test_parse_subscription_userinfo() {
        let info = parse_subscription_userinfo(
            "upload=1024; download=2048; total=1099511627776; expire=1735689600",
        )
        .unwrap();
        assert_eq!(info.upload, 1024);
        assert_eq!(info.download, 2048);
        assert_eq!(info.total, 1099511627776);
        assert_eq!(info.expire, 1735689600);

        // Case-insensitive keys, float strings, partial fields, unknown keys
        let info2 =
            parse_subscription_userinfo("UPLOAD=100.0; Total=5000; foo=bar; expire=-1").unwrap();
        assert_eq!(info2.upload, 100);
        assert_eq!(info2.download, 0);
        assert_eq!(info2.total, 5000);
        assert_eq!(info2.expire, 0);

        // All-zero or empty returns None
        assert!(parse_subscription_userinfo("").is_none());
        assert!(parse_subscription_userinfo("upload=0; download=0; total=0; expire=0").is_none());
        assert!(parse_subscription_userinfo("invalid").is_none());
    }

    #[tokio::test]
    async fn test_read_http_response_extracts_subscription_userinfo() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSubscription-Userinfo: upload=512; download=1024; total=10240; expire=1800000000\r\nContent-Length: 2\r\n\r\nok";
        let mut cursor = std::io::Cursor::new(&raw[..]);
        let (status, headers, body) = read_http_response(&mut cursor).await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, b"ok");
        let ui = headers
            .get("subscription-userinfo")
            .and_then(|v| parse_subscription_userinfo(v))
            .unwrap();
        assert_eq!(ui.upload, 512);
        assert_eq!(ui.download, 1024);
        assert_eq!(ui.total, 10240);
        assert_eq!(ui.expire, 1800000000);
    }
}
