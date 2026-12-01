use crate::config::{
    parse_nodes_import, parse_reality_pubkey, parse_reality_short_id, parse_share_uri, parse_uuid,
    parse_ws_early_data, ProxyNode,
};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

const MAX_SUB_BYTES: usize = 8 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const FETCH_TIMEOUT_SECS: u64 = 15;

fn build_tls_connector() -> TlsConnector {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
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

pub async fn fetch_subscription_text(url: &str) -> Result<String, String> {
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

        return Ok(String::from_utf8_lossy(&body).into_owned());
    }

    Err("订阅重定向次数过多".to_string())
}

fn try_decode_base64(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.len() < 8 {
        return None;
    }
    let decoded = STANDARD
        .decode(&cleaned)
        .or_else(|_| STANDARD_NO_PAD.decode(&cleaned))
        .or_else(|_| URL_SAFE.decode(&cleaned))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&cleaned))
        .ok()?;
    String::from_utf8(decoded).ok()
}

fn unquote_yaml(val: &str) -> String {
    let s = val.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

fn parse_yaml_bool(val: &str) -> bool {
    matches!(
        unquote_yaml(val).to_ascii_lowercase().as_str(),
        "true" | "1" | "yes"
    )
}

/// Split top-level `k: v` pairs inside a Clash inline flow map `{ name: "a,b", type: vless, ... }`.
fn split_flow_kv(inner: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let mut depth = 0i32;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut start = 0usize;
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'\'' if !in_dq => in_sq = !in_sq,
            b'"' if !in_sq => in_dq = !in_dq,
            b'{' | b'[' if !in_sq && !in_dq => depth += 1,
            b'}' | b']' if !in_sq && !in_dq => depth -= 1,
            b',' if !in_sq && !in_dq && depth == 0 => {
                let seg = inner[start..i].trim();
                if let Some((k, v)) = seg.split_once(':') {
                    pairs.push((unquote_yaml(k), v.trim().to_string()));
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail = inner[start..].trim();
    if let Some((k, v)) = tail.split_once(':') {
        pairs.push((unquote_yaml(k), v.trim().to_string()));
    }
    pairs
}

#[derive(Default)]
struct ClashProxyFields {
    name: String,
    ptype: String,
    server: String,
    port: u16,
    uuid: String,
    password: String,
    username: String,
    tls: bool,
    skip_cert_verify: bool,
    sni: String,
    flow: String,
    network: String,
    ws_path: String,
    ws_host: String,
    reality_pbk: String,
    reality_sid: String,
}

impl ClashProxyFields {
    fn apply_kv(&mut self, key: &str, raw_val: &str, section: &str) {
        let k = key.trim().to_ascii_lowercase();
        let v = raw_val.trim();
        if v.starts_with('{') && v.ends_with('}') {
            let inner = &v[1..v.len() - 1];
            let sub_sec = match k.as_str() {
                "ws-opts" => "ws-opts",
                "headers" => "headers",
                "reality-opts" => "reality-opts",
                _ => section,
            };
            for (sk, sv) in split_flow_kv(inner) {
                self.apply_kv(&sk, &sv, sub_sec);
            }
            return;
        }
        match (section, k.as_str()) {
            (_, "name") => self.name = unquote_yaml(v),
            (_, "type") => self.ptype = unquote_yaml(v).to_ascii_lowercase(),
            (_, "server") => self.server = unquote_yaml(v),
            (_, "port") => {
                if let Ok(p) = unquote_yaml(v).parse::<u16>() {
                    self.port = p;
                }
            }
            (_, "uuid") => self.uuid = unquote_yaml(v),
            (_, "password") => self.password = unquote_yaml(v),
            (_, "username") => self.username = unquote_yaml(v),
            (_, "tls") => self.tls = parse_yaml_bool(v),
            (_, "skip-cert-verify") => self.skip_cert_verify = parse_yaml_bool(v),
            (_, "sni") | (_, "servername") => self.sni = unquote_yaml(v),
            (_, "flow") => self.flow = unquote_yaml(v),
            (_, "network") => self.network = unquote_yaml(v).to_ascii_lowercase(),
            ("ws-opts", "path") => self.ws_path = unquote_yaml(v),
            ("headers", "host") => self.ws_host = unquote_yaml(v),
            ("reality-opts", "public-key") => self.reality_pbk = unquote_yaml(v),
            ("reality-opts", "short-id") => self.reality_sid = unquote_yaml(v),
            _ => {}
        }
    }

    fn into_proxy_node(self) -> Option<ProxyNode> {
        if self.server.is_empty() || self.port == 0 {
            return None;
        }
        let tag = if self.name.trim().is_empty() {
            format!("{}:{}", self.server, self.port)
        } else {
            self.name.trim().to_string()
        };
        let sni = if self.sni.is_empty() {
            self.server.clone()
        } else {
            self.sni
        };

        match self.ptype.as_str() {
            "vless" => {
                let uuid = parse_uuid(&self.uuid).ok()?;
                let is_reality = !self.reality_pbk.is_empty();
                let tls_enabled = self.tls || is_reality;
                let ws_enabled = self.network == "ws";
                let (ws_path, early_data_len) = if ws_enabled {
                    parse_ws_early_data(if self.ws_path.is_empty() {
                        "/"
                    } else {
                        &self.ws_path
                    })
                } else {
                    ("/".to_string(), 0)
                };
                let ws_host = if self.ws_host.is_empty() {
                    sni.clone()
                } else {
                    self.ws_host
                };
                let (reality_public_key, reality_short_id, reality_ok) = if is_reality {
                    match parse_reality_pubkey(&self.reality_pbk) {
                        Some(k) => (k, parse_reality_short_id(&self.reality_sid), true),
                        None => ([0u8; 32], [0u8; 8], false),
                    }
                } else {
                    ([0u8; 32], [0u8; 8], true)
                };
                Some(ProxyNode {
                    protocol: "vless".to_string(),
                    tag,
                    server: self.server,
                    server_port: self.port,
                    uuid,
                    uuid_str: self.uuid,
                    flow: self.flow,
                    username: String::new(),
                    password: String::new(),
                    tls_enabled,
                    tls_insecure: self.skip_cert_verify,
                    sni,
                    ws_enabled,
                    ws_path,
                    ws_host,
                    early_data_len,
                    is_reality,
                    reality_public_key,
                    reality_short_id,
                    supported: reality_ok,
                    source_sub: None,
                })
            }
            "hysteria2" | "hy2" => Some(ProxyNode {
                protocol: "hysteria2".to_string(),
                tag,
                server: self.server,
                server_port: self.port,
                uuid: [0u8; 16],
                uuid_str: String::new(),
                flow: String::new(),
                username: String::new(),
                password: self.password,
                tls_enabled: true,
                tls_insecure: self.skip_cert_verify,
                sni,
                ws_enabled: false,
                ws_path: String::new(),
                ws_host: String::new(),
                early_data_len: 0,
                is_reality: false,
                reality_public_key: [0u8; 32],
                reality_short_id: [0u8; 8],
                supported: true,
                source_sub: None,
            }),
            "socks5" | "socks" => Some(ProxyNode {
                protocol: "socks".to_string(),
                tag,
                server: self.server,
                server_port: self.port,
                uuid: [0u8; 16],
                uuid_str: String::new(),
                flow: String::new(),
                username: self.username,
                password: self.password,
                tls_enabled: false,
                tls_insecure: self.skip_cert_verify,
                sni,
                ws_enabled: false,
                ws_path: String::new(),
                ws_host: String::new(),
                early_data_len: 0,
                is_reality: false,
                reality_public_key: [0u8; 32],
                reality_short_id: [0u8; 8],
                supported: true,
                source_sub: None,
            }),
            "http" => Some(ProxyNode {
                protocol: "http".to_string(),
                tag,
                server: self.server,
                server_port: self.port,
                uuid: [0u8; 16],
                uuid_str: String::new(),
                flow: String::new(),
                username: self.username,
                password: self.password,
                tls_enabled: self.tls,
                tls_insecure: self.skip_cert_verify,
                sni,
                ws_enabled: false,
                ws_path: String::new(),
                ws_host: String::new(),
                early_data_len: 0,
                is_reality: false,
                reality_public_key: [0u8; 32],
                reality_short_id: [0u8; 8],
                supported: true,
                source_sub: None,
            }),
            _ => None,
        }
    }
}

pub fn parse_clash_proxies_yaml(raw: &str) -> Vec<ProxyNode> {
    let mut nodes = Vec::new();
    let mut in_proxies = false;
    let mut proxies_indent = 0usize;
    let mut current: Option<ClashProxyFields> = None;
    let mut section_stack: Vec<(usize, String)> = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();

        if !in_proxies {
            if trimmed == "proxies:" || trimmed.starts_with("proxies:") {
                in_proxies = true;
                proxies_indent = indent;
            }
            continue;
        }

        // Top-level key after `proxies:` ends the proxies block
        if indent <= proxies_indent && !trimmed.starts_with('-') {
            break;
        }

        if let Some(after_dash) = trimmed.strip_prefix('-') {
            if let Some(prev) = current.take() {
                if let Some(n) = prev.into_proxy_node() {
                    nodes.push(n);
                }
            }
            section_stack.clear();
            let rest = after_dash.trim();
            let mut item = ClashProxyFields::default();
            if rest.starts_with('{') && rest.ends_with('}') {
                for (k, v) in split_flow_kv(&rest[1..rest.len() - 1]) {
                    item.apply_kv(&k, &v, "");
                }
                if let Some(n) = item.into_proxy_node() {
                    nodes.push(n);
                }
            } else {
                if let Some((k, v)) = rest.split_once(':') {
                    let v = v.trim();
                    if v.is_empty() {
                        section_stack.push((indent + 2, k.trim().to_ascii_lowercase()));
                    } else {
                        item.apply_kv(k, v, "");
                    }
                }
                current = Some(item);
            }
            continue;
        }

        if let Some(ref mut item) = current {
            while let Some((sec_indent, _)) = section_stack.last() {
                if indent <= *sec_indent {
                    section_stack.pop();
                } else {
                    break;
                }
            }
            let cur_section = section_stack.last().map(|(_, s)| s.as_str()).unwrap_or("");
            if let Some((k, v)) = trimmed.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if val.is_empty() {
                    section_stack.push((indent, key.to_ascii_lowercase()));
                } else {
                    item.apply_kv(key, val, cur_section);
                }
            }
        }
    }

    if let Some(prev) = current.take() {
        if let Some(n) = prev.into_proxy_node() {
            nodes.push(n);
        }
    }
    nodes
}

pub fn parse_subscription_content(raw: &str) -> Result<Vec<ProxyNode>, String> {
    let cleaned = raw.trim_start_matches('\u{feff}').trim();
    if cleaned.is_empty() {
        return Err("订阅内容为空".to_string());
    }

    // 1. Sing-box JSON
    if cleaned.starts_with('{') || cleaned.starts_with('[') {
        if let Ok(nodes) = parse_nodes_import(cleaned) {
            return Ok(nodes);
        }
    }

    // 2. Clash YAML
    if cleaned.contains("proxies:") {
        let clash_nodes = parse_clash_proxies_yaml(cleaned);
        if !clash_nodes.is_empty() {
            return Ok(clash_nodes);
        }
    }

    // 3. Plain URI lines
    let uri_nodes: Vec<ProxyNode> = cleaned.lines().filter_map(parse_share_uri).collect();
    if !uri_nodes.is_empty() {
        return Ok(uri_nodes);
    }

    // 4. Base64-encoded content (URI list, JSON, or Clash YAML)
    if let Some(decoded) = try_decode_base64(cleaned) {
        let dec = decoded.trim_start_matches('\u{feff}').trim();
        if dec.starts_with('{') || dec.starts_with('[') {
            if let Ok(nodes) = parse_nodes_import(dec) {
                return Ok(nodes);
            }
        }
        if dec.contains("proxies:") {
            let clash_nodes = parse_clash_proxies_yaml(dec);
            if !clash_nodes.is_empty() {
                return Ok(clash_nodes);
            }
        }
        let b64_uri_nodes: Vec<ProxyNode> = dec.lines().filter_map(parse_share_uri).collect();
        if !b64_uri_nodes.is_empty() {
            return Ok(b64_uri_nodes);
        }
    }

    Err("未在订阅中解析到支持的节点（当前支持 VLESS / Hysteria2 / SOCKS5 / HTTP，兼容 Sing-box JSON、Clash YAML、Base64 与分享链接）".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_clash_yaml_multiline_and_flow() {
        let yaml = r#"
port: 7890
proxies:
  - name: "HK-VLESS"
    type: vless
    server: 1.1.1.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: hk.example.com
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: hk.example.com
  - { name: "JP-Hy2", type: hysteria2, server: 2.2.2.2, port: 8443, password: secret, sni: jp.example.com }
"#;
        let nodes = parse_subscription_content(yaml).expect("parse clash yaml");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].tag, "HK-VLESS");
        assert_eq!(nodes[0].protocol, "vless");
        assert!(nodes[0].ws_enabled);
        assert_eq!(nodes[0].ws_path, "/ws");
        assert_eq!(nodes[1].tag, "JP-Hy2");
        assert_eq!(nodes[1].protocol, "hysteria2");
        assert_eq!(nodes[1].password, "secret");
    }

    #[test]
    fn test_parse_base64_uris() {
        let raw_uris = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=tls&sni=a.com#NodeA\nhy2://pass@5.6.7.8:443?sni=b.com#NodeB\n";
        let b64 = STANDARD.encode(raw_uris.as_bytes());
        let nodes = parse_subscription_content(&b64).expect("parse b64");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].tag, "NodeA");
        assert_eq!(nodes[1].tag, "NodeB");
    }

    #[test]
    fn test_parse_workspace_import_json_via_subscription_parser() {
        let raw = std::fs::read_to_string("import.json").expect("read import.json");
        let nodes = parse_subscription_content(&raw).expect("parse import.json via sub parser");
        assert!(!nodes.is_empty());
    }
}
