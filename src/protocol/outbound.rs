use super::hy2::Hy2Stream;
use super::openvpn::OpenVpnStream;
use super::ss::ShadowsocksStream;
use super::trojan::TrojanStream;
use super::vless::{dial_tcp_with_pref, shared_tls_config, TargetAddr, VlessStream};
use crate::config::{IpPreference, ProxyNode};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use rustls::pki_types::ServerName;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

/// Stream wrapper that yields any leftover bytes read during HTTP CONNECT handshake first.
pub struct PrefixedStream<S> {
    inner: S,
    prefix: Vec<u8>,
    pos: usize,
}

impl<S> PrefixedStream<S> {
    fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.pos < this.prefix.len() {
            let avail = this.prefix.len() - this.pos;
            let n = avail.min(buf.remaining());
            buf.put_slice(&this.prefix[this.pos..this.pos + n]);
            this.pos += n;
            if this.pos == this.prefix.len() {
                this.prefix.clear();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub enum ProxyStream {
    Vless(Box<VlessStream>),
    HttpPlain(PrefixedStream<TcpStream>),
    HttpTls(Box<PrefixedStream<TlsStream<TcpStream>>>),
    Socks(TcpStream),
    Hysteria2(Hy2Stream),
    Trojan(Box<TrojanStream>),
    Shadowsocks(Box<ShadowsocksStream>),
    OpenVpn(OpenVpnStream),
}

impl AsyncRead for ProxyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            ProxyStream::Vless(s) => Pin::new(&mut **s).poll_read(cx, buf),
            ProxyStream::HttpPlain(s) => Pin::new(s).poll_read(cx, buf),
            ProxyStream::HttpTls(s) => Pin::new(&mut **s).poll_read(cx, buf),
            ProxyStream::Socks(s) => Pin::new(s).poll_read(cx, buf),
            ProxyStream::Hysteria2(s) => Pin::new(s).poll_read(cx, buf),
            ProxyStream::Trojan(s) => Pin::new(&mut **s).poll_read(cx, buf),
            ProxyStream::Shadowsocks(s) => Pin::new(&mut **s).poll_read(cx, buf),
            ProxyStream::OpenVpn(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ProxyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            ProxyStream::Vless(s) => Pin::new(&mut **s).poll_write(cx, buf),
            ProxyStream::HttpPlain(s) => Pin::new(s).poll_write(cx, buf),
            ProxyStream::HttpTls(s) => Pin::new(&mut **s).poll_write(cx, buf),
            ProxyStream::Socks(s) => Pin::new(s).poll_write(cx, buf),
            ProxyStream::Hysteria2(s) => Pin::new(s).poll_write(cx, buf),
            ProxyStream::Trojan(s) => Pin::new(&mut **s).poll_write(cx, buf),
            ProxyStream::Shadowsocks(s) => Pin::new(&mut **s).poll_write(cx, buf),
            ProxyStream::OpenVpn(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            ProxyStream::Vless(s) => Pin::new(&mut **s).poll_flush(cx),
            ProxyStream::HttpPlain(s) => Pin::new(s).poll_flush(cx),
            ProxyStream::HttpTls(s) => Pin::new(&mut **s).poll_flush(cx),
            ProxyStream::Socks(s) => Pin::new(s).poll_flush(cx),
            ProxyStream::Hysteria2(s) => Pin::new(s).poll_flush(cx),
            ProxyStream::Trojan(s) => Pin::new(&mut **s).poll_flush(cx),
            ProxyStream::Shadowsocks(s) => Pin::new(&mut **s).poll_flush(cx),
            ProxyStream::OpenVpn(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            ProxyStream::Vless(s) => Pin::new(&mut **s).poll_shutdown(cx),
            ProxyStream::HttpPlain(s) => Pin::new(s).poll_shutdown(cx),
            ProxyStream::HttpTls(s) => Pin::new(&mut **s).poll_shutdown(cx),
            ProxyStream::Socks(s) => Pin::new(s).poll_shutdown(cx),
            ProxyStream::Hysteria2(s) => Pin::new(s).poll_shutdown(cx),
            ProxyStream::Trojan(s) => Pin::new(&mut **s).poll_shutdown(cx),
            ProxyStream::Shadowsocks(s) => Pin::new(&mut **s).poll_shutdown(cx),
            ProxyStream::OpenVpn(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

async fn http_connect_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    node: &ProxyNode,
    target: &TargetAddr,
) -> io::Result<PrefixedStream<S>> {
    let authority = match target {
        TargetAddr::Domain(h, p) => format!("{}:{}", h, p),
        TargetAddr::Ip(IpAddr::V4(ip), p) => format!("{}:{}", ip, p),
        TargetAddr::Ip(IpAddr::V6(ip), p) => format!("[{}]:{}", ip, p),
    };
    let mut req = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\nProxy-Connection: keep-alive\r\n",
        authority, authority
    );
    if !node.username.is_empty() || !node.password.is_empty() {
        let cred = format!("{}:{}", node.username, node.password);
        req.push_str("Proxy-Authorization: Basic ");
        req.push_str(&B64_STD.encode(cred.as_bytes()));
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut resp = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];
    let header_end = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF during HTTP CONNECT",
                ));
            }
            resp.extend_from_slice(&tmp[..n]);
            if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(pos + 4);
            }
            if resp.len() > 8192 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP CONNECT response too large",
                ));
            }
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP CONNECT timeout"))??;

    let status_line = std::str::from_utf8(&resp[..header_end])
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    let code = status_line.split_whitespace().nth(1).unwrap_or("");
    if !code.starts_with('2') {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("HTTP CONNECT rejected: {}", status_line),
        ));
    }

    let leftover = resp[header_end..].to_vec();
    Ok(PrefixedStream::new(stream, leftover))
}

async fn connect_http(
    node: &ProxyNode,
    target: &TargetAddr,
    global_pref: IpPreference,
) -> io::Result<ProxyStream> {
    let pref = node.ip_preference.unwrap_or(global_pref);
    let tcp = dial_tcp_with_pref(&node.server, node.server_port, pref).await?;
    let _ = tcp.set_nodelay(true);
    if node.tls_enabled {
        let sni_str = if node.sni.is_empty() {
            node.server.clone()
        } else {
            node.sni.clone()
        };
        let sni = ServerName::try_from(sni_str)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SNI"))?;
        let connector = TlsConnector::from(shared_tls_config(node.tls_insecure));
        let tls = tokio::time::timeout(Duration::from_secs(6), connector.connect(sni, tcp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP TLS timeout"))??;
        let ps = http_connect_handshake(tls, node, target).await?;
        Ok(ProxyStream::HttpTls(Box::new(ps)))
    } else {
        let ps = http_connect_handshake(tcp, node, target).await?;
        Ok(ProxyStream::HttpPlain(ps))
    }
}

async fn connect_socks5(
    node: &ProxyNode,
    target: &TargetAddr,
    global_pref: IpPreference,
) -> io::Result<ProxyStream> {
    let pref = node.ip_preference.unwrap_or(global_pref);
    let mut tcp = dial_tcp_with_pref(&node.server, node.server_port, pref).await?;
    let _ = tcp.set_nodelay(true);

    let has_auth = !node.username.is_empty() || !node.password.is_empty();
    if has_auth {
        tcp.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        tcp.write_all(&[0x05, 0x01, 0x00]).await?;
    }

    let mut method_resp = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut method_resp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 greeting timeout"))??;
    if method_resp[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid SOCKS version {}", method_resp[0]),
        ));
    }

    match method_resp[1] {
        0x00 => {}
        0x02 => {
            let ub = node.username.as_bytes();
            let pb = node.password.as_bytes();
            if ub.len() > 255 || pb.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 credentials too long",
                ));
            }
            let mut auth_req = Vec::with_capacity(3 + ub.len() + pb.len());
            auth_req.push(0x01);
            auth_req.push(ub.len() as u8);
            auth_req.extend_from_slice(ub);
            auth_req.push(pb.len() as u8);
            auth_req.extend_from_slice(pb);
            tcp.write_all(&auth_req).await?;

            let mut auth_resp = [0u8; 2];
            tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut auth_resp))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 auth timeout"))??;
            if auth_resp[1] != 0x00 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 auth failed",
                ));
            }
        }
        m => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("SOCKS5 unsupported auth method {}", m),
            ));
        }
    }

    let mut req = Vec::with_capacity(64);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target {
        TargetAddr::Ip(IpAddr::V4(ip), port) => {
            req.push(0x01);
            req.extend_from_slice(&ip.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            let hb = host.as_bytes();
            let len = hb.len().min(255);
            req.push(0x03);
            req.push(len as u8);
            req.extend_from_slice(&hb[..len]);
            req.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Ip(IpAddr::V6(ip), port) => {
            req.push(0x04);
            req.extend_from_slice(&ip.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
    }
    tcp.write_all(&req).await?;

    let mut rep = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(6), tcp.read_exact(&mut rep))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 connect timeout"))??;
    if rep[0] != 0x05 || rep[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 connect failed: rep={}", rep[1]),
        ));
    }
    match rep[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            tcp.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            tcp.read_exact(&mut l).await?;
            let mut skip = vec![0u8; l[0] as usize + 2];
            tcp.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            tcp.read_exact(&mut skip).await?;
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SOCKS5 invalid atyp in reply",
            ));
        }
    }

    Ok(ProxyStream::Socks(tcp))
}

impl ProxyStream {
    #[allow(dead_code)]
    pub async fn connect(node: &ProxyNode, target: &TargetAddr) -> io::Result<Self> {
        Self::connect_with_pref(node, target, IpPreference::default()).await
    }

    pub async fn connect_with_pref(
        node: &ProxyNode,
        target: &TargetAddr,
        global_pref: IpPreference,
    ) -> io::Result<Self> {
        match node.protocol.as_str() {
            "http" => connect_http(node, target, global_pref).await,
            "socks" => connect_socks5(node, target, global_pref).await,
            "hysteria2" => Hy2Stream::connect_with_pref(node, target, global_pref)
                .await
                .map(ProxyStream::Hysteria2),
            "trojan" => TrojanStream::connect_with_pref(node, target, global_pref)
                .await
                .map(|s| ProxyStream::Trojan(Box::new(s))),
            "shadowsocks" => ShadowsocksStream::connect_with_pref(node, target, global_pref)
                .await
                .map(|s| ProxyStream::Shadowsocks(Box::new(s))),
            "openvpn" => OpenVpnStream::connect_with_pref(node, target, global_pref)
                .await
                .map(ProxyStream::OpenVpn),
            _ => VlessStream::connect_with_pref(node, target, global_pref)
                .await
                .map(|s| ProxyStream::Vless(Box::new(s))),
        }
    }
}

/// End-to-end latency test through any supported proxy node to `cp.cloudflare.com/generate_204`.
pub fn normalize_speedtest_target(raw: &str) -> &'static str {
    if raw.trim().eq_ignore_ascii_case("cloudflare") {
        "cloudflare"
    } else {
        "google"
    }
}

#[allow(dead_code)]
pub async fn test_node_latency_with_target(
    node: &ProxyNode,
    target_id: &str,
) -> Result<u64, String> {
    test_node_latency_with_target_and_pref(node, target_id, IpPreference::default()).await
}

pub fn is_valid_204_response(text: &str) -> bool {
    let first_line = text.lines().next().unwrap_or("").trim();
    if !first_line.starts_with("HTTP/") {
        return false;
    }
    let mut parts = first_line.split_whitespace();
    let _version = parts.next();
    matches!(parts.next(), Some("204") | Some("200"))
}

/// Probe mode for testing end-to-end latency to a specific domain or IP through a proxy node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetProbeMode {
    Https,
    Http,
    Ssh,
}

impl TargetProbeMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "https" => Ok(Self::Https),
            "http" => Ok(Self::Http),
            "ssh" => Ok(Self::Ssh),
            other => Err(format!(
                "不支持的测速协议: {}（仅支持 https / http / ssh）",
                other
            )),
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::Https => 443,
            Self::Http => 80,
            Self::Ssh => 22,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
            Self::Ssh => "ssh",
        }
    }
}

pub fn is_valid_http_response(text: &str) -> bool {
    let first_line = text.lines().next().unwrap_or("").trim();
    if !first_line.starts_with("HTTP/") {
        return false;
    }
    let mut parts = first_line.split_whitespace();
    let _version = parts.next();
    matches!(parts.next(), Some(code) if code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()))
}

pub fn is_valid_ssh_banner(text: &str) -> bool {
    text.lines()
        .any(|line| line.trim_start().starts_with("SSH-"))
}

fn format_http_host_header(target: &TargetAddr) -> String {
    match target {
        TargetAddr::Domain(host, 80) => host.clone(),
        TargetAddr::Domain(host, port) => format!("{}:{}", host, port),
        TargetAddr::Ip(IpAddr::V4(ip), 80) => ip.to_string(),
        TargetAddr::Ip(IpAddr::V4(ip), port) => format!("{}:{}", ip, port),
        TargetAddr::Ip(IpAddr::V6(ip), 80) => format!("[{}]", ip),
        TargetAddr::Ip(IpAddr::V6(ip), port) => format!("[{}]:{}", ip, port),
    }
}

/// Measure end-to-end latency (in ms) from a proxy node to an arbitrary target (domain or IP + port)
/// using the requested probe mode (HTTPS TLS handshake, HTTP HEAD, or SSH banner).
pub async fn test_node_target_latency(
    node: &ProxyNode,
    target: &TargetAddr,
    mode: TargetProbeMode,
    global_pref: IpPreference,
) -> Result<u64, String> {
    if !node.supported {
        return Err("unsupported".to_string());
    }
    let start = Instant::now();
    let mut stream = tokio::time::timeout(
        Duration::from_secs(7),
        ProxyStream::connect_with_pref(node, target, global_pref),
    )
    .await
    .map_err(|_| "connect timeout".to_string())?
    .map_err(|e| e.to_string())?;

    match mode {
        TargetProbeMode::Http => {
            let host_hdr = format_http_host_header(target);
            let req = format!(
                "HEAD / HTTP/1.1\r\nHost: {}\r\nUser-Agent: zxproxy/1.0\r\nConnection: close\r\n\r\n",
                host_hdr
            );
            stream
                .write_all(req.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            stream.flush().await.map_err(|e| e.to_string())?;

            let mut resp = [0u8; 256];
            let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut resp))
                .await
                .map_err(|_| "read timeout".to_string())?
                .map_err(|e| e.to_string())?;
            let text = std::str::from_utf8(&resp[..n]).unwrap_or("");
            if is_valid_http_response(text) {
                Ok(start.elapsed().as_millis() as u64)
            } else {
                Err(format!(
                    "unexpected http resp: {}",
                    text.lines().next().unwrap_or("<empty>")
                ))
            }
        }
        TargetProbeMode::Https => {
            let sni = match target {
                TargetAddr::Domain(host, _) => ServerName::try_from(host.clone())
                    .map_err(|_| "invalid domain for TLS SNI".to_string())?,
                TargetAddr::Ip(ip, _) => ServerName::IpAddress((*ip).into()),
            };
            // Insecure verifier is intentional here: we only measure TLS handshake RTT to the target.
            let connector = TlsConnector::from(shared_tls_config(true));
            let _tls = tokio::time::timeout(Duration::from_secs(5), connector.connect(sni, stream))
                .await
                .map_err(|_| "tls timeout".to_string())?
                .map_err(|e| e.to_string())?;
            Ok(start.elapsed().as_millis() as u64)
        }
        TargetProbeMode::Ssh => {
            let mut buf = [0u8; 256];
            let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
                .await
                .map_err(|_| "ssh banner timeout".to_string())?
                .map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("connection closed (no SSH banner)".to_string());
            }
            let text = std::str::from_utf8(&buf[..n]).unwrap_or("");
            if is_valid_ssh_banner(text) {
                Ok(start.elapsed().as_millis() as u64)
            } else {
                Err(format!(
                    "unexpected ssh banner: {}",
                    text.lines().next().unwrap_or("<binary>")
                ))
            }
        }
    }
}

pub async fn test_node_latency_with_target_and_pref(
    node: &ProxyNode,
    target_id: &str,
    global_pref: IpPreference,
) -> Result<u64, String> {
    if !node.supported {
        return Err("unsupported".to_string());
    }
    let (host, req): (&str, &[u8]) = match normalize_speedtest_target(target_id) {
        "cloudflare" => (
            "cp.cloudflare.com",
            b"GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n",
        ),
        _ => (
            "www.gstatic.com",
            b"GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n",
        ),
    };
    let start = Instant::now();
    let target = TargetAddr::Domain(host.to_string(), 80);
    let mut stream = tokio::time::timeout(
        Duration::from_secs(7),
        ProxyStream::connect_with_pref(node, &target, global_pref),
    )
    .await
    .map_err(|_| "connect timeout".to_string())?
    .map_err(|e| e.to_string())?;

    stream.write_all(req).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    let mut resp = [0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut resp))
        .await
        .map_err(|_| "read timeout".to_string())?
        .map_err(|e| e.to_string())?;
    let text = std::str::from_utf8(&resp[..n]).unwrap_or("");
    if is_valid_204_response(text) {
        Ok(start.elapsed().as_millis() as u64)
    } else {
        Err(format!(
            "unexpected resp: {}",
            text.lines().next().unwrap_or("<empty>")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_nodes_import;

    fn mock_node(proto: &str, port: u16, user: &str, pass: &str) -> ProxyNode {
        ProxyNode {
            protocol: proto.to_string(),
            tag: "mock".to_string(),
            server: "127.0.0.1".to_string(),
            server_port: port,
            uuid: [0u8; 16],
            uuid_str: String::new(),
            flow: String::new(),
            username: user.to_string(),
            password: pass.to_string(),
            tls_enabled: false,
            tls_insecure: false,
            sni: String::new(),
            ws_enabled: false,
            ws_path: String::new(),
            ws_host: String::new(),
            early_data_len: 0,
            is_reality: false,
            reality_public_key: [0u8; 32],
            reality_short_id: [0u8; 8],
            reality_pqv: Vec::new(),
            vless_encryption: String::new(),
            ss_method: String::new(),
            ss_plugin: String::new(),
            ss_plugin_opts: String::new(),
            supported: true,
            source_sub: None,
            ip_preference: None,
            openvpn: None,
        }
    }

    #[test]
    fn test_normalize_speedtest_target() {
        assert_eq!(normalize_speedtest_target("cloudflare"), "cloudflare");
        assert_eq!(normalize_speedtest_target(" CLOUDFLARE "), "cloudflare");
        assert_eq!(normalize_speedtest_target("google"), "google");
        assert_eq!(normalize_speedtest_target("anything"), "google");
    }

    #[test]
    fn test_is_valid_204_response() {
        assert!(is_valid_204_response("HTTP/1.1 204 No Content\r\n\r\n"));
        assert!(is_valid_204_response("HTTP/1.0 200 OK\r\n\r\n"));
        assert!(!is_valid_204_response(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 200\r\n\r\n204"
        ));
        assert!(!is_valid_204_response("<html>200</html>"));
        assert!(!is_valid_204_response(""));
    }

    #[tokio::test]
    async fn test_http_connect_mock_and_leftover_bytes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("CONNECT example.com:443 HTTP/1.1"));
            assert!(req.contains("Proxy-Authorization: Basic "));
            sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nhello")
                .await
                .unwrap();
        });

        let node = mock_node("http", port, "u1", "p1");
        let target = TargetAddr::Domain("example.com".into(), 443);
        let mut stream = ProxyStream::connect_with_pref(&node, &target, IpPreference::PreferV4)
            .await
            .unwrap();
        let mut out = [0u8; 5];
        stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"hello");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn test_socks5_mock_auth_and_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            // Connection 1: success with user/pass auth
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut g = [0u8; 4];
            s1.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [0x05, 0x02, 0x00, 0x02]);
            s1.write_all(&[0x05, 0x02]).await.unwrap();
            let mut auth = [0u8; 7];
            s1.read_exact(&mut auth).await.unwrap();
            s1.write_all(&[0x01, 0x00]).await.unwrap();
            let mut req = [0u8; 10];
            s1.read_exact(&mut req).await.unwrap();
            s1.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            s1.write_all(b"ok").await.unwrap();
        });

        let node = mock_node("socks", port, "ab", "cd");
        let target = TargetAddr::Ip(IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)), 53);
        let mut stream = ProxyStream::connect_with_pref(&node, &target, IpPreference::Auto)
            .await
            .unwrap();
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        srv.await.unwrap();
    }

    #[tokio::test]
    #[ignore]
    async fn test_live_singbox_config_all_protocols_and_ip_prefs() {
        let cfg = crate::config::load_singbox_config("sing-box-config.json")
            .expect("load sing-box-config.json");
        let mut tested_protos = std::collections::HashSet::new();
        for n in cfg.nodes.iter().filter(|n| n.supported) {
            if tested_protos.contains(&n.protocol) {
                continue;
            }
            let res_auto =
                test_node_latency_with_target_and_pref(n, "cloudflare", IpPreference::Auto).await;
            println!("[{}][auto] ({}) => {:?}", n.protocol, n.tag, res_auto);
            if res_auto.is_ok() {
                let res_v4 =
                    test_node_latency_with_target_and_pref(n, "cloudflare", IpPreference::PreferV4)
                        .await;
                println!("[{}][prefer_v4] ({}) => {:?}", n.protocol, n.tag, res_v4);
                tested_protos.insert(n.protocol.clone());
            }
        }
        assert!(
            !tested_protos.is_empty(),
            "expected at least one live protocol to succeed"
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_live_import_json_all_protocols() {
        let raw = std::fs::read_to_string("../import.json").expect("read ../import.json");
        let nodes = parse_nodes_import(&raw).expect("parse ../import.json");
        let mut tested_protos = std::collections::HashSet::new();
        for n in &nodes {
            if tested_protos.contains(&n.protocol) {
                continue;
            }
            let res = test_node_latency_with_target(n, "google").await;
            println!("[{}] ({}) => {:?}", n.protocol, n.tag, res);
            if res.is_ok() {
                tested_protos.insert(n.protocol.clone());
            }
        }
        assert!(tested_protos.contains("vless"), "vless failed");
        assert!(tested_protos.contains("http"), "http failed");
        assert!(tested_protos.contains("socks"), "socks failed");
        assert!(tested_protos.contains("hysteria2"), "hysteria2 failed");
    }

    #[tokio::test]
    #[ignore]
    async fn test_live_https_over_reality_vision() {
        let raw = std::fs::read_to_string("../import.json").expect("read ../import.json");
        let nodes = parse_nodes_import(&raw).expect("parse ../import.json");
        let us_self = nodes
            .iter()
            .find(|n| n.tag == "us_self")
            .expect("us_self node");
        let host = "daily-cloudcode-pa.googleapis.com";
        let target = TargetAddr::Domain(host.to_string(), 443);
        let stream = ProxyStream::connect(us_self, &target)
            .await
            .expect("connect us_self");
        let sni = ServerName::try_from(host.to_string()).unwrap();
        let connector = TlsConnector::from(shared_tls_config(false));
        let mut tls = connector
            .connect(sni, stream)
            .await
            .expect("inner TLS 1.3 handshake over REALITY+Vision");
        let req = format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            host
        );
        tls.write_all(req.as_bytes()).await.expect("write https");
        tls.flush().await.expect("flush https");
        let mut resp = vec![0u8; 512];
        let n = tls.read(&mut resp).await.expect("read https resp");
        let text = String::from_utf8_lossy(&resp[..n]);
        println!(
            "HTTPS over us_self ({} bytes): {}",
            n,
            text.lines().next().unwrap_or("")
        );
        assert!(
            n > 0 && text.starts_with("HTTP/1.1 "),
            "expected HTTP response, got: {}",
            text
        );
    }

    #[test]
    fn test_target_probe_mode_and_validators() {
        assert_eq!(TargetProbeMode::parse("").unwrap(), TargetProbeMode::Https);
        assert_eq!(
            TargetProbeMode::parse("HTTPS").unwrap(),
            TargetProbeMode::Https
        );
        assert_eq!(
            TargetProbeMode::parse("http").unwrap(),
            TargetProbeMode::Http
        );
        assert_eq!(
            TargetProbeMode::parse(" ssh ").unwrap(),
            TargetProbeMode::Ssh
        );
        assert!(TargetProbeMode::parse("ftp").is_err());

        assert_eq!(TargetProbeMode::Https.default_port(), 443);
        assert_eq!(TargetProbeMode::Http.default_port(), 80);
        assert_eq!(TargetProbeMode::Ssh.default_port(), 22);

        assert!(is_valid_http_response("HTTP/1.1 200 OK\r\n\r\n"));
        assert!(is_valid_http_response("HTTP/1.1 301 Moved Permanently\r\n"));
        assert!(is_valid_http_response("HTTP/2 404 Not Found\r\n"));
        assert!(!is_valid_http_response("SSH-2.0-OpenSSH_9.0\r\n"));
        assert!(!is_valid_http_response("HTTP/1.1 abc\r\n"));

        assert!(is_valid_ssh_banner("SSH-2.0-OpenSSH_9.6\r\n"));
        assert!(is_valid_ssh_banner("Welcome\r\nSSH-2.0-OpenSSH_8.9\r\n"));
        assert!(!is_valid_ssh_banner("HTTP/1.1 200 OK\r\n"));

        assert_eq!(
            format_http_host_header(&TargetAddr::Domain("example.com".to_string(), 80)),
            "example.com"
        );
        assert_eq!(
            format_http_host_header(&TargetAddr::Domain("example.com".to_string(), 8080)),
            "example.com:8080"
        );
        assert_eq!(
            format_http_host_header(&TargetAddr::Ip("2001:db8::1".parse().unwrap(), 8080)),
            "[2001:db8::1]:8080"
        );
    }

    async fn spawn_mock_socks5_relay(target_port: u16) -> u16 {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            client.read_exact(&mut greet).await.unwrap();
            client.write_all(&[0x05, 0x00]).await.unwrap();
            let mut hdr = [0u8; 4];
            client.read_exact(&mut hdr).await.unwrap();
            match hdr[3] {
                0x01 => {
                    let mut rest = [0u8; 6];
                    client.read_exact(&mut rest).await.unwrap();
                }
                0x03 => {
                    let mut len = [0u8; 1];
                    client.read_exact(&mut len).await.unwrap();
                    let mut rest = vec![0u8; len[0] as usize + 2];
                    client.read_exact(&mut rest).await.unwrap();
                }
                0x04 => {
                    let mut rest = [0u8; 18];
                    client.read_exact(&mut rest).await.unwrap();
                }
                _ => {}
            }
            let mut upstream = TcpStream::connect(("127.0.0.1", target_port))
                .await
                .unwrap();
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });
        port
    }

    #[tokio::test]
    async fn test_node_target_latency_http_and_ssh_via_socks5() {
        use tokio::net::TcpListener;

        // Unsupported node fails immediately
        let mut unsupported = mock_node("socks", 1080, "", "");
        unsupported.supported = false;
        let err = test_node_target_latency(
            &unsupported,
            &TargetAddr::Domain("example.com".to_string(), 80),
            TargetProbeMode::Http,
            IpPreference::Auto,
        )
        .await
        .unwrap_err();
        assert_eq!(err, "unsupported");

        // Mock HTTP server
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = http_listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let n = s.read(&mut buf).await.unwrap();
            let req = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(req.starts_with("HEAD / HTTP/1.1\r\n"));
            s.write_all(b"HTTP/1.1 302 Found\r\nLocation: https://example.com/\r\n\r\n")
                .await
                .unwrap();
        });
        let socks_http_port = spawn_mock_socks5_relay(http_port).await;
        let node_http = mock_node("socks", socks_http_port, "", "");
        let ms_http = test_node_target_latency(
            &node_http,
            &TargetAddr::Domain("example.com".to_string(), http_port),
            TargetProbeMode::Http,
            IpPreference::Auto,
        )
        .await
        .expect("http probe should succeed");
        assert!(ms_http < 5000);

        // Mock SSH server
        let ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssh_port = ssh_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = ssh_listener.accept().await.unwrap();
            s.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await.unwrap();
        });
        let socks_ssh_port = spawn_mock_socks5_relay(ssh_port).await;
        let node_ssh = mock_node("socks", socks_ssh_port, "", "");
        let ms_ssh = test_node_target_latency(
            &node_ssh,
            &TargetAddr::Ip("127.0.0.1".parse().unwrap(), ssh_port),
            TargetProbeMode::Ssh,
            IpPreference::Auto,
        )
        .await
        .expect("ssh probe should succeed");
        assert!(ms_ssh < 5000);

        // Mock invalid SSH server (closes without banner)
        let bad_ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_ssh_port = bad_ssh_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (s, _) = bad_ssh_listener.accept().await.unwrap();
            drop(s);
        });
        let socks_bad_port = spawn_mock_socks5_relay(bad_ssh_port).await;
        let node_bad = mock_node("socks", socks_bad_port, "", "");
        let err = test_node_target_latency(
            &node_bad,
            &TargetAddr::Ip("127.0.0.1".parse().unwrap(), bad_ssh_port),
            TargetProbeMode::Ssh,
            IpPreference::Auto,
        )
        .await
        .unwrap_err();
        assert!(err.contains("no SSH banner"), "unexpected err: {}", err);
    }
}
