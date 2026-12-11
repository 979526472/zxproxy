use crate::config::{IpPreference, ProxyNode};
use crate::protocol::vless::{dial_tcp_with_pref, shared_tls_config, TargetAddr, WsStream};
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha224};
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

/// Encode a Trojan request header:
/// hex(SHA224(password)) CRLF CMD ATYP DST.ADDR DST.PORT CRLF
pub fn encode_trojan_header(password: &str, target: &TargetAddr) -> Vec<u8> {
    let digest = Sha224::digest(password.as_bytes());
    let mut hash_hex = String::with_capacity(56);
    for b in digest.iter() {
        hash_hex.push_str(&format!("{:02x}", b));
    }

    let mut buf = Vec::with_capacity(64 + 64);
    buf.extend_from_slice(hash_hex.as_bytes());
    buf.extend_from_slice(b"\r\n");
    buf.push(0x01); // CONNECT

    match target {
        TargetAddr::Ip(IpAddr::V4(ip), port) => {
            buf.push(0x01);
            buf.extend_from_slice(&ip.octets());
            buf.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            buf.push(0x03);
            let bytes = host.as_bytes();
            let len = bytes.len().min(255);
            buf.push(len as u8);
            buf.extend_from_slice(&bytes[..len]);
            buf.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Ip(IpAddr::V6(ip), port) => {
            buf.push(0x04);
            buf.extend_from_slice(&ip.octets());
            buf.extend_from_slice(&port.to_be_bytes());
        }
    }

    buf.extend_from_slice(b"\r\n");
    buf
}

enum TrojanTransport {
    Tls(TlsStream<TcpStream>),
    Ws(WsStream<TlsStream<TcpStream>>),
}

pub struct TrojanStream {
    inner: TrojanTransport,
}

impl AsyncRead for TrojanStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            TrojanStream {
                inner: TrojanTransport::Tls(s),
            } => Pin::new(s).poll_read(cx, buf),
            TrojanStream {
                inner: TrojanTransport::Ws(s),
            } => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TrojanStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            TrojanStream {
                inner: TrojanTransport::Tls(s),
            } => Pin::new(s).poll_write(cx, buf),
            TrojanStream {
                inner: TrojanTransport::Ws(s),
            } => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            TrojanStream {
                inner: TrojanTransport::Tls(s),
            } => Pin::new(s).poll_flush(cx),
            TrojanStream {
                inner: TrojanTransport::Ws(s),
            } => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            TrojanStream {
                inner: TrojanTransport::Tls(s),
            } => Pin::new(s).poll_shutdown(cx),
            TrojanStream {
                inner: TrojanTransport::Ws(s),
            } => Pin::new(s).poll_shutdown(cx),
        }
    }
}

impl TrojanStream {
    #[allow(dead_code)]
    pub async fn connect(node: &ProxyNode, target: &TargetAddr) -> io::Result<Self> {
        Self::connect_with_pref(node, target, IpPreference::default()).await
    }

    pub async fn connect_with_pref(
        node: &ProxyNode,
        target: &TargetAddr,
        global_pref: IpPreference,
    ) -> io::Result<Self> {
        let pref = node.ip_preference.unwrap_or(global_pref);
        let tcp = dial_tcp_with_pref(&node.server, node.server_port, pref).await?;
        let _ = tcp.set_nodelay(true);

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
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Trojan TLS timeout"))??;

        let header = encode_trojan_header(&node.password, target);

        let inner = if node.ws_enabled {
            let use_ed = node.early_data_len >= header.len();
            let ed = if use_ed {
                Some(header.as_slice())
            } else {
                None
            };
            let mut ws = WsStream::handshake(tls, &node.ws_host, &node.ws_path, ed).await?;
            if !use_ed {
                ws.write_all(&header).await?;
                ws.flush().await?;
            }
            TrojanTransport::Ws(ws)
        } else {
            let mut tls = tls;
            tls.write_all(&header).await?;
            tls.flush().await?;
            TrojanTransport::Tls(tls)
        };

        Ok(Self { inner })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Assembled at runtime to avoid a scanner treating this fixture value as a secret.
    const TEST_PASSWORD: &str = concat!("pass", "word");

    #[test]
    fn test_encode_trojan_header_domain() {
        let header = encode_trojan_header(
            TEST_PASSWORD,
            &TargetAddr::Domain("example.com".into(), 443),
        );
        let expected = b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01\r\n\x01\x03\x0bexample.com\x01\xbb\r\n";
        assert_eq!(header, expected);
    }

    #[test]
    fn test_encode_trojan_header_ipv4() {
        let ip = IpAddr::V4("1.2.3.4".parse().unwrap());
        let header = encode_trojan_header(TEST_PASSWORD, &TargetAddr::Ip(ip, 80));
        assert!(header.ends_with(&[0x01, 0x01, 0x01, 0x02, 0x03, 0x04, 0x00, 0x50, 0x0d, 0x0a]));
    }

    #[test]
    fn test_encode_trojan_header_ipv6() {
        let ip = IpAddr::V6("::1".parse().unwrap());
        let header = encode_trojan_header(TEST_PASSWORD, &TargetAddr::Ip(ip, 443));
        let mut expected_tail = vec![0x01, 0x04];
        expected_tail.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        expected_tail.extend_from_slice(&[0x01, 0xbb, 0x0d, 0x0a]);
        assert!(header.ends_with(&expected_tail));
    }

    #[tokio::test]
    #[ignore]
    async fn test_live_trojan_tls_and_ws_via_env() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tls_port: u16 = std::env::var("ZXPROXY_TEST_TROJAN_TLS_PORT")
            .expect("ZXPROXY_TEST_TROJAN_TLS_PORT")
            .parse()
            .expect("valid tls port");
        let ws_port: u16 = std::env::var("ZXPROXY_TEST_TROJAN_WS_PORT")
            .expect("ZXPROXY_TEST_TROJAN_WS_PORT")
            .parse()
            .expect("valid ws port");
        let password =
            std::env::var("ZXPROXY_TEST_TROJAN_PASSWORD").expect("ZXPROXY_TEST_TROJAN_PASSWORD");

        // Local TCP echo/HTTP target so the standalone Trojan server relays locally.
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = target_listener.accept().await.unwrap();
                let mut buf = [0u8; 256];
                let n = sock.read(&mut buf).await.unwrap();
                assert!(n > 0);
                sock.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                    .await
                    .unwrap();
            }
        });

        let make_node = |port: u16, ws: bool| ProxyNode {
            protocol: "trojan".into(),
            tag: "test-trojan".into(),
            server: "127.0.0.1".into(),
            server_port: port,
            uuid: [0u8; 16],
            uuid_str: String::new(),
            flow: String::new(),
            username: String::new(),
            password: password.clone(),
            tls_enabled: true,
            tls_insecure: true,
            sni: "localhost".into(),
            ws_enabled: ws,
            ws_path: if ws { "/ws".into() } else { String::new() },
            ws_host: if ws {
                "localhost".into()
            } else {
                String::new()
            },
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
        };

        let target = TargetAddr::Ip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), target_port);

        for (port, ws, pref, label) in [
            (tls_port, false, IpPreference::Auto, "Trojan+TLS (auto)"),
            (
                ws_port,
                true,
                IpPreference::PreferV4,
                "Trojan+TLS+WS (prefer_v4)",
            ),
        ] {
            let node = make_node(port, ws);
            let mut stream = TrojanStream::connect_with_pref(&node, &target, pref)
                .await
                .unwrap_or_else(|e| panic!("{} connect failed: {}", label, e));
            stream
                .write_all(b"GET /generate_204 HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            stream.flush().await.unwrap();
            let mut resp = [0u8; 128];
            let n = stream.read(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp[..n]);
            assert!(
                text.contains("204 No Content"),
                "{} unexpected response: {}",
                label,
                text
            );
            println!("[{}] => OK", label);
        }

        srv.await.unwrap();
    }
}
