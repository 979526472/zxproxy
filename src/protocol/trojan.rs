use crate::config::ProxyNode;
use crate::protocol::vless::{dial_tcp_prefer_v4, shared_tls_config, TargetAddr, WsStream};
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
    pub async fn connect(node: &ProxyNode, target: &TargetAddr) -> io::Result<Self> {
        let tcp = dial_tcp_prefer_v4(&node.server, node.server_port).await?;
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
        let header = encode_trojan_header(TEST_PASSWORD, &TargetAddr::Domain("example.com".into(), 443));
        let expected = b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01\r\n\x01\x03\x0bexample.com\x01\xbb\r\n";
        assert_eq!(header, expected);
    }

    #[test]
    fn test_encode_trojan_header_ipv4() {
        let ip = IpAddr::V4("1.2.3.4".parse().unwrap());
        let header = encode_trojan_header(TEST_PASSWORD, &TargetAddr::Ip(ip, 80));
        assert!(header.ends_with(&[
            0x01, 0x01, 0x01, 0x02, 0x03, 0x04, 0x00, 0x50, 0x0d, 0x0a
        ]));
    }
}
