use super::vless::{dial_tcp_with_pref, TargetAddr};
use crate::config::{parse_ss_plugin_opts, IpPreference, ProxyNode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use md5::{Digest, Md5};
use ring::aead::{
    Aad, Algorithm, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305,
};
use ring::hkdf::{KeyType, Salt, HKDF_SHA1_FOR_LEGACY_USE_ONLY};
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

const SS_TAG_LEN: usize = 16;
const SS_NONCE_LEN: usize = 12;
const SS_MAX_CHUNK_LEN: usize = 0x3FFF;
const OBFS_MAX_HEADER_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsCipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl SsCipher {
    pub fn parse(method: &str) -> io::Result<Self> {
        match method.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported shadowsocks cipher: {}", other),
            )),
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    pub fn salt_len(self) -> usize {
        self.key_len()
    }

    fn aead_alg(self) -> &'static Algorithm {
        match self {
            Self::Aes128Gcm => &AES_128_GCM,
            Self::Aes256Gcm => &AES_256_GCM,
            Self::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        }
    }
}

struct HkdfKeyLen(usize);

impl KeyType for HkdfKeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// OpenSSL `EVP_BytesToKey` (MD5, no salt, 1 iteration) used by Shadowsocks to derive the master key.
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Option<[u8; 16]> = None;
    while key.len() < key_len {
        let mut hasher = Md5::new();
        if let Some(p) = prev {
            hasher.update(p);
        }
        hasher.update(password);
        let digest: [u8; 16] = hasher.finalize().into();
        key.extend_from_slice(&digest);
        prev = Some(digest);
    }
    key.truncate(key_len);
    key
}

fn derive_subkey(master_key: &[u8], salt: &[u8], cipher: SsCipher) -> io::Result<LessSafeKey> {
    let hkdf_salt = Salt::new(HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt);
    let prk = hkdf_salt.extract(master_key);
    let okm = prk
        .expand(&[b"ss-subkey"], HkdfKeyLen(cipher.key_len()))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss hkdf expand failed"))?;
    let mut subkey = vec![0u8; cipher.key_len()];
    okm.fill(&mut subkey)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss hkdf fill failed"))?;
    let unbound = UnboundKey::new(cipher.aead_alg(), &subkey)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss unbound key failed"))?;
    Ok(LessSafeKey::new(unbound))
}

#[inline]
fn increment_nonce(nonce: &mut [u8; SS_NONCE_LEN]) {
    for b in nonce.iter_mut() {
        let (next, overflow) = b.overflowing_add(1);
        *b = next;
        if !overflow {
            break;
        }
    }
}

fn seal_chunk(
    key: &LessSafeKey,
    nonce: &mut [u8; SS_NONCE_LEN],
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let len_be = (plaintext.len() as u16).to_be_bytes();
    let mut len_buf = [len_be[0], len_be[1]];
    let len_tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(*nonce),
            Aad::empty(),
            &mut len_buf,
        )
        .map_err(|_| io::Error::other("ss seal length failed"))?;
    increment_nonce(nonce);

    out.extend_from_slice(&len_buf);
    out.extend_from_slice(len_tag.as_ref());

    let start = out.len();
    out.extend_from_slice(plaintext);
    let payload_tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(*nonce),
            Aad::empty(),
            &mut out[start..],
        )
        .map_err(|_| io::Error::other("ss seal payload failed"))?;
    increment_nonce(nonce);
    out.extend_from_slice(payload_tag.as_ref());
    Ok(())
}

/// Encode Shadowsocks target address header (`ATYP + DST.ADDR + DST.PORT`).
pub fn encode_ss_target_addr(target: &TargetAddr) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(32);
    match target {
        TargetAddr::Ip(IpAddr::V4(v4), port) => {
            buf.push(0x01);
            buf.extend_from_slice(&v4.octets());
            buf.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Ip(IpAddr::V6(v6), port) => {
            buf.push(0x04);
            buf.extend_from_slice(&v6.octets());
            buf.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            let host_bytes = host.as_bytes();
            if host_bytes.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "target domain exceeds 255 bytes",
                ));
            }
            buf.push(0x03);
            buf.push(host_bytes.len() as u8);
            buf.extend_from_slice(host_bytes);
            buf.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(buf)
}

fn build_obfs_http_request(host: &str) -> io::Result<Vec<u8>> {
    let mut rand_key = [0u8; 16];
    getrandom::getrandom(&mut rand_key)
        .map_err(|e| io::Error::other(format!("getrandom failed: {}", e)))?;
    let ws_key = STANDARD.encode(rand_key);
    let sanitized_host: String = host.chars().filter(|c| !matches!(c, '\r' | '\n')).collect();
    let effective_host = if sanitized_host.is_empty() {
        "cloudfront.net"
    } else {
        sanitized_host.as_str()
    };
    let req = format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nUser-Agent: curl/8.5.0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\n\r\n",
        effective_host, ws_key
    );
    Ok(req.into_bytes())
}

/// Transport wrapper that strips the `simple-obfs` (`obfs=http`) fake HTTP response header
/// on the first server read, then passes all subsequent reads/writes through untouched.
struct ObfsTcpStream {
    inner: TcpStream,
    header_stripped: bool,
    read_buf: Vec<u8>,
}

impl ObfsTcpStream {
    fn new(inner: TcpStream, obfs_http: bool) -> Self {
        Self {
            inner,
            header_stripped: !obfs_http,
            read_buf: Vec::new(),
        }
    }
}

impl AsyncRead for ObfsTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.header_stripped {
            if !self.read_buf.is_empty() {
                let to_copy = buf.remaining().min(self.read_buf.len());
                buf.put_slice(&self.read_buf[..to_copy]);
                self.read_buf.drain(..to_copy);
                if self.read_buf.is_empty() {
                    self.read_buf.shrink_to_fit();
                }
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }

        loop {
            if let Some(pos) = self.read_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                self.read_buf.drain(..pos + 4);
                self.header_stripped = true;
                if !self.read_buf.is_empty() {
                    let to_copy = buf.remaining().min(self.read_buf.len());
                    buf.put_slice(&self.read_buf[..to_copy]);
                    self.read_buf.drain(..to_copy);
                    if self.read_buf.is_empty() {
                        self.read_buf.shrink_to_fit();
                    }
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut self.inner).poll_read(cx, buf);
            }

            if self.read_buf.len() >= OBFS_MAX_HEADER_BYTES {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "simple-obfs HTTP response header exceeded limit",
                )));
            }

            let mut tmp = [0u8; 1024];
            let mut tmp_rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut tmp_rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = tmp_rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF before simple-obfs HTTP response header completed",
                        )));
                    }
                    self.read_buf.extend_from_slice(tmp_rb.filled());
                }
            }
        }
    }
}

impl AsyncWrite for ObfsTcpStream {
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

enum ReadState {
    NeedSalt {
        buf: Vec<u8>,
    },
    NeedLen {
        key: LessSafeKey,
        nonce: [u8; SS_NONCE_LEN],
        buf: Vec<u8>,
    },
    NeedPayload {
        key: LessSafeKey,
        nonce: [u8; SS_NONCE_LEN],
        expected: usize,
        buf: Vec<u8>,
    },
    Ready {
        key: LessSafeKey,
        nonce: [u8; SS_NONCE_LEN],
        plaintext: Vec<u8>,
        pos: usize,
    },
}

struct WriteState {
    key: LessSafeKey,
    nonce: [u8; SS_NONCE_LEN],
    pending: Vec<u8>,
    pos: usize,
}

pub struct ShadowsocksStream {
    transport: ObfsTcpStream,
    cipher: SsCipher,
    master_key: Vec<u8>,
    read_state: Option<ReadState>,
    write_state: WriteState,
}

impl ShadowsocksStream {
    pub async fn connect_with_pref(
        node: &ProxyNode,
        target: &TargetAddr,
        global_pref: IpPreference,
    ) -> io::Result<Self> {
        let cipher = SsCipher::parse(&node.ss_method)?;
        if node.password.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shadowsocks password is empty",
            ));
        }
        let (plugin_ok, obfs_mode, obfs_host) =
            parse_ss_plugin_opts(&node.ss_plugin, &node.ss_plugin_opts);
        if !plugin_ok {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported shadowsocks plugin: {}", node.ss_plugin),
            ));
        }
        let obfs_http = obfs_mode == "http";

        let pref = node.ip_preference.unwrap_or(global_pref);
        let mut tcp = dial_tcp_with_pref(&node.server, node.server_port, pref).await?;
        let _ = tcp.set_nodelay(true);

        let master_key = evp_bytes_to_key(node.password.as_bytes(), cipher.key_len());
        let mut client_salt = vec![0u8; cipher.salt_len()];
        getrandom::getrandom(&mut client_salt)
            .map_err(|e| io::Error::other(format!("getrandom failed: {}", e)))?;

        let send_key = derive_subkey(&master_key, &client_salt, cipher)?;
        let mut send_nonce = [0u8; SS_NONCE_LEN];
        let target_header = encode_ss_target_addr(target)?;

        let mut first_packet = Vec::with_capacity(256);
        if obfs_http {
            let effective_host = if obfs_host.is_empty() {
                node.server.as_str()
            } else {
                obfs_host.as_str()
            };
            first_packet.extend_from_slice(&build_obfs_http_request(effective_host)?);
        }
        first_packet.extend_from_slice(&client_salt);
        seal_chunk(
            &send_key,
            &mut send_nonce,
            &target_header,
            &mut first_packet,
        )?;

        tcp.write_all(&first_packet).await?;
        tcp.flush().await?;

        Ok(Self {
            transport: ObfsTcpStream::new(tcp, obfs_http),
            cipher,
            master_key,
            read_state: Some(ReadState::NeedSalt {
                buf: Vec::with_capacity(cipher.salt_len()),
            }),
            write_state: WriteState {
                key: send_key,
                nonce: send_nonce,
                pending: Vec::new(),
                pos: 0,
            },
        })
    }

    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_state.pos < self.write_state.pending.len() {
            match Pin::new(&mut self.transport)
                .poll_write(cx, &self.write_state.pending[self.write_state.pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write ss frame",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_state.pos += n;
                }
            }
        }
        self.write_state.pending.clear();
        self.write_state.pos = 0;
        Poll::Ready(Ok(()))
    }
}

fn poll_read_exact_into(
    transport: &mut ObfsTcpStream,
    cx: &mut Context<'_>,
    buf: &mut Vec<u8>,
    target_len: usize,
) -> Poll<io::Result<bool>> {
    while buf.len() < target_len {
        let mut tmp = [0u8; 4096];
        let need = (target_len - buf.len()).min(tmp.len());
        let mut rb = ReadBuf::new(&mut tmp[..need]);
        match Pin::new(&mut *transport).poll_read(cx, &mut rb) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n == 0 {
                    return Poll::Ready(Ok(false));
                }
                buf.extend_from_slice(rb.filled());
            }
        }
    }
    Poll::Ready(Ok(true))
}

impl AsyncRead for ShadowsocksStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            let state = this
                .read_state
                .take()
                .ok_or_else(|| io::Error::other("ss read state missing"))?;
            match state {
                ReadState::Ready {
                    key,
                    nonce,
                    plaintext,
                    mut pos,
                } => {
                    let to_copy = out.remaining().min(plaintext.len() - pos);
                    out.put_slice(&plaintext[pos..pos + to_copy]);
                    pos += to_copy;
                    if pos < plaintext.len() {
                        this.read_state = Some(ReadState::Ready {
                            key,
                            nonce,
                            plaintext,
                            pos,
                        });
                    } else {
                        this.read_state = Some(ReadState::NeedLen {
                            key,
                            nonce,
                            buf: Vec::with_capacity(2 + SS_TAG_LEN),
                        });
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadState::NeedSalt { mut buf } => {
                    let salt_len = this.cipher.salt_len();
                    match poll_read_exact_into(&mut this.transport, cx, &mut buf, salt_len) {
                        Poll::Pending => {
                            this.read_state = Some(ReadState::NeedSalt { buf });
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => {
                            this.read_state = Some(ReadState::NeedSalt { buf });
                            return Poll::Ready(Err(e));
                        }
                        Poll::Ready(Ok(false)) => {
                            let is_clean_eof = buf.is_empty();
                            this.read_state = Some(ReadState::NeedSalt { buf });
                            if is_clean_eof {
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "unexpected EOF reading ss server salt",
                            )));
                        }
                        Poll::Ready(Ok(true)) => {
                            let key = derive_subkey(&this.master_key, &buf, this.cipher)?;
                            this.read_state = Some(ReadState::NeedLen {
                                key,
                                nonce: [0u8; SS_NONCE_LEN],
                                buf: Vec::with_capacity(2 + SS_TAG_LEN),
                            });
                        }
                    }
                }
                ReadState::NeedLen {
                    key,
                    mut nonce,
                    mut buf,
                } => {
                    let target_len = 2 + SS_TAG_LEN;
                    match poll_read_exact_into(&mut this.transport, cx, &mut buf, target_len) {
                        Poll::Pending => {
                            this.read_state = Some(ReadState::NeedLen { key, nonce, buf });
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => {
                            this.read_state = Some(ReadState::NeedLen { key, nonce, buf });
                            return Poll::Ready(Err(e));
                        }
                        Poll::Ready(Ok(false)) => {
                            let is_clean_eof = buf.is_empty();
                            this.read_state = Some(ReadState::NeedLen { key, nonce, buf });
                            if is_clean_eof {
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "unexpected EOF reading ss chunk length",
                            )));
                        }
                        Poll::Ready(Ok(true)) => {
                            let plain_len = key
                                .open_in_place(
                                    Nonce::assume_unique_for_key(nonce),
                                    Aad::empty(),
                                    &mut buf,
                                )
                                .map_err(|_| {
                                    io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "ss decrypt length failed",
                                    )
                                })?;
                            increment_nonce(&mut nonce);
                            let payload_len = (u16::from_be_bytes([plain_len[0], plain_len[1]])
                                as usize)
                                & SS_MAX_CHUNK_LEN;
                            if payload_len == 0 {
                                this.read_state = Some(ReadState::NeedLen {
                                    key,
                                    nonce,
                                    buf: Vec::with_capacity(2 + SS_TAG_LEN),
                                });
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "ss zero-length chunk",
                                )));
                            }
                            let expected = payload_len + SS_TAG_LEN;
                            this.read_state = Some(ReadState::NeedPayload {
                                key,
                                nonce,
                                expected,
                                buf: Vec::with_capacity(expected),
                            });
                        }
                    }
                }
                ReadState::NeedPayload {
                    key,
                    mut nonce,
                    expected,
                    mut buf,
                } => match poll_read_exact_into(&mut this.transport, cx, &mut buf, expected) {
                    Poll::Pending => {
                        this.read_state = Some(ReadState::NeedPayload {
                            key,
                            nonce,
                            expected,
                            buf,
                        });
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => {
                        this.read_state = Some(ReadState::NeedPayload {
                            key,
                            nonce,
                            expected,
                            buf,
                        });
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(false)) => {
                        this.read_state = Some(ReadState::NeedPayload {
                            key,
                            nonce,
                            expected,
                            buf,
                        });
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF reading ss chunk payload",
                        )));
                    }
                    Poll::Ready(Ok(true)) => {
                        let plain_len = key
                            .open_in_place(
                                Nonce::assume_unique_for_key(nonce),
                                Aad::empty(),
                                &mut buf,
                            )
                            .map_err(|_| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "ss decrypt payload failed",
                                )
                            })?
                            .len();
                        increment_nonce(&mut nonce);
                        buf.truncate(plain_len);
                        this.read_state = Some(ReadState::Ready {
                            key,
                            nonce,
                            plaintext: buf,
                            pos: 0,
                        });
                    }
                },
            }
        }
    }
}

impl AsyncWrite for ShadowsocksStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.poll_flush_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let take = buf.len().min(SS_MAX_CHUNK_LEN);
        let this = &mut *self;
        seal_chunk(
            &this.write_state.key,
            &mut this.write_state.nonce,
            &buf[..take],
            &mut this.write_state.pending,
        )?;
        this.write_state.pos = 0;

        // Best-effort immediate write; any remainder stays buffered for poll_flush/next poll_write.
        let _ = this.poll_flush_pending(cx)?;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.poll_flush_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut self.transport).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.poll_flush_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut self.transport).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    fn test_ss_node(port: u16, method: &str, with_obfs: bool) -> ProxyNode {
        ProxyNode {
            protocol: "shadowsocks".to_string(),
            tag: "SS-Test".to_string(),
            server: "127.0.0.1".to_string(),
            server_port: port,
            uuid: [0u8; 16],
            uuid_str: String::new(),
            flow: String::new(),
            username: String::new(),
            password: "demo-ss-password".to_string(),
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
            ss_method: method.to_string(),
            ss_plugin: if with_obfs {
                "simple-obfs".to_string()
            } else {
                String::new()
            },
            ss_plugin_opts: if with_obfs {
                "obfs=http;obfs-host=cdn.example.com".to_string()
            } else {
                String::new()
            },
            supported: true,
            source_sub: None,
            ip_preference: None,
            openvpn: None,
        }
    }

    #[test]
    fn test_ss_cipher_parse_and_key_len() {
        assert_eq!(SsCipher::parse("aes-128-gcm").unwrap().key_len(), 16);
        assert_eq!(SsCipher::parse("AES-256-GCM").unwrap().key_len(), 32);
        assert_eq!(
            SsCipher::parse("chacha20-ietf-poly1305").unwrap().key_len(),
            32
        );
        assert_eq!(SsCipher::parse("chacha20-poly1305").unwrap().key_len(), 32);
        assert!(SsCipher::parse("rc4-md5").is_err());
    }

    #[test]
    fn test_evp_bytes_to_key_vectors() {
        let k16 = evp_bytes_to_key(b"secret", 16);
        assert_eq!(k16.len(), 16);
        assert_eq!(
            k16,
            [
                0x5e, 0xbe, 0x22, 0x94, 0xec, 0xd0, 0xe0, 0xf0, 0x8e, 0xab, 0x76, 0x90, 0xd2, 0xa6,
                0xee, 0x69
            ]
        );
        let k32 = evp_bytes_to_key(b"secret", 32);
        assert_eq!(k32.len(), 32);
        assert_eq!(&k32[..16], &k16[..]);
    }

    #[test]
    fn test_encode_ss_target_addr() {
        let v4 =
            encode_ss_target_addr(&TargetAddr::Ip("198.51.100.1".parse().unwrap(), 443)).unwrap();
        assert_eq!(v4, vec![0x01, 198, 51, 100, 1, 0x01, 0xbb]);

        let dom = encode_ss_target_addr(&TargetAddr::Domain("example.com".into(), 80)).unwrap();
        assert_eq!(dom[0], 0x03);
        assert_eq!(dom[1], 11);
        assert_eq!(&dom[2..13], b"example.com");
        assert_eq!(&dom[13..15], &[0x00, 0x50]);

        let too_long = "a".repeat(256);
        assert!(encode_ss_target_addr(&TargetAddr::Domain(too_long, 80)).is_err());
    }

    async fn read_ss_chunk<R: AsyncReadExt + Unpin>(
        r: &mut R,
        key: &LessSafeKey,
        nonce: &mut [u8; SS_NONCE_LEN],
    ) -> io::Result<Vec<u8>> {
        let mut len_buf = vec![0u8; 2 + SS_TAG_LEN];
        r.read_exact(&mut len_buf).await?;
        let plain_len = key
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                Aad::empty(),
                &mut len_buf,
            )
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "mock len open failed"))?;
        increment_nonce(nonce);
        let payload_len =
            (u16::from_be_bytes([plain_len[0], plain_len[1]]) as usize) & SS_MAX_CHUNK_LEN;
        let mut payload_buf = vec![0u8; payload_len + SS_TAG_LEN];
        r.read_exact(&mut payload_buf).await?;
        let dec_len = key
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                Aad::empty(),
                &mut payload_buf,
            )
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "mock payload open failed"))?
            .len();
        increment_nonce(nonce);
        payload_buf.truncate(dec_len);
        Ok(payload_buf)
    }

    #[tokio::test]
    async fn test_ss_aead_roundtrip_all_ciphers_and_obfs_http() {
        let cases = [
            ("aes-128-gcm", true),
            ("aes-256-gcm", true),
            ("chacha20-ietf-poly1305", false),
        ];

        for (method, with_obfs) in cases {
            let cipher = SsCipher::parse(method).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let node = test_ss_node(port, method, with_obfs);
            let master_key = evp_bytes_to_key(node.password.as_bytes(), cipher.key_len());

            let server = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();

                if with_obfs {
                    let mut hdr_buf = Vec::new();
                    let mut b = [0u8; 1];
                    loop {
                        sock.read_exact(&mut b).await.unwrap();
                        hdr_buf.push(b[0]);
                        if hdr_buf.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    let hdr_str = String::from_utf8_lossy(&hdr_buf);
                    assert!(hdr_str.starts_with("GET / HTTP/1.1\r\n"), "{}", hdr_str);
                    assert!(hdr_str.contains("Host: cdn.example.com\r\n"), "{}", hdr_str);
                }

                let mut client_salt = vec![0u8; cipher.salt_len()];
                sock.read_exact(&mut client_salt).await.unwrap();
                let recv_key = derive_subkey(&master_key, &client_salt, cipher).unwrap();
                let mut recv_nonce = [0u8; SS_NONCE_LEN];

                let target_hdr = read_ss_chunk(&mut sock, &recv_key, &mut recv_nonce)
                    .await
                    .unwrap();
                assert_eq!(target_hdr[0], 0x03);
                assert_eq!(&target_hdr[2..13], b"example.com");

                // Read a 20KB payload across 2 AEAD chunks (> 16383 bytes) to verify chunking & nonces.
                let mut received = Vec::new();
                while received.len() < 20_000 {
                    let chunk = read_ss_chunk(&mut sock, &recv_key, &mut recv_nonce)
                        .await
                        .unwrap();
                    received.extend_from_slice(&chunk);
                }
                assert_eq!(received.len(), 20_000);
                assert!(received.iter().all(|&x| x == 0x5a));

                let mut resp = Vec::new();
                if with_obfs {
                    resp.extend_from_slice(
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                    );
                }
                let server_salt = vec![0x42u8; cipher.salt_len()];
                let send_key = derive_subkey(&master_key, &server_salt, cipher).unwrap();
                let mut send_nonce = [0u8; SS_NONCE_LEN];
                resp.extend_from_slice(&server_salt);
                seal_chunk(&send_key, &mut send_nonce, b"PONG-OK", &mut resp).unwrap();

                sock.write_all(&resp).await.unwrap();
                sock.shutdown().await.unwrap();
            });

            let target = TargetAddr::Domain("example.com".to_string(), 80);
            let mut stream =
                ShadowsocksStream::connect_with_pref(&node, &target, IpPreference::Auto)
                    .await
                    .unwrap();

            let payload = vec![0x5au8; 20_000];
            stream.write_all(&payload).await.unwrap();
            stream.flush().await.unwrap();

            let mut out = [0u8; 32];
            let n = stream.read(&mut out).await.unwrap();
            assert_eq!(&out[..n], b"PONG-OK");

            server.await.unwrap();
        }
    }
}
