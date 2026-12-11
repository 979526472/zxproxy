use super::vless::{order_addrs, TargetAddr};
use crate::config::model::OpenVpnConfig;
use crate::config::{IpPreference, ProxyNode};
use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use md5::{Digest, Md5};
use ring::aead::{
    Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305,
};
use ring::hmac as ring_hmac;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    ServerName, UnixTime,
};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{
    Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState,
};
use smoltcp::socket::udp::{
    PacketBuffer as UdpPacketBuffer, PacketMetadata as UdpPacketMetadata, Socket as UdpSocket,
};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket as TokioUdpSocket};
use tokio::sync::{mpsc, oneshot, Mutex, Notify};

const P_CONTROL_SOFT_RESET_V1: u8 = 3;
const P_CONTROL_V1: u8 = 4;
const P_ACK_V1: u8 = 5;
const P_DATA_V1: u8 = 6;
const P_CONTROL_HARD_RESET_CLIENT_V2: u8 = 7;
const P_CONTROL_HARD_RESET_SERVER_V2: u8 = 8;
const P_DATA_V2: u8 = 9;

const OVPN_KEEPALIVE_PING: [u8; 16] = [
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
];
const OVPN_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

fn should_idle_disconnect(has_active: bool, idle_elapsed: Duration, limit: Duration) -> bool {
    !has_active && idle_elapsed >= limit
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HmacAlg {
    Sha1,
    Sha256,
    Sha512,
}

impl HmacAlg {
    fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "SHA256" | "SHA-256" => Self::Sha256,
            "SHA512" | "SHA-512" => Self::Sha512,
            _ => Self::Sha1,
        }
    }

    fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    fn ring_alg(self) -> ring_hmac::Algorithm {
        match self {
            Self::Sha1 => ring_hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => ring_hmac::HMAC_SHA256,
            Self::Sha512 => ring_hmac::HMAC_SHA512,
        }
    }

    fn as_option_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CipherKind {
    Aes256Cbc,
    Aes128Cbc,
    Aes256Gcm,
    Aes128Gcm,
    ChaCha20Poly1305,
}

impl CipherKind {
    fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "AES-128-CBC" => Self::Aes128Cbc,
            "AES-256-GCM" => Self::Aes256Gcm,
            "AES-128-GCM" => Self::Aes128Gcm,
            "CHACHA20-POLY1305" => Self::ChaCha20Poly1305,
            _ => Self::Aes256Cbc,
        }
    }

    fn is_aead(self) -> bool {
        matches!(
            self,
            Self::Aes256Gcm | Self::Aes128Gcm | Self::ChaCha20Poly1305
        )
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Cbc | Self::Aes128Gcm => 16,
            Self::Aes256Cbc | Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    fn as_option_str(self) -> &'static str {
        match self {
            Self::Aes256Cbc => "AES-256-CBC",
            Self::Aes128Cbc => "AES-128-CBC",
            Self::Aes256Gcm => "AES-256-GCM",
            Self::Aes128Gcm => "AES-128-GCM",
            Self::ChaCha20Poly1305 => "CHACHA20-POLY1305",
        }
    }
}

fn fill_random(buf: &mut [u8]) -> io::Result<()> {
    getrandom::getrandom(buf).map_err(|e| io::Error::other(format!("getrandom failed: {}", e)))
}

fn now_unix_secs() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32
}

fn extract_pem_blocks(pem: &str) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut current_label: Option<String> = None;
    let mut b64 = String::new();

    for line in pem.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
            if let Some(label) = rest.strip_suffix("-----") {
                current_label = Some(label.trim().to_string());
                b64.clear();
                continue;
            }
        }
        if let Some(rest) = trimmed.strip_prefix("-----END ") {
            if let Some(label) = rest.strip_suffix("-----") {
                if current_label.as_deref() == Some(label.trim()) {
                    if let Ok(der) = B64_STD.decode(b64.as_bytes()) {
                        out.push((label.trim().to_string(), der));
                    }
                }
                current_label = None;
                b64.clear();
                continue;
            }
        }
        if current_label.is_some() && !trimmed.is_empty() && !trimmed.starts_with('#') {
            b64.push_str(trimmed);
        }
    }
    out
}

pub fn parse_pem_certs(pem: &str) -> io::Result<Vec<CertificateDer<'static>>> {
    let certs: Vec<CertificateDer<'static>> = extract_pem_blocks(pem)
        .into_iter()
        .filter(|(label, _)| label == "CERTIFICATE")
        .map(|(_, der)| CertificateDer::from(der))
        .collect();
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no PEM CERTIFICATE block found",
        ));
    }
    Ok(certs)
}

pub fn parse_pem_private_key(pem: &str) -> io::Result<PrivateKeyDer<'static>> {
    for (label, der) in extract_pem_blocks(pem) {
        match label.as_str() {
            "PRIVATE KEY" => return Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))),
            "RSA PRIVATE KEY" => return Ok(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der))),
            "EC PRIVATE KEY" => return Ok(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der))),
            _ => {}
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "no supported PEM private key found",
    ))
}

pub fn parse_tls_auth_key(raw: &str) -> io::Result<[u8; 256]> {
    let mut hex = String::with_capacity(512);
    let mut in_block = false;
    for line in raw.lines() {
        let t = line.trim();
        if t.contains("BEGIN OpenVPN Static key") {
            in_block = true;
            continue;
        }
        if t.contains("END OpenVPN Static key") {
            break;
        }
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if in_block || t.chars().all(|c| c.is_ascii_hexdigit()) {
            hex.push_str(t);
        }
    }
    if hex.len() < 512 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("OpenVPN static key too short: {} hex chars", hex.len()),
        ));
    }
    let mut out = [0u8; 256];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid static key hex"))?;
    }
    Ok(out)
}

#[derive(Debug)]
struct OvpnCaVerifier {
    inner: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for OvpnCaVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(v) => Ok(v),
            // OpenVPN server certificates typically have CN=server (and often no SAN) rather than the server IP/hostname.
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName
                | rustls::CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            Err(e) => Err(e),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn build_ovpn_tls_config(ovpn: &OpenVpnConfig) -> io::Result<Arc<ClientConfig>> {
    let ca_certs = parse_pem_certs(&ovpn.ca)?;
    let mut root_store = RootCertStore::empty();
    for cert in ca_certs {
        root_store.add(cert).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("CA cert error: {}", e))
        })?;
    }

    let webpki_verifier = WebPkiServerVerifier::builder(Arc::new(root_store))
        .build()
        .map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("verifier error: {}", e))
        })?;
    let verifier = Arc::new(OvpnCaVerifier {
        inner: webpki_verifier,
    });

    let builder = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])
        .dangerous()
        .with_custom_certificate_verifier(verifier);

    let cfg = if !ovpn.cert.trim().is_empty() && !ovpn.key.trim().is_empty() {
        let client_certs = parse_pem_certs(&ovpn.cert)?;
        let client_key = parse_pem_private_key(&ovpn.key)?;
        builder
            .with_client_auth_cert(client_certs, client_key)
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("client cert/key error: {}", e),
                )
            })?
    } else {
        builder.with_no_client_auth()
    };
    Ok(Arc::new(cfg))
}

#[derive(Clone)]
struct TlsAuthCtx {
    out_key: ring_hmac::Key,
    in_key: ring_hmac::Key,
    digest_len: usize,
}

impl TlsAuthCtx {
    fn from_config(ovpn: &OpenVpnConfig) -> io::Result<Option<Self>> {
        if ovpn.tls_auth.trim().is_empty() {
            return Ok(None);
        }
        let static_key = parse_tls_auth_key(&ovpn.tls_auth)?;
        let alg = HmacAlg::from_str(&ovpn.auth);
        let digest_len = alg.digest_len();
        let (out_off, in_off) = match ovpn.key_direction {
            Some(1) => (192, 64),
            _ => (64, 192),
        };
        let (out_slice, in_slice) = if ovpn.key_direction.is_none() {
            (
                &static_key[64..64 + digest_len],
                &static_key[64..64 + digest_len],
            )
        } else {
            (
                &static_key[out_off..out_off + digest_len],
                &static_key[in_off..in_off + digest_len],
            )
        };
        Ok(Some(Self {
            out_key: ring_hmac::Key::new(alg.ring_alg(), out_slice),
            in_key: ring_hmac::Key::new(alg.ring_alg(), in_slice),
            digest_len,
        }))
    }

    fn compute_hmac(
        &self,
        key: &ring_hmac::Key,
        replay_and_time: &[u8; 8],
        header_and_rest: &[u8],
    ) -> Vec<u8> {
        let mut ctx = ring_hmac::Context::with_key(key);
        ctx.update(replay_and_time);
        ctx.update(header_and_rest);
        ctx.sign().as_ref().to_vec()
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_control_packet(
    opcode: u8,
    key_id: u8,
    session_id: &[u8; 8],
    acks: &[u32],
    remote_session_id: Option<&[u8; 8]>,
    msg_packet_id: Option<u32>,
    payload: &[u8],
    tls_auth: Option<(&TlsAuthCtx, u32, u32)>,
) -> Vec<u8> {
    let byte0 = (opcode << 3) | (key_id & 0x07);
    let mut tail = Vec::with_capacity(16 + acks.len() * 4 + payload.len());
    tail.push(acks.len() as u8);
    for ack in acks {
        tail.extend_from_slice(&ack.to_be_bytes());
    }
    if !acks.is_empty() {
        if let Some(rsid) = remote_session_id {
            tail.extend_from_slice(rsid);
        }
    }
    if opcode != P_ACK_V1 {
        if let Some(pid) = msg_packet_id {
            tail.extend_from_slice(&pid.to_be_bytes());
        }
        tail.extend_from_slice(payload);
    }

    if let Some((ta, replay_id, net_time)) = tls_auth {
        let mut replay_and_time = [0u8; 8];
        replay_and_time[..4].copy_from_slice(&replay_id.to_be_bytes());
        replay_and_time[4..].copy_from_slice(&net_time.to_be_bytes());

        let mut hmac_input = Vec::with_capacity(9 + tail.len());
        hmac_input.push(byte0);
        hmac_input.extend_from_slice(session_id);
        hmac_input.extend_from_slice(&tail);

        let tag = ta.compute_hmac(&ta.out_key, &replay_and_time, &hmac_input);
        let mut pkt = Vec::with_capacity(9 + tag.len() + 8 + tail.len());
        pkt.push(byte0);
        pkt.extend_from_slice(session_id);
        pkt.extend_from_slice(&tag);
        pkt.extend_from_slice(&replay_and_time);
        pkt.extend_from_slice(&tail);
        pkt
    } else {
        let mut pkt = Vec::with_capacity(9 + tail.len());
        pkt.push(byte0);
        pkt.extend_from_slice(session_id);
        pkt.extend_from_slice(&tail);
        pkt
    }
}

struct ParsedControlPacket {
    opcode: u8,
    key_id: u8,
    session_id: [u8; 8],
    #[allow(dead_code)]
    acks: Vec<u32>,
    msg_packet_id: Option<u32>,
    payload: Vec<u8>,
}

fn decode_control_packet(
    pkt: &[u8],
    tls_auth: Option<&TlsAuthCtx>,
) -> io::Result<ParsedControlPacket> {
    if pkt.len() < 10 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "control packet too short",
        ));
    }
    let byte0 = pkt[0];
    let opcode = (byte0 >> 3) & 0x1F;
    let key_id = byte0 & 0x07;
    let mut session_id = [0u8; 8];
    session_id.copy_from_slice(&pkt[1..9]);

    let rest = if let Some(ta) = tls_auth {
        let hlen = ta.digest_len;
        if pkt.len() < 9 + hlen + 8 + 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tls-auth packet too short",
            ));
        }
        let pkt_hmac = &pkt[9..9 + hlen];
        let mut replay_and_time = [0u8; 8];
        replay_and_time.copy_from_slice(&pkt[9 + hlen..9 + hlen + 8]);
        let tail = &pkt[9 + hlen + 8..];

        let mut hmac_input = Vec::with_capacity(9 + tail.len());
        hmac_input.push(byte0);
        hmac_input.extend_from_slice(&session_id);
        hmac_input.extend_from_slice(tail);
        let expected = ta.compute_hmac(&ta.in_key, &replay_and_time, &hmac_input);
        if pkt_hmac != expected.as_slice() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tls-auth HMAC mismatch",
            ));
        }
        tail
    } else {
        &pkt[9..]
    };

    if rest.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing ack_len",
        ));
    }
    let ack_len = rest[0] as usize;
    let mut pos = 1;
    if rest.len() < pos + ack_len * 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated ack array",
        ));
    }
    let mut acks = Vec::with_capacity(ack_len);
    for _ in 0..ack_len {
        let a = u32::from_be_bytes([rest[pos], rest[pos + 1], rest[pos + 2], rest[pos + 3]]);
        acks.push(a);
        pos += 4;
    }
    if ack_len > 0 {
        if rest.len() < pos + 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing remote session id",
            ));
        }
        pos += 8;
    }

    let (msg_packet_id, payload) = if opcode == P_ACK_V1 {
        (None, Vec::new())
    } else {
        if rest.len() < pos + 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing msg packet id",
            ));
        }
        let pid = u32::from_be_bytes([rest[pos], rest[pos + 1], rest[pos + 2], rest[pos + 3]]);
        pos += 4;
        (Some(pid), rest[pos..].to_vec())
    };

    Ok(ParsedControlPacket {
        opcode,
        key_id,
        session_id,
        acks,
        msg_packet_id,
        payload,
    })
}

fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let mut h = Md5::new();
        h.update(key);
        k_block[..16].copy_from_slice(&h.finalize());
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Md5::new();
    inner.update(ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_digest = inner.finalize();

    let mut outer = Md5::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

fn p_hash_md5(secret: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut a = hmac_md5(secret, &[seed]);
    while out.len() < out_len {
        let block = hmac_md5(secret, &[&a, seed]);
        let take = (out_len - out.len()).min(block.len());
        out.extend_from_slice(&block[..take]);
        a = hmac_md5(secret, &[&a]);
    }
    out
}

fn p_hash_sha1(secret: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let key = ring_hmac::Key::new(ring_hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let mut out = Vec::with_capacity(out_len);
    let mut a = ring_hmac::sign(&key, seed).as_ref().to_vec();
    while out.len() < out_len {
        let mut ctx = ring_hmac::Context::with_key(&key);
        ctx.update(&a);
        ctx.update(seed);
        let block = ctx.sign();
        let take = (out_len - out.len()).min(block.as_ref().len());
        out.extend_from_slice(&block.as_ref()[..take]);
        a = ring_hmac::sign(&key, &a).as_ref().to_vec();
    }
    out
}

/// OpenVPN PRF (TLS 1.0 P_MD5 XOR P_SHA1).
pub fn openvpn_prf(
    secret: &[u8],
    label: &[u8],
    client_seed: &[u8],
    server_seed: &[u8],
    client_sid: Option<&[u8; 8]>,
    server_sid: Option<&[u8; 8]>,
    out_len: usize,
) -> Vec<u8> {
    let mid = secret.len() / 2 + (secret.len() % 2);
    let s1 = &secret[..mid];
    let s2 = &secret[secret.len() - mid..];

    let mut seed = Vec::with_capacity(label.len() + client_seed.len() + server_seed.len() + 16);
    seed.extend_from_slice(label);
    seed.extend_from_slice(client_seed);
    seed.extend_from_slice(server_seed);
    if let Some(csid) = client_sid {
        seed.extend_from_slice(csid);
    }
    if let Some(ssid) = server_sid {
        seed.extend_from_slice(ssid);
    }

    let md5_part = p_hash_md5(s1, &seed, out_len);
    let sha1_part = p_hash_sha1(s2, &seed, out_len);
    md5_part
        .into_iter()
        .zip(sha1_part)
        .map(|(a, b)| a ^ b)
        .collect()
}

pub fn derive_key_block(
    pre_master: &[u8; 48],
    client_r1: &[u8; 32],
    client_r2: &[u8; 32],
    server_r1: &[u8; 32],
    server_r2: &[u8; 32],
    client_sid: &[u8; 8],
    server_sid: &[u8; 8],
) -> [u8; 256] {
    let master = openvpn_prf(
        pre_master,
        b"OpenVPN master secret",
        client_r1,
        server_r1,
        None,
        None,
        48,
    );
    let kb = openvpn_prf(
        &master,
        b"OpenVPN key expansion",
        client_r2,
        server_r2,
        Some(client_sid),
        Some(server_sid),
        256,
    );
    let mut out = [0u8; 256];
    out.copy_from_slice(&kb[..256]);
    out
}

enum DataCipher {
    Cbc {
        kind: CipherKind,
        hmac_len: usize,
        enc_key: [u8; 32],
        dec_key: [u8; 32],
        hmac_out: Box<ring_hmac::Key>,
        hmac_in: Box<ring_hmac::Key>,
        tx_pkt_id: u32,
        peer_id: Option<u32>,
        comp_stub: bool,
    },
    Aead {
        enc: Box<LessSafeKey>,
        dec: Box<LessSafeKey>,
        imp_iv_out: [u8; 8],
        imp_iv_in: [u8; 8],
        tx_pkt_id: u32,
        peer_id: Option<u32>,
        comp_stub: bool,
    },
}

impl DataCipher {
    fn from_key_block(
        kind: CipherKind,
        hmac: HmacAlg,
        kb: &[u8; 256],
        peer_id: Option<u32>,
        comp_stub: bool,
    ) -> io::Result<Self> {
        if kind.is_aead() {
            let alg = match kind {
                CipherKind::Aes256Gcm => &AES_256_GCM,
                CipherKind::Aes128Gcm => &AES_128_GCM,
                CipherKind::ChaCha20Poly1305 => &CHACHA20_POLY1305,
                _ => unreachable!(),
            };
            let klen = kind.key_len();
            let enc_uk = UnboundKey::new(alg, &kb[0..klen])
                .map_err(|_| io::Error::other("invalid AEAD enc key"))?;
            let dec_uk = UnboundKey::new(alg, &kb[128..128 + klen])
                .map_err(|_| io::Error::other("invalid AEAD dec key"))?;
            let mut imp_iv_out = [0u8; 8];
            let mut imp_iv_in = [0u8; 8];
            imp_iv_out.copy_from_slice(&kb[64..72]);
            imp_iv_in.copy_from_slice(&kb[192..200]);
            Ok(Self::Aead {
                enc: Box::new(LessSafeKey::new(enc_uk)),
                dec: Box::new(LessSafeKey::new(dec_uk)),
                imp_iv_out,
                imp_iv_in,
                tx_pkt_id: 1,
                peer_id,
                comp_stub,
            })
        } else {
            let mut enc_key = [0u8; 32];
            let mut dec_key = [0u8; 32];
            enc_key.copy_from_slice(&kb[0..32]);
            dec_key.copy_from_slice(&kb[128..160]);
            let hmac_len = hmac.digest_len();
            let hmac_out = Box::new(ring_hmac::Key::new(hmac.ring_alg(), &kb[64..64 + hmac_len]));
            let hmac_in = Box::new(ring_hmac::Key::new(
                hmac.ring_alg(),
                &kb[192..192 + hmac_len],
            ));
            Ok(Self::Cbc {
                kind,
                hmac_len,
                enc_key,
                dec_key,
                hmac_out,
                hmac_in,
                tx_pkt_id: 1,
                peer_id,
                comp_stub,
            })
        }
    }

    fn encrypt(&mut self, key_id: u8, payload: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Self::Aead {
                enc,
                imp_iv_out,
                tx_pkt_id,
                peer_id,
                comp_stub,
                ..
            } => {
                let pid = *tx_pkt_id;
                *tx_pkt_id = tx_pkt_id.wrapping_add(1);
                let mut aad_bytes = Vec::with_capacity(8);
                if let Some(peer) = peer_id {
                    aad_bytes.push((P_DATA_V2 << 3) | (key_id & 0x07));
                    let pb = peer.to_be_bytes();
                    aad_bytes.extend_from_slice(&pb[1..4]);
                } else {
                    aad_bytes.push((P_DATA_V1 << 3) | (key_id & 0x07));
                }
                aad_bytes.extend_from_slice(&pid.to_be_bytes());

                let mut nonce_bytes = [0u8; 12];
                nonce_bytes[..4].copy_from_slice(&pid.to_be_bytes());
                nonce_bytes[4..].copy_from_slice(imp_iv_out);
                let nonce = Nonce::assume_unique_for_key(nonce_bytes);

                let mut in_out = Vec::with_capacity(payload.len() + 17);
                if *comp_stub {
                    in_out.push(0xFA);
                }
                in_out.extend_from_slice(payload);
                enc.seal_in_place_append_tag(nonce, Aad::from(&aad_bytes), &mut in_out)
                    .map_err(|_| io::Error::other("AEAD seal failed"))?;

                let mut pkt = Vec::with_capacity(aad_bytes.len() + in_out.len());
                pkt.extend_from_slice(&aad_bytes);
                pkt.extend_from_slice(&in_out);
                Ok(pkt)
            }
            Self::Cbc {
                kind,
                enc_key,
                hmac_out,
                tx_pkt_id,
                peer_id,
                comp_stub,
                ..
            } => {
                let pid = *tx_pkt_id;
                *tx_pkt_id = tx_pkt_id.wrapping_add(1);
                let mut iv = [0u8; 16];
                fill_random(&mut iv)?;

                let mut plain = Vec::with_capacity(5 + payload.len());
                plain.extend_from_slice(&pid.to_be_bytes());
                if *comp_stub {
                    plain.push(0xFA);
                }
                plain.extend_from_slice(payload);

                let ct = match kind {
                    CipherKind::Aes128Cbc => {
                        type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
                        let key_arr: [u8; 16] = enc_key[..16].try_into().unwrap();
                        Aes128CbcEnc::new(&key_arr.into(), &iv.into())
                            .encrypt_padded_vec_mut::<Pkcs7>(&plain)
                    }
                    _ => {
                        type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
                        Aes256CbcEnc::new((&*enc_key).into(), &iv.into())
                            .encrypt_padded_vec_mut::<Pkcs7>(&plain)
                    }
                };

                let mut hctx = ring_hmac::Context::with_key(hmac_out);
                hctx.update(&iv);
                hctx.update(&ct);
                let tag = hctx.sign();

                let mut pkt = Vec::with_capacity(4 + tag.as_ref().len() + 16 + ct.len());
                if let Some(peer) = peer_id {
                    pkt.push((P_DATA_V2 << 3) | (key_id & 0x07));
                    let pb = peer.to_be_bytes();
                    pkt.extend_from_slice(&pb[1..4]);
                } else {
                    pkt.push((P_DATA_V1 << 3) | (key_id & 0x07));
                }
                pkt.extend_from_slice(tag.as_ref());
                pkt.extend_from_slice(&iv);
                pkt.extend_from_slice(&ct);
                Ok(pkt)
            }
        }
    }

    fn decrypt(&self, pkt: &[u8]) -> io::Result<Vec<u8>> {
        if pkt.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty data packet",
            ));
        }
        let opcode = (pkt[0] >> 3) & 0x1F;
        let hdr_len = if opcode == P_DATA_V2 { 4 } else { 1 };
        if pkt.len() <= hdr_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated data packet",
            ));
        }

        match self {
            Self::Aead { dec, imp_iv_in, .. } => {
                if pkt.len() < hdr_len + 4 + 16 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "AEAD packet too short",
                    ));
                }
                let aad_bytes = &pkt[..hdr_len + 4];
                let pid_bytes = &pkt[hdr_len..hdr_len + 4];
                let mut nonce_bytes = [0u8; 12];
                nonce_bytes[..4].copy_from_slice(pid_bytes);
                nonce_bytes[4..].copy_from_slice(imp_iv_in);
                let nonce = Nonce::assume_unique_for_key(nonce_bytes);
                let mut buf = pkt[hdr_len + 4..].to_vec();
                let plain = dec
                    .open_in_place(nonce, Aad::from(aad_bytes), &mut buf)
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "AEAD decrypt failed")
                    })?;
                Ok(strip_comp_stub(plain).to_vec())
            }
            Self::Cbc {
                kind,
                hmac_len,
                dec_key,
                hmac_in,
                ..
            } => {
                let hlen = *hmac_len;
                if pkt.len() < hdr_len + hlen + 16 + 16 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "CBC packet too short",
                    ));
                }
                let pkt_hmac = &pkt[hdr_len..hdr_len + hlen];
                let iv_and_ct = &pkt[hdr_len + hlen..];
                let mut hctx = ring_hmac::Context::with_key(hmac_in);
                hctx.update(iv_and_ct);
                let expected = hctx.sign();
                if pkt_hmac != expected.as_ref() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "data HMAC mismatch",
                    ));
                }

                let iv: [u8; 16] = iv_and_ct[..16].try_into().unwrap();
                let ct = &iv_and_ct[16..];
                let plain = match kind {
                    CipherKind::Aes128Cbc => {
                        type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
                        let key_arr: [u8; 16] = dec_key[..16].try_into().unwrap();
                        Aes128CbcDec::new(&key_arr.into(), &iv.into())
                            .decrypt_padded_vec_mut::<Pkcs7>(ct)
                            .map_err(|_| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "AES-128-CBC padding error",
                                )
                            })?
                    }
                    _ => {
                        type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
                        Aes256CbcDec::new(dec_key.into(), &iv.into())
                            .decrypt_padded_vec_mut::<Pkcs7>(ct)
                            .map_err(|_| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "AES-256-CBC padding error",
                                )
                            })?
                    }
                };
                if plain.len() < 4 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "missing data packet id",
                    ));
                }
                Ok(strip_comp_stub(&plain[4..]).to_vec())
            }
        }
    }
}

fn strip_comp_stub(data: &[u8]) -> &[u8] {
    if data.is_empty() {
        return data;
    }
    if data[0] == 0xFA && data.len() > 1 {
        let ver = data[1] >> 4;
        if ver == 4 || ver == 6 {
            return &data[1..];
        }
    }
    data
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushConfig {
    pub local_ip: Ipv4Addr,
    pub prefix_len: u8,
    pub dns_servers: Vec<Ipv4Addr>,
    pub cipher: Option<String>,
    pub peer_id: Option<u32>,
    pub comp_lzo: bool,
}

pub fn parse_push_reply(reply: &str) -> io::Result<PushConfig> {
    let mut local_ip: Option<Ipv4Addr> = None;
    let mut prefix_len: u8 = 24;
    let mut is_subnet = false;
    let mut dns_servers = Vec::new();
    let mut cipher = None;
    let mut peer_id = None;
    let mut comp_lzo = false;

    let parts: Vec<&str> = reply.trim_end_matches('\0').split(',').collect();
    for part in &parts {
        let tokens: Vec<&str> = part.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        match tokens[0] {
            "topology" if tokens.get(1) == Some(&"subnet") => {
                is_subnet = true;
            }
            "ifconfig" if tokens.len() >= 3 => {
                if let Ok(ip) = tokens[1].parse::<Ipv4Addr>() {
                    local_ip = Some(ip);
                }
                if is_subnet {
                    if let Ok(mask) = tokens[2].parse::<Ipv4Addr>() {
                        prefix_len = u32::from(mask).count_ones() as u8;
                    }
                } else {
                    prefix_len = 30;
                }
            }
            "dhcp-option" if tokens.len() >= 3 && tokens[1].eq_ignore_ascii_case("DNS") => {
                if let Ok(ip) = tokens[2].parse::<Ipv4Addr>() {
                    dns_servers.push(ip);
                }
            }
            "cipher" if tokens.len() >= 2 => {
                cipher = Some(tokens[1].to_string());
            }
            "peer-id" if tokens.len() >= 2 => {
                if let Ok(pid) = tokens[1].parse::<u32>() {
                    peer_id = Some(pid);
                }
            }
            "comp-lzo" => {
                comp_lzo = true;
            }
            _ => {}
        }
    }

    let local_ip = local_ip.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("PUSH_REPLY missing ifconfig: {}", reply),
        )
    })?;
    Ok(PushConfig {
        local_ip,
        prefix_len,
        dns_servers,
        cipher,
        peer_id,
        comp_lzo,
    })
}

enum OvpnTransport {
    Udp(TokioUdpSocket),
    Tcp(TcpStream),
}

impl OvpnTransport {
    async fn send_packet(&mut self, pkt: &[u8]) -> io::Result<()> {
        match self {
            Self::Udp(s) => {
                s.send(pkt).await?;
                Ok(())
            }
            Self::Tcp(s) => {
                let len = (pkt.len() as u16).to_be_bytes();
                s.write_all(&len).await?;
                s.write_all(pkt).await?;
                Ok(())
            }
        }
    }

    async fn recv_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Udp(s) => s.recv(buf).await,
            Self::Tcp(s) => {
                let mut len_b = [0u8; 2];
                s.read_exact(&mut len_b).await?;
                let len = u16::from_be_bytes(len_b) as usize;
                if len > buf.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TCP OpenVPN packet too large",
                    ));
                }
                s.read_exact(&mut buf[..len]).await?;
                Ok(len)
            }
        }
    }
}

fn append_ovpn_str(out: &mut Vec<u8>, s: &str) {
    if s.is_empty() {
        out.extend_from_slice(&0u16.to_be_bytes());
    } else {
        let len = (s.len() + 1) as u16;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(s.as_bytes());
        out.push(0);
    }
}

struct OvpnHandshaker {
    transport: OvpnTransport,
    tls_auth: Option<TlsAuthCtx>,
    session_id: [u8; 8],
    remote_session_id: Option<[u8; 8]>,
    send_msg_id: u32,
    recv_msg_id: u32,
    pending_acks: Vec<u32>,
    replay_id: u32,
}

impl OvpnHandshaker {
    async fn send_ctrl(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let msg_id = if opcode == P_ACK_V1 {
            None
        } else {
            let id = self.send_msg_id;
            self.send_msg_id += 1;
            Some(id)
        };
        let acks = std::mem::take(&mut self.pending_acks);
        let ta = if let Some(ref ctx) = self.tls_auth {
            let rid = self.replay_id;
            self.replay_id = self.replay_id.wrapping_add(1);
            Some((ctx, rid, now_unix_secs()))
        } else {
            None
        };
        let pkt = encode_control_packet(
            opcode,
            0,
            &self.session_id,
            &acks,
            self.remote_session_id.as_ref(),
            msg_id,
            payload,
            ta,
        );
        self.transport.send_packet(&pkt).await
    }

    async fn recv_ctrl_payload(&mut self, timeout: Duration) -> io::Result<(u8, Vec<u8>)> {
        let mut buf = [0u8; 4096];
        let deadline = Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "OpenVPN control timeout",
                ));
            }
            let n = tokio::time::timeout(rem, self.transport.recv_packet(&mut buf))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "OpenVPN recv timeout"))??;
            let opcode = (buf[0] >> 3) & 0x1F;
            if opcode == P_DATA_V1 || opcode == P_DATA_V2 {
                continue;
            }
            let parsed = decode_control_packet(&buf[..n], self.tls_auth.as_ref())?;
            if self.remote_session_id.is_none() {
                self.remote_session_id = Some(parsed.session_id);
            }
            if parsed.opcode == P_ACK_V1 {
                continue;
            }
            if let Some(pid) = parsed.msg_packet_id {
                self.pending_acks.push(pid);
                if pid < self.recv_msg_id {
                    self.send_ctrl(P_ACK_V1, &[]).await?;
                    continue;
                }
                self.recv_msg_id = pid + 1;
            }
            return Ok((parsed.opcode, parsed.payload));
        }
    }
}

struct OvpnSession {
    transport: OvpnTransport,
    cipher: DataCipher,
    push: PushConfig,
    tls_auth: Option<TlsAuthCtx>,
    session_id: [u8; 8],
    remote_session_id: [u8; 8],
    replay_id: u32,
}

async fn connect_openvpn_session(
    node: &ProxyNode,
    global_pref: IpPreference,
) -> io::Result<OvpnSession> {
    let ovpn = node
        .openvpn
        .as_ref()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing openvpn config"))?;
    let pref = node.ip_preference.unwrap_or(global_pref);
    let resolved = tokio::net::lookup_host((node.server.as_str(), node.server_port))
        .await?
        .collect::<Vec<_>>();
    let addrs = order_addrs(resolved, pref);
    let remote_addr = addrs
        .into_iter()
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address for OpenVPN server"))?;

    let is_tcp = ovpn.proto.eq_ignore_ascii_case("tcp");
    let transport = if is_tcp {
        let tcp = tokio::time::timeout(
            Duration::from_secs(6),
            crate::sys::connect_tcp_marked(remote_addr),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "OpenVPN TCP connect timeout"))??;
        let _ = tcp.set_nodelay(true);
        OvpnTransport::Tcp(tcp)
    } else {
        let bind_addr: SocketAddr = if remote_addr.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let udp = crate::sys::bind_udp_marked(bind_addr).await?;
        udp.connect(remote_addr).await?;
        OvpnTransport::Udp(udp)
    };

    let tls_auth = TlsAuthCtx::from_config(ovpn)?;
    let mut session_id = [0u8; 8];
    fill_random(&mut session_id)?;

    let mut hs = OvpnHandshaker {
        transport,
        tls_auth,
        session_id,
        remote_session_id: None,
        send_msg_id: 0,
        recv_msg_id: 0,
        pending_acks: Vec::new(),
        replay_id: 1,
    };

    hs.send_ctrl(P_CONTROL_HARD_RESET_CLIENT_V2, &[])
        .await
        .map_err(|e| io::Error::new(e.kind(), format!("hard_reset send: {}", e)))?;
    let (op, _) = hs
        .recv_ctrl_payload(Duration::from_secs(6))
        .await
        .map_err(|e| io::Error::new(e.kind(), format!("hard_reset recv: {}", e)))?;
    if op != P_CONTROL_HARD_RESET_SERVER_V2 && op != P_CONTROL_SOFT_RESET_V1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected reset opcode {}", op),
        ));
    }

    let tls_cfg = build_ovpn_tls_config(ovpn)?;
    let sni = ServerName::try_from("openvpn.server".to_string()).unwrap();
    let mut tls = ClientConnection::new(tls_cfg, sni)
        .map_err(|e| io::Error::other(format!("rustls client init: {}", e)))?;

    // Drive TLS handshake over P_CONTROL_V1
    let mut tls_out = Vec::new();
    while tls.is_handshaking() {
        tls_out.clear();
        while tls.wants_write() {
            let mut tmp = Vec::new();
            tls.write_tls(&mut tmp)?;
            tls_out.extend_from_slice(&tmp);
        }
        if !tls_out.is_empty() {
            for chunk in tls_out.chunks(1100) {
                hs.send_ctrl(P_CONTROL_V1, chunk).await?;
            }
        } else if !hs.pending_acks.is_empty() {
            hs.send_ctrl(P_ACK_V1, &[]).await?;
        }
        if tls.is_handshaking() && tls.wants_read() {
            let (op, payload) = hs
                .recv_ctrl_payload(Duration::from_secs(8))
                .await
                .map_err(|e| io::Error::new(e.kind(), format!("tls handshake recv: {}", e)))?;
            if op == P_CONTROL_V1 && !payload.is_empty() {
                let mut cur = io::Cursor::new(payload);
                tls.read_tls(&mut cur)?;
                tls.process_new_packets().map_err(|e| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("TLS error: {}", e))
                })?;
            }
        }
    }

    // Flush any remaining Finished flight
    tls_out.clear();
    while tls.wants_write() {
        let mut tmp = Vec::new();
        tls.write_tls(&mut tmp)?;
        tls_out.extend_from_slice(&tmp);
    }
    if !tls_out.is_empty() {
        for chunk in tls_out.chunks(1100) {
            hs.send_ctrl(P_CONTROL_V1, chunk).await?;
        }
    }

    // Send key_method_2 payload over TLS
    let init_cipher = CipherKind::from_str(&ovpn.cipher);
    let init_hmac = HmacAlg::from_str(&ovpn.auth);
    let mut pre_master = [0u8; 48];
    let mut client_r1 = [0u8; 32];
    let mut client_r2 = [0u8; 32];
    fill_random(&mut pre_master)?;
    fill_random(&mut client_r1)?;
    fill_random(&mut client_r2)?;

    let proto_str = if is_tcp { "TCPv4_CLIENT" } else { "UDPv4" };
    let options = format!(
        "V4,dev-type tun,link-mtu 1557,tun-mtu 1500,proto {},cipher {},auth {},keysize {},key-method 2,tls-client",
        proto_str,
        init_cipher.as_option_str(),
        init_hmac.as_option_str(),
        init_cipher.key_len() * 8
    );
    let peer_info = "IV_VER=2.5.0\nIV_PLAT=linux\nIV_PROTO=2\nIV_CIPHERS=AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC\n";

    let mut km2 = Vec::with_capacity(256);
    km2.extend_from_slice(&[0, 0, 0, 0, 2]);
    km2.extend_from_slice(&pre_master);
    km2.extend_from_slice(&client_r1);
    km2.extend_from_slice(&client_r2);
    append_ovpn_str(&mut km2, &options);
    append_ovpn_str(&mut km2, &node.username);
    append_ovpn_str(&mut km2, &node.password);
    append_ovpn_str(&mut km2, peer_info);

    use std::io::{Read, Write};
    tls.writer().write_all(&km2)?;
    tls_out.clear();
    while tls.wants_write() {
        let mut tmp = Vec::new();
        tls.write_tls(&mut tmp)?;
        tls_out.extend_from_slice(&tmp);
    }
    for chunk in tls_out.chunks(1100) {
        hs.send_ctrl(P_CONTROL_V1, chunk).await?;
    }

    // Read server key_method_2 + PUSH_REPLY
    let mut tls_plain = Vec::new();
    let mut last_push_req = Instant::now() - Duration::from_secs(10);
    let mut server_r1 = [0u8; 32];
    let mut server_r2 = [0u8; 32];
    let mut got_km2 = false;
    let push_cfg: PushConfig;

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if Instant::now() > deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "OpenVPN PUSH_REPLY timeout (got_km2={}, tls_plain_len={})",
                    got_km2,
                    tls_plain.len()
                ),
            ));
        }
        match hs.recv_ctrl_payload(Duration::from_millis(1500)).await {
            Ok((op, payload)) => {
                if op == P_CONTROL_V1 && !payload.is_empty() {
                    let mut cur = io::Cursor::new(payload);
                    tls.read_tls(&mut cur)?;
                    tls.process_new_packets().map_err(|e| {
                        io::Error::new(io::ErrorKind::InvalidData, format!("TLS error: {}", e))
                    })?;
                    let mut tmp = [0u8; 2048];
                    loop {
                        match tls.reader().read(&mut tmp) {
                            Ok(0) => break,
                            Ok(n) => tls_plain.extend_from_slice(&tmp[..n]),
                            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) => return Err(e),
                        }
                    }
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::TimedOut => {}
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "km2/push recv (got_km2={}, tls_plain_len={}, send_msg_id={}, recv_msg_id={}): {}",
                        got_km2,
                        tls_plain.len(),
                        hs.send_msg_id,
                        hs.recv_msg_id,
                        e
                    ),
                ));
            }
        }

        if !got_km2 && tls_plain.len() >= 71 {
            // 4 zero bytes + key_method(1) + r1(32) + r2(32) + opt_len(2)
            let opt_len = u16::from_be_bytes([tls_plain[69], tls_plain[70]]) as usize;
            if tls_plain.len() >= 71 + opt_len {
                server_r1.copy_from_slice(&tls_plain[5..37]);
                server_r2.copy_from_slice(&tls_plain[37..69]);
                tls_plain.drain(..71 + opt_len);
                got_km2 = true;
            }
        }

        if got_km2 && !tls_plain.is_empty() {
            let text = String::from_utf8_lossy(&tls_plain);
            if text.contains("AUTH_FAILED") {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "OpenVPN authentication failed (AUTH_FAILED)",
                ));
            }
            if let Some(idx) = text.find("PUSH_REPLY") {
                push_cfg = parse_push_reply(&text[idx..])?;
                break;
            }
        }

        if got_km2 && last_push_req.elapsed() >= Duration::from_millis(1500) {
            tls.writer().write_all(b"PUSH_REQUEST\0")?;
            tls_out.clear();
            while tls.wants_write() {
                let mut tmp = Vec::new();
                tls.write_tls(&mut tmp)?;
                tls_out.extend_from_slice(&tmp);
            }
            for chunk in tls_out.chunks(1100) {
                hs.send_ctrl(P_CONTROL_V1, chunk).await?;
            }
            last_push_req = Instant::now();
        }

        if !hs.pending_acks.is_empty() {
            hs.send_ctrl(P_ACK_V1, &[]).await?;
        }
    }

    if !hs.pending_acks.is_empty() {
        hs.send_ctrl(P_ACK_V1, &[]).await?;
    }

    let remote_session_id = hs.remote_session_id.unwrap_or([0u8; 8]);
    let kb = derive_key_block(
        &pre_master,
        &client_r1,
        &client_r2,
        &server_r1,
        &server_r2,
        &hs.session_id,
        &remote_session_id,
    );
    let data_cipher_kind = push_cfg
        .cipher
        .as_deref()
        .map(CipherKind::from_str)
        .unwrap_or(init_cipher);
    let comp_stub = push_cfg.comp_lzo || !ovpn.comp_lzo.trim().is_empty();
    let cipher = DataCipher::from_key_block(
        data_cipher_kind,
        init_hmac,
        &kb,
        push_cfg.peer_id,
        comp_stub,
    )?;

    Ok(OvpnSession {
        transport: hs.transport,
        cipher,
        push: push_cfg,
        tls_auth: hs.tls_auth,
        session_id: hs.session_id,
        remote_session_id,
        replay_id: hs.replay_id,
    })
}

struct OvpnDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl OvpnDevice {
    fn new() -> Self {
        Self {
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
        }
    }
}

struct OvpnRxToken(Vec<u8>);
impl RxToken for OvpnRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct OvpnTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for OvpnTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for OvpnDevice {
    type RxToken<'a>
        = OvpnRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = OvpnTxToken<'a>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((OvpnRxToken(pkt), OvpnTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(OvpnTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }
}

enum TunnelCmd {
    ConnectTcp {
        dst: SocketAddrV4,
        reply: oneshot::Sender<io::Result<OpenVpnStream>>,
    },
    LookupDns {
        host: String,
        reply: oneshot::Sender<io::Result<Vec<IpAddr>>>,
    },
    ShutdownIfIdle,
}

struct StreamBridge {
    handle: SocketHandle,
    rx_tx: mpsc::UnboundedSender<Vec<u8>>,
    tx_buf: VecDeque<u8>,
    tx_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    close_flag: Arc<std::sync::atomic::AtomicBool>,
    connected_tx: Option<oneshot::Sender<io::Result<()>>>,
}

struct DnsQueryBridge {
    handle: SocketHandle,
    tx_id: u16,
    reply: Option<oneshot::Sender<io::Result<Vec<IpAddr>>>>,
    deadline: Instant,
}

struct OvpnTunnelHandle {
    cmd_tx: mpsc::Sender<TunnelCmd>,
    notify: Arc<Notify>,
}

pub type OvpnPoolKey = (String, u16, String, String);

pub fn ovpn_pool_key(node: &ProxyNode) -> OvpnPoolKey {
    let proto = node
        .openvpn
        .as_ref()
        .map(|o| o.proto.clone())
        .unwrap_or_else(|| "udp".to_string());
    (
        node.server.clone(),
        node.server_port,
        proto,
        node.username.clone(),
    )
}

fn tunnel_pool() -> &'static Mutex<HashMap<OvpnPoolKey, Arc<OvpnTunnelHandle>>> {
    static POOL: OnceLock<Mutex<HashMap<OvpnPoolKey, Arc<OvpnTunnelHandle>>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn build_dns_query(host: &str, tx_id: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&tx_id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    for label in host.trim_end_matches('.').split('.') {
        let lb = label.as_bytes();
        buf.push(lb.len().min(63) as u8);
        buf.extend_from_slice(&lb[..lb.len().min(63)]);
    }
    buf.push(0);
    buf.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    buf
}

fn parse_dns_a_response(pkt: &[u8], expected_id: u16) -> Option<Vec<IpAddr>> {
    if pkt.len() < 12 || u16::from_be_bytes([pkt[0], pkt[1]]) != expected_id {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12;
    let skip_name = |mut p: usize| -> Option<usize> {
        loop {
            if p >= pkt.len() {
                return None;
            }
            let b = pkt[p];
            if b == 0 {
                return Some(p + 1);
            }
            if (b & 0xC0) == 0xC0 {
                return Some(p + 2);
            }
            p += 1 + (b as usize);
        }
    };
    for _ in 0..qdcount {
        pos = skip_name(pos)?;
        pos += 4;
    }
    let mut ips = Vec::new();
    for _ in 0..ancount {
        pos = skip_name(pos)?;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            ips.push(IpAddr::V4(Ipv4Addr::new(
                pkt[pos],
                pkt[pos + 1],
                pkt[pos + 2],
                pkt[pos + 3],
            )));
        }
        pos += rdlen;
    }
    Some(ips)
}

async fn run_tunnel_loop(
    mut sess: OvpnSession,
    mut cmd_rx: mpsc::Receiver<TunnelCmd>,
    notify: Arc<Notify>,
) {
    let mut device = OvpnDevice::new();
    let local_ip = sess.push.local_ip;
    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = 0x1234_5678_9abc_def0;
    let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::now());
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(
            IpAddress::Ipv4(Ipv4Address::from_octets(local_ip.octets())),
            sess.push.prefix_len,
        ));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 0));

    let mut sockets = SocketSet::new(vec![]);
    let mut streams: Vec<StreamBridge> = Vec::new();
    let mut dns_queries: Vec<DnsQueryBridge> = Vec::new();
    let mut next_ephemeral: u16 = 40000;
    let mut recv_buf = vec![0u8; 4096];
    let mut last_keepalive = Instant::now();
    let mut last_rx = Instant::now();
    let mut last_activity = Instant::now();

    loop {
        let has_active = !streams.is_empty() || !dns_queries.is_empty();
        if has_active {
            last_activity = Instant::now();
        } else if should_idle_disconnect(false, last_activity.elapsed(), OVPN_IDLE_TIMEOUT) {
            return;
        }
        let now_smol = SmolInstant::now();
        let wait_dur = iface
            .poll_delay(now_smol, &sockets)
            .map(|d| {
                Duration::from_micros(d.total_micros())
                    .clamp(Duration::from_millis(2), Duration::from_millis(50))
            })
            .unwrap_or_else(|| {
                if !has_active {
                    let rem = OVPN_IDLE_TIMEOUT.saturating_sub(last_activity.elapsed());
                    Duration::from_secs(10)
                        .min(rem)
                        .max(Duration::from_millis(10))
                } else {
                    Duration::from_millis(25)
                }
            });

        tokio::select! {
            _ = notify.notified() => {}
            _ = tokio::time::sleep(wait_dur) => {}
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break; };
                match cmd {
                    TunnelCmd::ConnectTcp { dst, reply } => {
                        last_activity = Instant::now();
                        let rx_buf = TcpSocketBuffer::new(vec![0u8; 32768]);
                        let tx_buf = TcpSocketBuffer::new(vec![0u8; 32768]);
                        let mut sock = TcpSocket::new(rx_buf, tx_buf);
                        let local_port = next_ephemeral;
                        next_ephemeral = if next_ephemeral >= 60000 { 40000 } else { next_ephemeral + 1 };
                        let remote_ep = (Ipv4Address::from_octets(dst.ip().octets()), dst.port());
                        if let Err(e) = sock.connect(iface.context(), remote_ep, local_port) {
                            let _ = reply.send(Err(io::Error::other(format!("smoltcp connect: {:?}", e))));
                            continue;
                        }
                        let handle = sockets.add(sock);
                        let (rx_tx, rx_rx) = mpsc::unbounded_channel();
                        let (tx_tx, tx_rx) = mpsc::unbounded_channel();
                        let close_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
                        let (conn_tx, conn_rx) = oneshot::channel();
                        streams.push(StreamBridge {
                            handle,
                            rx_tx,
                            tx_buf: VecDeque::new(),
                            tx_rx,
                            close_flag: close_flag.clone(),
                            connected_tx: Some(conn_tx),
                        });
                        let notify_c = notify.clone();
                        tokio::spawn(async move {
                            let res = tokio::time::timeout(Duration::from_secs(8), conn_rx).await;
                            match res {
                                Ok(Ok(Ok(()))) => {
                                    let _ = reply.send(Ok(OpenVpnStream {
                                        rx_rx,
                                        rx_buf: Vec::new(),
                                        rx_pos: 0,
                                        tx_tx,
                                        close_flag,
                                        notify: notify_c,
                                    }));
                                }
                                Ok(Ok(Err(e))) => { let _ = reply.send(Err(e)); }
                                _ => {
                                    let _ = reply.send(Err(io::Error::new(io::ErrorKind::TimedOut, "OpenVPN TCP connect timeout")));
                                }
                            }
                        });
                    }
                    TunnelCmd::LookupDns { host, reply } => {
                        last_activity = Instant::now();
                        if sess.push.dns_servers.is_empty() {
                            let _ = reply.send(Err(io::Error::new(io::ErrorKind::NotFound, "no pushed DNS")));
                            continue;
                        }
                        let rx_meta = vec![UdpPacketMetadata::EMPTY; 4];
                        let tx_meta = vec![UdpPacketMetadata::EMPTY; 4];
                        let mut sock = UdpSocket::new(
                            UdpPacketBuffer::new(rx_meta, vec![0u8; 2048]),
                            UdpPacketBuffer::new(tx_meta, vec![0u8; 2048]),
                        );
                        let local_port = next_ephemeral;
                        next_ephemeral = if next_ephemeral >= 60000 { 40000 } else { next_ephemeral + 1 };
                        let _ = sock.bind(local_port);
                        let tx_id = local_port;
                        let query = build_dns_query(&host, tx_id);
                        for dns_ip in sess.push.dns_servers.iter().take(2) {
                            let ep = (Ipv4Address::from_octets(dns_ip.octets()), 53);
                            let _ = sock.send_slice(&query, ep);
                        }
                        let handle = sockets.add(sock);
                        dns_queries.push(DnsQueryBridge {
                            handle,
                            tx_id,
                            reply: Some(reply),
                            deadline: Instant::now() + Duration::from_secs(4),
                        });
                    }
                    TunnelCmd::ShutdownIfIdle => {
                        if streams.is_empty() && dns_queries.is_empty() {
                            return;
                        }
                    }
                }
            }
            recv_res = sess.transport.recv_packet(&mut recv_buf) => {
                match recv_res {
                    Ok(n) if n > 0 => {
                        let opcode = (recv_buf[0] >> 3) & 0x1F;
                        if opcode == P_DATA_V1 || opcode == P_DATA_V2 {
                            if let Ok(ip_pkt) = sess.cipher.decrypt(&recv_buf[..n]) {
                                last_rx = Instant::now();
                                if ip_pkt != OVPN_KEEPALIVE_PING && !ip_pkt.is_empty() {
                                    device.rx_queue.push_back(ip_pkt);
                                }
                            }
                        } else if let Ok(parsed) = decode_control_packet(&recv_buf[..n], sess.tls_auth.as_ref()) {
                            last_rx = Instant::now();
                            if let Some(pid) = parsed.msg_packet_id {
                                let ta = sess.tls_auth.as_ref().map(|ctx| {
                                    let rid = sess.replay_id;
                                    sess.replay_id = sess.replay_id.wrapping_add(1);
                                    (ctx, rid, now_unix_secs())
                                });
                                let ack = encode_control_packet(
                                    P_ACK_V1,
                                    parsed.key_id,
                                    &sess.session_id,
                                    &[pid],
                                    Some(&sess.remote_session_id),
                                    None,
                                    &[],
                                    ta,
                                );
                                let _ = sess.transport.send_packet(&ack).await;
                            }
                        }
                    }
                    _ => break,
                }
            }
        }

        // Pump TCP streams -> smoltcp
        for sb in &mut streams {
            while let Ok(chunk) = sb.tx_rx.try_recv() {
                sb.tx_buf.extend(chunk);
            }
            let sock = sockets.get_mut::<TcpSocket>(sb.handle);
            if let Some(conn_tx) = sb.connected_tx.take() {
                if sock.state() == TcpState::Established {
                    let _ = conn_tx.send(Ok(()));
                } else if sock.state() == TcpState::Closed {
                    let _ = conn_tx.send(Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "TCP connection refused",
                    )));
                } else {
                    sb.connected_tx = Some(conn_tx);
                }
            }
            if sock.can_send() && !sb.tx_buf.is_empty() {
                let (s1, _) = sb.tx_buf.as_slices();
                if let Ok(sent) = sock.send_slice(s1) {
                    sb.tx_buf.drain(..sent);
                }
            }
            if sb.close_flag.load(std::sync::atomic::Ordering::Relaxed) {
                sock.close();
            }
        }

        iface.poll(SmolInstant::now(), &mut device, &mut sockets);

        // Pump smoltcp -> TCP streams
        streams.retain_mut(|sb| {
            let sock = sockets.get_mut::<TcpSocket>(sb.handle);
            if sock.can_recv() {
                let mut tmp = [0u8; 8192];
                while let Ok(n) = sock.recv_slice(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    let _ = sb.rx_tx.send(tmp[..n].to_vec());
                }
            }
            let dead = !sock.is_active()
                && (sb.close_flag.load(std::sync::atomic::Ordering::Relaxed)
                    || sock.state() == TcpState::Closed);
            if dead {
                sockets.remove(sb.handle);
            }
            !dead
        });

        // Pump DNS UDP sockets
        let now = Instant::now();
        dns_queries.retain_mut(|dq| {
            let sock = sockets.get_mut::<UdpSocket>(dq.handle);
            let mut buf = [0u8; 1500];
            if let Ok((n, _)) = sock.recv_slice(&mut buf) {
                if let Some(ips) = parse_dns_a_response(&buf[..n], dq.tx_id) {
                    if let Some(reply) = dq.reply.take() {
                        let _ = reply.send(Ok(ips));
                    }
                    sockets.remove(dq.handle);
                    return false;
                }
            }
            if now > dq.deadline {
                if let Some(reply) = dq.reply.take() {
                    let _ = reply.send(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "VPN DNS timeout",
                    )));
                }
                sockets.remove(dq.handle);
                return false;
            }
            true
        });

        // Send all queued IP packets over OpenVPN data channel
        while let Some(ip_pkt) = device.tx_queue.pop_front() {
            if let Ok(enc) = sess.cipher.encrypt(0, &ip_pkt) {
                if sess.transport.send_packet(&enc).await.is_err() {
                    return;
                }
                last_keepalive = Instant::now();
                last_activity = Instant::now();
            }
        }

        if should_idle_disconnect(
            !streams.is_empty() || !dns_queries.is_empty(),
            last_activity.elapsed(),
            OVPN_IDLE_TIMEOUT,
        ) {
            return;
        }

        if last_rx.elapsed() >= Duration::from_secs(60) {
            return;
        }

        if last_keepalive.elapsed() >= Duration::from_secs(10) {
            if let Ok(enc) = sess.cipher.encrypt(0, &OVPN_KEEPALIVE_PING) {
                if sess.transport.send_packet(&enc).await.is_err() {
                    return;
                }
            }
            last_keepalive = Instant::now();
        }
    }
}

fn tunnel_connect_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

pub async fn close_idle_unreferenced_tunnels(keep_keys: &std::collections::HashSet<OvpnPoolKey>) {
    let Ok(mut pool) = tunnel_pool().try_lock() else {
        return;
    };
    pool.retain(|_, h| !h.cmd_tx.is_closed());
    for (k, h) in pool.iter() {
        if !keep_keys.contains(k) {
            let _ = h.cmd_tx.try_send(TunnelCmd::ShutdownIfIdle);
            h.notify.notify_one();
        }
    }
}

async fn get_or_connect_tunnel(
    node: &ProxyNode,
    global_pref: IpPreference,
) -> io::Result<Arc<OvpnTunnelHandle>> {
    let key = ovpn_pool_key(node);

    {
        let pool = tunnel_pool().lock().await;
        if let Some(existing) = pool.get(&key) {
            if !existing.cmd_tx.is_closed() {
                return Ok(existing.clone());
            }
        }
    }

    let _guard = tunnel_connect_lock().lock().await;
    {
        let pool = tunnel_pool().lock().await;
        if let Some(existing) = pool.get(&key) {
            if !existing.cmd_tx.is_closed() {
                return Ok(existing.clone());
            }
        }
    }

    let sess = connect_openvpn_session(node, global_pref).await?;
    let (cmd_tx, cmd_rx) = mpsc::channel(64);
    let notify = Arc::new(Notify::new());
    let handle = Arc::new(OvpnTunnelHandle {
        cmd_tx,
        notify: notify.clone(),
    });
    tokio::spawn(run_tunnel_loop(sess, cmd_rx, notify));

    let mut pool = tunnel_pool().lock().await;
    pool.retain(|_, h| !h.cmd_tx.is_closed());
    pool.insert(key, handle.clone());
    Ok(handle)
}

pub struct OpenVpnStream {
    rx_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    rx_buf: Vec<u8>,
    rx_pos: usize,
    tx_tx: mpsc::UnboundedSender<Vec<u8>>,
    close_flag: Arc<std::sync::atomic::AtomicBool>,
    notify: Arc<Notify>,
}

impl Drop for OpenVpnStream {
    fn drop(&mut self) {
        self.close_flag
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.notify.notify_one();
    }
}

impl OpenVpnStream {
    pub async fn connect_with_pref(
        node: &ProxyNode,
        target: &TargetAddr,
        global_pref: IpPreference,
    ) -> io::Result<Self> {
        let tunnel = get_or_connect_tunnel(node, global_pref).await?;
        let dst = match target {
            TargetAddr::Ip(IpAddr::V4(ip), port) => SocketAddrV4::new(*ip, *port),
            TargetAddr::Ip(IpAddr::V6(_), _) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "OpenVPN tunnel currently supports IPv4 targets",
                ));
            }
            TargetAddr::Domain(host, port) => {
                let (dtx, drx) = oneshot::channel();
                let mut resolved_ip: Option<Ipv4Addr> = None;
                if tunnel
                    .cmd_tx
                    .send(TunnelCmd::LookupDns {
                        host: host.clone(),
                        reply: dtx,
                    })
                    .await
                    .is_ok()
                {
                    if let Ok(Ok(ips)) = drx.await {
                        resolved_ip = ips.into_iter().find_map(|ip| match ip {
                            IpAddr::V4(v4) => Some(v4),
                            IpAddr::V6(_) => None,
                        });
                    }
                }
                let ip = match resolved_ip {
                    Some(v4) => v4,
                    None => tokio::net::lookup_host((host.as_str(), *port))
                        .await?
                        .find_map(|sa| match sa.ip() {
                            IpAddr::V4(v4) => Some(v4),
                            IpAddr::V6(_) => None,
                        })
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::NotFound, "no IPv4 address for domain")
                        })?,
                };
                SocketAddrV4::new(ip, *port)
            }
        };

        let (tx, rx) = oneshot::channel();
        tunnel
            .cmd_tx
            .send(TunnelCmd::ConnectTcp { dst, reply: tx })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "OpenVPN tunnel closed"))?;
        tunnel.notify.notify_one();
        rx.await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "OpenVPN connect aborted"))?
    }
}

impl AsyncRead for OpenVpnStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.rx_pos < self.rx_buf.len() {
            let avail = self.rx_buf.len() - self.rx_pos;
            let n = avail.min(buf.remaining());
            buf.put_slice(&self.rx_buf[self.rx_pos..self.rx_pos + n]);
            self.rx_pos += n;
            if self.rx_pos == self.rx_buf.len() {
                self.rx_buf.clear();
                self.rx_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        match self.rx_rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.rx_buf = chunk;
                    self.rx_pos = n;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for OpenVpnStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.tx_tx.send(buf.to_vec()).is_err() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "OpenVPN stream closed",
            )));
        }
        self.notify.notify_one();
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.notify.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.close_flag
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_tls_auth_key_and_hmac_roundtrip() {
        let mut hex_body = String::new();
        for i in 0..16 {
            hex_body.push_str(&format!("{:032x}\n", i + 1));
        }
        let pem = format!(
            "# comment\n-----BEGIN OpenVPN Static key V1-----\n{}-----END OpenVPN Static key V1-----\n",
            hex_body
        );
        let key = parse_tls_auth_key(&pem).unwrap();
        assert_eq!(key.len(), 256);

        let ovpn_client = OpenVpnConfig {
            tls_auth: pem.clone(),
            key_direction: Some(1),
            auth: "SHA1".to_string(),
            ..Default::default()
        };
        let ovpn_server = OpenVpnConfig {
            tls_auth: pem,
            key_direction: Some(0),
            auth: "SHA1".to_string(),
            ..Default::default()
        };
        let ta_client = TlsAuthCtx::from_config(&ovpn_client).unwrap().unwrap();
        let ta_server = TlsAuthCtx::from_config(&ovpn_server).unwrap().unwrap();

        let c_sid = [1, 2, 3, 4, 5, 6, 7, 8];
        let s_sid = [9, 8, 7, 6, 5, 4, 3, 2];
        let pkt = encode_control_packet(
            P_CONTROL_V1,
            0,
            &c_sid,
            &[0],
            Some(&s_sid),
            Some(1),
            b"hello-ovpn",
            Some((&ta_client, 42, 1700000000)),
        );
        let decoded = decode_control_packet(&pkt, Some(&ta_server)).unwrap();
        assert_eq!(decoded.opcode, P_CONTROL_V1);
        assert_eq!(decoded.session_id, c_sid);
        assert_eq!(decoded.acks, vec![0]);
        assert_eq!(decoded.msg_packet_id, Some(1));
        assert_eq!(decoded.payload, b"hello-ovpn");
    }

    #[test]
    fn test_data_cipher_cbc_and_gcm_roundtrip() {
        let kb = derive_key_block(
            &[9u8; 48], &[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32], &[5u8; 8], &[6u8; 8],
        );
        // Server side swaps client/server halves of key_block
        let mut server_kb = [0u8; 256];
        server_kb[0..128].copy_from_slice(&kb[128..256]);
        server_kb[128..256].copy_from_slice(&kb[0..128]);

        // AES-256-CBC + SHA1
        let mut c_cbc =
            DataCipher::from_key_block(CipherKind::Aes256Cbc, HmacAlg::Sha1, &kb, None, true)
                .unwrap();
        let s_cbc = DataCipher::from_key_block(
            CipherKind::Aes256Cbc,
            HmacAlg::Sha1,
            &server_kb,
            None,
            true,
        )
        .unwrap();
        let pkt = c_cbc.encrypt(0, b"\x45\x00\x00\x14test-ip-packet").unwrap();
        let plain = s_cbc.decrypt(&pkt).unwrap();
        assert_eq!(plain, b"\x45\x00\x00\x14test-ip-packet");

        // AES-256-GCM + P_DATA_V2
        let mut c_gcm =
            DataCipher::from_key_block(CipherKind::Aes256Gcm, HmacAlg::Sha256, &kb, Some(7), false)
                .unwrap();
        let s_gcm = DataCipher::from_key_block(
            CipherKind::Aes256Gcm,
            HmacAlg::Sha256,
            &server_kb,
            Some(7),
            false,
        )
        .unwrap();
        let pkt2 = c_gcm.encrypt(0, b"\x45\x00\x00\x14gcm-packet").unwrap();
        assert_eq!((pkt2[0] >> 3) & 0x1F, P_DATA_V2);
        let plain2 = s_gcm.decrypt(&pkt2).unwrap();
        assert_eq!(plain2, b"\x45\x00\x00\x14gcm-packet");
    }

    #[test]
    fn test_parse_push_reply_subnet_and_net30() {
        let r1 = "PUSH_REPLY,route 10.8.0.0 255.255.255.0,topology subnet,dhcp-option DNS 10.8.0.1,cipher AES-256-GCM,peer-id 3,ifconfig 10.8.0.15 255.255.255.0\0";
        let p1 = parse_push_reply(r1).unwrap();
        assert_eq!(p1.local_ip, Ipv4Addr::new(10, 8, 0, 15));
        assert_eq!(p1.prefix_len, 24);
        assert_eq!(p1.dns_servers, vec![Ipv4Addr::new(10, 8, 0, 1)]);
        assert_eq!(p1.cipher.as_deref(), Some("AES-256-GCM"));
        assert_eq!(p1.peer_id, Some(3));

        let r2 = "PUSH_REPLY,ifconfig 10.8.0.6 10.8.0.5";
        let p2 = parse_push_reply(r2).unwrap();
        assert_eq!(p2.local_ip, Ipv4Addr::new(10, 8, 0, 6));
        assert_eq!(p2.prefix_len, 30);
    }

    #[test]
    fn test_dns_query_and_response_roundtrip() {
        let q = build_dns_query("office.example.invalid", 0x1234);
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        // Construct minimal DNS response copying question and appending A record 10.0.1.5
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0x00;
        resp[7] = 0x01; // ANCOUNT=1
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 10, 0, 1, 5,
        ]);
        let ips = parse_dns_a_response(&resp, 0x1234).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5))]);
    }

    #[test]
    fn test_hmac_md5_rfc2202_vector() {
        let mac = hmac_md5(b"Jefe", &[b"what do ya want for nothing?"]);
        let hex: String = mac.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex, "750c783e6ab0b503eaa86e310a5db738");
    }

    #[test]
    fn test_idle_disconnect_threshold() {
        let limit = Duration::from_secs(300);
        assert!(!should_idle_disconnect(
            true,
            Duration::from_secs(600),
            limit
        ));
        assert!(!should_idle_disconnect(
            false,
            Duration::from_secs(299),
            limit
        ));
        assert!(should_idle_disconnect(
            false,
            Duration::from_secs(300),
            limit
        ));
    }

    #[tokio::test]
    #[ignore]
    async fn test_live_ovpn_from_env() {
        let file = match std::env::var("OVPN_TEST_FILE") {
            Ok(v) if !v.is_empty() => v,
            _ => return,
        };
        let server = match std::env::var("OVPN_TEST_SERVER") {
            Ok(v) if !v.is_empty() => v,
            _ => return,
        };
        let user = std::env::var("OVPN_TEST_USER").unwrap_or_default();
        let pass = std::env::var("OVPN_TEST_PASS").unwrap_or_default();
        let target_host =
            std::env::var("OVPN_TEST_HOST").unwrap_or_else(|_| "example.com".to_string());
        let raw = std::fs::read_to_string(&file).expect("read OVPN_TEST_FILE");
        let extract = |tag: &str| -> String {
            let start = format!("<{}>", tag);
            let end = format!("</{}>", tag);
            let s = raw.find(&start).unwrap() + start.len();
            let e = raw.find(&end).unwrap();
            raw[s..e].trim().to_string()
        };
        let proto = std::env::var("OVPN_TEST_PROTO").unwrap_or_else(|_| "udp".to_string());
        let port: u16 = std::env::var("OVPN_TEST_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(if proto == "tcp" { 4912 } else { 4911 });
        let node = ProxyNode {
            protocol: "openvpn".to_string(),
            tag: "live-ovpn".to_string(),
            server,
            server_port: port,
            uuid: [0u8; 16],
            uuid_str: String::new(),
            flow: String::new(),
            username: user,
            password: pass,
            tls_enabled: true,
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
            openvpn: Some(OpenVpnConfig {
                proto,
                cipher: "AES-256-CBC".to_string(),
                auth: "SHA1".to_string(),
                ca: extract("ca"),
                cert: extract("cert"),
                key: extract("key"),
                tls_auth: extract("tls-auth"),
                tls_crypt: String::new(),
                key_direction: Some(1),
                auth_user_pass: true,
                comp_lzo: "no".to_string(),
            }),
        };
        let stream = OpenVpnStream::connect_with_pref(
            &node,
            &TargetAddr::Domain(target_host.clone(), 443),
            IpPreference::PreferV4,
        )
        .await
        .expect("OpenVpnStream connect");

        use tokio_rustls::TlsConnector;
        let tls_cfg = super::super::vless::shared_tls_config(false);
        let connector = TlsConnector::from(tls_cfg);
        let sni = ServerName::try_from(target_host.clone()).unwrap();
        let mut tls = connector.connect(sni, stream).await.expect("HTTPS TLS");
        let req = format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            target_host
        );
        tls.write_all(req.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 2048];
        let n = tls.read(&mut buf).await.unwrap();
        let head = String::from_utf8_lossy(&buf[..n]);
        assert!(head.starts_with("HTTP/1."));
    }
}
