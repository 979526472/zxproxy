//! VLESS Encryption (`mlkem768x25519plus`) client implementation compatible with Xray-core.
//!
//! Supports `native`, `xorpub`, and `random` modes, `1rtt` and `0rtt` session resumption,
//! configurable handshake padding, and runtime hardware AES-GCM vs ChaCha20-Poly1305 selection.

use aes::cipher::{KeyIvInit, StreamCipher};
use aes::Aes256;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use ctr::Ctr128BE;
use ml_kem::kem::{Decapsulate, Encapsulate, Kem};
use ml_kem::{Ciphertext, EncapsulationKey, KeyExport, MlKem768};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, CHACHA20_POLY1305};
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

const MAX_NONCE: [u8; 12] = [0xff; 12];
const MAX_RECORD_CIPHER_LEN: usize = 16640; // 16384 + 256 (RFC 8446 §5.2)
const MAX_CHUNK_PLAIN_LEN: usize = 8192;

type Aes256Ctr = Ctr128BE<Aes256>;

/// Obfuscation mode for VLESS Encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XorMode {
    Native = 0,
    XorPub = 1,
    Random = 2,
}

/// Server public key in the `nfsPKeys` relay chain.
#[derive(Debug, Clone)]
pub enum NfsPubKey {
    X25519([u8; 32]),
    MlKem768(Vec<u8>), // 1184 bytes
}

impl NfsPubKey {
    fn raw_bytes(&self) -> &[u8] {
        match self {
            Self::X25519(k) => k,
            Self::MlKem768(k) => k,
        }
    }

    fn relay_ct_len(&self) -> usize {
        match self {
            Self::X25519(_) => 32,
            Self::MlKem768(_) => 1088,
        }
    }
}

/// Parsed VLESS Encryption configuration.
#[derive(Debug, Clone)]
pub struct VlessEncryptionConfig {
    pub raw: String,
    pub xor_mode: XorMode,
    pub allow_0rtt: bool,
    pub padding_lens: Vec<[usize; 3]>,
    pub padding_gaps: Vec<[u64; 3]>,
    pub nfs_pkeys: Vec<NfsPubKey>,
    pub hash32s: Vec<[u8; 32]>,
    pub relays_len: usize,
}

impl VlessEncryptionConfig {
    /// Parse an Xray-core VLESS `encryption` string:
    /// `mlkem768x25519plus.<native|xorpub|random>.<0rtt|1rtt>.[<padding>.]<key1>[.<key2>...]`
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
            return Err("unsupported VLESS encryption scheme".to_string());
        }
        let xor_mode = match parts[1] {
            "native" => XorMode::Native,
            "xorpub" => XorMode::XorPub,
            "random" => XorMode::Random,
            other => return Err(format!("unsupported VLESS encryption mode: {}", other)),
        };
        let allow_0rtt = match parts[2] {
            "1rtt" => false,
            "0rtt" => true,
            other => return Err(format!("unsupported VLESS encryption rtt: {}", other)),
        };

        let mut padding_parts = Vec::new();
        let mut key_start = None;
        for (idx, seg) in parts[3..].iter().enumerate() {
            if seg.len() < 20 {
                padding_parts.push(*seg);
            } else {
                key_start = Some(3 + idx);
                break;
            }
        }
        let key_idx =
            key_start.ok_or_else(|| "missing VLESS encryption key segment".to_string())?;

        let (padding_lens, padding_gaps) = parse_padding_parts(&padding_parts)?;

        let mut nfs_pkeys = Vec::new();
        let mut hash32s = Vec::new();
        let mut relays_len = 0usize;
        for seg in &parts[key_idx..] {
            let decoded = URL_SAFE_NO_PAD
                .decode(seg)
                .or_else(|_| URL_SAFE.decode(seg))
                .map_err(|_| "invalid base64url in VLESS encryption key".to_string())?;
            let pk = match decoded.len() {
                32 => {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&decoded);
                    relays_len += 32 + 32;
                    NfsPubKey::X25519(arr)
                }
                1184 => {
                    // Validate ML-KEM-768 encapsulation key
                    let key_arr =
                        ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(decoded.as_slice())
                            .map_err(|_| "invalid ML-KEM-768 key length".to_string())?;
                    EncapsulationKey::<MlKem768>::new(&key_arr)
                        .map_err(|_| "invalid ML-KEM-768 encapsulation key".to_string())?;
                    relays_len += 1088 + 32;
                    NfsPubKey::MlKem768(decoded)
                }
                _ => {
                    return Err(format!(
                        "invalid VLESS encryption key length: {}",
                        decoded.len()
                    ))
                }
            };
            let h = *blake3::hash(pk.raw_bytes()).as_bytes();
            hash32s.push(h);
            nfs_pkeys.push(pk);
        }
        if nfs_pkeys.is_empty() {
            return Err("empty VLESS encryption keys".to_string());
        }
        relays_len -= 32;

        Ok(Self {
            raw: trimmed.to_string(),
            xor_mode,
            allow_0rtt,
            padding_lens,
            padding_gaps,
            nfs_pkeys,
            hash32s,
            relays_len,
        })
    }
}

type PaddingSpec = (Vec<[usize; 3]>, Vec<[u64; 3]>);

fn parse_padding_parts(parts: &[&str]) -> Result<PaddingSpec, String> {
    if parts.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let mut lens = Vec::new();
    let mut gaps = Vec::new();
    let mut max_len = 0usize;
    for (i, s) in parts.iter().enumerate() {
        let nums: Vec<&str> = s.split('-').collect();
        if nums.len() < 3 || nums[0].is_empty() || nums[1].is_empty() || nums[2].is_empty() {
            return Err(format!("invalid padding parameter: {}", s));
        }
        let a = nums[0]
            .parse::<usize>()
            .map_err(|_| format!("invalid padding number in {}", s))?;
        let b = nums[1]
            .parse::<usize>()
            .map_err(|_| format!("invalid padding number in {}", s))?;
        let c = nums[2]
            .parse::<usize>()
            .map_err(|_| format!("invalid padding number in {}", s))?;
        if i == 0 && (a < 100 || b < 35 || c < 35) {
            return Err("first padding length must not be smaller than 35".to_string());
        }
        if i % 2 == 0 {
            lens.push([a, b, c]);
            max_len += b.max(c);
        } else {
            gaps.push([a as u64, b as u64, c as u64]);
        }
    }
    if max_len > 18 + 65535 {
        return Err("total padding length exceeds 65553".to_string());
    }
    Ok((lens, gaps))
}

fn rand_bytes(buf: &mut [u8]) -> io::Result<()> {
    getrandom::getrandom(buf).map_err(|e| io::Error::other(format!("rng: {}", e)))
}

fn rand_between(min: u64, max: u64) -> u64 {
    if min >= max {
        return min;
    }
    let mut b = [0u8; 8];
    let _ = rand_bytes(&mut b);
    let r = u64::from_le_bytes(b);
    min + (r % (max - min + 1))
}

fn create_padding(
    padding_lens: &[[usize; 3]],
    padding_gaps: &[[u64; 3]],
) -> (usize, Vec<usize>, Vec<Duration>) {
    let default_lens = [[100usize, 111, 1111], [50, 0, 3333]];
    let default_gaps = [[75u64, 0, 111]];
    let lens_cfg = if padding_lens.is_empty() {
        &default_lens[..]
    } else {
        padding_lens
    };
    let gaps_cfg = if padding_lens.is_empty() {
        &default_gaps[..]
    } else {
        padding_gaps
    };

    let mut total = 0usize;
    let mut lens = Vec::with_capacity(lens_cfg.len());
    for y in lens_cfg {
        let l = if (y[0] as u64) >= rand_between(0, 100) {
            rand_between(y[1].min(y[2]) as u64, y[1].max(y[2]) as u64) as usize
        } else {
            0
        };
        lens.push(l);
        total += l;
    }
    let mut gaps = Vec::with_capacity(gaps_cfg.len());
    for y in gaps_cfg {
        let g = if y[0] >= rand_between(0, 100) {
            rand_between(y[1].min(y[2]), y[1].max(y[2]))
        } else {
            0
        };
        gaps.push(Duration::from_millis(g));
    }
    (total, lens, gaps)
}

/// BLAKE3 DeriveKey matching Go `lukechampine.com/blake3.DeriveKey(out, string(ctx), key)`.
/// Note: Go `string(ctx)` passes arbitrary raw bytes as the context.
fn blake3_derive_key_bytes(ctx: &[u8], key: &[u8]) -> [u8; 32] {
    // SAFETY: `blake3::hazmat::hash_derive_key_context` only passes `context.as_bytes()`
    // to BLAKE3's context hasher without inspecting UTF-8 validity.
    let ctx_str = unsafe { std::str::from_utf8_unchecked(ctx) };
    let cx_key = blake3::hazmat::hash_derive_key_context(ctx_str);
    let mut hasher = <blake3::Hasher as blake3::hazmat::HasherExt>::new_from_context_key(&cx_key);
    hasher.update(key);
    *hasher.finalize().as_bytes()
}

fn new_ctr(key: &[u8], iv: &[u8]) -> Aes256Ctr {
    let k = blake3_derive_key_bytes(b"VLESS", key);
    Aes256Ctr::new(&k.into(), iv.into())
}

struct AeadState {
    key: LessSafeKey,
    nonce: [u8; 12],
}

impl AeadState {
    fn new(ctx: &[u8], key_material: &[u8], use_aes: bool) -> Self {
        let mut k = blake3_derive_key_bytes(ctx, key_material);
        let alg = if use_aes {
            &AES_256_GCM
        } else {
            &CHACHA20_POLY1305
        };
        let unbound = UnboundKey::new(alg, &k).expect("32-byte AEAD key");
        zeroize_bytes(&mut k);
        Self {
            key: LessSafeKey::new(unbound),
            nonce: [0u8; 12],
        }
    }

    fn next_nonce(&mut self) -> Nonce {
        for i in (0..12).rev() {
            self.nonce[i] = self.nonce[i].wrapping_add(1);
            if self.nonce[i] != 0 {
                break;
            }
        }
        Nonce::assume_unique_for_key(self.nonce)
    }

    fn is_max_nonce(&self) -> bool {
        self.nonce == MAX_NONCE
    }

    fn seal_with_aad(&mut self, aad: &[u8], buf: &mut Vec<u8>) -> io::Result<()> {
        let nonce = self.next_nonce();
        self.key
            .seal_in_place_append_tag(nonce, Aad::from(aad), buf)
            .map_err(|_| io::Error::other("VLESS encryption seal failed"))
    }

    fn open_with_aad<'a>(
        &mut self,
        nonce_override: Option<[u8; 12]>,
        aad: &[u8],
        buf: &'a mut [u8],
    ) -> io::Result<&'a [u8]> {
        let nonce = match nonce_override {
            Some(n) => Nonce::assume_unique_for_key(n),
            None => self.next_nonce(),
        };
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(aad), buf)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "VLESS decryption failed"))?;
        Ok(plain)
    }
}

#[inline]
fn encode_header(buf: &mut [u8; 5], len: usize) {
    buf[0] = 23;
    buf[1] = 3;
    buf[2] = 3;
    buf[3] = (len >> 8) as u8;
    buf[4] = len as u8;
}

#[inline]
fn decode_header(h: &[u8; 5]) -> io::Result<usize> {
    let l = ((h[3] as usize) << 8) | (h[4] as usize);
    if h[0] != 23 || h[1] != 3 || h[2] != 3 || !(17..=MAX_RECORD_CIPHER_LEN).contains(&l) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid VLESS encryption header: {:?}", h),
        ));
    }
    Ok(l)
}

#[derive(Clone)]
struct CachedTicket {
    expire: Instant,
    pfs_key: [u8; 64],
    ticket: [u8; 16],
}

fn ticket_cache() -> &'static Mutex<HashMap<String, CachedTicket>> {
    static CACHE: OnceLock<Mutex<HashMap<String, CachedTicket>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn get_cached_ticket(config_raw: &str) -> Option<CachedTicket> {
    let guard = ticket_cache().lock().ok()?;
    let entry = guard.get(config_raw)?;
    if Instant::now() < entry.expire {
        Some(entry.clone())
    } else {
        None
    }
}

const MAX_TICKET_CACHE_ENTRIES: usize = 64;

fn put_cached_ticket(config_raw: &str, entry: CachedTicket) {
    if let Ok(mut guard) = ticket_cache().lock() {
        let now = Instant::now();
        if guard.len() >= MAX_TICKET_CACHE_ENTRIES && !guard.contains_key(config_raw) {
            guard.retain(|_, v| now < v.expire);
            if guard.len() >= MAX_TICKET_CACHE_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(config_raw.to_string(), entry);
    }
}

fn invalidate_cached_ticket(config_raw: &str) {
    if let Ok(mut guard) = ticket_cache().lock() {
        guard.remove(config_raw);
    }
}

struct XorState {
    out_ctr: Aes256Ctr,
    out_skip: usize,
    out_hdr_pos: usize,
    out_hdr: [u8; 5],
    in_ctr: Option<Aes256Ctr>,
    in_skip: usize,
    in_hdr_pos: usize,
    in_hdr: [u8; 5],
}

impl XorState {
    fn apply_out(&mut self, buf: &mut [u8]) {
        let mut p = buf;
        loop {
            if p.len() <= self.out_skip {
                self.out_skip -= p.len();
                return;
            }
            p = &mut p[self.out_skip..];
            self.out_skip = 0;
            let need = 5 - self.out_hdr_pos;
            if p.len() < need {
                self.out_hdr[self.out_hdr_pos..self.out_hdr_pos + p.len()].copy_from_slice(p);
                self.out_hdr_pos += p.len();
                self.out_ctr.apply_keystream(p);
                return;
            }
            self.out_hdr[self.out_hdr_pos..5].copy_from_slice(&p[..need]);
            let hdr_len = decode_header(&self.out_hdr).unwrap_or(0);
            self.out_skip = hdr_len;
            self.out_hdr_pos = 0;
            self.out_ctr.apply_keystream(&mut p[..need]);
            p = &mut p[need..];
        }
    }

    fn apply_in(&mut self, buf: &mut [u8]) {
        let Some(ref mut ctr) = self.in_ctr else {
            return;
        };
        let mut p = buf;
        loop {
            if p.len() <= self.in_skip {
                self.in_skip -= p.len();
                return;
            }
            p = &mut p[self.in_skip..];
            self.in_skip = 0;
            let need = 5 - self.in_hdr_pos;
            if p.len() < need {
                ctr.apply_keystream(p);
                self.in_hdr[self.in_hdr_pos..self.in_hdr_pos + p.len()].copy_from_slice(p);
                self.in_hdr_pos += p.len();
                return;
            }
            ctr.apply_keystream(&mut p[..need]);
            self.in_hdr[self.in_hdr_pos..5].copy_from_slice(&p[..need]);
            let hdr_len = decode_header(&self.in_hdr).unwrap_or(0);
            self.in_skip = hdr_len;
            self.in_hdr_pos = 0;
            p = &mut p[need..];
        }
    }
}

enum ReadPhase {
    NeedServerRandom {
        buf: [u8; 16],
        pos: usize,
    },
    NeedPeerPadding {
        buf: Vec<u8>,
        pos: usize,
    },
    ReadHeader {
        buf: [u8; 5],
        pos: usize,
    },
    ReadPayload {
        hdr: [u8; 5],
        buf: Vec<u8>,
        pos: usize,
    },
}

/// Encrypted VLESS stream (`AsyncRead + AsyncWrite + Unpin`).
pub struct VlessEncryptedStream<S> {
    inner: S,
    config_raw: String,
    use_aes: bool,
    united_key: Vec<u8>,
    write_aead: AeadState,
    read_aead: Option<AeadState>,
    pre_write: Option<Vec<u8>>,
    xor: Option<XorState>,
    is_0rtt_unconfirmed: bool,
    // Write buffer
    out_buf: Vec<u8>,
    out_pos: usize,
    // Read state
    read_phase: ReadPhase,
    plain_in: Vec<u8>,
    plain_pos: usize,
    eof: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> VlessEncryptedStream<S> {
    /// Perform the VLESS Encryption client handshake over `inner`.
    pub async fn handshake(mut inner: S, cfg: &VlessEncryptionConfig) -> io::Result<Self> {
        let use_aes = crate::protocol::has_aes_gcm_hardware_support();
        let iv_and_relays_len = 16 + cfg.relays_len;

        let mut iv = [0u8; 16];
        rand_bytes(&mut iv)?;

        let mut relays = vec![0u8; cfg.relays_len];
        let mut nfs_key = Vec::new();
        let mut last_ctr: Option<Aes256Ctr> = None;
        let mut offset = 0usize;

        for (j, pk) in cfg.nfs_pkeys.iter().enumerate() {
            let index = pk.relay_ct_len();
            match pk {
                NfsPubKey::X25519(server_pub) => {
                    let mut sk_bytes = [0u8; 32];
                    rand_bytes(&mut sk_bytes)?;
                    let sk = X25519StaticSecret::from(sk_bytes);
                    zeroize_bytes(&mut sk_bytes);
                    let epk = X25519PublicKey::from(&sk);
                    relays[offset..offset + 32].copy_from_slice(epk.as_bytes());
                    let shared = sk.diffie_hellman(&X25519PublicKey::from(*server_pub));
                    nfs_key = shared.as_bytes().to_vec();
                }
                NfsPubKey::MlKem768(ek_bytes) => {
                    let key_arr =
                        ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(ek_bytes.as_slice())
                            .map_err(|_| io::Error::other("invalid ML-KEM-768 key"))?;
                    let ek = EncapsulationKey::<MlKem768>::new(&key_arr)
                        .map_err(|_| io::Error::other("invalid ML-KEM-768 key"))?;
                    let (ct, ss) = ek.encapsulate();
                    relays[offset..offset + 1088].copy_from_slice(ct.as_slice());
                    nfs_key = ss.as_slice().to_vec();
                }
            }
            if cfg.xor_mode != XorMode::Native {
                let mut ctr = new_ctr(pk.raw_bytes(), &iv);
                ctr.apply_keystream(&mut relays[offset..offset + index]);
            }
            if let Some(ref mut lctr) = last_ctr {
                lctr.apply_keystream(&mut relays[offset..offset + 32]);
            }
            if j == cfg.nfs_pkeys.len() - 1 {
                break;
            }
            let mut ctr = new_ctr(&nfs_key, &iv);
            let mut h = cfg.hash32s[j + 1];
            ctr.apply_keystream(&mut h);
            relays[offset + index..offset + index + 32].copy_from_slice(&h);
            last_ctr = Some(ctr);
            offset += index + 32;
        }

        let mut nfs_aead = AeadState::new(&iv, &nfs_key, use_aes);

        // Try 0-RTT if allowed and a valid cached ticket exists
        if cfg.allow_0rtt {
            if let Some(cached) = get_cached_ticket(&cfg.raw) {
                let mut united_key = Vec::with_capacity(64 + nfs_key.len());
                united_key.extend_from_slice(&cached.pfs_key);
                united_key.extend_from_slice(&nfs_key);

                let mut pre_write = Vec::with_capacity(iv_and_relays_len + 18 + 32);
                pre_write.extend_from_slice(&iv);
                pre_write.extend_from_slice(&relays);

                let mut len_buf = vec![0u8, 32u8];
                nfs_aead.seal_with_aad(&[], &mut len_buf)?;
                pre_write.extend_from_slice(&len_buf);

                let mut ticket_buf = cached.ticket.to_vec();
                nfs_aead.seal_with_aad(&[], &mut ticket_buf)?;
                let write_aead = AeadState::new(&ticket_buf, &united_key, use_aes);
                pre_write.extend_from_slice(&ticket_buf);

                let xor = if cfg.xor_mode == XorMode::Random {
                    Some(XorState {
                        out_ctr: new_ctr(&united_key, &iv),
                        out_skip: pre_write.len(),
                        out_hdr_pos: 0,
                        out_hdr: [0u8; 5],
                        in_ctr: None,
                        in_skip: 16,
                        in_hdr_pos: 0,
                        in_hdr: [0u8; 5],
                    })
                } else {
                    None
                };

                return Ok(Self {
                    inner,
                    config_raw: cfg.raw.clone(),
                    use_aes,
                    united_key,
                    write_aead,
                    read_aead: None,
                    pre_write: Some(pre_write),
                    xor,
                    is_0rtt_unconfirmed: true,
                    out_buf: Vec::new(),
                    out_pos: 0,
                    read_phase: ReadPhase::NeedServerRandom {
                        buf: [0u8; 16],
                        pos: 0,
                    },
                    plain_in: Vec::new(),
                    plain_pos: 0,
                    eof: false,
                });
            }
        }

        // 1-RTT handshake
        let pfs_kex_len = 18 + 1184 + 32 + 16;
        let (padding_len, mut padding_lens, padding_gaps) =
            create_padding(&cfg.padding_lens, &cfg.padding_gaps);
        let mut client_hello = Vec::with_capacity(iv_and_relays_len + pfs_kex_len + padding_len);
        client_hello.extend_from_slice(&iv);
        client_hello.extend_from_slice(&relays);

        // PFS key exchange
        let mut len_buf = vec![((pfs_kex_len - 18) >> 8) as u8, (pfs_kex_len - 18) as u8];
        nfs_aead.seal_with_aad(&[], &mut len_buf)?;
        client_hello.extend_from_slice(&len_buf);

        let (mlkem_dk, mlkem_ek) = MlKem768::generate_keypair();
        let mut x_sk_bytes = [0u8; 32];
        rand_bytes(&mut x_sk_bytes)?;
        let x_sk = X25519StaticSecret::from(x_sk_bytes);
        zeroize_bytes(&mut x_sk_bytes);
        let x_pk = X25519PublicKey::from(&x_sk);

        let ek_bytes = mlkem_ek.to_bytes();
        let mut pfs_public_key = Vec::with_capacity(1184 + 32);
        pfs_public_key.extend_from_slice(ek_bytes.as_slice());
        pfs_public_key.extend_from_slice(x_pk.as_bytes());

        let mut pfs_ct = pfs_public_key.clone();
        nfs_aead.seal_with_aad(&[], &mut pfs_ct)?;
        client_hello.extend_from_slice(&pfs_ct);

        // Padding
        let mut pad_len_buf = vec![((padding_len - 18) >> 8) as u8, (padding_len - 18) as u8];
        nfs_aead.seal_with_aad(&[], &mut pad_len_buf)?;
        client_hello.extend_from_slice(&pad_len_buf);

        let mut pad_data = vec![0u8; padding_len - 18 - 16];
        nfs_aead.seal_with_aad(&[], &mut pad_data)?;
        client_hello.extend_from_slice(&pad_data);

        // Send fragmented ClientHello
        padding_lens[0] += iv_and_relays_len + pfs_kex_len;
        let mut sent = 0usize;
        for (idx, &chunk_len) in padding_lens.iter().enumerate() {
            if chunk_len > 0 {
                let end = (sent + chunk_len).min(client_hello.len());
                inner.write_all(&client_hello[sent..end]).await?;
                sent = end;
            }
            if let Some(&gap) = padding_gaps.get(idx) {
                if !gap.is_zero() {
                    inner.flush().await?;
                    tokio::time::sleep(gap).await;
                }
            }
        }
        if sent < client_hello.len() {
            inner.write_all(&client_hello[sent..]).await?;
        }
        inner.flush().await?;

        // Read server's encrypted PFS public key (1088 + 32 + 16 = 1136 bytes)
        let mut enc_server_pfs = vec![0u8; 1088 + 32 + 16];
        inner.read_exact(&mut enc_server_pfs).await?;
        let server_pfs_plain = nfs_aead
            .open_with_aad(Some(MAX_NONCE), &[], &mut enc_server_pfs)?
            .to_vec();

        let ct_arr = Ciphertext::<MlKem768>::try_from(&server_pfs_plain[..1088])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM-768 ct"))?;
        let mlkem_ss = mlkem_dk.decapsulate(&ct_arr);

        let mut peer_x_bytes = [0u8; 32];
        peer_x_bytes.copy_from_slice(&server_pfs_plain[1088..1120]);
        let x_ss = x_sk.diffie_hellman(&X25519PublicKey::from(peer_x_bytes));

        let mut pfs_key = [0u8; 64];
        pfs_key[..32].copy_from_slice(mlkem_ss.as_slice());
        pfs_key[32..].copy_from_slice(x_ss.as_bytes());

        let mut united_key = Vec::with_capacity(64 + nfs_key.len());
        united_key.extend_from_slice(&pfs_key);
        united_key.extend_from_slice(&nfs_key);

        let write_aead = AeadState::new(&pfs_public_key, &united_key, use_aes);
        let mut read_aead = AeadState::new(&server_pfs_plain[..1120], &united_key, use_aes);

        // Read encryptedTicket (32 bytes)
        let mut enc_ticket = [0u8; 32];
        inner.read_exact(&mut enc_ticket).await?;
        let ticket_plain = read_aead.open_with_aad(None, &[], &mut enc_ticket)?;
        let ticket_secs = ((ticket_plain[0] as u16) << 8) | (ticket_plain[1] as u16);
        let mut ticket_16 = [0u8; 16];
        ticket_16.copy_from_slice(ticket_plain);

        if cfg.allow_0rtt && ticket_secs > 0 {
            put_cached_ticket(
                &cfg.raw,
                CachedTicket {
                    expire: Instant::now() + Duration::from_secs(ticket_secs as u64),
                    pfs_key,
                    ticket: ticket_16,
                },
            );
        }

        // Read encryptedLength (18 bytes) for peerPadding
        let mut enc_pad_len = [0u8; 18];
        inner.read_exact(&mut enc_pad_len).await?;
        let pad_len_plain = read_aead.open_with_aad(None, &[], &mut enc_pad_len)?;
        let peer_pad_len = ((pad_len_plain[0] as usize) << 8) | (pad_len_plain[1] as usize);

        let xor = if cfg.xor_mode == XorMode::Random {
            Some(XorState {
                out_ctr: new_ctr(&united_key, &iv),
                out_skip: 0,
                out_hdr_pos: 0,
                out_hdr: [0u8; 5],
                in_ctr: Some(new_ctr(&united_key, &ticket_16)),
                in_skip: peer_pad_len,
                in_hdr_pos: 0,
                in_hdr: [0u8; 5],
            })
        } else {
            None
        };

        let read_phase = if peer_pad_len > 0 {
            ReadPhase::NeedPeerPadding {
                buf: vec![0u8; peer_pad_len],
                pos: 0,
            }
        } else {
            ReadPhase::ReadHeader {
                buf: [0u8; 5],
                pos: 0,
            }
        };

        Ok(Self {
            inner,
            config_raw: cfg.raw.clone(),
            use_aes,
            united_key,
            write_aead,
            read_aead: Some(read_aead),
            pre_write: None,
            xor,
            is_0rtt_unconfirmed: false,
            out_buf: Vec::new(),
            out_pos: 0,
            read_phase,
            plain_in: Vec::new(),
            plain_pos: 0,
            eof: false,
        })
    }

    fn encrypt_chunks_into_out_buf(&mut self, data: &[u8]) -> io::Result<()> {
        if let Some(pw) = self.pre_write.take() {
            self.out_buf.extend_from_slice(&pw);
        }
        for chunk in data.chunks(MAX_CHUNK_PLAIN_LEN) {
            let rec_start = self.out_buf.len();
            let mut hdr = [0u8; 5];
            encode_header(&mut hdr, chunk.len() + 16);
            self.out_buf.extend_from_slice(&hdr);

            let rotate = self.write_aead.is_max_nonce();
            let mut payload = Vec::with_capacity(chunk.len() + 16);
            payload.extend_from_slice(chunk);
            self.write_aead.seal_with_aad(&hdr, &mut payload)?;
            self.out_buf.extend_from_slice(&payload);

            if rotate {
                self.write_aead =
                    AeadState::new(&self.out_buf[rec_start..], &self.united_key, self.use_aes);
            }
        }
        if let Some(ref mut xor) = self.xor {
            xor.apply_out(&mut self.out_buf[self.out_pos..]);
        }
        Ok(())
    }

    fn flush_out_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out_buf[self.out_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS encrypted write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.out_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.out_buf.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VlessEncryptedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.out_pos < self.out_buf.len() {
            match self.flush_out_buf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let to_send = buf.len().min(MAX_CHUNK_PLAIN_LEN * 4);
        if let Err(e) = self.encrypt_chunks_into_out_buf(&buf[..to_send]) {
            return Poll::Ready(Err(e));
        }
        let _ = self.flush_out_buf(cx);
        Poll::Ready(Ok(to_send))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_out_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_out_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VlessEncryptedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.plain_pos < self.plain_in.len() {
                let avail = self.plain_in.len() - self.plain_pos;
                let n = avail.min(buf.remaining());
                buf.put_slice(&self.plain_in[self.plain_pos..self.plain_pos + n]);
                self.plain_pos += n;
                if self.plain_pos >= self.plain_in.len() {
                    self.plain_in.clear();
                    self.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }

            let this = &mut *self;
            match &mut this.read_phase {
                ReadPhase::NeedServerRandom { buf: sr, pos } => {
                    while *pos < 16 {
                        let mut rb = ReadBuf::new(&mut sr[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF reading VLESS 0-RTT serverRandom",
                                    )));
                                }
                                *pos += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let sr_copy = *sr;
                    this.read_aead = Some(AeadState::new(&sr_copy, &this.united_key, this.use_aes));
                    if let Some(ref mut xor) = this.xor {
                        xor.in_ctr = Some(new_ctr(&this.united_key, &sr_copy));
                        xor.in_skip = 0;
                    }
                    this.read_phase = ReadPhase::ReadHeader {
                        buf: [0u8; 5],
                        pos: 0,
                    };
                }
                ReadPhase::NeedPeerPadding { buf: pad, pos } => {
                    while *pos < pad.len() {
                        let mut rb = ReadBuf::new(&mut pad[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF reading VLESS peerPadding",
                                    )));
                                }
                                if let Some(ref mut xor) = this.xor {
                                    let end = *pos + n;
                                    xor.apply_in(&mut pad[*pos..end]);
                                }
                                *pos += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let mut pad_taken = std::mem::take(pad);
                    if let Some(ref mut aead) = this.read_aead {
                        aead.open_with_aad(None, &[], &mut pad_taken)?;
                    }
                    this.read_phase = ReadPhase::ReadHeader {
                        buf: [0u8; 5],
                        pos: 0,
                    };
                }
                ReadPhase::ReadHeader { buf: hdr, pos } => {
                    while *pos < 5 {
                        let mut rb = ReadBuf::new(&mut hdr[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    if *pos == 0 {
                                        this.eof = true;
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated VLESS encrypted header",
                                    )));
                                }
                                if let Some(ref mut xor) = this.xor {
                                    let end = *pos + n;
                                    xor.apply_in(&mut hdr[*pos..end]);
                                }
                                *pos += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let hdr_copy = *hdr;
                    match decode_header(&hdr_copy) {
                        Ok(plen) => {
                            this.is_0rtt_unconfirmed = false;
                            this.read_phase = ReadPhase::ReadPayload {
                                hdr: hdr_copy,
                                buf: vec![0u8; plen],
                                pos: 0,
                            };
                        }
                        Err(e) => {
                            if this.is_0rtt_unconfirmed {
                                invalidate_cached_ticket(&this.config_raw);
                            }
                            return Poll::Ready(Err(e));
                        }
                    }
                }
                ReadPhase::ReadPayload {
                    hdr,
                    buf: payload,
                    pos,
                } => {
                    while *pos < payload.len() {
                        let mut rb = ReadBuf::new(&mut payload[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated VLESS encrypted payload",
                                    )));
                                }
                                if let Some(ref mut xor) = this.xor {
                                    let end = *pos + n;
                                    xor.apply_in(&mut payload[*pos..end]);
                                }
                                *pos += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let hdr_copy = *hdr;
                    let mut payload_taken = std::mem::take(payload);
                    let aead = this
                        .read_aead
                        .as_mut()
                        .ok_or_else(|| io::Error::other("missing VLESS read AEAD"))?;
                    let rotate = aead.is_max_nonce();
                    let next_aead = if rotate {
                        let mut ctx = Vec::with_capacity(5 + payload_taken.len());
                        ctx.extend_from_slice(&hdr_copy);
                        ctx.extend_from_slice(&payload_taken);
                        Some(AeadState::new(&ctx, &this.united_key, this.use_aes))
                    } else {
                        None
                    };
                    let plain = aead.open_with_aad(None, &hdr_copy, &mut payload_taken)?;
                    this.plain_in.extend_from_slice(plain);
                    this.plain_pos = 0;
                    if let Some(na) = next_aead {
                        this.read_aead = Some(na);
                    }
                    this.read_phase = ReadPhase::ReadHeader {
                        buf: [0u8; 5],
                        pos: 0,
                    };
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_synthetic_encryption_modes() {
        let key_b64 = URL_SAFE_NO_PAD.encode([0x42u8; 32]);
        let raw = format!("mlkem768x25519plus.native.0rtt.{}", key_b64);
        let cfg = VlessEncryptionConfig::parse(&raw).expect("valid encryption config");
        assert_eq!(cfg.xor_mode, XorMode::Native);
        assert!(cfg.allow_0rtt);
        assert_eq!(cfg.nfs_pkeys.len(), 1);
        assert_eq!(cfg.relays_len, 32);
        assert!(cfg.padding_lens.is_empty());

        let raw_rand = format!("mlkem768x25519plus.random.1rtt.{}", key_b64);
        let cfg_rand = VlessEncryptionConfig::parse(&raw_rand).expect("valid random config");
        assert_eq!(cfg_rand.xor_mode, XorMode::Random);
        assert!(!cfg_rand.allow_0rtt);
    }

    #[test]
    fn test_parse_with_padding_and_xorpub() {
        let key_b64 = URL_SAFE_NO_PAD.encode([0x43u8; 32]);
        let raw = format!(
            "mlkem768x25519plus.xorpub.1rtt.100-111-1111.75-0-111.50-0-3333.{}",
            key_b64
        );
        let cfg = VlessEncryptionConfig::parse(&raw).expect("valid encryption config");
        assert_eq!(cfg.xor_mode, XorMode::XorPub);
        assert!(!cfg.allow_0rtt);
        assert_eq!(cfg.padding_lens, vec![[100, 111, 1111], [50, 0, 3333]]);
        assert_eq!(cfg.padding_gaps, vec![[75, 0, 111]]);
    }

    #[test]
    fn test_parse_multi_key_relay_chain() {
        let x_b64 = URL_SAFE_NO_PAD.encode([0x44u8; 32]);
        let (_dk, ek) = MlKem768::generate_keypair();
        let mlkem_b64 = URL_SAFE_NO_PAD.encode(ek.to_bytes().as_slice());
        let raw = format!("mlkem768x25519plus.native.1rtt.{}.{}", mlkem_b64, x_b64);
        let cfg = VlessEncryptionConfig::parse(&raw).expect("valid multi-key config");
        assert_eq!(cfg.nfs_pkeys.len(), 2);
        assert_eq!(cfg.relays_len, 1088 + 32 + 32);
    }

    #[test]
    fn test_parse_rejects_invalid() {
        let key_b64 = URL_SAFE_NO_PAD.encode([0x45u8; 32]);
        assert!(VlessEncryptionConfig::parse("aes-128-gcm.foo").is_err());
        assert!(
            VlessEncryptionConfig::parse(&format!("mlkem768x25519plus.bad.0rtt.{}", key_b64))
                .is_err()
        );
        assert!(VlessEncryptionConfig::parse(&format!(
            "mlkem768x25519plus.native.2rtt.{}",
            key_b64
        ))
        .is_err());
        assert!(VlessEncryptionConfig::parse(&format!(
            "mlkem768x25519plus.native.0rtt.100-10-20.{}",
            key_b64
        ))
        .is_err());
        assert!(VlessEncryptionConfig::parse("mlkem768x25519plus.native.0rtt.short").is_err());
    }

    #[test]
    fn test_xor_state_out_in_roundtrip() {
        let key = [0x99u8; 96];
        let iv = [0x11u8; 16];
        let sr = [0x22u8; 16];
        let mut sender = XorState {
            out_ctr: new_ctr(&key, &iv),
            out_skip: 0,
            out_hdr_pos: 0,
            out_hdr: [0u8; 5],
            in_ctr: None,
            in_skip: 0,
            in_hdr_pos: 0,
            in_hdr: [0u8; 5],
        };
        let mut receiver = XorState {
            out_ctr: new_ctr(&key, &sr),
            out_skip: 0,
            out_hdr_pos: 0,
            out_hdr: [0u8; 5],
            in_ctr: Some(new_ctr(&key, &iv)),
            in_skip: 0,
            in_hdr_pos: 0,
            in_hdr: [0u8; 5],
        };

        let mut rec = vec![0u8; 5 + 20];
        encode_header((&mut rec[..5]).try_into().unwrap(), 20);
        let original = rec.clone();
        sender.apply_out(&mut rec);
        assert_ne!(&rec[..5], &original[..5]);
        assert_eq!(&rec[5..], &original[5..]);

        receiver.apply_in(&mut rec[..3]);
        receiver.apply_in(&mut rec[3..]);
        assert_eq!(rec, original);
    }

    #[test]
    fn test_aead_max_nonce_boundary() {
        let mut enc = AeadState::new(b"ctx", &[7u8; 32], false);
        enc.nonce = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
        ];
        assert!(!enc.is_max_nonce());
        let mut buf = b"hi".to_vec();
        enc.seal_with_aad(b"aad", &mut buf).unwrap();
        assert!(enc.is_max_nonce());
    }

    #[test]
    fn test_blake3_derive_key_non_utf8_ctx() {
        let ctx = [0xffu8, 0xfe, 0x00, 0x80, 0x12, 0x34];
        let key = [0x42u8; 32];
        let d1 = blake3_derive_key_bytes(&ctx, &key);
        let d2 = blake3_derive_key_bytes(&ctx, &key);
        assert_eq!(d1, d2);
        assert_ne!(d1, [0u8; 32]);
    }

    #[test]
    fn test_aead_seal_open_roundtrip_both_ciphers() {
        for use_aes in [false, true] {
            let mut enc = AeadState::new(b"ctx", &[7u8; 32], use_aes);
            let mut dec = AeadState::new(b"ctx", &[7u8; 32], use_aes);
            let aad = [23u8, 3, 3, 0, 21];
            let mut buf = b"hello".to_vec();
            enc.seal_with_aad(&aad, &mut buf).unwrap();
            assert_eq!(buf.len(), 5 + 16);
            let plain = dec.open_with_aad(None, &aad, &mut buf).unwrap();
            assert_eq!(plain, b"hello");
        }
    }

    #[tokio::test]
    async fn test_vless_encrypted_stream_1rtt_and_0rtt_roundtrip() {
        use tokio::io::duplex;

        // Generate a server X25519 keypair
        let server_sk_bytes = [0x11u8; 32];
        let server_sk = X25519StaticSecret::from(server_sk_bytes);
        let server_pk = X25519PublicKey::from(&server_sk);
        let pk_b64 = URL_SAFE_NO_PAD.encode(server_pk.as_bytes());
        let cfg_str = format!("mlkem768x25519plus.native.0rtt.{}", pk_b64);
        let cfg = VlessEncryptionConfig::parse(&cfg_str).unwrap();

        let (client_io, mut server_io) = duplex(64 * 1024);

        // Spawn simulated Xray-core server for 1-RTT handshake + echo
        let server_task = tokio::spawn(async move {
            let use_aes = crate::protocol::has_aes_gcm_hardware_support();
            let mut iv = [0u8; 16];
            server_io.read_exact(&mut iv).await.unwrap();
            let mut client_epk_bytes = [0u8; 32];
            server_io.read_exact(&mut client_epk_bytes).await.unwrap();
            let nfs_key = server_sk
                .diffie_hellman(&X25519PublicKey::from(client_epk_bytes))
                .as_bytes()
                .to_vec();
            let mut nfs_aead = AeadState::new(&iv, &nfs_key, use_aes);

            // Read encryptedLength (18B)
            let mut enc_len = [0u8; 18];
            server_io.read_exact(&mut enc_len).await.unwrap();
            let len_p = nfs_aead.open_with_aad(None, &[], &mut enc_len).unwrap();
            let pfs_len = ((len_p[0] as usize) << 8) | (len_p[1] as usize);
            assert_eq!(pfs_len, 1184 + 32 + 16);

            // Read client's encrypted pfsPublicKey
            let mut enc_pfs = vec![0u8; pfs_len];
            server_io.read_exact(&mut enc_pfs).await.unwrap();
            let client_pfs = nfs_aead
                .open_with_aad(None, &[], &mut enc_pfs)
                .unwrap()
                .to_vec();

            // Read padding length + padding
            let mut enc_pad_len = [0u8; 18];
            server_io.read_exact(&mut enc_pad_len).await.unwrap();
            let pad_len_p = nfs_aead.open_with_aad(None, &[], &mut enc_pad_len).unwrap();
            let pad_len = ((pad_len_p[0] as usize) << 8) | (pad_len_p[1] as usize);
            let mut enc_pad = vec![0u8; pad_len];
            server_io.read_exact(&mut enc_pad).await.unwrap();
            nfs_aead.open_with_aad(None, &[], &mut enc_pad).unwrap();

            // Encapsulate to client's ML-KEM-768 ek and X25519 pk
            let ek_arr =
                ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(&client_pfs[..1184]).unwrap();
            let ek = EncapsulationKey::<MlKem768>::new(&ek_arr).unwrap();
            let (mlkem_ct, mlkem_ss) = ek.encapsulate();

            let mut sx_bytes = [0x22u8; 32];
            let sx = X25519StaticSecret::from(sx_bytes);
            zeroize_bytes(&mut sx_bytes);
            let sx_pk = X25519PublicKey::from(&sx);
            let mut cx_bytes = [0u8; 32];
            cx_bytes.copy_from_slice(&client_pfs[1184..1216]);
            let x_ss = sx.diffie_hellman(&X25519PublicKey::from(cx_bytes));

            let mut server_pfs = Vec::with_capacity(1088 + 32);
            server_pfs.extend_from_slice(mlkem_ct.as_slice());
            server_pfs.extend_from_slice(sx_pk.as_bytes());

            let mut enc_server_pfs = server_pfs.clone();
            nfs_aead
                .seal_with_aad(&[], &mut enc_server_pfs) // Wait: server uses MaxNonce!
                .unwrap();
            // Re-seal with MAX_NONCE explicitly:
            let mut enc_server_pfs2 = server_pfs.clone();
            let mut tmp_aead = AeadState::new(&iv, &nfs_key, use_aes);
            tmp_aead.nonce = [
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
            ];
            tmp_aead.seal_with_aad(&[], &mut enc_server_pfs2).unwrap();
            server_io.write_all(&enc_server_pfs2).await.unwrap();

            let mut united_key = Vec::with_capacity(96);
            united_key.extend_from_slice(mlkem_ss.as_slice());
            united_key.extend_from_slice(x_ss.as_bytes());
            united_key.extend_from_slice(&nfs_key);

            let mut s_write_aead = AeadState::new(&server_pfs, &united_key, use_aes);
            let mut s_read_aead = AeadState::new(&client_pfs, &united_key, use_aes);

            // Send ticket (seconds = 60)
            let mut ticket = vec![0u8; 16];
            ticket[0] = 0;
            ticket[1] = 60;
            s_write_aead.seal_with_aad(&[], &mut ticket).unwrap();
            server_io.write_all(&ticket).await.unwrap();

            // Send peer_padding len = 0
            let mut pad_len_out = vec![0u8, 0u8];
            s_write_aead.seal_with_aad(&[], &mut pad_len_out).unwrap();
            server_io.write_all(&pad_len_out).await.unwrap();
            server_io.flush().await.unwrap();

            // Read 1 encrypted record from client and echo back
            let mut hdr = [0u8; 5];
            server_io.read_exact(&mut hdr).await.unwrap();
            let plen = decode_header(&hdr).unwrap();
            let mut payload = vec![0u8; plen];
            server_io.read_exact(&mut payload).await.unwrap();
            let msg = s_read_aead
                .open_with_aad(None, &hdr, &mut payload)
                .unwrap()
                .to_vec();

            let mut out_hdr = [0u8; 5];
            encode_header(&mut out_hdr, msg.len() + 16);
            let mut out_payload = msg;
            s_write_aead
                .seal_with_aad(&out_hdr, &mut out_payload)
                .unwrap();
            server_io.write_all(&out_hdr).await.unwrap();
            server_io.write_all(&out_payload).await.unwrap();
            server_io.flush().await.unwrap();
        });

        let mut client_stream = VlessEncryptedStream::handshake(client_io, &cfg)
            .await
            .unwrap();
        client_stream.write_all(b"ping-vless-enc").await.unwrap();
        client_stream.flush().await.unwrap();

        let mut resp = [0u8; 14];
        client_stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"ping-vless-enc");
        server_task.await.unwrap();

        // 0-RTT ticket should now be cached; test invalidation on bad server response
        assert!(get_cached_ticket(&cfg.raw).is_some());
        let (client_io2, mut server_io2) = duplex(4096);
        let mut client_0rtt = VlessEncryptedStream::handshake(client_io2, &cfg)
            .await
            .unwrap();
        client_0rtt.write_all(b"0rtt-probe").await.unwrap();
        client_0rtt.flush().await.unwrap();
        // Server rejects expired ticket by sending random noise (>=16B serverRandom + invalid 5B hdr)
        server_io2.write_all(&[0xaa; 32]).await.unwrap();
        server_io2.flush().await.unwrap();
        let mut tmp = [0u8; 8];
        assert!(client_0rtt.read(&mut tmp).await.is_err());
        assert!(get_cached_ticket(&cfg.raw).is_none());
    }
}
