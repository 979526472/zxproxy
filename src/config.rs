use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::digest::{Context as ShaContext, SHA256};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub const DEFAULT_ADMIN_PASSWORD: &str = "admin";
pub const DEFAULT_URLTEST_INTERVAL_SECS: u64 = 3600;
pub const MIN_URLTEST_INTERVAL_SECS: u64 = 300;
pub const DEFAULT_URLTEST_DAILY_TIME: &str = "04:00";

fn default_protocol() -> String {
    "vless".to_string()
}

fn default_supported() -> bool {
    true
}

fn default_schedule_mode() -> String {
    "interval".to_string()
}

fn default_interval_secs() -> u64 {
    DEFAULT_URLTEST_INTERVAL_SECS
}

fn default_daily_time() -> String {
    DEFAULT_URLTEST_DAILY_TIME.to_string()
}

fn default_dup_strategy() -> String {
    "overwrite".to_string()
}

fn default_sub_schedule_mode() -> String {
    "off".to_string()
}

fn default_sub_interval_secs() -> u64 {
    86_400
}

fn default_group_mode() -> String {
    "static".to_string()
}

fn default_dyn_update_trigger() -> String {
    "any_sub".to_string()
}

/// Format a Unix timestamp (seconds) in CST+8 as `YYYY-MM-DD_HH:MM:SS`.
pub fn format_local_timestamp(unix_secs: u64) -> String {
    let cst = (unix_secs + 8 * 3600) as i64;
    let days = cst.div_euclid(86_400);
    let rem = cst.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!(
        "{:04}-{:02}-{:02}_{:02}:{:02}:{:02}",
        year, m, d, hour, min, sec
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyNode {
    /// "vless" | "http" | "socks" | "hysteria2"
    #[serde(default = "default_protocol")]
    pub protocol: String,
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    #[serde(default)]
    pub uuid: [u8; 16],
    #[serde(default)]
    pub uuid_str: String,
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub tls_enabled: bool,
    #[serde(default)]
    pub tls_insecure: bool,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub ws_enabled: bool,
    #[serde(default)]
    pub ws_path: String,
    #[serde(default)]
    pub ws_host: String,
    #[serde(default)]
    pub early_data_len: usize,
    #[serde(default)]
    pub is_reality: bool,
    #[serde(default)]
    pub reality_public_key: [u8; 32],
    #[serde(default)]
    pub reality_short_id: [u8; 8],
    #[serde(default = "default_supported")]
    pub supported: bool,
    #[serde(default)]
    pub source_sub: Option<String>,
}

impl ProxyNode {
    pub fn transport_label(&self) -> String {
        match self.protocol.as_str() {
            "http" => {
                if self.tls_enabled {
                    "HTTP+TLS".to_string()
                } else {
                    "HTTP".to_string()
                }
            }
            "socks" => "SOCKS5".to_string(),
            "hysteria2" => "Hysteria2".to_string(),
            _ => {
                if self.is_reality {
                    if !self.flow.is_empty() {
                        "VLESS+REALITY+Vision".to_string()
                    } else {
                        "VLESS+REALITY".to_string()
                    }
                } else if self.ws_enabled {
                    if self.tls_enabled {
                        "VLESS+TLS+WS".to_string()
                    } else {
                        "VLESS+WS".to_string()
                    }
                } else if self.tls_enabled {
                    "VLESS+TLS".to_string()
                } else {
                    "VLESS+TCP".to_string()
                }
            }
        }
    }

    /// Export this node as clean sing-box compatible JSON for viewing/editing in Web UI.
    pub fn to_singbox_json(&self) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        obj.insert("type".into(), serde_json::json!(self.protocol));
        obj.insert("tag".into(), serde_json::json!(self.tag));
        obj.insert("server".into(), serde_json::json!(self.server));
        obj.insert("server_port".into(), serde_json::json!(self.server_port));

        match self.protocol.as_str() {
            "vless" => {
                obj.insert("uuid".into(), serde_json::json!(self.uuid_str));
                if !self.flow.is_empty() {
                    obj.insert("flow".into(), serde_json::json!(self.flow));
                }
                if self.tls_enabled || self.is_reality {
                    let mut tls = serde_json::Map::new();
                    tls.insert("enabled".into(), serde_json::json!(true));
                    if !self.sni.is_empty() {
                        tls.insert("server_name".into(), serde_json::json!(self.sni));
                    }
                    if self.tls_insecure {
                        tls.insert("insecure".into(), serde_json::json!(true));
                    }
                    if self.is_reality {
                        let pbk = URL_SAFE_NO_PAD.encode(self.reality_public_key);
                        let sid = hex_encode(&self.reality_short_id)
                            .trim_end_matches("00")
                            .to_string();
                        tls.insert(
                            "reality".into(),
                            serde_json::json!({
                                "enabled": true,
                                "public_key": pbk,
                                "short_id": sid
                            }),
                        );
                    }
                    obj.insert("tls".into(), serde_json::Value::Object(tls));
                }
                if self.ws_enabled {
                    let path = if self.early_data_len > 0 {
                        format!("{}?ed={}", self.ws_path, self.early_data_len)
                    } else {
                        self.ws_path.clone()
                    };
                    obj.insert(
                        "transport".into(),
                        serde_json::json!({
                            "type": "ws",
                            "path": path,
                            "headers": {
                                "Host": self.ws_host
                            }
                        }),
                    );
                }
            }
            "http" => {
                if !self.username.is_empty() {
                    obj.insert("username".into(), serde_json::json!(self.username));
                }
                if !self.password.is_empty() {
                    obj.insert("password".into(), serde_json::json!(self.password));
                }
                if self.tls_enabled {
                    let mut tls = serde_json::Map::new();
                    tls.insert("enabled".into(), serde_json::json!(true));
                    if !self.sni.is_empty() {
                        tls.insert("server_name".into(), serde_json::json!(self.sni));
                    }
                    if self.tls_insecure {
                        tls.insert("insecure".into(), serde_json::json!(true));
                    }
                    obj.insert("tls".into(), serde_json::Value::Object(tls));
                }
            }
            "socks" => {
                if !self.username.is_empty() {
                    obj.insert("username".into(), serde_json::json!(self.username));
                }
                if !self.password.is_empty() {
                    obj.insert("password".into(), serde_json::json!(self.password));
                }
            }
            "hysteria2" => {
                obj.insert("password".into(), serde_json::json!(self.password));
                let mut tls = serde_json::Map::new();
                tls.insert("enabled".into(), serde_json::json!(true));
                if !self.sni.is_empty() {
                    tls.insert("server_name".into(), serde_json::json!(self.sni));
                }
                if self.tls_insecure {
                    tls.insert("insecure".into(), serde_json::json!(true));
                }
                obj.insert("tls".into(), serde_json::Value::Object(tls));
            }
            _ => {}
        }

        serde_json::Value::Object(obj)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    /// "overwrite" | "skip" | "coexist"
    #[serde(default = "default_dup_strategy")]
    pub dup_strategy: String,
    /// "off" | "interval" | "daily"
    #[serde(default = "default_sub_schedule_mode")]
    pub schedule_mode: String,
    /// Interval in seconds when schedule_mode == "interval" (3600 = 1h, 86400 = 1d, etc.)
    #[serde(default = "default_sub_interval_secs")]
    pub interval_secs: u64,
    /// Daily execution time "HH:MM" (CST+8) when schedule_mode == "daily"
    #[serde(default = "default_daily_time")]
    pub daily_time: String,
    #[serde(default)]
    pub last_updated_unix: u64,
    #[serde(default)]
    pub last_status: String,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub node_count: usize,
}

pub fn normalize_subscription(mut s: Subscription) -> Subscription {
    s.id = s.id.trim().to_string();
    s.name = s.name.trim().to_string();
    if s.name.is_empty() {
        s.name = "未命名订阅".to_string();
    }
    s.url = s.url.trim().to_string();
    s.dup_strategy = match s.dup_strategy.as_str() {
        "skip" => "skip".to_string(),
        "coexist" => "coexist".to_string(),
        _ => "overwrite".to_string(),
    };
    s.schedule_mode = match s.schedule_mode.as_str() {
        "interval" => "interval".to_string(),
        "daily" => "daily".to_string(),
        _ => "off".to_string(),
    };
    s.interval_secs = s.interval_secs.clamp(3600, 1000 * 86_400);
    s.daily_time = match parse_daily_hm(&s.daily_time) {
        Some((h, m)) => format!("{:02}:{:02}", h, m),
        None => DEFAULT_URLTEST_DAILY_TIME.to_string(),
    };
    s
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundGroup {
    pub name: String,
    #[serde(default)]
    pub members: Vec<String>,
    /// "static" | "dynamic"
    #[serde(default = "default_group_mode")]
    pub group_mode: String,
    /// Embedded node snapshots for static groups so deleting global nodes does not break the group.
    #[serde(default)]
    pub static_nodes: Vec<ProxyNode>,
    /// For static groups: whether deleting a global node automatically removes it from this group.
    #[serde(default)]
    pub auto_prune_deleted: bool,
    /// Dynamic match: optional subscription ID filter
    #[serde(default)]
    pub dyn_sub_id: String,
    /// Dynamic match: optional case-insensitive node tag keyword
    #[serde(default)]
    pub dyn_name_keyword: String,
    /// Dynamic match: optional case-insensitive server host keyword
    #[serde(default)]
    pub dyn_host_keyword: String,
    /// Dynamic update trigger: "any_sub" | "specific_sub"
    #[serde(default = "default_dyn_update_trigger")]
    pub dyn_update_trigger: String,
    /// Subscription ID when dyn_update_trigger == "specific_sub"
    #[serde(default)]
    pub dyn_trigger_sub_id: String,
    /// "interval" | "daily"
    #[serde(default = "default_schedule_mode")]
    pub schedule_mode: String,
    /// Interval in seconds when schedule_mode == "interval" (default 3600, min 300).
    #[serde(default = "default_interval_secs")]
    pub interval_secs: u64,
    /// Daily execution time "HH:MM" (UTC+8) when schedule_mode == "daily".
    #[serde(default = "default_daily_time")]
    pub daily_time: String,
    /// Currently selected lowest-latency member tag.
    #[serde(default)]
    pub selected: Option<String>,
    /// Last urltest completion Unix timestamp (seconds).
    #[serde(default)]
    pub last_tested_unix: u64,
}

impl OutboundGroup {
    pub fn matches_dynamic(&self, node: &ProxyNode) -> bool {
        if !node.supported {
            return false;
        }
        let sub_f = self.dyn_sub_id.trim();
        let name_f = self.dyn_name_keyword.trim();
        let host_f = self.dyn_host_keyword.trim();
        if sub_f.is_empty() && name_f.is_empty() && host_f.is_empty() {
            return false;
        }
        if !sub_f.is_empty() && node.source_sub.as_deref() != Some(sub_f) {
            return false;
        }
        if !name_f.is_empty()
            && !node
                .tag
                .to_ascii_lowercase()
                .contains(&name_f.to_ascii_lowercase())
        {
            return false;
        }
        if !host_f.is_empty()
            && !node
                .server
                .to_ascii_lowercase()
                .contains(&host_f.to_ascii_lowercase())
        {
            return false;
        }
        true
    }
}

pub fn parse_daily_hm(s: &str) -> Option<(u32, u32)> {
    let (h_str, m_str) = s.trim().split_once(':')?;
    let h: u32 = h_str.parse().ok()?;
    let m: u32 = m_str.parse().ok()?;
    if h < 24 && m < 60 {
        Some((h, m))
    } else {
        None
    }
}

pub fn normalize_outbound_group(mut g: OutboundGroup) -> OutboundGroup {
    g.name = g.name.trim().to_string();
    if g.name.is_empty() {
        g.name = "未命名出口组".to_string();
    }
    g.group_mode = if g.group_mode == "dynamic" {
        "dynamic".to_string()
    } else {
        "static".to_string()
    };
    if g.group_mode != "static" {
        g.auto_prune_deleted = false;
    }
    g.dyn_sub_id = g.dyn_sub_id.trim().to_string();
    g.dyn_name_keyword = g.dyn_name_keyword.trim().to_string();
    g.dyn_host_keyword = g.dyn_host_keyword.trim().to_string();
    g.dyn_update_trigger = if g.dyn_update_trigger == "specific_sub" {
        "specific_sub".to_string()
    } else {
        "any_sub".to_string()
    };
    g.dyn_trigger_sub_id = g.dyn_trigger_sub_id.trim().to_string();

    let mut members: Vec<String> = Vec::new();
    for m in g.members {
        let t = m.trim().to_string();
        if !t.is_empty() && !members.contains(&t) {
            members.push(t);
        }
    }
    g.members = members;
    g.static_nodes.retain(|n| g.members.contains(&n.tag));
    g.schedule_mode = if g.schedule_mode == "daily" {
        "daily".to_string()
    } else {
        "interval".to_string()
    };
    g.interval_secs = if g.interval_secs == 0 {
        DEFAULT_URLTEST_INTERVAL_SECS
    } else {
        g.interval_secs.max(MIN_URLTEST_INTERVAL_SECS)
    };
    g.daily_time = match parse_daily_hm(&g.daily_time) {
        Some((h, m)) => format!("{:02}:{:02}", h, m),
        None => DEFAULT_URLTEST_DAILY_TIME.to_string(),
    };
    if let Some(ref sel) = g.selected {
        if !g.members.contains(sel) {
            g.selected = None;
        }
    }
    g
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn sha256_salted_hex(salt_hex: &str, password: &str) -> String {
    let mut ctx = ShaContext::new(&SHA256);
    ctx.update(salt_hex.as_bytes());
    ctx.update(b":");
    ctx.update(password.as_bytes());
    hex_encode(ctx.finish().as_ref())
}

pub fn hash_password(password: &str) -> String {
    let mut salt = [0u8; 16];
    let _ = getrandom::getrandom(&mut salt);
    let salt_hex = hex_encode(&salt);
    let digest_hex = sha256_salted_hex(&salt_hex, password);
    format!("v1:{}:{}", salt_hex, digest_hex)
}

pub fn verify_password(password: &str, stored_hash: &str) -> bool {
    if stored_hash.trim().is_empty() {
        return password == DEFAULT_ADMIN_PASSWORD;
    }
    let mut parts = stored_hash.split(':');
    if parts.next() != Some("v1") {
        return false;
    }
    let (Some(salt_hex), Some(expected_hex), None) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let actual_hex = sha256_salted_hex(salt_hex, password);
    let a = actual_hex.as_bytes();
    let b = expected_hex.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedState {
    pub active_node_tag: String,
    pub nodes: Vec<ProxyNode>,
    pub groups: Vec<DomainGroup>,
    #[serde(default)]
    pub outbound_groups: Vec<OutboundGroup>,
    #[serde(default)]
    pub subscriptions: Vec<Subscription>,
    #[serde(default)]
    pub admin_password_hash: String,
}

pub fn load_saved_state<P: AsRef<Path>>(path: P) -> Option<SavedState> {
    let raw = fs::read_to_string(path.as_ref()).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn save_state_atomic<P: AsRef<Path>>(path: P, state: &SavedState) -> Result<(), String> {
    let p = path.as_ref();
    let tmp = p.with_extension("json.tmp");
    let data = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    fs::write(&tmp, data).map_err(|e| e.to_string())?;
    fs::rename(&tmp, p).map_err(|e| e.to_string())?;
    Ok(())
}

fn default_dg_fallback() -> String {
    "direct".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainGroup {
    pub name: String,
    /// "__default__", "__direct__", "group:<outbound_group_name>", or a specific node tag
    pub outbound: String,
    pub domains: Vec<String>,
    /// Fallback when bound node is deleted or bound outbound group is empty/missing:
    /// "direct" (default) | "default"
    #[serde(default = "default_dg_fallback")]
    pub fallback: String,
}

#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub nodes: Vec<ProxyNode>,
    pub domain_groups: Vec<DomainGroup>,
    pub dns_upstream: String,
}

#[derive(Deserialize)]
struct SingBoxConfig {
    #[serde(default)]
    dns: Option<SbDns>,
    #[serde(default)]
    outbounds: Vec<SbOutbound>,
}

#[derive(Deserialize)]
struct SbDns {
    #[serde(default)]
    servers: Vec<SbDnsServer>,
}

#[derive(Deserialize)]
struct SbDnsServer {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    server: String,
}

#[derive(Deserialize)]
struct SbOutbound {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    server: String,
    #[serde(default)]
    server_port: u16,
    #[serde(default)]
    uuid: String,
    #[serde(default)]
    flow: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    tls: Option<SbTls>,
    #[serde(default)]
    transport: Option<SbTransport>,
}

#[derive(Deserialize)]
struct SbTls {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    server_name: String,
    #[serde(default)]
    insecure: bool,
    #[serde(default)]
    reality: Option<SbReality>,
}

#[derive(Deserialize)]
struct SbReality {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    public_key: String,
    #[serde(default)]
    short_id: String,
}

#[derive(Deserialize)]
struct SbTransport {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    headers: HashMap<String, String>,
}

pub fn parse_uuid(s: &str) -> Result<[u8; 16], String> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err(format!("invalid uuid length: {}", s));
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("invalid uuid hex: {}", s))?;
    }
    Ok(out)
}

pub fn parse_ws_early_data(path: &str) -> (String, usize) {
    if let Some(idx) = path.find("?ed=") {
        let base = path[..idx].to_string();
        let rest = &path[idx + 4..];
        let num_str = rest.split('&').next().unwrap_or("0");
        let ed = num_str.parse::<usize>().unwrap_or(0);
        (
            if base.is_empty() {
                "/".to_string()
            } else {
                base
            },
            ed,
        )
    } else if path.is_empty() {
        ("/".to_string(), 0)
    } else {
        (path.to_string(), 0)
    }
}

pub fn parse_reality_pubkey(s: &str) -> Option<[u8; 32]> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .ok()?;
    if decoded.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Some(out)
}

pub fn parse_reality_short_id(s: &str) -> [u8; 8] {
    let mut out = [0u8; 8];
    let hex = s.trim();
    let pairs = (hex.len() / 2).min(8);
    for (i, slot) in out.iter_mut().enumerate().take(pairs) {
        if let Ok(b) = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) {
            *slot = b;
        }
    }
    out
}

fn sb_outbound_to_node(ob: SbOutbound) -> Option<ProxyNode> {
    if ob.server.is_empty() || ob.server_port == 0 {
        return None;
    }
    let kind = ob.kind.trim().to_ascii_lowercase();
    let tag = if ob.tag.trim().is_empty() {
        format!("{}:{}", ob.server, ob.server_port)
    } else {
        ob.tag.trim().to_string()
    };

    let tls_enabled = ob.tls.as_ref().map(|t| t.enabled).unwrap_or(false);
    let tls_insecure = ob.tls.as_ref().map(|t| t.insecure).unwrap_or(false);
    let sni = ob
        .tls
        .as_ref()
        .map(|t| t.server_name.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| ob.server.clone());

    match kind.as_str() {
        "vless" => {
            let uuid = parse_uuid(&ob.uuid).ok()?;
            let reality_cfg = ob.tls.as_ref().and_then(|t| t.reality.as_ref());
            let is_reality = reality_cfg.map(|r| r.enabled).unwrap_or(false);
            let (reality_public_key, reality_short_id, reality_ok) = if is_reality {
                let pk = reality_cfg.and_then(|r| parse_reality_pubkey(&r.public_key));
                let sid = reality_cfg
                    .map(|r| parse_reality_short_id(&r.short_id))
                    .unwrap_or([0u8; 8]);
                match pk {
                    Some(k) => (k, sid, true),
                    None => ([0u8; 32], sid, false),
                }
            } else {
                ([0u8; 32], [0u8; 8], true)
            };
            let (ws_enabled, ws_path, ws_host, early_data_len) = match ob.transport {
                Some(ref tr) if tr.kind == "ws" => {
                    let (p, ed) = parse_ws_early_data(&tr.path);
                    let host = tr
                        .headers
                        .get("Host")
                        .or_else(|| tr.headers.get("host"))
                        .cloned()
                        .unwrap_or_else(|| sni.clone());
                    (true, p, host, ed)
                }
                _ => (false, "/".to_string(), sni.clone(), 0),
            };
            Some(ProxyNode {
                protocol: "vless".to_string(),
                tag,
                server: ob.server,
                server_port: ob.server_port,
                uuid,
                uuid_str: ob.uuid,
                flow: ob.flow.trim().to_string(),
                username: String::new(),
                password: String::new(),
                tls_enabled,
                tls_insecure,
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
        "http" => Some(ProxyNode {
            protocol: "http".to_string(),
            tag,
            server: ob.server,
            server_port: ob.server_port,
            uuid: [0u8; 16],
            uuid_str: String::new(),
            flow: String::new(),
            username: ob.username,
            password: ob.password,
            tls_enabled,
            tls_insecure,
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
        "socks" | "socks5" => Some(ProxyNode {
            protocol: "socks".to_string(),
            tag,
            server: ob.server,
            server_port: ob.server_port,
            uuid: [0u8; 16],
            uuid_str: String::new(),
            flow: String::new(),
            username: ob.username,
            password: ob.password,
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
            supported: true,
            source_sub: None,
        }),
        "hysteria2" => Some(ProxyNode {
            protocol: "hysteria2".to_string(),
            tag,
            server: ob.server,
            server_port: ob.server_port,
            uuid: [0u8; 16],
            uuid_str: String::new(),
            flow: String::new(),
            username: String::new(),
            password: ob.password,
            tls_enabled: true,
            tls_insecure,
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

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex_str, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut params = HashMap::new();
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=') {
            params.insert(k.to_ascii_lowercase(), percent_decode(v));
        }
    }
    params
}

fn split_uri_parts(rest: &str) -> (&str, &str, String) {
    let (main, frag) = match rest.split_once('#') {
        Some((m, f)) => (m, percent_decode(f)),
        None => (rest, String::new()),
    };
    let (authority, query) = match main.split_once('?') {
        Some((a, q)) => (a, q),
        None => (main, ""),
    };
    let authority = authority.trim_end_matches('/');
    (authority, query, frag)
}

fn parse_hostport(hostport: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = hostport.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else {
            default_port
        };
        return Some((host.to_string(), port));
    }
    if let Some((host, p_str)) = trimmed.rsplit_once(':') {
        if let Ok(port) = p_str.parse::<u16>() {
            return Some((host.to_string(), port));
        }
    }
    Some((trimmed.to_string(), default_port))
}

pub fn parse_share_uri(line: &str) -> Option<ProxyNode> {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix("vless://") {
        let (authority, query, frag) = split_uri_parts(rest);
        let (uuid_str, hostport) = authority.split_once('@')?;
        let uuid = parse_uuid(uuid_str).ok()?;
        let (server, server_port) = parse_hostport(hostport, 443)?;
        let params = parse_query_params(query);
        let security = params.get("security").map(|s| s.as_str()).unwrap_or("");
        let tls_enabled = security == "tls" || security == "reality";
        let is_reality = security == "reality";
        let tls_insecure = params
            .get("allowinsecure")
            .or_else(|| params.get("insecure"))
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let sni = params
            .get("sni")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| server.clone());
        let tr_type = params.get("type").map(|s| s.as_str()).unwrap_or("tcp");
        let ws_enabled = tr_type == "ws";
        let raw_path = params.get("path").map(|s| s.as_str()).unwrap_or("/");
        let (ws_path, early_data_len) = if ws_enabled {
            parse_ws_early_data(raw_path)
        } else {
            ("/".to_string(), 0)
        };
        let ws_host = params
            .get("host")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| sni.clone());
        let tag = if frag.trim().is_empty() {
            format!("{}:{}", server, server_port)
        } else {
            frag.trim().to_string()
        };
        let flow = params.get("flow").cloned().unwrap_or_default();
        let (reality_public_key, reality_short_id, reality_ok) = if is_reality {
            let pk = params.get("pbk").and_then(|s| parse_reality_pubkey(s));
            let sid = params
                .get("sid")
                .map(|s| parse_reality_short_id(s))
                .unwrap_or([0u8; 8]);
            match pk {
                Some(k) => (k, sid, true),
                None => ([0u8; 32], sid, false),
            }
        } else {
            ([0u8; 32], [0u8; 8], true)
        };
        return Some(ProxyNode {
            protocol: "vless".to_string(),
            tag,
            server,
            server_port,
            uuid,
            uuid_str: uuid_str.to_string(),
            flow,
            username: String::new(),
            password: String::new(),
            tls_enabled,
            tls_insecure,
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
        });
    }

    if let Some(rest) = trimmed
        .strip_prefix("hysteria2://")
        .or_else(|| trimmed.strip_prefix("hy2://"))
    {
        let (authority, query, frag) = split_uri_parts(rest);
        let (auth, hostport) = authority.split_once('@')?;
        let password = percent_decode(auth);
        let (server, server_port) = parse_hostport(hostport, 443)?;
        let params = parse_query_params(query);
        let sni = params
            .get("sni")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| server.clone());
        let tls_insecure = params
            .get("insecure")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let tag = if frag.trim().is_empty() {
            format!("{}:{}", server, server_port)
        } else {
            frag.trim().to_string()
        };
        return Some(ProxyNode {
            protocol: "hysteria2".to_string(),
            tag,
            server,
            server_port,
            uuid: [0u8; 16],
            uuid_str: String::new(),
            flow: String::new(),
            username: String::new(),
            password,
            tls_enabled: true,
            tls_insecure,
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
        });
    }

    if let Some((proto, tls_enabled, default_port, rest)) = trimmed
        .strip_prefix("https://")
        .map(|r| ("http", true, 443u16, r))
        .or_else(|| {
            trimmed
                .strip_prefix("http://")
                .map(|r| ("http", false, 80u16, r))
        })
        .or_else(|| {
            trimmed
                .strip_prefix("socks5://")
                .map(|r| ("socks", false, 1080u16, r))
        })
        .or_else(|| {
            trimmed
                .strip_prefix("socks://")
                .map(|r| ("socks", false, 1080u16, r))
        })
    {
        let (authority, query, frag) = split_uri_parts(rest);
        let (username, password, hostport) = match authority.split_once('@') {
            Some((userinfo, hp)) => match userinfo.split_once(':') {
                Some((u, p)) => (percent_decode(u), percent_decode(p), hp),
                None => (percent_decode(userinfo), String::new(), hp),
            },
            None => (String::new(), String::new(), authority),
        };
        let (server, server_port) = parse_hostport(hostport, default_port)?;
        let params = parse_query_params(query);
        let sni = params
            .get("sni")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| server.clone());
        let tls_insecure = params
            .get("insecure")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let tag = if frag.trim().is_empty() {
            format!("{}:{}", server, server_port)
        } else {
            frag.trim().to_string()
        };
        return Some(ProxyNode {
            protocol: proto.to_string(),
            tag,
            server,
            server_port,
            uuid: [0u8; 16],
            uuid_str: String::new(),
            flow: String::new(),
            username,
            password,
            tls_enabled,
            tls_insecure,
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
        });
    }

    None
}

/// Parse pasted node import content (supports VLESS, HTTP, SOCKS5, Hysteria2):
/// - JSON array of sing-box outbound objects (`import.json`)
/// - Single JSON outbound object
/// - Full sing-box config JSON (`{ "outbounds": [...] }`)
/// - Plain URI lines (`vless://`, `hy2://`, `hysteria2://`, `http://`, `https://`, `socks5://`)
pub fn parse_nodes_import(raw: &str) -> Result<Vec<ProxyNode>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("粘贴内容为空".to_string());
    }

    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        let val: serde_json::Value =
            serde_json::from_str(trimmed).map_err(|e| format!("JSON 格式错误: {}", e))?;
        let obs: Vec<SbOutbound> = if val.is_array() {
            serde_json::from_value(val).map_err(|e| format!("解析节点数组失败: {}", e))?
        } else if let Some(arr) = val.get("outbounds") {
            serde_json::from_value(arr.clone())
                .map_err(|e| format!("解析 outbounds 失败: {}", e))?
        } else {
            let single: SbOutbound =
                serde_json::from_value(val).map_err(|e| format!("解析单个节点失败: {}", e))?;
            vec![single]
        };
        let nodes: Vec<ProxyNode> = obs.into_iter().filter_map(sb_outbound_to_node).collect();
        if nodes.is_empty() {
            return Err(
                "未在 JSON 中找到有效节点（支持 vless / http / socks / hysteria2）".to_string(),
            );
        }
        return Ok(nodes);
    }

    let nodes: Vec<ProxyNode> = trimmed.lines().filter_map(parse_share_uri).collect();
    if nodes.is_empty() {
        return Err(
            "无法识别的格式，请粘贴 JSON（单个对象或数组）或 vless:// / hy2:// / http:// / socks5:// 链接"
                .to_string(),
        );
    }
    Ok(nodes)
}

pub fn load_singbox_config<P: AsRef<Path>>(path: P) -> Result<LoadedConfig, String> {
    let raw = fs::read_to_string(path.as_ref())
        .map_err(|e| format!("failed to read {}: {}", path.as_ref().display(), e))?;
    let cfg: SingBoxConfig =
        serde_json::from_str(&raw).map_err(|e| format!("invalid json: {}", e))?;

    let mut nodes: Vec<ProxyNode> = cfg
        .outbounds
        .into_iter()
        .filter_map(sb_outbound_to_node)
        .collect();

    nodes.sort_by_key(|n| !n.supported);

    let mut dns_upstream = "119.29.29.29:53".to_string();
    if let Some(dns) = cfg.dns {
        for srv in &dns.servers {
            if srv.kind == "udp" && srv.tag == "dnspod-dns" && !srv.server.is_empty() {
                dns_upstream = if srv.server.contains(':') {
                    srv.server.clone()
                } else {
                    format!("{}:53", srv.server)
                };
            }
        }
    }

    Ok(LoadedConfig {
        nodes,
        domain_groups: Vec::new(),
        dns_upstream,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_uuid_and_ed() {
        let u = parse_uuid("ee9e38b3-b701-4c5a-8a6b-bacf4116cd14").unwrap();
        assert_eq!(u[0], 0xee);
        assert_eq!(u[15], 0x14);
        assert_eq!(parse_ws_early_data("/?ed=2560"), ("/".to_string(), 2560));
    }

    #[test]
    fn test_parse_multi_protocol_import() {
        let arr = r#"[
            {"type":"vless","tag":"n1","server":"1.2.3.4","server_port":443,"uuid":"ee9e38b3-b701-4c5a-8a6b-bacf4116cd14","tls":{"enabled":true,"server_name":"a.com"},"transport":{"type":"ws","path":"/?ed=2560","headers":{"Host":"a.com"}}},
            {"type":"http","tag":"h1","server":"h.example.com","server_port":443,"username":"u","password":"p","tls":{"enabled":true,"server_name":"h.example.com"}},
            {"type":"socks","tag":"s1","server":"s.example.com","server_port":1080,"username":"u","password":"p"},
            {"type":"hysteria2","tag":"hy1","server":"hy.example.com","server_port":443,"password":"pw","tls":{"enabled":true,"server_name":"hy.example.com","insecure":true}},
            {"type":"shadowsocks","tag":"ignored","server":"x","server_port":8388}
        ]"#;
        let nodes = parse_nodes_import(arr).unwrap();
        assert_eq!(nodes.len(), 4);
        assert_eq!(nodes[0].protocol, "vless");
        assert_eq!(nodes[0].early_data_len, 2560);
        assert_eq!(nodes[1].protocol, "http");
        assert!(nodes[1].tls_enabled);
        assert_eq!(nodes[1].username, "u");
        assert_eq!(nodes[2].protocol, "socks");
        assert_eq!(nodes[3].protocol, "hysteria2");
        assert!(nodes[3].tls_insecure);
        assert_eq!(nodes[3].password, "pw");

        let uris = "\
vless://ee9e38b3-b701-4c5a-8a6b-bacf4116cd14@1.2.3.4:2053?type=ws&security=tls&sni=cdn.aoco.tech&host=cdn.aoco.tech&path=%2F%3Fed%3D2560#TestVless
hy2://secret@hy.example.com:443?sni=hy.example.com&insecure=1#TestHy2
socks5://user:pass@1.2.3.4:1080#TestSocks
https://user:pass@proxy.example.com:443#TestHttps";
        let nodes2 = parse_nodes_import(uris).unwrap();
        assert_eq!(nodes2.len(), 4);
        assert_eq!(nodes2[0].tag, "TestVless");
        assert_eq!(nodes2[1].protocol, "hysteria2");
        assert!(nodes2[1].tls_insecure);
        assert_eq!(nodes2[2].protocol, "socks");
        assert_eq!(nodes2[3].protocol, "http");
        assert!(nodes2[3].tls_enabled);
    }

    fn read_test_import_json() -> String {
        fs::read_to_string("import.json")
            .or_else(|_| fs::read_to_string("../import.json"))
            .expect("read import.json or ../import.json")
    }

    #[test]
    fn test_parse_workspace_import_json() {
        let raw = read_test_import_json();
        let nodes = parse_nodes_import(&raw).expect("parse import.json");
        assert!(nodes.iter().any(|n| n.protocol == "vless"));
        assert!(nodes.iter().any(|n| n.protocol == "http"));
        assert!(nodes.iter().any(|n| n.protocol == "socks"));
        assert!(nodes.iter().any(|n| n.protocol == "hysteria2"));
    }

    #[test]
    fn test_load_workspace_singbox_config() {
        let cfg = load_singbox_config("sing-box-config.json").expect("load sing-box-config.json");
        assert!(!cfg.nodes.is_empty());
        assert!(!cfg.dns_upstream.is_empty());
    }

    #[test]
    fn test_normalize_outbound_group_min_interval() {
        let g = normalize_outbound_group(OutboundGroup {
            name: "  香港优选 ".into(),
            members: vec!["A".into(), "B".into(), "A".into()],
            group_mode: "static".into(),
            static_nodes: vec![],
            auto_prune_deleted: false,
            dyn_sub_id: String::new(),
            dyn_name_keyword: String::new(),
            dyn_host_keyword: String::new(),
            dyn_update_trigger: "any_sub".into(),
            dyn_trigger_sub_id: String::new(),
            schedule_mode: "interval".into(),
            interval_secs: 60, // below min 300
            daily_time: "25:99".into(),
            selected: Some("C".into()),
            last_tested_unix: 0,
        });
        assert_eq!(g.name, "香港优选");
        assert_eq!(g.members, vec!["A", "B"]);
        assert_eq!(g.interval_secs, MIN_URLTEST_INTERVAL_SECS);
        assert_eq!(g.daily_time, DEFAULT_URLTEST_DAILY_TIME);
        assert_eq!(g.selected, None);
    }

    #[test]
    fn test_password_hash_and_verify() {
        assert!(verify_password("admin", ""));
        assert!(!verify_password("wrong", ""));
        let h = hash_password("my_secret_123");
        assert!(h.starts_with("v1:"));
        assert!(verify_password("my_secret_123", &h));
        assert!(!verify_password("admin", &h));
    }

    #[test]
    fn test_node_to_singbox_json_roundtrip() {
        let raw = read_test_import_json();
        let nodes = parse_nodes_import(&raw).expect("parse import.json");
        for proto in ["vless", "http", "socks", "hysteria2"] {
            let n = nodes
                .iter()
                .find(|x| x.protocol == proto)
                .expect("proto present");
            let json_str = serde_json::to_string_pretty(&n.to_singbox_json()).unwrap();
            let reparsed = parse_nodes_import(&json_str).expect("reparse");
            assert_eq!(reparsed.len(), 1);
            assert_eq!(reparsed[0].tag, n.tag);
            assert_eq!(reparsed[0].protocol, n.protocol);
            assert_eq!(reparsed[0].server, n.server);
            assert_eq!(reparsed[0].server_port, n.server_port);
        }
    }
}
