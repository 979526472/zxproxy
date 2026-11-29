use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlessNode {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub uuid: [u8; 16],
    pub uuid_str: String,
    #[serde(default)]
    pub flow: String,
    pub tls_enabled: bool,
    pub sni: String,
    pub ws_enabled: bool,
    pub ws_path: String,
    pub ws_host: String,
    pub early_data_len: usize,
    pub is_reality: bool,
    #[serde(default)]
    pub reality_public_key: [u8; 32],
    #[serde(default)]
    pub reality_short_id: [u8; 8],
    pub supported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedState {
    pub active_node_tag: String,
    pub nodes: Vec<VlessNode>,
    pub groups: Vec<DomainGroup>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainGroup {
    pub name: String,
    /// "__default__" = follow active default node, "__direct__" = direct, or specific VLESS node tag
    pub outbound: String,
    pub domains: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub vless_nodes: Vec<VlessNode>,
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

fn parse_ws_early_data(path: &str) -> (String, usize) {
    if let Some(idx) = path.find("?ed=") {
        let base = path[..idx].to_string();
        let rest = &path[idx + 4..];
        let num_str = rest.split('&').next().unwrap_or("0");
        let ed = num_str.parse::<usize>().unwrap_or(0);
        (if base.is_empty() { "/".to_string() } else { base }, ed)
    } else if path.is_empty() {
        ("/".to_string(), 0)
    } else {
        (path.to_string(), 0)
    }
}

fn parse_reality_pubkey(s: &str) -> Option<[u8; 32]> {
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

fn parse_reality_short_id(s: &str) -> [u8; 8] {
    let mut out = [0u8; 8];
    let hex = s.trim();
    let pairs = (hex.len() / 2).min(8);
    for i in 0..pairs {
        if let Ok(b) = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) {
            out[i] = b;
        }
    }
    out
}

fn sb_outbound_to_vless(ob: SbOutbound) -> Option<VlessNode> {
    if ob.kind != "vless" || ob.server.is_empty() || ob.server_port == 0 {
        return None;
    }
    let uuid = parse_uuid(&ob.uuid).ok()?;
    let tag = if ob.tag.trim().is_empty() {
        format!("{}:{}", ob.server, ob.server_port)
    } else {
        ob.tag.trim().to_string()
    };
    let tls_enabled = ob.tls.as_ref().map(|t| t.enabled).unwrap_or(false);
    let sni = ob
        .tls
        .as_ref()
        .map(|t| t.server_name.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| ob.server.clone());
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
    Some(VlessNode {
        tag,
        server: ob.server,
        server_port: ob.server_port,
        uuid,
        uuid_str: ob.uuid,
        flow: ob.flow.trim().to_string(),
        tls_enabled,
        sni,
        ws_enabled,
        ws_path,
        ws_host,
        early_data_len,
        is_reality,
        reality_public_key,
        reality_short_id,
        supported: reality_ok,
    })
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

/// Parse a single `vless://uuid@host:port?params#tag` share URI.
fn parse_vless_uri(line: &str) -> Option<VlessNode> {
    let rest = line.trim().strip_prefix("vless://")?;
    let (main, frag) = match rest.split_once('#') {
        Some((m, f)) => (m, percent_decode(f)),
        None => (rest, String::new()),
    };
    let (authority, query) = match main.split_once('?') {
        Some((a, q)) => (a, q),
        None => (main, ""),
    };
    let (uuid_str, hostport) = authority.split_once('@')?;
    let uuid = parse_uuid(uuid_str).ok()?;
    let (server, port_str) = hostport.rsplit_once(':')?;
    let server_port: u16 = port_str.parse().ok()?;
    let server = server.trim_matches(&['[', ']'][..]).to_string();

    let mut params: HashMap<String, String> = HashMap::new();
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=') {
            params.insert(k.to_ascii_lowercase(), percent_decode(v));
        }
    }
    let security = params.get("security").map(|s| s.as_str()).unwrap_or("");
    let tls_enabled = security == "tls" || security == "reality";
    let is_reality = security == "reality";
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

    Some(VlessNode {
        tag,
        server,
        server_port,
        uuid,
        uuid_str: uuid_str.to_string(),
        flow,
        tls_enabled,
        sni,
        ws_enabled,
        ws_path,
        ws_host,
        early_data_len,
        is_reality,
        reality_public_key,
        reality_short_id,
        supported: reality_ok,
    })
}

/// Parse pasted VLESS import content:
/// - JSON array of sing-box outbound objects (`import.json`)
/// - Single JSON outbound object
/// - Full sing-box config JSON (`{ "outbounds": [...] }`)
/// - Plain `vless://...` URI lines
pub fn parse_vless_import(raw: &str) -> Result<Vec<VlessNode>, String> {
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
        let nodes: Vec<VlessNode> = obs.into_iter().filter_map(sb_outbound_to_vless).collect();
        if nodes.is_empty() {
            return Err("未在 JSON 中找到有效的 VLESS 节点".to_string());
        }
        return Ok(nodes);
    }

    // Fallback: line-by-line vless:// URIs
    let nodes: Vec<VlessNode> = trimmed
        .lines()
        .filter_map(|l| parse_vless_uri(l))
        .collect();
    if nodes.is_empty() {
        return Err("无法识别的格式，请粘贴 JSON（单个对象或数组）或 vless:// 链接".to_string());
    }
    Ok(nodes)
}

pub fn load_singbox_config<P: AsRef<Path>>(path: P) -> Result<LoadedConfig, String> {
    let raw = fs::read_to_string(path.as_ref())
        .map_err(|e| format!("failed to read {}: {}", path.as_ref().display(), e))?;
    let cfg: SingBoxConfig =
        serde_json::from_str(&raw).map_err(|e| format!("invalid json: {}", e))?;

    let mut vless_nodes: Vec<VlessNode> = cfg
        .outbounds
        .into_iter()
        .filter_map(sb_outbound_to_vless)
        .collect();

    // Put supported nodes first so default active node is immediately usable
    vless_nodes.sort_by_key(|n| !n.supported);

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

    // Default domain groups start empty; user adds presets or custom groups in Web UI.
    Ok(LoadedConfig {
        vless_nodes,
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
    fn test_parse_vless_import_array_and_single() {
        let arr = r#"[{"type":"vless","tag":"n1","server":"1.2.3.4","server_port":443,"uuid":"ee9e38b3-b701-4c5a-8a6b-bacf4116cd14","tls":{"enabled":true,"server_name":"a.com"},"transport":{"type":"ws","path":"/?ed=2560","headers":{"Host":"a.com"}}}]"#;
        let nodes = parse_vless_import(arr).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].tag, "n1");
        assert_eq!(nodes[0].early_data_len, 2560);

        let uri = "vless://ee9e38b3-b701-4c5a-8a6b-bacf4116cd14@1.2.3.4:2053?type=ws&security=tls&sni=cdn.aoco.tech&host=cdn.aoco.tech&path=%2F%3Fed%3D2560#TestNode";
        let nodes2 = parse_vless_import(uri).unwrap();
        assert_eq!(nodes2.len(), 1);
        assert_eq!(nodes2[0].tag, "TestNode");
        assert!(nodes2[0].ws_enabled);
        assert_eq!(nodes2[0].early_data_len, 2560);
    }
}
