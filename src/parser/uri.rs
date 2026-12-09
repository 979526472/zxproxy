use crate::config::{
    parse_reality_pqv, parse_reality_pubkey, parse_reality_short_id, parse_uuid,
    parse_vless_encryption_param, parse_ws_early_data, ProxyNode,
};
use std::collections::HashMap;
use std::sync::OnceLock;

/// Strategy trait for parsing a single proxy share URI (`scheme://...`).
pub trait UriSchemeParser: Send + Sync {
    /// URI schemes handled by this strategy (without `://`, lowercase).
    fn schemes(&self) -> &'static [&'static str];
    /// Parse the URI body after `<scheme>://`.
    fn parse(&self, scheme: &str, rest: &str) -> Option<ProxyNode>;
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

fn format_tag(frag: &str, server: &str, port: u16) -> String {
    let trimmed = frag.trim();
    if trimmed.is_empty() {
        format!("{}:{}", server, port)
    } else {
        trimmed.to_string()
    }
}

fn bool_param(params: &HashMap<String, String>, keys: &[&str]) -> bool {
    keys.iter()
        .find_map(|k| params.get(*k))
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// Strategy for `vless://` share URIs.
pub struct VlessUriParser;

impl UriSchemeParser for VlessUriParser {
    fn schemes(&self) -> &'static [&'static str] {
        &["vless"]
    }

    fn parse(&self, _scheme: &str, rest: &str) -> Option<ProxyNode> {
        let (authority, query, frag) = split_uri_parts(rest);
        let (uuid_str, hostport) = authority.split_once('@')?;
        let uuid = parse_uuid(uuid_str).ok()?;
        let (server, server_port) = parse_hostport(hostport, 443)?;
        let params = parse_query_params(query);
        let security = params.get("security").map(|s| s.as_str()).unwrap_or("");
        let tls_enabled = security == "tls" || security == "reality";
        let is_reality = security == "reality";
        let tls_insecure = bool_param(&params, &["allowinsecure", "insecure"]);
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
        let tag = format_tag(&frag, &server, server_port);
        let flow = params.get("flow").cloned().unwrap_or_default();
        let (reality_public_key, reality_short_id, reality_pqv, reality_ok) = if is_reality {
            let pk = params.get("pbk").and_then(|s| parse_reality_pubkey(s));
            let sid = params
                .get("sid")
                .map(|s| parse_reality_short_id(s))
                .unwrap_or([0u8; 8]);
            let pqv_raw = params.get("pqv").map(|s| s.trim()).unwrap_or("");
            let (pqv, pqv_ok) = if pqv_raw.is_empty() {
                (Vec::new(), true)
            } else {
                match parse_reality_pqv(pqv_raw) {
                    Some(v) => (v, true),
                    None => (Vec::new(), false),
                }
            };
            match pk {
                Some(k) => (k, sid, pqv, pqv_ok),
                None => ([0u8; 32], sid, pqv, false),
            }
        } else {
            ([0u8; 32], [0u8; 8], Vec::new(), true)
        };
        let enc_raw = params.get("encryption").map(|s| s.as_str()).unwrap_or("");
        let (vless_encryption, enc_ok) = match parse_vless_encryption_param(enc_raw) {
            Ok(v) => (v, true),
            Err(()) => (enc_raw.trim().to_string(), false),
        };
        Some(ProxyNode {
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
            reality_pqv,
            vless_encryption,
            supported: reality_ok && enc_ok,
            source_sub: None,
            ip_preference: None,
            openvpn: None,
        })
    }
}

/// Strategy for `hysteria2://` and `hy2://` share URIs.
pub struct Hysteria2UriParser;

impl UriSchemeParser for Hysteria2UriParser {
    fn schemes(&self) -> &'static [&'static str] {
        &["hysteria2", "hy2"]
    }

    fn parse(&self, _scheme: &str, rest: &str) -> Option<ProxyNode> {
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
        let tls_insecure = bool_param(&params, &["insecure"]);
        let tag = format_tag(&frag, &server, server_port);
        Some(ProxyNode {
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
            reality_pqv: Vec::new(),
            vless_encryption: String::new(),
            supported: true,
            source_sub: None,
            ip_preference: None,
            openvpn: None,
        })
    }
}

/// Strategy for `trojan://` share URIs.
pub struct TrojanUriParser;

impl UriSchemeParser for TrojanUriParser {
    fn schemes(&self) -> &'static [&'static str] {
        &["trojan"]
    }

    fn parse(&self, _scheme: &str, rest: &str) -> Option<ProxyNode> {
        let (authority, query, frag) = split_uri_parts(rest);
        let (password_raw, hostport) = authority.split_once('@')?;
        let password = percent_decode(password_raw);
        let (server, server_port) = parse_hostport(hostport, 443)?;
        let params = parse_query_params(query);
        let sni = params
            .get("sni")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| server.clone());
        let tls_insecure = bool_param(&params, &["allowinsecure", "insecure"]);
        let tr_type = params.get("type").map(|s| s.as_str()).unwrap_or("tcp");
        let ws_enabled = tr_type == "ws";
        let (ws_path, early_data_len) = if ws_enabled {
            parse_ws_early_data(params.get("path").map(|s| s.as_str()).unwrap_or("/"))
        } else {
            ("/".to_string(), 0)
        };
        let ws_host = params
            .get("host")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| sni.clone());
        let tag = format_tag(&frag, &server, server_port);
        Some(ProxyNode {
            protocol: "trojan".to_string(),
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
            ws_enabled,
            ws_path,
            ws_host,
            early_data_len,
            is_reality: false,
            reality_public_key: [0u8; 32],
            reality_short_id: [0u8; 8],
            reality_pqv: Vec::new(),
            vless_encryption: String::new(),
            supported: true,
            source_sub: None,
            ip_preference: None,
            openvpn: None,
        })
    }
}

/// Strategy for `http://`, `https://`, `socks://`, and `socks5://` share URIs.
pub struct HttpSocksUriParser;

impl UriSchemeParser for HttpSocksUriParser {
    fn schemes(&self) -> &'static [&'static str] {
        &["https", "http", "socks5", "socks"]
    }

    fn parse(&self, scheme: &str, rest: &str) -> Option<ProxyNode> {
        let (proto, tls_enabled, default_port) = match scheme {
            "https" => ("http", true, 443u16),
            "http" => ("http", false, 80u16),
            "socks5" | "socks" => ("socks", false, 1080u16),
            _ => return None,
        };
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
        let tls_insecure = bool_param(&params, &["insecure"]);
        let tag = format_tag(&frag, &server, server_port);
        Some(ProxyNode {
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
            reality_pqv: Vec::new(),
            vless_encryption: String::new(),
            supported: true,
            source_sub: None,
            ip_preference: None,
            openvpn: None,
        })
    }
}

/// Registry dispatching share URIs to registered `UriSchemeParser` strategies.
pub struct UriParserRegistry {
    strategies: Vec<Box<dyn UriSchemeParser>>,
}

impl UriParserRegistry {
    pub fn default_registry() -> Self {
        Self {
            strategies: vec![
                Box::new(VlessUriParser),
                Box::new(Hysteria2UriParser),
                Box::new(TrojanUriParser),
                Box::new(HttpSocksUriParser),
            ],
        }
    }

    pub fn parse(&self, line: &str) -> Option<ProxyNode> {
        let trimmed = line.trim();
        let (scheme, rest) = trimmed.split_once("://")?;
        let scheme_lower = scheme.to_ascii_lowercase();
        for strategy in &self.strategies {
            if strategy.schemes().contains(&scheme_lower.as_str()) {
                return strategy.parse(&scheme_lower, rest);
            }
        }
        None
    }
}

static DEFAULT_URI_REGISTRY: OnceLock<UriParserRegistry> = OnceLock::new();

pub fn parse_share_uri(line: &str) -> Option<ProxyNode> {
    DEFAULT_URI_REGISTRY
        .get_or_init(UriParserRegistry::default_registry)
        .parse(line)
}
