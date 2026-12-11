use crate::config::{
    is_supported_ss_method, parse_reality_pqv, parse_reality_pubkey, parse_reality_short_id,
    parse_ss_plugin_opts, parse_uuid, parse_vless_encryption_param, parse_ws_early_data, ProxyNode,
};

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
    encryption: String,
    network: String,
    ws_path: String,
    ws_host: String,
    max_early_data: usize,
    reality_pbk: String,
    reality_sid: String,
    reality_pqv: String,
    cipher: String,
    plugin: String,
    plugin_mode: String,
    plugin_host: String,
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
                "plugin-opts" => "plugin-opts",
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
            (_, "encryption") => self.encryption = unquote_yaml(v),
            (_, "cipher") | (_, "method") => self.cipher = unquote_yaml(v),
            (_, "plugin") => self.plugin = unquote_yaml(v),
            ("plugin-opts", "mode") | ("plugin-opts", "obfs") => {
                self.plugin_mode = unquote_yaml(v);
            }
            ("plugin-opts", "host") | ("plugin-opts", "obfs-host") => {
                self.plugin_host = unquote_yaml(v);
            }
            (_, "network") => self.network = unquote_yaml(v).to_ascii_lowercase(),
            ("ws-opts", "path") => self.ws_path = unquote_yaml(v),
            ("ws-opts", "max-early-data") => {
                if let Ok(n) = unquote_yaml(v).parse::<usize>() {
                    self.max_early_data = n;
                }
            }
            ("headers", "host") => self.ws_host = unquote_yaml(v),
            ("reality-opts", "public-key") => self.reality_pbk = unquote_yaml(v),
            ("reality-opts", "short-id") => self.reality_sid = unquote_yaml(v),
            ("reality-opts", "mldsa65-verify") | ("reality-opts", "pqv") => {
                self.reality_pqv = unquote_yaml(v)
            }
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
                let (ws_path, mut early_data_len) = if ws_enabled {
                    parse_ws_early_data(if self.ws_path.is_empty() {
                        "/"
                    } else {
                        &self.ws_path
                    })
                } else {
                    ("/".to_string(), 0)
                };
                if ws_enabled && early_data_len == 0 && self.max_early_data > 0 {
                    early_data_len = self.max_early_data;
                }
                let ws_host = if self.ws_host.is_empty() {
                    sni.clone()
                } else {
                    self.ws_host
                };
                let (reality_public_key, reality_short_id, reality_pqv, reality_ok) = if is_reality
                {
                    let pqv_raw = self.reality_pqv.trim();
                    let (pqv, pqv_ok) = if pqv_raw.is_empty() {
                        (Vec::new(), true)
                    } else {
                        match parse_reality_pqv(pqv_raw) {
                            Some(v) => (v, true),
                            None => (Vec::new(), false),
                        }
                    };
                    match parse_reality_pubkey(&self.reality_pbk) {
                        Some(k) => (k, parse_reality_short_id(&self.reality_sid), pqv, pqv_ok),
                        None => ([0u8; 32], [0u8; 8], pqv, false),
                    }
                } else {
                    ([0u8; 32], [0u8; 8], Vec::new(), true)
                };
                let (vless_encryption, enc_ok) =
                    match parse_vless_encryption_param(&self.encryption) {
                        Ok(v) => (v, true),
                        Err(()) => (self.encryption.trim().to_string(), false),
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
                    reality_pqv,
                    vless_encryption,
                    ss_method: String::new(),
                    ss_plugin: String::new(),
                    ss_plugin_opts: String::new(),
                    supported: reality_ok && enc_ok,
                    source_sub: None,
                    ip_preference: None,
                    openvpn: None,
                })
            }
            "trojan" => {
                let ws_enabled = self.network == "ws";
                let (ws_path, path_ed) = if ws_enabled {
                    parse_ws_early_data(if self.ws_path.is_empty() {
                        "/"
                    } else {
                        &self.ws_path
                    })
                } else {
                    ("/".to_string(), 0)
                };
                let early_data_len = if path_ed > 0 {
                    path_ed
                } else {
                    self.max_early_data
                };
                let ws_host = if self.ws_host.is_empty() {
                    sni.clone()
                } else {
                    self.ws_host
                };
                Some(ProxyNode {
                    protocol: "trojan".to_string(),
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
                    ws_enabled,
                    ws_path,
                    ws_host,
                    early_data_len,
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
                reality_pqv: Vec::new(),
                vless_encryption: String::new(),
                ss_method: String::new(),
                ss_plugin: String::new(),
                ss_plugin_opts: String::new(),
                supported: true,
                source_sub: None,
                ip_preference: None,
                openvpn: None,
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
                reality_pqv: Vec::new(),
                vless_encryption: String::new(),
                ss_method: String::new(),
                ss_plugin: String::new(),
                ss_plugin_opts: String::new(),
                supported: true,
                source_sub: None,
                ip_preference: None,
                openvpn: None,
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
                reality_pqv: Vec::new(),
                vless_encryption: String::new(),
                ss_method: String::new(),
                ss_plugin: String::new(),
                ss_plugin_opts: String::new(),
                supported: true,
                source_sub: None,
                ip_preference: None,
                openvpn: None,
            }),
            "ss" | "shadowsocks" => {
                let ss_method = self.cipher.trim().to_ascii_lowercase();
                let ss_plugin = self.plugin.trim().to_string();
                let mut opts_parts = Vec::new();
                if !self.plugin_mode.trim().is_empty() {
                    opts_parts.push(format!("obfs={}", self.plugin_mode.trim()));
                }
                if !self.plugin_host.trim().is_empty() {
                    opts_parts.push(format!("obfs-host={}", self.plugin_host.trim()));
                }
                let ss_plugin_opts = opts_parts.join(";");
                let (plugin_ok, _, _) = parse_ss_plugin_opts(&ss_plugin, &ss_plugin_opts);
                let supported =
                    is_supported_ss_method(&ss_method) && plugin_ok && !self.password.is_empty();
                Some(ProxyNode {
                    protocol: "shadowsocks".to_string(),
                    tag,
                    server: self.server,
                    server_port: self.port,
                    uuid: [0u8; 16],
                    uuid_str: String::new(),
                    flow: String::new(),
                    username: String::new(),
                    password: self.password,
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
                    ss_method,
                    ss_plugin,
                    ss_plugin_opts,
                    supported,
                    source_sub: None,
                    ip_preference: None,
                    openvpn: None,
                })
            }
            _ => None,
        }
    }
}

fn json_str(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> String {
    obj.get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

pub fn parse_clash_proxy_json(val: &serde_json::Value) -> Option<ProxyNode> {
    let obj = val.as_object()?;
    let mut f = ClashProxyFields {
        name: json_str(obj, "name"),
        ptype: json_str(obj, "type").to_ascii_lowercase(),
        server: json_str(obj, "server"),
        port: obj
            .get("port")
            .and_then(|v| {
                v.as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .or_else(|| v.as_str().and_then(|s| s.parse::<u16>().ok()))
            })
            .unwrap_or(0),
        uuid: json_str(obj, "uuid"),
        password: json_str(obj, "password"),
        username: json_str(obj, "username"),
        tls: obj.get("tls").and_then(|v| v.as_bool()).unwrap_or(false),
        skip_cert_verify: obj
            .get("skip-cert-verify")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        sni: {
            let s = json_str(obj, "sni");
            if s.is_empty() {
                json_str(obj, "servername")
            } else {
                s
            }
        },
        flow: json_str(obj, "flow"),
        encryption: json_str(obj, "encryption"),
        network: json_str(obj, "network").to_ascii_lowercase(),
        cipher: {
            let c = json_str(obj, "cipher");
            if c.is_empty() {
                json_str(obj, "method")
            } else {
                c
            }
        },
        plugin: json_str(obj, "plugin"),
        ..Default::default()
    };

    if let Some(po) = obj.get("plugin-opts").and_then(|v| v.as_object()) {
        let mode = json_str(po, "mode");
        f.plugin_mode = if mode.is_empty() {
            json_str(po, "obfs")
        } else {
            mode
        };
        let host = json_str(po, "host");
        f.plugin_host = if host.is_empty() {
            json_str(po, "obfs-host")
        } else {
            host
        };
    }

    if let Some(ws) = obj.get("ws-opts").and_then(|v| v.as_object()) {
        f.ws_path = json_str(ws, "path");
        f.max_early_data = ws
            .get("max-early-data")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(0);
        if let Some(hdrs) = ws.get("headers").and_then(|v| v.as_object()) {
            for (hk, hv) in hdrs {
                if hk.eq_ignore_ascii_case("host") {
                    if let Some(hs) = hv.as_str() {
                        f.ws_host = hs.to_string();
                    }
                }
            }
        }
    }
    if let Some(ro) = obj.get("reality-opts").and_then(|v| v.as_object()) {
        f.reality_pbk = json_str(ro, "public-key");
        f.reality_sid = json_str(ro, "short-id");
        let pqv = json_str(ro, "mldsa65-verify");
        f.reality_pqv = if pqv.is_empty() {
            json_str(ro, "pqv")
        } else {
            pqv
        };
    }

    f.into_proxy_node()
}

pub fn parse_clash_proxies_json(arr: &[serde_json::Value]) -> Vec<ProxyNode> {
    arr.iter().filter_map(parse_clash_proxy_json).collect()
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
