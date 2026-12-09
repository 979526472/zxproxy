use super::model::{
    hex_encode, sb_outbound_to_node, LoadedConfig, ProxyNode, SavedState, SbOutbound,
    DEFAULT_ADMIN_PASSWORD,
};
use ring::digest::{Context as ShaContext, SHA256};
use serde::Deserialize;
use std::fs;
use std::path::Path;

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

/// Loads `sing-box-config.json` if present, or returns an empty config when missing.
pub fn load_singbox_config_or_empty<P: AsRef<Path>>(path: P) -> Result<LoadedConfig, String> {
    match fs::read_to_string(path.as_ref()) {
        Ok(_) => load_singbox_config(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(LoadedConfig {
            nodes: Vec::new(),
            domain_groups: Vec::new(),
            dns_upstream: "119.29.29.29:53".to_string(),
        }),
        Err(e) => Err(format!("failed to read {}: {}", path.as_ref().display(), e)),
    }
}

#[cfg(test)]
mod tests {
    use super::super::model::{
        normalize_outbound_group, parse_uuid, parse_ws_early_data, OutboundGroup,
        DEFAULT_URLTEST_DAILY_TIME, MIN_URLTEST_INTERVAL_SECS,
    };
    use super::*;

    #[test]
    fn test_parse_uuid_and_ed() {
        let u = parse_uuid("ee9e38b3-b701-4c5a-8a6b-bacf4116cd14").unwrap();
        assert_eq!(u[0], 0xee);
        assert_eq!(u[15], 0x14);
        assert_eq!(parse_ws_early_data("/?ed=2560"), ("/".to_string(), 2560));
    }

    #[test]
    fn test_load_singbox_config_sample() {
        let mut path = std::env::temp_dir();
        path.push(format!("zxproxy_sb_cfg_{}.json", std::process::id()));
        let sample = r#"{
            "dns": {
                "servers": [
                    {"type": "udp", "tag": "dnspod-dns", "server": "119.29.29.29"}
                ]
            },
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "Node-1",
                    "server": "1.2.3.4",
                    "server_port": 443,
                    "uuid": "ee9e38b3-b701-4c5a-8a6b-bacf4116cd14",
                    "tls": {"enabled": true, "server_name": "example.com"}
                }
            ]
        }"#;
        fs::write(&path, sample).unwrap();
        let cfg = load_singbox_config(&path).expect("load sample sing-box config");
        let _ = fs::remove_file(&path);
        assert_eq!(cfg.nodes.len(), 1);
        assert_eq!(cfg.nodes[0].tag, "Node-1");
        assert_eq!(cfg.dns_upstream, "119.29.29.29:53");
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
            speedtest_target: String::new(),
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
        assert!(!verify_password("admin", "v2:abc:def"));
        assert!(!verify_password("admin", "v1:onlyone"));
        assert!(!verify_password("admin", "v1:salt:short"));
    }

    #[test]
    fn test_save_and_load_state_atomic_roundtrip() {
        let mut path = std::env::temp_dir();
        path.push(format!("zxproxy_test_state_{}.json", std::process::id()));
        let saved = SavedState {
            active_node_tag: "N1".into(),
            nodes: vec![],
            groups: vec![],
            ip_groups: vec![crate::config::IpGroup {
                name: "Telegram".into(),
                outbound: "__default__".into(),
                cidrs: vec!["149.154.160.0/20".into()],
                fallback: "direct".into(),
                enabled: true,
            }],
            outbound_groups: vec![],
            subscriptions: vec![],
            admin_password_hash: "v1:aa:bb".into(),
            speedtest_target: "cloudflare".into(),
            ip_preference: super::super::model::IpPreference::Auto,
            mixed_enabled: false,
        };
        save_state_atomic(&path, &saved).unwrap();
        let loaded = load_saved_state(&path).unwrap();
        assert_eq!(loaded.active_node_tag, "N1");
        assert_eq!(loaded.speedtest_target, "cloudflare");
        assert_eq!(
            loaded.ip_preference,
            super::super::model::IpPreference::Auto
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_subscription_userinfo_persistence_and_legacy_compat() {
        use super::super::model::{Subscription, SubscriptionUserInfo};

        let mut path = std::env::temp_dir();
        path.push(format!(
            "zxproxy_test_sub_userinfo_{}.json",
            std::process::id()
        ));

        let saved = SavedState {
            active_node_tag: String::new(),
            nodes: vec![],
            groups: vec![],
            ip_groups: vec![],
            outbound_groups: vec![],
            subscriptions: vec![
                Subscription {
                    id: "sub_with_info".into(),
                    name: "WithInfo".into(),
                    url: "https://example.com/sub1".into(),
                    dup_strategy: "overwrite".into(),
                    schedule_mode: "off".into(),
                    interval_secs: 86400,
                    daily_time: "04:00".into(),
                    last_updated_unix: 1000,
                    last_status: "ok".into(),
                    last_error: String::new(),
                    node_count: 5,
                    userinfo: Some(SubscriptionUserInfo {
                        upload: 1024,
                        download: 2048,
                        total: 10737418240,
                        expire: 1800000000,
                    }),
                },
                Subscription {
                    id: "sub_without_info".into(),
                    name: "NoInfo".into(),
                    url: "https://example.com/sub2".into(),
                    dup_strategy: "overwrite".into(),
                    schedule_mode: "off".into(),
                    interval_secs: 86400,
                    daily_time: "04:00".into(),
                    last_updated_unix: 1000,
                    last_status: "ok".into(),
                    last_error: String::new(),
                    node_count: 2,
                    userinfo: None,
                },
            ],
            admin_password_hash: String::new(),
            speedtest_target: "cloudflare".into(),
            ip_preference: super::super::model::IpPreference::Auto,
            mixed_enabled: false,
        };
        save_state_atomic(&path, &saved).unwrap();
        let raw_json = fs::read_to_string(&path).unwrap();
        assert_eq!(raw_json.matches("\"userinfo\"").count(), 1);

        let loaded = load_saved_state(&path).unwrap();
        assert_eq!(loaded.subscriptions.len(), 2);
        assert_eq!(
            loaded.subscriptions[0].userinfo,
            Some(SubscriptionUserInfo {
                upload: 1024,
                download: 2048,
                total: 10737418240,
                expire: 1800000000,
            })
        );
        assert_eq!(loaded.subscriptions[1].userinfo, None);

        // Legacy state.json without userinfo field deserializes cleanly
        let legacy_json = serde_json::json!({
            "active_node_tag": "",
            "nodes": [],
            "groups": [],
            "subscriptions": [{
                "id": "sub_legacy",
                "name": "Legacy",
                "url": "https://example.com/legacy"
            }]
        })
        .to_string();
        fs::write(&path, legacy_json).unwrap();
        let legacy_loaded = load_saved_state(&path).unwrap();
        assert_eq!(legacy_loaded.subscriptions.len(), 1);
        assert_eq!(legacy_loaded.subscriptions[0].userinfo, None);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_load_singbox_config_errors() {
        assert!(load_singbox_config("/nonexistent/zxproxy_missing.json").is_err());
        let mut path = std::env::temp_dir();
        path.push(format!("zxproxy_bad_cfg_{}.json", std::process::id()));
        fs::write(&path, "{not valid json").unwrap();
        assert!(load_singbox_config(&path).is_err());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_load_singbox_config_or_empty() {
        let cfg = load_singbox_config_or_empty("/nonexistent/zxproxy_missing.json")
            .expect("missing config should fall back to empty");
        assert!(cfg.nodes.is_empty());
        assert!(cfg.domain_groups.is_empty());
        assert_eq!(cfg.dns_upstream, "119.29.29.29:53");

        let mut path = std::env::temp_dir();
        path.push(format!(
            "zxproxy_bad_cfg_or_empty_{}.json",
            std::process::id()
        ));
        fs::write(&path, "{not valid json").unwrap();
        assert!(load_singbox_config_or_empty(&path).is_err());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_saved_state_mixed_enabled_defaults_false_and_preserves_true() {
        let omitted = r#"{"active_node_tag":"N1","nodes":[],"groups":[]}"#;
        let parsed: SavedState = serde_json::from_str(omitted).unwrap();
        assert!(!parsed.mixed_enabled);

        let explicit_true =
            r#"{"active_node_tag":"N1","nodes":[],"groups":[],"mixed_enabled":true}"#;
        let parsed_true: SavedState = serde_json::from_str(explicit_true).unwrap();
        assert!(parsed_true.mixed_enabled);
    }
}
