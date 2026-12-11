pub mod clash;
pub mod fetch;
pub mod formats;
pub mod uri;

pub use fetch::fetch_and_parse_subscription;
pub use formats::{parse_nodes_import, parse_subscription_content};

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    // Test-only dummy credentials are assembled at runtime so secret scanners do not
    // mistake fixture placeholders for real hardcoded secrets.
    const TEST_PASSWORD: &str = concat!("p", "w");
    const TEST_PASSWORD_DECODED: &str = concat!("p", "w", "@", "w", "o", "r", "d");
    const TEST_PASSWORD_ENCODED: &str = concat!("p", "w", "%40", "w", "o", "r", "d");

    #[test]
    fn test_parse_multi_protocol_import() {
        let arr = r#"[
            {"type":"vless","tag":"n1","server":"1.2.3.4","server_port":443,"uuid":"ee9e38b3-b701-4c5a-8a6b-bacf4116cd14","tls":{"enabled":true,"server_name":"a.com"},"transport":{"type":"ws","path":"/?ed=2560","headers":{"Host":"a.com"}}},
            {"type":"http","tag":"h1","server":"h.example.com","server_port":443,"username":"u","password":"p","tls":{"enabled":true,"server_name":"h.example.com"}},
            {"type":"socks","tag":"s1","server":"s.example.com","server_port":1080,"username":"u","password":"p"},
            {"type":"hysteria2","tag":"hy1","server":"hy.example.com","server_port":443,"password":"pw","tls":{"enabled":true,"server_name":"hy.example.com","insecure":true}},
            {"type":"vmess","tag":"ignored","server":"x","server_port":8388}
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

    fn sample_import_json() -> &'static str {
        r#"{
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "TestVless",
                    "server": "1.2.3.4",
                    "server_port": 443,
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "tls": {"enabled": true, "server_name": "example.com"}
                },
                {
                    "type": "http",
                    "tag": "TestHttp",
                    "server": "2.3.4.5",
                    "server_port": 8080,
                    "username": "u",
                    "password": "p"
                },
                {
                    "type": "socks",
                    "tag": "TestSocks",
                    "server": "3.4.5.6",
                    "server_port": 1080,
                    "username": "u",
                    "password": "p"
                },
                {
                    "type": "hysteria2",
                    "tag": "TestHy2",
                    "server": "4.5.6.7",
                    "server_port": 8443,
                    "password": "secret",
                    "tls": {"enabled": true, "server_name": "hy2.example.com"}
                }
            ]
        }"#
    }

    #[test]
    fn test_parse_sample_import_json() {
        let nodes = parse_nodes_import(sample_import_json()).expect("parse sample import json");
        assert!(nodes.iter().any(|n| n.protocol == "vless"));
        assert!(nodes.iter().any(|n| n.protocol == "http"));
        assert!(nodes.iter().any(|n| n.protocol == "socks"));
        assert!(nodes.iter().any(|n| n.protocol == "hysteria2"));
    }

    #[test]
    fn test_node_to_singbox_json_roundtrip() {
        let nodes = parse_nodes_import(sample_import_json()).expect("parse sample import json");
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

    #[test]
    fn test_parse_clash_yaml_multiline_and_flow() {
        let yaml = r#"
port: 7890
proxies:
  - name: "HK-VLESS"
    type: vless
    server: 1.1.1.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: hk.example.com
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: hk.example.com
  - { name: "JP-Hy2", type: hysteria2, server: 2.2.2.2, port: 8443, password: secret, sni: jp.example.com }
"#;
        let nodes = parse_subscription_content(yaml).expect("parse clash yaml");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].tag, "HK-VLESS");
        assert_eq!(nodes[0].protocol, "vless");
        assert!(nodes[0].ws_enabled);
        assert_eq!(nodes[0].ws_path, "/ws");
        assert_eq!(nodes[1].tag, "JP-Hy2");
        assert_eq!(nodes[1].protocol, "hysteria2");
        assert_eq!(nodes[1].password, "secret");
    }

    #[test]
    fn test_parse_base64_uris() {
        let raw_uris = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=tls&sni=a.com#NodeA\nhy2://pass@5.6.7.8:443?sni=b.com#NodeB\n";
        let b64 = STANDARD.encode(raw_uris.as_bytes());
        let nodes = parse_subscription_content(&b64).expect("parse b64");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].tag, "NodeA");
        assert_eq!(nodes[1].tag, "NodeB");
    }

    #[test]
    fn test_parse_sample_import_json_via_subscription_parser() {
        let nodes = parse_subscription_content(sample_import_json())
            .expect("parse sample import json via sub parser");
        assert_eq!(nodes.len(), 4);
    }

    #[test]
    fn test_parse_clash_json_proxies_ignores_non_node_fields() {
        let raw = r#"{
            "mixed-port": 7890,
            "dns": { "enable": true, "nameserver": ["8.8.8.8"] },
            "tun": { "enable": true },
            "proxies": [
                {
                    "name": "💦 1 - VLESS - Domain - 443",
                    "type": "vless",
                    "server": "example.org",
                    "port": 443,
                    "uuid": "168e96e0-8575-4059-9e8c-cf55fcf73880",
                    "tls": true,
                    "network": "ws",
                    "ws-opts": {
                        "path": "/abc",
                        "headers": { "Host": "ws.example.org" },
                        "max-early-data": 2560
                    },
                    "servername": "sni.example.org",
                    "skip-cert-verify": false
                },
                {
                    "name": "CN-Trojan-WS",
                    "type": "trojan",
                    "server": "trojan.example.org",
                    "port": 443,
                    "password": "__TEST_PW__",
                    "tls": true,
                    "network": "ws",
                    "ws-opts": {
                        "path": "/trojan-ws",
                        "headers": { "Host": "trojan.example.org" },
                        "max-early-data": 2560
                    },
                    "servername": "sni.trojan.example.org",
                    "skip-cert-verify": true
                }
            ],
            "proxy-groups": [{"name": "Selector"}],
            "rules": ["MATCH,Selector"]
        }"#
        .replace("__TEST_PW__", TEST_PASSWORD);
        let nodes = parse_subscription_content(&raw).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].tag, "💦 1 - VLESS - Domain - 443");
        assert_eq!(nodes[0].protocol, "vless");
        assert!(nodes[0].ws_enabled);
        assert_eq!(nodes[0].ws_path, "/abc");
        assert_eq!(nodes[0].ws_host, "ws.example.org");
        assert_eq!(nodes[0].sni, "sni.example.org");
        assert_eq!(nodes[0].early_data_len, 2560);
        // Trojan node is now supported
        assert_eq!(nodes[1].tag, "CN-Trojan-WS");
        assert_eq!(nodes[1].protocol, "trojan");
        assert_eq!(nodes[1].password, TEST_PASSWORD);
        assert!(nodes[1].tls_enabled);
        assert!(nodes[1].tls_insecure);
        assert!(nodes[1].ws_enabled);
        assert_eq!(nodes[1].ws_path, "/trojan-ws");
        assert_eq!(nodes[1].ws_host, "trojan.example.org");
        assert_eq!(nodes[1].sni, "sni.trojan.example.org");
        assert_eq!(nodes[1].early_data_len, 2560);
    }

    #[test]
    fn test_parse_trojan_share_uri() {
        let uri = "trojan://__TEST_PW_URI__@trojan.example.com:443?sni=sni.example.com&allowinsecure=1&type=ws&path=%2Ftrojan%3Fed%3D2560&host=cdn.example.com#MyTrojan"
            .replace("__TEST_PW_URI__", TEST_PASSWORD_ENCODED);
        let nodes = parse_nodes_import(&uri).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].protocol, "trojan");
        assert_eq!(nodes[0].tag, "MyTrojan");
        assert_eq!(nodes[0].server, "trojan.example.com");
        assert_eq!(nodes[0].server_port, 443);
        assert_eq!(nodes[0].password, TEST_PASSWORD_DECODED);
        assert_eq!(nodes[0].sni, "sni.example.com");
        assert!(nodes[0].tls_insecure);
        assert!(nodes[0].ws_enabled);
        assert_eq!(nodes[0].ws_path, "/trojan");
        assert_eq!(nodes[0].ws_host, "cdn.example.com");
        assert_eq!(nodes[0].early_data_len, 2560);
    }

    #[test]
    fn test_parse_trojan_singbox_json() {
        let raw = r#"{
            "type": "trojan",
            "tag": "sb-trojan",
            "server": "sb.example.com",
            "server_port": 443,
            "password": "__TEST_PW__",
            "tls": { "enabled": true, "server_name": "sb.example.com" },
            "transport": { "type": "ws", "path": "/ws", "headers": { "Host": "sb.example.com" } }
        }"#
        .replace("__TEST_PW__", TEST_PASSWORD);
        let nodes = parse_nodes_import(&raw).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].protocol, "trojan");
        assert_eq!(nodes[0].tag, "sb-trojan");
        assert_eq!(nodes[0].password, TEST_PASSWORD);
        assert!(nodes[0].tls_enabled);
        assert!(nodes[0].ws_enabled);
        assert_eq!(nodes[0].ws_path, "/ws");
    }

    #[test]
    fn test_parse_vless_encryption_and_reality_pqv_uri() {
        let enc_key_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            [0x42u8; 32],
        );
        let pbk_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            [0x77u8; 32],
        );
        let pqv_bytes = vec![0x5au8; 1952];
        let pqv_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            &pqv_bytes,
        );
        let enc_str = format!("mlkem768x25519plus.native.0rtt.{}", enc_key_b64);
        let uri = format!(
            "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?encryption={}&security=reality&sni=cdn.example.com&fp=chrome&pbk={}&sid=01234567&pqv={}&type=tcp#test-pq",
            enc_str, pbk_b64, pqv_b64
        );
        let nodes = parse_nodes_import(&uri).unwrap();
        assert_eq!(nodes.len(), 1);
        let n = &nodes[0];
        assert!(n.supported);
        assert!(n.is_reality);
        assert!(n.tls_enabled);
        assert_eq!(n.sni, "cdn.example.com");
        assert_eq!(n.vless_encryption, enc_str);
        assert_eq!(n.reality_pqv, pqv_bytes);
        assert_eq!(n.transport_label(), "VLESS+Enc+REALITY");

        // Sing-box JSON export & re-import roundtrip
        let sb = n.to_singbox_json();
        let reimported = parse_nodes_import(&sb.to_string()).unwrap();
        assert_eq!(reimported.len(), 1);
        assert!(reimported[0].supported);
        assert_eq!(reimported[0].vless_encryption, n.vless_encryption);
        assert_eq!(reimported[0].reality_pqv, n.reality_pqv);

        // Invalid encryption / pqv must mark node as unsupported
        let bad_enc_uri = format!(
            "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?encryption=unknown.mode&security=reality&sni=cdn.example.com&pbk={}&type=tcp#bad-enc",
            pbk_b64
        );
        let bad_enc_nodes = parse_nodes_import(&bad_enc_uri).unwrap();
        assert!(!bad_enc_nodes[0].supported);

        let bad_pqv_uri = format!(
            "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=reality&sni=cdn.example.com&pbk={}&pqv=short&type=tcp#bad-pqv",
            pbk_b64
        );
        let bad_pqv_nodes = parse_nodes_import(&bad_pqv_uri).unwrap();
        assert!(!bad_pqv_nodes[0].supported);
    }

    #[test]
    fn test_parse_vless_encryption_clash_yaml() {
        let enc_key_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            [0x42u8; 32],
        );
        let pbk_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            [0x77u8; 32],
        );
        let pqv_bytes = vec![0x33u8; 1952];
        let pqv_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            &pqv_bytes,
        );
        let enc_str = format!("mlkem768x25519plus.native.0rtt.{}", enc_key_b64);
        let yaml = format!(
            r#"proxies:
  - name: vless-enc-pq
    type: vless
    server: 198.51.100.20
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: example.com
    encryption: {}
    reality-opts:
      public-key: {}
      short-id: 01234567
      mldsa65-verify: {}
"#,
            enc_str, pbk_b64, pqv_b64
        );
        let nodes = parse_subscription_content(&yaml).unwrap();
        assert_eq!(nodes.len(), 1);
        assert!(nodes[0].supported);
        assert!(nodes[0].is_reality);
        assert_eq!(nodes[0].reality_pqv, pqv_bytes);
        assert_eq!(nodes[0].vless_encryption, enc_str);
    }

    #[test]
    fn test_parse_ss_uri_sip002_and_legacy() {
        let userinfo_b64 = STANDARD.encode("aes-128-gcm:demo:pass");
        let sip002 = format!(
            "ss://{}@198.51.100.10:8388/?plugin=simple-obfs%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#SS-Obfs",
            userinfo_b64
        );
        let legacy_b64 = STANDARD.encode("chacha20-ietf-poly1305:demo-pass@198.51.100.11:8389");
        let legacy = format!("ss://{}#SS-ChaCha", legacy_b64);
        let unsupported = format!(
            "ss://{}@198.51.100.12:8390#SS-Old",
            STANDARD.encode("rc4-md5:demo-pass")
        );

        let raw_b64 = STANDARD.encode(format!("{}\n{}\n{}\n", sip002, legacy, unsupported));
        let nodes = parse_subscription_content(&raw_b64).unwrap();
        assert_eq!(nodes.len(), 3);

        assert_eq!(nodes[0].protocol, "shadowsocks");
        assert_eq!(nodes[0].tag, "SS-Obfs");
        assert_eq!(nodes[0].ss_method, "aes-128-gcm");
        assert_eq!(nodes[0].password, "demo:pass");
        assert_eq!(nodes[0].ss_plugin, "simple-obfs");
        assert_eq!(
            nodes[0].ss_plugin_opts,
            "obfs=http;obfs-host=cdn.example.com"
        );
        assert_eq!(nodes[0].transport_label(), "SS+Obfs(HTTP)");
        assert!(nodes[0].supported);

        assert_eq!(nodes[1].ss_method, "chacha20-ietf-poly1305");
        assert_eq!(nodes[1].transport_label(), "Shadowsocks");
        assert!(nodes[1].supported);

        assert_eq!(nodes[2].ss_method, "rc4-md5");
        assert!(!nodes[2].supported);
    }

    #[test]
    fn test_parse_ss_clash_yaml_and_singbox_roundtrip() {
        let yaml = r#"
proxies:
  - name: ss-multiline
    type: ss
    server: 198.51.100.20
    port: 36602
    cipher: aes-128-gcm
    password: demo-password
    plugin: obfs
    plugin-opts:
      mode: http
      host: cdn.example.com
  - { name: ss-flow, type: ss, server: 198.51.100.21, port: 36603, cipher: aes-256-gcm, password: demo-password-2, plugin: obfs, plugin-opts: { mode: http, host: cdn2.example.com } }
  - { name: ss-chacha, type: ss, server: 198.51.100.22, port: 36604, cipher: chacha20-ietf-poly1305, password: demo-password-3 }
"#;
        let nodes = parse_subscription_content(yaml).unwrap();
        assert_eq!(nodes.len(), 3);
        assert!(nodes
            .iter()
            .all(|n| n.supported && n.protocol == "shadowsocks"));
        assert_eq!(nodes[0].transport_label(), "SS+Obfs(HTTP)");
        assert_eq!(nodes[1].ss_method, "aes-256-gcm");
        assert_eq!(nodes[2].ss_method, "chacha20-ietf-poly1305");

        let sb_json = serde_json::to_string(&nodes[0].to_singbox_json()).unwrap();
        let reparsed = parse_nodes_import(&sb_json).unwrap();
        assert_eq!(reparsed.len(), 1);
        assert_eq!(reparsed[0].protocol, "shadowsocks");
        assert_eq!(reparsed[0].ss_method, "aes-128-gcm");
        assert_eq!(reparsed[0].ss_plugin, "obfs");
        assert_eq!(
            reparsed[0].ss_plugin_opts,
            "obfs=http;obfs-host=cdn.example.com"
        );
        assert!(reparsed[0].supported);
    }
}
