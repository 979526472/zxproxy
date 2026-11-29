use crate::config::{parse_vless_import, DomainGroup};
use crate::proxy::{AppState, ConnRecord};
use crate::sys::{disable_tproxy, enable_tproxy, is_lan_ipv4, is_tproxy_enabled};
use crate::vless::test_node_latency;
use serde::{Deserialize, Serialize};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const UI_HTML: &str = include_str!("ui.html");

#[derive(Serialize)]
struct NodeView {
    tag: String,
    server: String,
    port: u16,
    transport: String,
    supported: bool,
    active: bool,
    latency_ms: Option<i64>,
}

#[derive(Serialize)]
struct StatusResponse {
    uptime_secs: u64,
    active_conns: u64,
    total_conns: u64,
    failed_conns: u64,
    bytes_up: u64,
    bytes_down: u64,
    fakeip_count: usize,
    rss_kb: u64,
    cpu_affinity: String,
    tproxy_enabled: bool,
    active_node_tag: String,
    nodes: Vec<NodeView>,
    groups: Vec<DomainGroup>,
    total_domains: usize,
    recent_conns: Vec<ConnRecord>,
}

#[derive(Deserialize)]
struct TagReq {
    tag: String,
}

#[derive(Deserialize)]
struct ImportNodesReq {
    raw: String,
    #[serde(default = "default_check_mode")]
    mode: String, // "check" | "overwrite" | "skip"
}

fn default_check_mode() -> String {
    "check".to_string()
}

#[derive(Deserialize)]
struct UpdateGroupsReq {
    groups: Vec<DomainGroup>,
}

#[derive(Deserialize)]
struct TproxyReq {
    enabled: bool,
}

fn read_proc_status() -> (u64, String) {
    let mut rss = 0u64;
    let mut cpus = "?".to_string();
    if let Ok(s) = std::fs::read_to_string("/proc/self/status") {
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                rss = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("Cpus_allowed_list:") {
                cpus = rest.trim().to_string();
            }
        }
    }
    (rss, cpus)
}

pub async fn run_web_server(listen_addr: SocketAddr, state: Arc<AppState>) -> io::Result<()> {
    let listener = TcpListener::bind(listen_addr).await?;
    eprintln!("[web] dashboard listening on http://{} (LAN IPv4 only)", listen_addr);

    loop {
        let (stream, peer) = listener.accept().await?;
        if !is_lan_ipv4(peer.ip()) {
            eprintln!("[web] blocked non-LAN/IPv6 access from {}", peer);
            drop(stream);
            continue;
        }
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = handle_http(stream, st).await;
        });
    }
}

async fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let hdr = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nAccess-Control-Allow-Origin: *\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    stream.write_all(hdr.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

async fn handle_http(mut stream: TcpStream, state: Arc<AppState>) -> io::Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;

    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if header_end.is_none() {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                for line in hdr_str.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
        }
        if let Some(end) = header_end {
            if buf.len() >= end + content_len {
                break;
            }
        }
        if buf.len() > 524_288 {
            break;
        }
    }

    let end = match header_end {
        Some(e) => e,
        None => return Ok(()),
    };
    let req_head = String::from_utf8_lossy(&buf[..end]);
    let mut first = req_head.lines().next().unwrap_or("").split_whitespace();
    let method = first.next().unwrap_or("");
    let path = first.next().unwrap_or("/");
    let body = &buf[end..buf.len().min(end + content_len)];

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            write_response(&mut stream, "200 OK", "text/html; charset=utf-8", UI_HTML.as_bytes())
                .await
        }
        ("GET", "/api/status") => {
            let (rss_kb, cpu_affinity) = read_proc_status();
            let active_tag = state.active_node_tag.read().unwrap().clone();
            let lats = state.latencies_ms.read().unwrap().clone();
            let nodes: Vec<NodeView> = state
                .nodes
                .read()
                .unwrap()
                .iter()
                .map(|n| NodeView {
                    tag: n.tag.clone(),
                    server: n.server.clone(),
                    port: n.server_port,
                    transport: if n.is_reality {
                        if !n.flow.is_empty() {
                            "VLESS+REALITY+Vision".to_string()
                        } else {
                            "VLESS+REALITY".to_string()
                        }
                    } else if n.ws_enabled {
                        "VLESS+TLS+WS".to_string()
                    } else if n.tls_enabled {
                        "VLESS+TLS".to_string()
                    } else {
                        "VLESS+TCP".to_string()
                    },
                    supported: n.supported,
                    active: n.tag == active_tag,
                    latency_ms: lats.get(&n.tag).copied(),
                })
                .collect();
            let groups = state.rules.get_groups();
            let total_domains = state.rules.total_domains();
            let recent: Vec<ConnRecord> = state
                .recent_conns
                .read()
                .unwrap()
                .iter()
                .rev()
                .cloned()
                .collect();
            let resp = StatusResponse {
                uptime_secs: state.started_at.elapsed().as_secs(),
                active_conns: state.active_conns.load(Ordering::Relaxed),
                total_conns: state.total_conns.load(Ordering::Relaxed),
                failed_conns: state.failed_conns.load(Ordering::Relaxed),
                bytes_up: state.bytes_up.load(Ordering::Relaxed),
                bytes_down: state.bytes_down.load(Ordering::Relaxed),
                fakeip_count: state.pool.count(),
                rss_kb,
                cpu_affinity,
                tproxy_enabled: is_tproxy_enabled(),
                active_node_tag: active_tag,
                nodes,
                groups,
                total_domains,
                recent_conns: recent,
            };
            let json = serde_json::to_vec(&resp).unwrap_or_default();
            write_response(&mut stream, "200 OK", "application/json", &json).await
        }
        ("POST", "/api/node") => match serde_json::from_slice::<TagReq>(body) {
            Ok(req) => match state.select_node_by_tag(&req.tag) {
                Ok(()) => {
                    state.persist_state();
                    write_response(&mut stream, "200 OK", "application/json", br#"{"ok":true}"#)
                        .await
                }
                Err(msg) => {
                    let j = serde_json::json!({"ok": false, "error": msg}).to_string();
                    write_response(&mut stream, "400 Bad Request", "application/json", j.as_bytes())
                        .await
                }
            },
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(&mut stream, "400 Bad Request", "application/json", j.as_bytes())
                    .await
            }
        },
        ("POST", "/api/node/delete") => match serde_json::from_slice::<TagReq>(body) {
            Ok(req) => match state.delete_node_by_tag(&req.tag) {
                Ok(()) => {
                    state.persist_state();
                    write_response(&mut stream, "200 OK", "application/json", br#"{"ok":true}"#)
                        .await
                }
                Err(msg) => {
                    let j = serde_json::json!({"ok": false, "error": msg}).to_string();
                    write_response(&mut stream, "400 Bad Request", "application/json", j.as_bytes())
                        .await
                }
            },
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(&mut stream, "400 Bad Request", "application/json", j.as_bytes())
                    .await
            }
        },
        ("POST", "/api/nodes/import") => match serde_json::from_slice::<ImportNodesReq>(body) {
            Ok(req) => match parse_vless_import(&req.raw) {
                Ok(parsed) => {
                    let mode = match req.mode.as_str() {
                        "overwrite" => "overwrite",
                        "skip" => "skip",
                        _ => "check",
                    };
                    let summary = state.import_nodes(parsed, mode);
                    if mode == "overwrite" || mode == "skip" {
                        state.persist_state();
                    }
                    let j = serde_json::json!({
                        "ok": true,
                        "mode": mode,
                        "summary": summary
                    })
                    .to_string();
                    write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
                }
                Err(msg) => {
                    let j = serde_json::json!({"ok": false, "error": msg}).to_string();
                    write_response(&mut stream, "400 Bad Request", "application/json", j.as_bytes())
                        .await
                }
            },
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(&mut stream, "400 Bad Request", "application/json", j.as_bytes())
                    .await
            }
        },
        ("POST", "/api/test") => {
            let snapshot = state.nodes.read().unwrap().clone();
            let mut handles = Vec::new();
            for node in snapshot {
                if !node.supported {
                    continue;
                }
                handles.push(tokio::spawn(async move {
                    let tag = node.tag.clone();
                    let res = test_node_latency(&node).await;
                    (tag, res)
                }));
            }
            let mut results = serde_json::Map::new();
            let mut updates = Vec::new();
            for h in handles {
                if let Ok((tag, res)) = h.await {
                    let ms = match res {
                        Ok(v) => v as i64,
                        Err(_) => -1,
                    };
                    updates.push((tag.clone(), ms));
                    results.insert(tag, serde_json::json!(ms));
                }
            }
            {
                let mut map = state.latencies_ms.write().unwrap();
                for (tag, ms) in updates {
                    map.insert(tag, ms);
                }
            }
            let j = serde_json::json!({"ok": true, "latencies_ms": results}).to_string();
            write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
        }
        ("GET", "/api/groups") => {
            let groups = state.rules.get_groups();
            let j = serde_json::json!({"groups": groups}).to_string();
            write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
        }
        ("POST", "/api/groups") => match serde_json::from_slice::<UpdateGroupsReq>(body) {
            Ok(req) => {
                state.rules.set_groups(req.groups);
                state.persist_state();
                write_response(&mut stream, "200 OK", "application/json", br#"{"ok":true}"#).await
            }
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(&mut stream, "400 Bad Request", "application/json", j.as_bytes())
                    .await
            }
        },
        ("POST", "/api/tproxy") => match serde_json::from_slice::<TproxyReq>(body) {
            Ok(req) => {
                if req.enabled {
                    match enable_tproxy(&state.lan_if, state.dns_port, state.tcp_port) {
                        Ok(()) => {
                            let j = serde_json::json!({"ok": true, "tproxy_enabled": is_tproxy_enabled()}).to_string();
                            write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
                        }
                        Err(msg) => {
                            let j = serde_json::json!({"ok": false, "error": msg, "tproxy_enabled": is_tproxy_enabled()}).to_string();
                            write_response(&mut stream, "500 Internal Server Error", "application/json", j.as_bytes()).await
                        }
                    }
                } else {
                    disable_tproxy(&state.lan_if);
                    let j = serde_json::json!({"ok": true, "tproxy_enabled": is_tproxy_enabled()}).to_string();
                    write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
                }
            }
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(&mut stream, "400 Bad Request", "application/json", j.as_bytes())
                    .await
            }
        },
        _ => write_response(&mut stream, "404 Not Found", "text/plain", b"not found").await,
    }
}
