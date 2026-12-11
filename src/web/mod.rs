mod templates;

use crate::config::{DomainGroup, IpGroup, IpPreference, OutboundGroup, ProxyNode, Subscription};
use crate::parser::{fetch_and_parse_subscription, parse_nodes_import, parse_subscription_content};
use crate::protocol::{
    normalize_speedtest_target, test_node_latency_with_target_and_pref, test_node_target_latency,
    TargetAddr, TargetProbeMode,
};
use crate::proxy::{
    normalize_check_domain, run_urltest_for_group, AppState, ConnRecord, SpeedtestProgress,
};
use crate::routing::{
    collect_invalid_cidrs, find_duplicate_cidrs, find_duplicate_domains, DuplicateCidr,
    DuplicateDomain,
};
use crate::sys::{disable_tproxy, enable_tproxy, is_lan_ipv4, is_tproxy_enabled};
use serde::{Deserialize, Serialize};
use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn resolve_target_nodes(state: &AppState, tags: &[String]) -> Result<Vec<ProxyNode>, String> {
    let mut seen = std::collections::HashSet::new();
    let wanted: Vec<String> = tags
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && seen.insert(s.clone()))
        .collect();
    if wanted.is_empty() {
        return Err("请选择至少一个节点".to_string());
    }
    let nodes_guard = state.nodes.read().unwrap();
    let mut out = Vec::with_capacity(wanted.len());
    for tag in wanted {
        if let Some(node) = nodes_guard.iter().find(|n| n.supported && n.tag == tag) {
            out.push(node.clone());
        }
    }
    if out.is_empty() {
        return Err("所选节点均不可用或不受支持".to_string());
    }
    Ok(out)
}

async fn run_target_latency_tests(
    state: &AppState,
    target: TargetAddr,
    mode: TargetProbeMode,
    nodes: Vec<ProxyNode>,
) -> Vec<TargetLatencyItem> {
    let sem = Arc::new(tokio::sync::Semaphore::new(
        state.urltest_concurrency.max(1),
    ));
    let global_pref = state.get_ip_preference();
    let mut set = tokio::task::JoinSet::new();
    for node in nodes {
        let sem_c = Arc::clone(&sem);
        let tgt = target.clone();
        set.spawn(async move {
            let _permit = sem_c.acquire_owned().await;
            let tag = node.tag.clone();
            match test_node_target_latency(&node, &tgt, mode, global_pref).await {
                Ok(ms) => TargetLatencyItem {
                    tag,
                    ok: true,
                    latency_ms: Some(ms),
                    error: None,
                },
                Err(err) => TargetLatencyItem {
                    tag,
                    ok: false,
                    latency_ms: None,
                    error: Some(err),
                },
            }
        });
    }
    let mut results = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(item) = joined {
            results.push(item);
        }
    }
    results
}

async fn wait_for_stream_reset(stream: &mut TcpStream) {
    let mut buf = [0u8; 16];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => {
                // Half-closed write side from client; wait indefinitely so legitimate clients still get responses.
                std::future::pending::<()>().await;
            }
            Ok(_) => continue,
            Err(_) => return,
        }
    }
}

async fn execute_target_latency_with_cancel(
    state: &AppState,
    stream: &mut TcpStream,
    test_id: Option<&str>,
    target: TargetAddr,
    mode: TargetProbeMode,
    nodes: Vec<ProxyNode>,
) -> Option<Vec<TargetLatencyItem>> {
    let (notify, _guard) = state.register_target_speedtest(test_id);
    tokio::select! {
        res = run_target_latency_tests(state, target, mode, nodes) => Some(res),
        _ = notify.notified() => None,
        _ = wait_for_stream_reset(stream) => None,
    }
}

fn apply_tproxy_rules(state: &AppState) -> Result<(), String> {
    let v4_rules = state.ip_rules.tproxy_rules_v4();
    let v6_rules = state.ip_rules.tproxy_rules_v6();
    enable_tproxy(
        state.tproxy_lan_if(),
        state.dns_port,
        state.tcp_port,
        state.tcp_v6_port,
        &v4_rules,
        &v6_rules,
    )
}

const SESSION_COOKIE_NAME: &str = "zxproxy_sid";

#[derive(Serialize)]
struct NodeView {
    tag: String,
    server: String,
    port: u16,
    protocol: String,
    transport: String,
    supported: bool,
    active: bool,
    latency_ms: Option<i64>,
    source_sub: Option<String>,
    ip_preference: Option<IpPreference>,
}

#[derive(Serialize)]
struct StatusResponse {
    version: &'static str,
    release_time: &'static str,
    uptime_secs: u64,
    active_conns: u64,
    total_conns: u64,
    failed_conns: u64,
    bytes_up: u64,
    bytes_down: u64,
    fakeip_count: usize,
    rss_kb: u64,
    cpu_affinity: String,
    sys_cpu_percent: Option<f64>,
    sys_cpu_temp_c: Option<f64>,
    sys_load_1m: Option<f64>,
    sys_cpu_cores: usize,
    sys_mem_total_kb: u64,
    sys_mem_used_kb: u64,
    sys_mem_percent: f64,
    is_default_password: bool,
    tproxy_enabled: bool,
    mixed_enabled: bool,
    mixed_port: u16,
    mixed_listen_ip: String,
    speedtest_target: String,
    ip_preference: String,
    speedtest_progress: SpeedtestProgress,
    active_node_tag: String,
    nodes: Vec<NodeView>,
    outbound_groups: Vec<OutboundGroup>,
    subscriptions: Vec<Subscription>,
    groups: Vec<DomainGroup>,
    duplicate_domains: Vec<DuplicateDomain>,
    total_domains: usize,
    ip_groups: Vec<IpGroup>,
    duplicate_cidrs: Vec<DuplicateCidr>,
    total_cidrs: usize,
    logs_capturing: bool,
    recent_conns: Vec<ConnRecord>,
}

fn parse_status_log_params(raw_path: &str) -> (bool, usize) {
    let query = match raw_path.split_once('?') {
        Some((_, q)) => q,
        None => return (false, crate::proxy::MAX_RECENT_CONNS),
    };
    let mut with_logs = false;
    let mut limit = crate::proxy::MAX_RECENT_CONNS;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        match k {
            "logs" => with_logs = v == "1" || v.eq_ignore_ascii_case("true"),
            "log_limit" => {
                if let Ok(n) = v.parse::<usize>() {
                    limit = n.clamp(1, crate::proxy::MAX_RECENT_CONNS);
                }
            }
            _ => {}
        }
    }
    (with_logs, limit)
}

#[derive(Deserialize)]
struct LoginReq {
    password: String,
}

#[derive(Deserialize)]
struct ChangePasswordReq {
    old_password: String,
    new_password: String,
}

#[derive(Deserialize)]
struct TagReq {
    tag: String,
}

#[derive(Deserialize)]
struct TagsReq {
    tags: Vec<String>,
}

#[derive(Deserialize)]
struct UpdateNodeReq {
    original_tag: String,
    raw_json: String,
}

#[derive(Deserialize)]
struct ImportNodesReq {
    raw: String,
    #[serde(default = "default_check_mode")]
    mode: String, // "check" | "overwrite" | "skip" | "coexist"
}

#[derive(Deserialize)]
struct ImportSubUrlReq {
    url: String,
    #[serde(default = "default_check_mode")]
    mode: String, // "check" | "overwrite" | "skip" | "coexist"
}

#[derive(Deserialize)]
struct SaveSubscriptionReq {
    subscription: Subscription,
}

#[derive(Deserialize)]
struct SubIdReq {
    id: String,
}

fn default_check_mode() -> String {
    "check".to_string()
}

#[derive(Deserialize)]
struct UpdateGroupsReq {
    groups: Vec<DomainGroup>,
}

#[derive(Deserialize)]
struct UpdateIpGroupsReq {
    ip_groups: Vec<IpGroup>,
}

#[derive(Deserialize)]
struct CheckIpReq {
    ip: String,
}

#[derive(Deserialize)]
struct UpdateOutboundGroupsReq {
    outbound_groups: Vec<OutboundGroup>,
}

#[derive(Deserialize)]
struct TestOutboundGroupReq {
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct CheckDomainReq {
    domain: String,
}

#[derive(Deserialize)]
struct TproxyReq {
    enabled: bool,
}

#[derive(Deserialize)]
struct SpeedtestTargetReq {
    target: String,
}

#[derive(Deserialize, Default)]
struct TestNodesReq {
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct TestDomainLatencyReq {
    domain: String,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    test_id: Option<String>,
}

#[derive(Deserialize)]
struct TestIpLatencyReq {
    ip: String,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    test_id: Option<String>,
}

#[derive(Deserialize, Default)]
struct CancelTargetSpeedtestReq {
    #[serde(default)]
    test_id: String,
}

#[derive(Debug, Clone, Serialize)]
struct TargetLatencyItem {
    tag: String,
    ok: bool,
    latency_ms: Option<u64>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct IpPreferenceReq {
    ip_preference: String,
}

#[derive(Deserialize)]
struct NodeIpPreferenceReq {
    tag: String,
    ip_preference: Option<String>,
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

/// On-demand system CPU usage percentage from `/proc/stat` (only read when Web UI is open).
fn read_system_cpu_percent(state: &AppState) -> Option<f64> {
    let raw = std::fs::read_to_string("/proc/stat").ok()?;
    let line = raw.lines().next()?;
    if !line.starts_with("cpu ") {
        return None;
    }
    let vals: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|v| v.parse::<u64>().ok())
        .collect();
    if vals.len() < 4 {
        return None;
    }
    let idle = vals[3].saturating_add(vals.get(4).copied().unwrap_or(0));
    let total: u64 = vals.iter().copied().sum();

    let mut prev = state.prev_cpu_stat.lock().unwrap();
    let res = if let Some((prev_total, prev_idle)) = *prev {
        let dt = total.saturating_sub(prev_total);
        let di = idle.saturating_sub(prev_idle);
        if dt > 0 {
            let pct = ((dt.saturating_sub(di)) as f64 / dt as f64) * 100.0;
            Some((pct * 10.0).round() / 10.0)
        } else {
            None
        }
    } else {
        None
    };
    *prev = Some((total, idle));
    res
}

/// On-demand system memory usage from `/proc/meminfo` (only read when Web UI is open).
fn read_system_mem() -> (u64, u64, f64) {
    let Ok(raw) = std::fs::read_to_string("/proc/meminfo") else {
        return (0, 0, 0.0);
    };
    let mut total = 0u64;
    let mut avail = None;
    let mut free = 0u64;
    let mut buffers = 0u64;
    let mut cached = 0u64;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let key = parts.next().unwrap_or("");
        let val = parts
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        match key {
            "MemTotal:" => total = val,
            "MemAvailable:" => avail = Some(val),
            "MemFree:" => free = val,
            "Buffers:" => buffers = val,
            "Cached:" => cached = val,
            _ => {}
        }
    }
    let available = avail.unwrap_or_else(|| free.saturating_add(buffers).saturating_add(cached));
    let used = total.saturating_sub(available);
    let pct = if total > 0 {
        ((used as f64 / total as f64) * 1000.0).round() / 10.0
    } else {
        0.0
    };
    (total, used, pct)
}

fn parse_thermal_temp_c(raw: &str) -> Option<f64> {
    let v = raw.trim().parse::<f64>().ok()?;
    if !v.is_finite() {
        return None;
    }
    // Linux thermal/hwmon sysfs typically reports millidegrees Celsius (e.g. 45200).
    let c = if v >= 1000.0 { v / 1000.0 } else { v };
    if c <= 0.0 || c > 150.0 {
        return None;
    }
    Some((c * 10.0).round() / 10.0)
}

fn get_system_cpu_cores() -> usize {
    static CORES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CORES.get_or_init(|| {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    })
}

fn is_cpu_thermal_label(label: &str) -> bool {
    let lower = label.trim().to_ascii_lowercase();
    ["cpu", "soc", "tsens", "core", "pkg", "ap"]
        .iter()
        .any(|kw| lower.contains(kw))
}

fn parse_proc_tempsensor(raw: &str) -> Option<f64> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("temper value:") {
            return parse_thermal_temp_c(rest);
        }
    }
    None
}

/// On-demand CPU/SoC temperature from Linux sysfs (`thermal_zone`/`hwmon`) or ZTE `/proc/tempsensor`.
fn read_system_cpu_temp_c() -> Option<f64> {
    if let Ok(raw) = std::fs::read_to_string("/proc/tempsensor") {
        if let Some(temp_c) = parse_proc_tempsensor(&raw) {
            return Some(temp_c);
        }
    }

    if let Ok(entries) = std::fs::read_dir("/sys/class/thermal") {
        let mut fallback = None;
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().starts_with("thermal_zone") {
                continue;
            }
            let dir = entry.path();
            let Ok(temp_raw) = std::fs::read_to_string(dir.join("temp")) else {
                continue;
            };
            let Some(temp_c) = parse_thermal_temp_c(&temp_raw) else {
                continue;
            };
            let kind = std::fs::read_to_string(dir.join("type")).unwrap_or_default();
            if is_cpu_thermal_label(&kind) {
                return Some(temp_c);
            }
            if fallback.is_none() {
                fallback = Some(temp_c);
            }
        }
        if fallback.is_some() {
            return fallback;
        }
    }

    if let Ok(entries) = std::fs::read_dir("/sys/class/hwmon") {
        let mut fallback = None;
        for entry in entries.flatten() {
            let dir = entry.path();
            let hw_name = std::fs::read_to_string(dir.join("name")).unwrap_or_default();
            let Ok(files) = std::fs::read_dir(&dir) else {
                continue;
            };
            for file in files.flatten() {
                let fname = file.file_name();
                let fname = fname.to_string_lossy();
                if !(fname.starts_with("temp") && fname.ends_with("_input")) {
                    continue;
                }
                let Ok(temp_raw) = std::fs::read_to_string(file.path()) else {
                    continue;
                };
                let Some(temp_c) = parse_thermal_temp_c(&temp_raw) else {
                    continue;
                };
                let label_path = dir.join(fname.replace("_input", "_label"));
                let label = std::fs::read_to_string(label_path).unwrap_or_default();
                if is_cpu_thermal_label(&label) || is_cpu_thermal_label(&hw_name) {
                    return Some(temp_c);
                }
                if fallback.is_none() {
                    fallback = Some(temp_c);
                }
            }
        }
        return fallback;
    }

    None
}

fn parse_loadavg_1m(raw: &str) -> Option<f64> {
    let v = raw.split_whitespace().next()?.parse::<f64>().ok()?;
    if !v.is_finite() || v < 0.0 {
        return None;
    }
    Some((v * 100.0).round() / 100.0)
}

/// On-demand 1-minute system load average from `/proc/loadavg`.
fn read_system_load_1m() -> Option<f64> {
    let raw = std::fs::read_to_string("/proc/loadavg").ok()?;
    parse_loadavg_1m(&raw)
}

fn extract_session_cookie(req_head: &str) -> Option<String> {
    for line in req_head.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("cookie") {
                for pair in v.split(';') {
                    if let Some((ck, cv)) = pair.trim().split_once('=') {
                        if ck.trim() == SESSION_COOKIE_NAME {
                            return Some(cv.trim().to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

pub async fn run_web_server(listener: TcpListener, state: Arc<AppState>) -> io::Result<()> {
    let listen_addr = listener.local_addr()?;
    eprintln!(
        "[web] dashboard listening on http://{} (LAN IPv4 only)",
        listen_addr
    );

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[web] accept error: {}", e);
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
        };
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
    write_response_with_cookie(stream, status, content_type, body, None).await
}

async fn write_redirect(stream: &mut TcpStream, location: &str) -> io::Result<()> {
    let hdr = format!(
        "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        location
    );
    stream.write_all(hdr.as_bytes()).await?;
    stream.flush().await
}

async fn write_response_with_cookie(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    set_cookie: Option<&str>,
) -> io::Result<()> {
    let cookie_line = match set_cookie {
        Some(c) => format!("Set-Cookie: {}\r\n", c),
        None => String::new(),
    };
    let hdr = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}Connection: close\r\nCache-Control: no-store\r\n\r\n",
        status,
        content_type,
        body.len(),
        cookie_line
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
    let raw_path = first.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or(raw_path);
    let body = &buf[end..buf.len().min(end + content_len)];
    let sid = extract_session_cookie(&req_head);
    let authed = sid
        .as_deref()
        .map(|t| state.validate_session(t))
        .unwrap_or(false);

    // Public endpoints (static assets, login, auth status) and authenticated UI pages
    if method == "GET" {
        if let Some((content_type, asset_bytes)) = templates::lookup_asset(path) {
            return write_response(&mut stream, "200 OK", content_type, asset_bytes).await;
        }
        if path == "/login" {
            if authed {
                return write_redirect(&mut stream, "/").await;
            }
            if let Some(html) = templates::render_page("/login") {
                return write_response(
                    &mut stream,
                    "200 OK",
                    "text/html; charset=utf-8",
                    html.as_bytes(),
                )
                .await;
            }
        }
        if templates::is_page_route(path) {
            if !authed {
                let loc = templates::build_login_redirect(raw_path);
                return write_redirect(&mut stream, &loc).await;
            }
            if let Some(html) = templates::render_page(path) {
                return write_response(
                    &mut stream,
                    "200 OK",
                    "text/html; charset=utf-8",
                    html.as_bytes(),
                )
                .await;
            }
        }
    }

    match (method, path) {
        ("GET", "/api/auth/status") => {
            let j = serde_json::json!({
                "authenticated": authed,
                "is_default_password": state.is_default_password()
            })
            .to_string();
            return write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await;
        }
        ("POST", "/api/auth/login") => {
            return match serde_json::from_slice::<LoginReq>(body) {
                Ok(req) => {
                    if state.verify_admin_password(&req.password) {
                        let token = state.create_session();
                        let cookie = format!(
                            "{}={}; Path=/; HttpOnly; SameSite=Lax",
                            SESSION_COOKIE_NAME, token
                        );
                        let j = serde_json::json!({
                            "ok": true,
                            "is_default_password": state.is_default_password()
                        })
                        .to_string();
                        write_response_with_cookie(
                            &mut stream,
                            "200 OK",
                            "application/json",
                            j.as_bytes(),
                            Some(&cookie),
                        )
                        .await
                    } else {
                        let j = serde_json::json!({"ok": false, "error": "密码错误"}).to_string();
                        write_response(
                            &mut stream,
                            "401 Unauthorized",
                            "application/json",
                            j.as_bytes(),
                        )
                        .await
                    }
                }
                Err(e) => {
                    let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
            };
        }
        ("POST", "/api/auth/logout") => {
            if let Some(ref t) = sid {
                state.revoke_session(t);
            }
            let cookie = format!(
                "{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
                SESSION_COOKIE_NAME
            );
            return write_response_with_cookie(
                &mut stream,
                "200 OK",
                "application/json",
                br#"{"ok":true}"#,
                Some(&cookie),
            )
            .await;
        }
        _ => {}
    }

    // All remaining /api/* endpoints require valid login session
    if !authed {
        return write_response(
            &mut stream,
            "401 Unauthorized",
            "application/json",
            br#"{"ok":false,"error":"unauthorized"}"#,
        )
        .await;
    }

    match (method, path) {
        ("POST", "/api/auth/password") => match serde_json::from_slice::<ChangePasswordReq>(body) {
            Ok(req) => match state.change_admin_password(&req.old_password, &req.new_password) {
                Ok(()) => {
                    state.persist_state();
                    write_response(&mut stream, "200 OK", "application/json", br#"{"ok":true}"#)
                        .await
                }
                Err(msg) => {
                    let j = serde_json::json!({"ok": false, "error": msg}).to_string();
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
            },
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    j.as_bytes(),
                )
                .await
            }
        },
        ("GET", "/api/status") => {
            let (rss_kb, cpu_affinity) = read_proc_status();
            let sys_cpu_percent = read_system_cpu_percent(&state);
            let sys_cpu_temp_c = read_system_cpu_temp_c();
            let sys_load_1m = read_system_load_1m();
            let sys_cpu_cores = get_system_cpu_cores();
            let (sys_mem_total_kb, sys_mem_used_kb, sys_mem_percent) = read_system_mem();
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
                    protocol: n.protocol.clone(),
                    transport: n.transport_label(),
                    supported: n.supported,
                    active: n.tag == active_tag,
                    latency_ms: lats.get(&n.tag).copied(),
                    source_sub: n.source_sub.clone(),
                    ip_preference: n.ip_preference,
                })
                .collect();
            let outbound_groups = state.get_outbound_groups();
            let subscriptions = state.get_subscriptions();
            let groups = state.rules.get_groups();
            let duplicate_domains = find_duplicate_domains(&groups);
            let total_domains = state.rules.total_domains();
            let ip_groups = state.ip_rules.get_groups();
            let duplicate_cidrs = find_duplicate_cidrs(&ip_groups);
            let total_cidrs = state.ip_rules.total_cidrs();
            let (with_logs, log_limit) = parse_status_log_params(raw_path);
            let recent: Vec<ConnRecord> = if with_logs {
                state.renew_conn_capture(log_limit);
                state
                    .recent_conns
                    .read()
                    .unwrap()
                    .iter()
                    .rev()
                    .take(log_limit)
                    .cloned()
                    .collect()
            } else {
                if !state.is_conn_capture_active()
                    && state.recent_conns_lease_until_ms.load(Ordering::Relaxed) != 0
                {
                    state.pause_conn_capture();
                }
                Vec::new()
            };
            let logs_capturing = state.is_conn_capture_active();
            let resp = StatusResponse {
                version: crate::VERSION,
                release_time: crate::RELEASE_TIME,
                uptime_secs: state.started_at.elapsed().as_secs(),
                active_conns: state.active_conns.load(Ordering::Relaxed),
                total_conns: state.total_conns.load(Ordering::Relaxed),
                failed_conns: state.failed_conns.load(Ordering::Relaxed),
                bytes_up: state.bytes_up.load(Ordering::Relaxed),
                bytes_down: state.bytes_down.load(Ordering::Relaxed),
                fakeip_count: state.pool.count(),
                rss_kb,
                cpu_affinity,
                sys_cpu_percent,
                sys_cpu_temp_c,
                sys_load_1m,
                sys_cpu_cores,
                sys_mem_total_kb,
                sys_mem_used_kb,
                sys_mem_percent,
                is_default_password: state.is_default_password(),
                tproxy_enabled: state.tproxy_enabled.load(Ordering::Relaxed),
                mixed_enabled: state.mixed_enabled.load(Ordering::Relaxed),
                mixed_port: state.get_mixed_port(),
                mixed_listen_ip: state.mixed_listen_ip.to_string(),
                speedtest_target: state.get_speedtest_target(),
                ip_preference: state.get_ip_preference().as_str().to_string(),
                speedtest_progress: state.speedtest_progress.read().unwrap().clone(),
                active_node_tag: active_tag,
                nodes,
                outbound_groups,
                subscriptions,
                groups,
                duplicate_domains,
                total_domains,
                ip_groups,
                duplicate_cidrs,
                total_cidrs,
                logs_capturing,
                recent_conns: recent,
            };
            let json = serde_json::to_vec(&resp).unwrap_or_default();
            write_response(&mut stream, "200 OK", "application/json", &json).await
        }
        ("POST", "/api/logs/pause") => {
            state.pause_conn_capture();
            write_response(&mut stream, "200 OK", "application/json", br#"{"ok":true}"#).await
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
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
            },
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    j.as_bytes(),
                )
                .await
            }
        },
        ("POST", "/api/node/detail") => match serde_json::from_slice::<TagReq>(body) {
            Ok(req) => match state.find_node_by_tag(&req.tag) {
                Some(node) => {
                    let pretty = serde_json::to_string_pretty(&node.to_singbox_json())
                        .unwrap_or_else(|_| "{}".to_string());
                    let j = serde_json::json!({
                        "ok": true,
                        "tag": node.tag,
                        "json": pretty
                    })
                    .to_string();
                    write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
                }
                None => {
                    let j = serde_json::json!({"ok": false, "error": "未找到该节点"}).to_string();
                    write_response(
                        &mut stream,
                        "404 Not Found",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
            },
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    j.as_bytes(),
                )
                .await
            }
        },
        ("POST", "/api/node/update") => match serde_json::from_slice::<UpdateNodeReq>(body) {
            Ok(req) => match parse_nodes_import(&req.raw_json) {
                Ok(mut parsed) if parsed.len() == 1 => {
                    let updated = parsed.remove(0);
                    match state.update_node_by_tag(&req.original_tag, updated) {
                        Ok(()) => {
                            state.persist_state();
                            write_response(
                                &mut stream,
                                "200 OK",
                                "application/json",
                                br#"{"ok":true}"#,
                            )
                            .await
                        }
                        Err(msg) => {
                            let j = serde_json::json!({"ok": false, "error": msg}).to_string();
                            write_response(
                                &mut stream,
                                "400 Bad Request",
                                "application/json",
                                j.as_bytes(),
                            )
                            .await
                        }
                    }
                }
                Ok(_) => {
                    let j = serde_json::json!({
                        "ok": false,
                        "error": "节点详情编辑仅支持单个节点 JSON 对象"
                    })
                    .to_string();
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
                Err(msg) => {
                    let j = serde_json::json!({"ok": false, "error": msg}).to_string();
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
            },
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    j.as_bytes(),
                )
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
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
            },
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    j.as_bytes(),
                )
                .await
            }
        },
        ("POST", "/api/nodes/delete") => match serde_json::from_slice::<TagsReq>(body) {
            Ok(req) => match state.delete_nodes_by_tags(&req.tags) {
                Ok(deleted) => {
                    state.persist_state();
                    let j = serde_json::json!({"ok": true, "deleted": deleted}).to_string();
                    write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
                }
                Err(msg) => {
                    let j = serde_json::json!({"ok": false, "error": msg}).to_string();
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
            },
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    j.as_bytes(),
                )
                .await
            }
        },
        ("POST", "/api/nodes/import") => match serde_json::from_slice::<ImportNodesReq>(body) {
            Ok(req) => match parse_subscription_content(&req.raw) {
                Ok(parsed) => {
                    let mode = match req.mode.as_str() {
                        "overwrite" => "overwrite",
                        "skip" => "skip",
                        "coexist" => "coexist",
                        _ => "check",
                    };
                    let summary = state.import_nodes(parsed, mode);
                    if mode == "overwrite" || mode == "skip" || mode == "coexist" {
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
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
            },
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    j.as_bytes(),
                )
                .await
            }
        },
        ("POST", "/api/nodes/import-sub") => {
            match serde_json::from_slice::<ImportSubUrlReq>(body) {
                Ok(req) => {
                    let mode = match req.mode.as_str() {
                        "overwrite" => "overwrite",
                        "skip" => "skip",
                        "coexist" => "coexist",
                        _ => "check",
                    };
                    match fetch_and_parse_subscription(&req.url).await {
                        Ok(parsed) => {
                            let summary = state.import_nodes(parsed.nodes, mode);
                            if mode == "overwrite" || mode == "skip" || mode == "coexist" {
                                state.persist_state();
                            }
                            let j = serde_json::json!({
                                "ok": true,
                                "mode": mode,
                                "summary": summary
                            })
                            .to_string();
                            write_response(&mut stream, "200 OK", "application/json", j.as_bytes())
                                .await
                        }
                        Err(msg) => {
                            let j = serde_json::json!({"ok": false, "error": msg}).to_string();
                            write_response(
                                &mut stream,
                                "400 Bad Request",
                                "application/json",
                                j.as_bytes(),
                            )
                            .await
                        }
                    }
                }
                Err(e) => {
                    let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
            }
        }
        ("GET", "/api/subscriptions") => {
            let subscriptions = state.get_subscriptions();
            let j = serde_json::json!({"subscriptions": subscriptions}).to_string();
            write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
        }
        ("POST", "/api/subscriptions/save") => {
            match serde_json::from_slice::<SaveSubscriptionReq>(body) {
                Ok(req) => {
                    if req.subscription.url.trim().is_empty() {
                        let j = serde_json::json!({"ok": false, "error": "订阅地址不能为空"})
                            .to_string();
                        return write_response(
                            &mut stream,
                            "400 Bad Request",
                            "application/json",
                            j.as_bytes(),
                        )
                        .await;
                    }
                    let saved = state.upsert_subscription(req.subscription);
                    state.persist_state();
                    let subscriptions = state.get_subscriptions();
                    let j = serde_json::json!({
                        "ok": true,
                        "subscription": saved,
                        "subscriptions": subscriptions
                    })
                    .to_string();
                    write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
                }
                Err(e) => {
                    let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
            }
        }
        ("POST", "/api/subscriptions/delete") => match serde_json::from_slice::<SubIdReq>(body) {
            Ok(req) => {
                state.delete_subscription(&req.id);
                state.persist_state();
                let subscriptions = state.get_subscriptions();
                let j = serde_json::json!({"ok": true, "subscriptions": subscriptions}).to_string();
                write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
            }
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    j.as_bytes(),
                )
                .await
            }
        },
        ("POST", "/api/subscriptions/update") => match serde_json::from_slice::<SubIdReq>(body) {
            Ok(req) => {
                let sub_url = {
                    let subs = state.subscriptions.read().unwrap();
                    subs.iter().find(|s| s.id == req.id).map(|s| s.url.clone())
                };
                match sub_url {
                    Some(url) => {
                        let (fetched, userinfo) = match fetch_and_parse_subscription(&url).await {
                            Ok(res) => (Ok(res.nodes), res.userinfo),
                            Err(e) => (Err(e), None),
                        };
                        match state.apply_subscription_result(&req.id, fetched, userinfo) {
                            Ok(summary) => {
                                let subscriptions = state.get_subscriptions();
                                let j = serde_json::json!({
                                    "ok": true,
                                    "summary": summary,
                                    "subscriptions": subscriptions
                                })
                                .to_string();
                                write_response(
                                    &mut stream,
                                    "200 OK",
                                    "application/json",
                                    j.as_bytes(),
                                )
                                .await
                            }
                            Err(msg) => {
                                let subscriptions = state.get_subscriptions();
                                let j = serde_json::json!({
                                    "ok": false,
                                    "error": msg,
                                    "subscriptions": subscriptions
                                })
                                .to_string();
                                write_response(
                                    &mut stream,
                                    "400 Bad Request",
                                    "application/json",
                                    j.as_bytes(),
                                )
                                .await
                            }
                        }
                    }
                    None => {
                        let j = serde_json::json!({"ok": false, "error": "未找到订阅"}).to_string();
                        write_response(
                            &mut stream,
                            "404 Not Found",
                            "application/json",
                            j.as_bytes(),
                        )
                        .await
                    }
                }
            }
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    j.as_bytes(),
                )
                .await
            }
        },
        ("POST", "/api/ip-preference") => match serde_json::from_slice::<IpPreferenceReq>(body) {
            Ok(req) => match IpPreference::parse(&req.ip_preference) {
                Some(pref) => {
                    state.set_ip_preference(pref);
                    state.persist_state();
                    let j =
                        serde_json::json!({"ok": true, "ip_preference": pref.as_str()}).to_string();
                    write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
                }
                None => {
                    let j = serde_json::json!({
                        "ok": false,
                        "error": "无效的 IP 偏好（支持 auto / prefer_v4 / prefer_v6）"
                    })
                    .to_string();
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
            },
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    j.as_bytes(),
                )
                .await
            }
        },
        ("POST", "/api/node/ip-preference") => {
            match serde_json::from_slice::<NodeIpPreferenceReq>(body) {
                Ok(req) => {
                    let parsed = match req.ip_preference.as_deref().map(str::trim) {
                        None | Some("") | Some("inherit") => Ok(None),
                        Some(v) => IpPreference::parse(v).map(Some).ok_or_else(|| {
                            "无效的节点 IP 偏好（支持 inherit / auto / prefer_v4 / prefer_v6）"
                                .to_string()
                        }),
                    };
                    match parsed {
                        Ok(pref) => match state.set_node_ip_preference(&req.tag, pref) {
                            Ok(()) => {
                                state.persist_state();
                                let j = serde_json::json!({
                                    "ok": true,
                                    "tag": req.tag,
                                    "ip_preference": pref.map(|p| p.as_str())
                                })
                                .to_string();
                                write_response(
                                    &mut stream,
                                    "200 OK",
                                    "application/json",
                                    j.as_bytes(),
                                )
                                .await
                            }
                            Err(msg) => {
                                let j = serde_json::json!({"ok": false, "error": msg}).to_string();
                                write_response(
                                    &mut stream,
                                    "404 Not Found",
                                    "application/json",
                                    j.as_bytes(),
                                )
                                .await
                            }
                        },
                        Err(msg) => {
                            let j = serde_json::json!({"ok": false, "error": msg}).to_string();
                            write_response(
                                &mut stream,
                                "400 Bad Request",
                                "application/json",
                                j.as_bytes(),
                            )
                            .await
                        }
                    }
                }
                Err(e) => {
                    let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
            }
        }
        ("POST", "/api/speedtest-target") => {
            match serde_json::from_slice::<SpeedtestTargetReq>(body) {
                Ok(req) => {
                    let norm = normalize_speedtest_target(&req.target);
                    state.set_speedtest_target(norm);
                    state.persist_state();
                    let j = serde_json::json!({"ok": true, "speedtest_target": norm}).to_string();
                    write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
                }
                Err(e) => {
                    let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
            }
        }
        ("POST", "/api/test") => {
            let req = serde_json::from_slice::<TestNodesReq>(body).unwrap_or_default();
            if let Some(ref target) = req.target {
                if !target.trim().is_empty() {
                    state.set_speedtest_target(target);
                    state.persist_state();
                }
            }
            let cur_prog = state.speedtest_progress.read().unwrap().clone();
            if cur_prog.running {
                let j = serde_json::json!({
                    "ok": true,
                    "already_running": true,
                    "progress": cur_prog
                })
                .to_string();
                return write_response(&mut stream, "200 OK", "application/json", j.as_bytes())
                    .await;
            }
            let target_id = state.get_speedtest_target();
            let global_pref = state.get_ip_preference();
            let tag_filter: Option<std::collections::HashSet<String>> =
                req.tags.map(|v| v.into_iter().collect());
            let nodes_to_test: Vec<_> = state
                .nodes
                .read()
                .unwrap()
                .iter()
                .filter(|n| {
                    n.supported
                        && tag_filter
                            .as_ref()
                            .map(|set| set.contains(&n.tag))
                            .unwrap_or(true)
                })
                .cloned()
                .collect();
            let total = nodes_to_test.len();
            if total == 0 {
                let j = serde_json::json!({"ok": true, "started": false, "total": 0}).to_string();
                return write_response(&mut stream, "200 OK", "application/json", j.as_bytes())
                    .await;
            }
            {
                let mut prog = state.speedtest_progress.write().unwrap();
                *prog = SpeedtestProgress {
                    running: true,
                    total,
                    completed: 0,
                    succeeded: 0,
                    failed: 0,
                    current_tag: String::new(),
                };
            }
            let st_bg = Arc::clone(&state);
            tokio::spawn(async move {
                let sem = Arc::new(tokio::sync::Semaphore::new(8));
                let mut handles = Vec::with_capacity(nodes_to_test.len());
                for node in nodes_to_test {
                    let st_item = Arc::clone(&st_bg);
                    let tid = target_id.clone();
                    let sem_c = Arc::clone(&sem);
                    handles.push(tokio::spawn(async move {
                        let _permit = sem_c.acquire_owned().await;
                        let tag = node.tag.clone();
                        let res =
                            test_node_latency_with_target_and_pref(&node, &tid, global_pref).await;
                        let ms = match res {
                            Ok(v) => v as i64,
                            Err(_) => -1,
                        };
                        st_item
                            .latencies_ms
                            .write()
                            .unwrap()
                            .insert(tag.clone(), ms);
                        {
                            let mut prog = st_item.speedtest_progress.write().unwrap();
                            prog.completed += 1;
                            if ms >= 0 {
                                prog.succeeded += 1;
                            } else {
                                prog.failed += 1;
                            }
                            prog.current_tag = tag;
                        }
                    }));
                }
                for h in handles {
                    let _ = h.await;
                }
                let mut prog = st_bg.speedtest_progress.write().unwrap();
                prog.running = false;
                prog.current_tag.clear();
            });
            let j = serde_json::json!({"ok": true, "started": true, "total": total}).to_string();
            write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
        }
        ("GET", "/api/outbound-groups") => {
            let outbound_groups = state.get_outbound_groups();
            let j = serde_json::json!({"outbound_groups": outbound_groups}).to_string();
            write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
        }
        ("POST", "/api/outbound-groups") => {
            match serde_json::from_slice::<UpdateOutboundGroupsReq>(body) {
                Ok(req) => {
                    state.set_outbound_groups(req.outbound_groups);
                    state.persist_state();
                    let saved = state.get_outbound_groups();
                    let j = serde_json::json!({"ok": true, "outbound_groups": saved}).to_string();
                    write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
                }
                Err(e) => {
                    let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
            }
        }
        ("POST", "/api/outbound-groups/test") => {
            let req = serde_json::from_slice::<TestOutboundGroupReq>(body).unwrap_or(
                TestOutboundGroupReq {
                    name: String::new(),
                },
            );
            let names: Vec<String> = if req.name.trim().is_empty() {
                state
                    .get_outbound_groups()
                    .into_iter()
                    .map(|g| g.name)
                    .collect()
            } else {
                vec![req.name.trim().to_string()]
            };
            let mut results = Vec::new();
            for name in names {
                if let Some(res) = run_urltest_for_group(&state, &name).await {
                    results.push(res);
                }
            }
            let j = serde_json::json!({"ok": true, "results": results}).to_string();
            write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
        }
        ("GET", "/api/groups") => {
            let groups = state.rules.get_groups();
            let duplicates = find_duplicate_domains(&groups);
            let j = serde_json::json!({"groups": groups, "duplicates": duplicates}).to_string();
            write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
        }
        ("POST", "/api/groups") => match serde_json::from_slice::<UpdateGroupsReq>(body) {
            Ok(req) => {
                state.rules.set_groups(req.groups);
                state.persist_state();
                let saved = state.rules.get_groups();
                let duplicates = find_duplicate_domains(&saved);
                let j = serde_json::json!({"ok": true, "duplicates": duplicates}).to_string();
                write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
            }
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    j.as_bytes(),
                )
                .await
            }
        },
        ("GET", "/api/ip-groups") => {
            let ip_groups = state.ip_rules.get_groups();
            let duplicates = find_duplicate_cidrs(&ip_groups);
            let j =
                serde_json::json!({"ip_groups": ip_groups, "duplicates": duplicates}).to_string();
            write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
        }
        ("POST", "/api/ip-groups") => match serde_json::from_slice::<UpdateIpGroupsReq>(body) {
            Ok(req) => {
                let invalid_cidrs = collect_invalid_cidrs(&req.ip_groups);
                state.ip_rules.set_groups(req.ip_groups);
                state.reconcile_domain_groups();
                state.persist_state();
                if state.tproxy_enabled.load(Ordering::Relaxed) {
                    if let Err(msg) = apply_tproxy_rules(&state) {
                        let actual = is_tproxy_enabled(state.tproxy_lan_if());
                        state.tproxy_enabled.store(actual, Ordering::Relaxed);
                        let j = serde_json::json!({"ok": false, "error": msg, "tproxy_enabled": actual}).to_string();
                        return write_response(
                            &mut stream,
                            "500 Internal Server Error",
                            "application/json",
                            j.as_bytes(),
                        )
                        .await;
                    }
                }
                let saved = state.ip_rules.get_groups();
                let duplicates = find_duplicate_cidrs(&saved);
                let j = serde_json::json!({
                    "ok": true,
                    "ip_groups": saved,
                    "duplicates": duplicates,
                    "invalid_cidrs": invalid_cidrs
                })
                .to_string();
                write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
            }
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    j.as_bytes(),
                )
                .await
            }
        },
        ("POST", "/api/check-ip") => match serde_json::from_slice::<CheckIpReq>(body) {
            Ok(req) => match state.check_ip(&req.ip) {
                Ok(res) => {
                    let j = serde_json::json!({"ok": true, "result": res}).to_string();
                    write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
                }
                Err(msg) => {
                    let j = serde_json::json!({"ok": false, "error": msg}).to_string();
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
            },
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    j.as_bytes(),
                )
                .await
            }
        },
        ("POST", "/api/check-domain") => match serde_json::from_slice::<CheckDomainReq>(body) {
            Ok(req) => match state.check_domain(&req.domain) {
                Ok(res) => {
                    let j = serde_json::json!({"ok": true, "result": res}).to_string();
                    write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
                }
                Err(msg) => {
                    let j = serde_json::json!({"ok": false, "error": msg}).to_string();
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
            },
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    j.as_bytes(),
                )
                .await
            }
        },
        ("POST", "/api/test-domain-latency") => {
            match serde_json::from_slice::<TestDomainLatencyReq>(body) {
                Ok(req) => {
                    let domain = match normalize_check_domain(&req.domain) {
                        Some(d) if d.parse::<std::net::IpAddr>().is_err() => d,
                        _ => {
                            let j = serde_json::json!({
                                "ok": false,
                                "error": "请输入有效的域名（纯 IP 请使用 IP 分流诊断测速）"
                            })
                            .to_string();
                            return write_response(
                                &mut stream,
                                "400 Bad Request",
                                "application/json",
                                j.as_bytes(),
                            )
                            .await;
                        }
                    };
                    let mode = match TargetProbeMode::parse(req.mode.as_deref().unwrap_or("https"))
                    {
                        Ok(m) => m,
                        Err(msg) => {
                            let j = serde_json::json!({"ok": false, "error": msg}).to_string();
                            return write_response(
                                &mut stream,
                                "400 Bad Request",
                                "application/json",
                                j.as_bytes(),
                            )
                            .await;
                        }
                    };
                    let port = req.port.unwrap_or_else(|| mode.default_port());
                    if port == 0 {
                        let j = serde_json::json!({"ok": false, "error": "端口号必须大于 0"})
                            .to_string();
                        return write_response(
                            &mut stream,
                            "400 Bad Request",
                            "application/json",
                            j.as_bytes(),
                        )
                        .await;
                    }
                    let nodes = match resolve_target_nodes(&state, &req.tags) {
                        Ok(n) => n,
                        Err(msg) => {
                            let j = serde_json::json!({"ok": false, "error": msg}).to_string();
                            return write_response(
                                &mut stream,
                                "400 Bad Request",
                                "application/json",
                                j.as_bytes(),
                            )
                            .await;
                        }
                    };
                    let results = match execute_target_latency_with_cancel(
                        &state,
                        &mut stream,
                        req.test_id.as_deref(),
                        TargetAddr::Domain(domain.clone(), port),
                        mode,
                        nodes,
                    )
                    .await
                    {
                        Some(r) => r,
                        None => {
                            let j = serde_json::json!({
                                "ok": true,
                                "cancelled": true,
                                "domain": domain,
                                "mode": mode.as_str(),
                                "port": port,
                                "results": []
                            })
                            .to_string();
                            return write_response(
                                &mut stream,
                                "200 OK",
                                "application/json",
                                j.as_bytes(),
                            )
                            .await;
                        }
                    };
                    let j = serde_json::json!({
                        "ok": true,
                        "domain": domain,
                        "mode": mode.as_str(),
                        "port": port,
                        "results": results
                    })
                    .to_string();
                    write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
                }
                Err(e) => {
                    let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
            }
        }
        ("POST", "/api/test-ip-latency") => {
            match serde_json::from_slice::<TestIpLatencyReq>(body) {
                Ok(req) => {
                    let cleaned = req.ip.trim().trim_start_matches('[').trim_end_matches(']');
                    let ip: std::net::IpAddr = match cleaned.parse() {
                        Ok(v) => v,
                        Err(_) => {
                            let j = serde_json::json!({
                                "ok": false,
                                "error": "请输入有效的 IPv4 或 IPv6 地址"
                            })
                            .to_string();
                            return write_response(
                                &mut stream,
                                "400 Bad Request",
                                "application/json",
                                j.as_bytes(),
                            )
                            .await;
                        }
                    };
                    let mode = match TargetProbeMode::parse(req.mode.as_deref().unwrap_or("ssh")) {
                        Ok(m) => m,
                        Err(msg) => {
                            let j = serde_json::json!({"ok": false, "error": msg}).to_string();
                            return write_response(
                                &mut stream,
                                "400 Bad Request",
                                "application/json",
                                j.as_bytes(),
                            )
                            .await;
                        }
                    };
                    let port = req.port.unwrap_or_else(|| mode.default_port());
                    if port == 0 {
                        let j = serde_json::json!({"ok": false, "error": "端口号必须大于 0"})
                            .to_string();
                        return write_response(
                            &mut stream,
                            "400 Bad Request",
                            "application/json",
                            j.as_bytes(),
                        )
                        .await;
                    }
                    let nodes = match resolve_target_nodes(&state, &req.tags) {
                        Ok(n) => n,
                        Err(msg) => {
                            let j = serde_json::json!({"ok": false, "error": msg}).to_string();
                            return write_response(
                                &mut stream,
                                "400 Bad Request",
                                "application/json",
                                j.as_bytes(),
                            )
                            .await;
                        }
                    };
                    let results = match execute_target_latency_with_cancel(
                        &state,
                        &mut stream,
                        req.test_id.as_deref(),
                        TargetAddr::Ip(ip, port),
                        mode,
                        nodes,
                    )
                    .await
                    {
                        Some(r) => r,
                        None => {
                            let j = serde_json::json!({
                                "ok": true,
                                "cancelled": true,
                                "ip": ip.to_string(),
                                "mode": mode.as_str(),
                                "port": port,
                                "results": []
                            })
                            .to_string();
                            return write_response(
                                &mut stream,
                                "200 OK",
                                "application/json",
                                j.as_bytes(),
                            )
                            .await;
                        }
                    };
                    let j = serde_json::json!({
                        "ok": true,
                        "ip": ip.to_string(),
                        "mode": mode.as_str(),
                        "port": port,
                        "results": results
                    })
                    .to_string();
                    write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
                }
                Err(e) => {
                    let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
            }
        }
        ("POST", "/api/test-target/cancel") => {
            let req = serde_json::from_slice::<CancelTargetSpeedtestReq>(body).unwrap_or_default();
            let cancelled = state.cancel_target_speedtest(&req.test_id);
            let j = serde_json::json!({"ok": true, "cancelled": cancelled}).to_string();
            write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
        }
        ("POST", "/api/tproxy") => match serde_json::from_slice::<TproxyReq>(body) {
            Ok(req) => {
                if req.enabled {
                    match apply_tproxy_rules(&state) {
                        Ok(()) => {
                            let actual = is_tproxy_enabled(state.tproxy_lan_if());
                            state.tproxy_enabled.store(actual, Ordering::Relaxed);
                            let j = serde_json::json!({"ok": true, "tproxy_enabled": actual})
                                .to_string();
                            write_response(&mut stream, "200 OK", "application/json", j.as_bytes())
                                .await
                        }
                        Err(msg) => {
                            let actual = is_tproxy_enabled(state.tproxy_lan_if());
                            state.tproxy_enabled.store(actual, Ordering::Relaxed);
                            let j = serde_json::json!({"ok": false, "error": msg, "tproxy_enabled": actual}).to_string();
                            write_response(
                                &mut stream,
                                "500 Internal Server Error",
                                "application/json",
                                j.as_bytes(),
                            )
                            .await
                        }
                    }
                } else {
                    disable_tproxy(state.tproxy_lan_if());
                    let actual = is_tproxy_enabled(state.tproxy_lan_if());
                    state.tproxy_enabled.store(actual, Ordering::Relaxed);
                    let j = serde_json::json!({"ok": true, "tproxy_enabled": actual}).to_string();
                    write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
                }
            }
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    j.as_bytes(),
                )
                .await
            }
        },
        ("POST", "/api/mixed") => match serde_json::from_slice::<TproxyReq>(body) {
            Ok(req) => match state.set_mixed_enabled(req.enabled).await {
                Ok(actual) => {
                    state.persist_state();
                    let j = serde_json::json!({
                        "ok": true,
                        "mixed_enabled": actual,
                        "mixed_port": state.get_mixed_port()
                    })
                    .to_string();
                    write_response(&mut stream, "200 OK", "application/json", j.as_bytes()).await
                }
                Err(msg) => {
                    let actual = state.mixed_enabled.load(Ordering::Relaxed);
                    let j = serde_json::json!({
                        "ok": false,
                        "error": msg,
                        "mixed_enabled": actual,
                        "mixed_port": state.get_mixed_port()
                    })
                    .to_string();
                    write_response(
                        &mut stream,
                        "500 Internal Server Error",
                        "application/json",
                        j.as_bytes(),
                    )
                    .await
                }
            },
            Err(e) => {
                let j = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    j.as_bytes(),
                )
                .await
            }
        },
        _ => write_response(&mut stream, "404 Not Found", "text/plain", b"not found").await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::{DomainRules, FakeIpPool};

    fn make_test_state() -> Arc<AppState> {
        let pool = Arc::new(FakeIpPool::new(
            std::net::Ipv4Addr::new(198, 19, 240, 0),
            4096,
        ));
        let rules = Arc::new(DomainRules::new(vec![]));
        Arc::new(AppState::new(
            vec![],
            vec![],
            vec![],
            None,
            "hash".to_string(),
            pool,
            rules,
            "br0".to_string(),
            15353,
            12345,
            2334,
            None,
        ))
    }

    async fn send_raw_http(state: Arc<AppState>, req: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_http(stream, state).await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        server.await.unwrap();
        String::from_utf8_lossy(&resp).to_string()
    }

    #[test]
    fn test_parse_thermal_and_loadavg() {
        assert_eq!(parse_thermal_temp_c("45200\n"), Some(45.2));
        assert_eq!(parse_thermal_temp_c("53\n"), Some(53.0));
        assert_eq!(parse_thermal_temp_c("-1000"), None);
        assert_eq!(parse_thermal_temp_c("0"), None);
        assert_eq!(parse_thermal_temp_c("200000"), None);
        assert_eq!(parse_thermal_temp_c("not-a-number"), None);

        assert!(is_cpu_thermal_label("cpu-thermal"));
        assert!(is_cpu_thermal_label("tsens_tz_sensor0"));
        assert!(!is_cpu_thermal_label("iwlwifi_1"));

        assert_eq!(parse_loadavg_1m("0.42 0.31 0.25 1/128 999\n"), Some(0.42));
        assert_eq!(parse_loadavg_1m("1.236 0.50 0.20 1/50 10"), Some(1.24));
        assert_eq!(parse_loadavg_1m("-0.10 0.00 0.00"), None);
        assert_eq!(parse_loadavg_1m(""), None);

        let zte_proc =
            "power:on\n\nvoltage:878 (mV)\n\ntemper value: 58\ntemper dout: 469 (0x1d5)\n";
        assert_eq!(parse_proc_tempsensor(zte_proc), Some(58.0));
        assert_eq!(parse_proc_tempsensor("power:off\n"), None);
    }

    #[tokio::test]
    async fn test_api_status_includes_system_metrics() {
        let state = make_test_state();
        state.bytes_up.store(12_345, Ordering::Relaxed);
        state.bytes_down.store(67_890, Ordering::Relaxed);

        let unauthed = send_raw_http(
            Arc::clone(&state),
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(unauthed.starts_with("HTTP/1.1 401 Unauthorized\r\n"));

        let sid = state.create_session();
        let req = format!(
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\nCookie: {}={}\r\n\r\n",
            SESSION_COOKIE_NAME, sid
        );
        let resp = send_raw_http(Arc::clone(&state), &req).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        let (_, body) = resp.split_once("\r\n\r\n").expect("http body");
        let v: serde_json::Value = serde_json::from_str(body).expect("valid status json");

        assert_eq!(v["version"], crate::VERSION);
        assert_eq!(v["release_time"], crate::RELEASE_TIME);
        assert_eq!(v["bytes_up"], 12_345);
        assert_eq!(v["bytes_down"], 67_890);
        assert!(v.get("sys_cpu_percent").is_some());
        assert!(v.get("sys_cpu_temp_c").is_some());
        assert!(v.get("sys_load_1m").is_some());
        assert!(v["sys_mem_total_kb"].is_u64());
        assert!(v["sys_mem_used_kb"].is_u64());
        assert!(v["sys_mem_percent"].is_f64());
        assert!(v["rss_kb"].is_u64());
        assert_eq!(v["logs_capturing"], false);
        assert_eq!(v["recent_conns"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn test_api_status_logs_on_demand_and_pause() {
        let state = make_test_state();
        let sid = state.create_session();

        // 1. Default /api/status without logs=1 does not enable capture
        state.push_conn(
            "tproxy",
            "192.168.0.5".into(),
            "ignored.example.com:443".into(),
            "__default__".into(),
            "N1".into(),
            "ok".into(),
        );
        assert!(state.recent_conns.read().unwrap().is_empty());

        // 2. Request with logs=1&log_limit=10 enables capture and returns logs
        let req_logs = format!(
            "GET /api/status?logs=1&log_limit=10 HTTP/1.1\r\nHost: localhost\r\nCookie: {}={}\r\n\r\n",
            SESSION_COOKIE_NAME, sid
        );
        let resp = send_raw_http(Arc::clone(&state), &req_logs).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        let (_, body) = resp.split_once("\r\n\r\n").expect("http body");
        let v: serde_json::Value = serde_json::from_str(body).expect("json");
        assert_eq!(v["logs_capturing"], true);

        for i in 0..15 {
            state.push_conn(
                "tproxy",
                "192.168.0.5".into(),
                format!("site{}.example.com:443", i),
                "__default__".into(),
                "N1".into(),
                "ok".into(),
            );
        }
        let resp2 = send_raw_http(Arc::clone(&state), &req_logs).await;
        let (_, body2) = resp2.split_once("\r\n\r\n").expect("http body");
        let v2: serde_json::Value = serde_json::from_str(body2).expect("json");
        let arr = v2["recent_conns"].as_array().unwrap();
        assert_eq!(arr.len(), 10);
        assert_eq!(arr[0]["target"], "site14.example.com:443");

        // 3. POST /api/logs/pause stops capture and frees buffer immediately
        let req_pause = format!(
            "POST /api/logs/pause HTTP/1.1\r\nHost: localhost\r\nCookie: {}={}\r\nContent-Length: 0\r\n\r\n",
            SESSION_COOKIE_NAME, sid
        );
        let resp_pause = send_raw_http(Arc::clone(&state), &req_pause).await;
        assert!(resp_pause.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(!state.is_conn_capture_active());
        assert!(state.recent_conns.read().unwrap().is_empty());
    }

    #[test]
    fn test_extract_session_cookie() {
        let headers = "GET / HTTP/1.1\r\nHost: localhost\r\nCookie: foo=bar; zxproxy_sid=tok123; baz=1\r\n\r\n";
        assert_eq!(extract_session_cookie(headers).as_deref(), Some("tok123"));
        assert_eq!(extract_session_cookie("GET / HTTP/1.1\r\n\r\n"), None);
    }

    #[tokio::test]
    async fn test_http_routing_and_auth_redirects() {
        let state = make_test_state();

        let resp_root = send_raw_http(
            Arc::clone(&state),
            "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(resp_root.starts_with("HTTP/1.1 302 Found\r\n"));
        assert!(resp_root.contains("Location: /login\r\n"));

        let resp_nodes = send_raw_http(
            Arc::clone(&state),
            "GET /nodes HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(resp_nodes.starts_with("HTTP/1.1 302 Found\r\n"));
        assert!(resp_nodes.contains("Location: /login?next=/nodes\r\n"));

        let resp_login = send_raw_http(
            Arc::clone(&state),
            "GET /login HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(resp_login.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp_login.contains("Content-Type: text/html; charset=utf-8\r\n"));
        assert!(resp_login.contains("id=\"login-pw\""));

        let resp_css = send_raw_http(
            Arc::clone(&state),
            "GET /assets/app.css HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(resp_css.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp_css.contains("Content-Type: text/css; charset=utf-8\r\n"));

        let sid = state.create_session();
        let resp_authed_nodes = send_raw_http(
            Arc::clone(&state),
            &format!(
                "GET /nodes HTTP/1.1\r\nHost: localhost\r\nCookie: {}={}\r\n\r\n",
                SESSION_COOKIE_NAME, sid
            ),
        )
        .await;
        assert!(resp_authed_nodes.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp_authed_nodes.contains("id=\"tab-nodes\""));

        let resp_authed_login = send_raw_http(
            Arc::clone(&state),
            &format!(
                "GET /login HTTP/1.1\r\nHost: localhost\r\nCookie: {}={}\r\n\r\n",
                SESSION_COOKIE_NAME, sid
            ),
        )
        .await;
        assert!(resp_authed_login.starts_with("HTTP/1.1 302 Found\r\n"));
        assert!(resp_authed_login.contains("Location: /\r\n"));

        let resp_404 = send_raw_http(
            Arc::clone(&state),
            &format!(
                "GET /nonexistent HTTP/1.1\r\nHost: localhost\r\nCookie: {}={}\r\n\r\n",
                SESSION_COOKIE_NAME, sid
            ),
        )
        .await;
        assert!(resp_404.starts_with("HTTP/1.1 404 Not Found\r\n"));
    }

    #[tokio::test]
    async fn test_ip_groups_api_and_check_ip() {
        let state = make_test_state();
        let parsed = parse_nodes_import("socks://127.0.0.1:1080#N1").unwrap();
        assert!(!parsed.is_empty());
        state.nodes.write().unwrap().extend(parsed);
        let sid = state.create_session();

        let body = serde_json::json!({
            "ip_groups": [{
                "name": "Telegram",
                "outbound": "__default__",
                "cidrs": ["149.154.160.0/20", "2001:67c:4e8::/48", "invalid-text", "999.999.1.1/24"],
                "fallback": "direct"
            }]
        })
        .to_string();

        let post_req = format!(
            "POST /api/ip-groups HTTP/1.1\r\nHost: localhost\r\nCookie: {}={}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            SESSION_COOKIE_NAME,
            sid,
            body.len(),
            body
        );
        let resp_post = send_raw_http(Arc::clone(&state), &post_req).await;
        assert!(resp_post.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp_post.contains("\"ok\":true"));
        assert!(resp_post.contains("invalid-text"));
        assert!(resp_post.contains("999.999.1.1/24"));
        assert_eq!(state.ip_rules.total_cidrs(), 2);

        let chk_body = serde_json::json!({"ip": "2001:67c:4e8::5"}).to_string();
        let chk_req = format!(
            "POST /api/check-ip HTTP/1.1\r\nHost: localhost\r\nCookie: {}={}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            SESSION_COOKIE_NAME,
            sid,
            chk_body.len(),
            chk_body
        );
        let resp_chk = send_raw_http(Arc::clone(&state), &chk_req).await;
        assert!(resp_chk.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp_chk.contains("\"action\":\"proxy\""));
        assert!(resp_chk.contains("Telegram"));

        let get_req = format!(
            "GET /api/ip-groups HTTP/1.1\r\nHost: localhost\r\nCookie: {}={}\r\n\r\n",
            SESSION_COOKIE_NAME, sid
        );
        let resp_get = send_raw_http(Arc::clone(&state), &get_req).await;
        assert!(resp_get.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp_get.contains("149.154.160.0/20"));
    }

    #[tokio::test]
    async fn test_api_test_single_and_batch_tags_filter() {
        let state = make_test_state();
        let parsed =
            crate::parser::parse_nodes_import("socks://127.0.0.1:1#N-A\nsocks://127.0.0.1:2#N-B")
                .expect("parse mock nodes");
        *state.nodes.write().unwrap() = parsed;
        let sid = state.create_session();

        // Unknown tag -> 0 nodes started
        let empty_body = serde_json::json!({"tags": ["MISSING"]}).to_string();
        let req_empty = format!(
            "POST /api/test HTTP/1.1\r\nHost: localhost\r\nCookie: {}={}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            SESSION_COOKIE_NAME,
            sid,
            empty_body.len(),
            empty_body
        );
        let resp_empty = send_raw_http(Arc::clone(&state), &req_empty).await;
        assert!(resp_empty.contains("\"started\":false"));
        assert!(resp_empty.contains("\"total\":0"));

        // Single tag -> total: 1
        let single_body = serde_json::json!({"tags": ["N-A"]}).to_string();
        let req_single = format!(
            "POST /api/test HTTP/1.1\r\nHost: localhost\r\nCookie: {}={}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            SESSION_COOKIE_NAME,
            sid,
            single_body.len(),
            single_body
        );
        let resp_single = send_raw_http(Arc::clone(&state), &req_single).await;
        assert!(resp_single.contains("\"started\":true"));
        assert!(resp_single.contains("\"total\":1"));

        // Wait briefly for background task to finish (port 1 fails immediately)
        for _ in 0..40 {
            if !state.speedtest_progress.read().unwrap().running {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(!state.speedtest_progress.read().unwrap().running);

        // Batch tags -> total: 2
        let batch_body = serde_json::json!({"tags": ["N-A", "N-B"]}).to_string();
        let req_batch = format!(
            "POST /api/test HTTP/1.1\r\nHost: localhost\r\nCookie: {}={}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            SESSION_COOKIE_NAME,
            sid,
            batch_body.len(),
            batch_body
        );
        let resp_batch = send_raw_http(Arc::clone(&state), &req_batch).await;
        assert!(resp_batch.contains("\"started\":true"));
        assert!(resp_batch.contains("\"total\":2"));
    }

    #[tokio::test]
    async fn test_api_domain_and_ip_target_latency() {
        let state = make_test_state();
        let sid = state.create_session();

        // Spawn mock HTTP server + mock SOCKS5 relay
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = http_listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await.unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let socks_http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_http_port = socks_http_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut client, _) = socks_http_listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            client.read_exact(&mut greet).await.unwrap();
            client.write_all(&[0x05, 0x00]).await.unwrap();
            let mut hdr = [0u8; 4];
            client.read_exact(&mut hdr).await.unwrap();
            if hdr[3] == 0x03 {
                let mut len = [0u8; 1];
                client.read_exact(&mut len).await.unwrap();
                let mut rest = vec![0u8; len[0] as usize + 2];
                client.read_exact(&mut rest).await.unwrap();
            }
            let mut upstream = TcpStream::connect(("127.0.0.1", http_port)).await.unwrap();
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });

        // Spawn mock SSH server + mock SOCKS5 relay
        let ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssh_port = ssh_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = ssh_listener.accept().await.unwrap();
            s.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await.unwrap();
        });
        let socks_ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_ssh_port = socks_ssh_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut client, _) = socks_ssh_listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            client.read_exact(&mut greet).await.unwrap();
            client.write_all(&[0x05, 0x00]).await.unwrap();
            let mut hdr = [0u8; 4];
            client.read_exact(&mut hdr).await.unwrap();
            if hdr[3] == 0x01 {
                let mut rest = [0u8; 6];
                client.read_exact(&mut rest).await.unwrap();
            }
            let mut upstream = TcpStream::connect(("127.0.0.1", ssh_port)).await.unwrap();
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });

        let nodes = parse_nodes_import(&format!(
            "socks://127.0.0.1:{}#S-HTTP\nsocks://127.0.0.1:{}#S-SSH",
            socks_http_port, socks_ssh_port
        ))
        .unwrap();
        *state.nodes.write().unwrap() = nodes;

        let post_json = |path: &str, body_val: serde_json::Value| {
            let body_str = body_val.to_string();
            format!(
                "POST {} HTTP/1.1\r\nHost: localhost\r\nCookie: {}={}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                path,
                SESSION_COOKIE_NAME,
                sid,
                body_str.len(),
                body_str
            )
        };

        // 1. Domain endpoint rejects pure IP
        let resp = send_raw_http(
            Arc::clone(&state),
            &post_json(
                "/api/test-domain-latency",
                serde_json::json!({"domain": "1.2.3.4", "mode": "http", "tags": ["S-HTTP"]}),
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"));

        // 2. Domain endpoint rejects unknown mode & empty tags
        let resp_bad_mode = send_raw_http(
            Arc::clone(&state),
            &post_json(
                "/api/test-domain-latency",
                serde_json::json!({"domain": "example.com", "mode": "ftp", "tags": ["S-HTTP"]}),
            ),
        )
        .await;
        assert!(resp_bad_mode.starts_with("HTTP/1.1 400 Bad Request"));

        let resp_no_tags = send_raw_http(
            Arc::clone(&state),
            &post_json(
                "/api/test-domain-latency",
                serde_json::json!({"domain": "example.com", "mode": "http", "tags": []}),
            ),
        )
        .await;
        assert!(resp_no_tags.starts_with("HTTP/1.1 400 Bad Request"));

        // 3. Domain endpoint succeeds with HTTP probe
        let resp_dom_ok = send_raw_http(
            Arc::clone(&state),
            &post_json(
                "/api/test-domain-latency",
                serde_json::json!({
                    "domain": "https://Example.com/path",
                    "mode": "http",
                    "port": http_port,
                    "tags": ["S-HTTP", "S-HTTP"]
                }),
            ),
        )
        .await;
        assert!(
            resp_dom_ok.starts_with("HTTP/1.1 200 OK"),
            "{}",
            resp_dom_ok
        );
        assert!(
            resp_dom_ok.contains("\"domain\":\"example.com\""),
            "{}",
            resp_dom_ok
        );
        assert!(
            resp_dom_ok.contains("\"tag\":\"S-HTTP\""),
            "{}",
            resp_dom_ok
        );
        assert!(resp_dom_ok.contains("\"ok\":true"), "{}", resp_dom_ok);

        // 4. IP endpoint rejects domain name
        let resp_ip_bad = send_raw_http(
            Arc::clone(&state),
            &post_json(
                "/api/test-ip-latency",
                serde_json::json!({"ip": "example.com", "mode": "ssh", "tags": ["S-SSH"]}),
            ),
        )
        .await;
        assert!(resp_ip_bad.starts_with("HTTP/1.1 400 Bad Request"));

        // 5. IP endpoint succeeds with SSH probe
        let resp_ip_ok = send_raw_http(
            Arc::clone(&state),
            &post_json(
                "/api/test-ip-latency",
                serde_json::json!({
                    "ip": "127.0.0.1",
                    "mode": "ssh",
                    "port": ssh_port,
                    "tags": ["S-SSH"]
                }),
            ),
        )
        .await;
        assert!(resp_ip_ok.starts_with("HTTP/1.1 200 OK"), "{}", resp_ip_ok);
        assert!(
            resp_ip_ok.contains("\"ip\":\"127.0.0.1\""),
            "{}",
            resp_ip_ok
        );
        assert!(resp_ip_ok.contains("\"tag\":\"S-SSH\""), "{}", resp_ip_ok);
        assert!(resp_ip_ok.contains("\"ok\":true"), "{}", resp_ip_ok);
    }

    #[tokio::test]
    async fn test_api_target_latency_cancel_aborts_inflight() {
        let state = make_test_state();
        let sid = state.create_session();

        let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_port = stall_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = stall_listener.accept().await {
                held.push(s);
            }
        });
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut client, _)) = socks_listener.accept().await {
                let mut greet = [0u8; 3];
                if client.read_exact(&mut greet).await.is_ok() {
                    let _ = client.write_all(&[0x05, 0x00]).await;
                    let mut hdr = [0u8; 4];
                    if client.read_exact(&mut hdr).await.is_ok() {
                        if hdr[3] == 0x01 {
                            let mut rest = [0u8; 6];
                            let _ = client.read_exact(&mut rest).await;
                        }
                        if let Ok(mut upstream) =
                            TcpStream::connect(("127.0.0.1", stall_port)).await
                        {
                            let _ = client
                                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                                .await;
                            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                        }
                    }
                }
            }
        });

        let nodes =
            parse_nodes_import(&format!("socks://127.0.0.1:{}#S-STALL", socks_port)).unwrap();
        *state.nodes.write().unwrap() = nodes;

        let body_str = serde_json::json!({
            "ip": "127.0.0.1",
            "mode": "ssh",
            "port": stall_port,
            "tags": ["S-STALL"],
            "test_id": "cancel-me-1"
        })
        .to_string();
        let req_str = format!(
            "POST /api/test-ip-latency HTTP/1.1\r\nHost: localhost\r\nCookie: {}={}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            SESSION_COOKIE_NAME,
            sid,
            body_str.len(),
            body_str
        );

        let st_bg = Arc::clone(&state);
        let test_task = tokio::spawn(async move { send_raw_http(st_bg, &req_str).await });

        for _ in 0..40 {
            if state
                .target_speedtest_cancels
                .lock()
                .unwrap()
                .contains_key("cancel-me-1")
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let cancel_body = serde_json::json!({"test_id": "cancel-me-1"}).to_string();
        let cancel_req = format!(
            "POST /api/test-target/cancel HTTP/1.1\r\nHost: localhost\r\nCookie: {}={}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            SESSION_COOKIE_NAME,
            sid,
            cancel_body.len(),
            cancel_body
        );
        let cancel_resp = send_raw_http(Arc::clone(&state), &cancel_req).await;
        assert!(cancel_resp.contains("\"cancelled\":1"), "{}", cancel_resp);

        let test_resp = tokio::time::timeout(std::time::Duration::from_secs(1), test_task)
            .await
            .expect("test should abort promptly after cancel")
            .unwrap();
        assert!(test_resp.contains("\"cancelled\":true"), "{}", test_resp);
        assert!(
            !state
                .target_speedtest_cancels
                .lock()
                .unwrap()
                .contains_key("cancel-me-1"),
            "guard should remove test_id after completion"
        );
    }

    #[tokio::test]
    async fn test_api_subscription_save_update_and_import_sub_fallback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Two flows (import-sub + subscriptions/update), each tries sing-box then v2rayN (4 requests).
            for _ in 0..4 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let is_singbox = req.contains("User-Agent: sing-box/1.10.0");

                let (body, extra_hdr) = if is_singbox {
                    ("port: 7890\nproxies:\n".to_string(), String::new())
                } else {
                    (
                        concat!(
                            "vless://00000000-0000-4000-8000-000000000004@198.51.100.30:443",
                            "?security=tls&type=ws&host=api-sub.example.com&sni=api-sub.example.com",
                            "&path=%2F%3Fed%3D2560#Sub-Node-1\n"
                        )
                        .to_string(),
                        "Subscription-Userinfo: upload=100; download=200; total=5000; expire=1900000000\r\n"
                            .to_string(),
                    )
                };

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                    extra_hdr,
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
                sock.shutdown().await.unwrap();
            }
        });

        let state = make_test_state();
        let sid = state.create_session();
        let sub_url = format!("http://{}/sub?token=demo&custom=1", addr);

        // 1. Test one-shot import-sub (does not save subscription)
        let import_body = serde_json::json!({
            "url": sub_url,
            "mode": "overwrite"
        })
        .to_string();
        let import_req = format!(
            "POST /api/nodes/import-sub HTTP/1.1\r\nHost: localhost\r\nCookie: {}={}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            SESSION_COOKIE_NAME,
            sid,
            import_body.len(),
            import_body
        );
        let import_resp = send_raw_http(Arc::clone(&state), &import_req).await;
        assert!(
            import_resp.starts_with("HTTP/1.1 200 OK"),
            "{}",
            import_resp
        );
        assert!(import_resp.contains("\"added\":1"), "{}", import_resp);
        assert!(state.get_subscriptions().is_empty());

        // 2. Test saving subscription + updating subscription
        let save_body = serde_json::json!({
            "subscription": {
                "id": "",
                "name": "Demo Sub",
                "url": sub_url,
                "dup_strategy": "overwrite",
                "schedule_mode": "off",
                "interval_secs": 86400,
                "daily_time": "04:00"
            }
        })
        .to_string();
        let save_req = format!(
            "POST /api/subscriptions/save HTTP/1.1\r\nHost: localhost\r\nCookie: {}={}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            SESSION_COOKIE_NAME,
            sid,
            save_body.len(),
            save_body
        );
        let save_resp = send_raw_http(Arc::clone(&state), &save_req).await;
        assert!(save_resp.starts_with("HTTP/1.1 200 OK"), "{}", save_resp);
        let sub_id = state.get_subscriptions()[0].id.clone();

        let upd_body = serde_json::json!({ "id": sub_id }).to_string();
        let upd_req = format!(
            "POST /api/subscriptions/update HTTP/1.1\r\nHost: localhost\r\nCookie: {}={}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            SESSION_COOKIE_NAME,
            sid,
            upd_body.len(),
            upd_body
        );
        let upd_resp = send_raw_http(Arc::clone(&state), &upd_req).await;
        assert!(upd_resp.starts_with("HTTP/1.1 200 OK"), "{}", upd_resp);
        assert!(upd_resp.contains("\"overwritten\":1"), "{}", upd_resp);
        let saved_sub = &state.get_subscriptions()[0];
        assert_eq!(saved_sub.last_status, "ok");
        assert_eq!(saved_sub.node_count, 1);
        assert!(saved_sub.userinfo.is_some());

        server.await.unwrap();
    }
}
