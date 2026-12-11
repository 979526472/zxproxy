use crate::config::{
    format_local_timestamp, hash_password, normalize_outbound_group, normalize_subscription,
    parse_daily_hm, save_state_atomic, verify_password, IpPreference, OutboundGroup, ProxyNode,
    SavedState, Subscription, SubscriptionUserInfo, MIN_URLTEST_INTERVAL_SECS,
};
use crate::protocol::vless::dial_tcp_with_pref;
use crate::protocol::{
    normalize_speedtest_target, test_node_latency_with_target_and_pref, ProxyStream, TargetAddr,
};
use crate::routing::{DomainRules, FakeIpPool, IpRules};
use crate::sys::{get_original_dst_v4, get_original_dst_v6, is_lan_ipv4};
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{
    copy_bidirectional_with_sizes, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf,
};
use tokio::net::{TcpListener, TcpStream};

/// Zero-lock, zero-allocation stream wrapper that increments atomic byte counters
/// and marks an activity flag as chunks flow through (no syscalls on hot path).
struct CountingStream<'a, S> {
    inner: S,
    up: &'a AtomicU64,
    down: &'a AtomicU64,
    activity: &'a AtomicBool,
}

impl<'a, S> CountingStream<'a, S> {
    fn new(inner: S, up: &'a AtomicU64, down: &'a AtomicU64, activity: &'a AtomicBool) -> Self {
        Self {
            inner,
            up,
            down,
            activity,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let n = buf.filled().len().saturating_sub(before);
            if n > 0 {
                self.up.fetch_add(n as u64, Ordering::Relaxed);
                self.activity.store(true, Ordering::Relaxed);
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                self.down.fetch_add(*n as u64, Ordering::Relaxed);
                self.activity.store(true, Ordering::Relaxed);
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub const OUTBOUND_GROUP_PREFIX: &str = "group:";
const CST_OFFSET_SECS: u64 = 8 * 3600;

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub const MAX_RECENT_CONNS: usize = 100;
/// Lease TTL for on-demand connection log capture (keeps capture active across brief tab switches).
pub const RECENT_CONNS_LEASE_TTL_MS: u64 = 120_000;

#[derive(Debug, Clone, Serialize)]
pub struct ConnRecord {
    pub id: u64,
    pub ts_secs: u64,
    pub ts_unix: u64,
    pub mode: String,
    pub peer: String,
    pub target: String,
    pub group: String,
    pub node: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportSummary {
    pub total: usize,
    pub added: usize,
    pub overwritten: usize,
    pub skipped: usize,
    pub new_tags: Vec<String>,
    pub duplicate_tags: Vec<String>,
    pub unsupported_tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainCheckResult {
    pub domain: String,
    /// "direct_group" | "proxy" | "unmatched_direct"
    pub action: String,
    pub matched_group: Option<String>,
    pub configured_outbound: String,
    pub resolved_node: Option<String>,
    pub dns_behavior: String,
    pub traffic_path: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct IpCheckResult {
    pub ip: String,
    /// "direct_group" | "proxy" | "private_direct" | "unmatched_direct"
    pub action: String,
    pub matched_group: Option<String>,
    pub configured_outbound: String,
    pub resolved_node: Option<String>,
    pub traffic_path: String,
    pub summary: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SpeedtestProgress {
    pub running: bool,
    pub total: usize,
    pub completed: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub current_tag: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupTestResult {
    pub group_name: String,
    pub selected: Option<String>,
    pub best_latency_ms: Option<i64>,
    pub tested: usize,
    pub last_tested_unix: u64,
}

pub enum RouteDecision {
    Direct(String),
    Proxy(Box<ProxyNode>, String),
}

pub struct AppState {
    pub started_at: Instant,
    pub lan_if: String,
    pub dns_port: u16,
    pub tcp_port: u16,
    pub tcp_v6_port: Option<u16>,
    pub mixed_listen_ip: std::net::IpAddr,
    pub mixed_port: AtomicU16,
    pub mixed_enabled: AtomicBool,
    pub mixed_task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub state_path: Option<String>,
    pub nodes: RwLock<Vec<ProxyNode>>,
    pub outbound_groups: RwLock<Vec<OutboundGroup>>,
    pub subscriptions: RwLock<Vec<Subscription>>,
    pub active_node_tag: RwLock<String>,
    pub admin_password_hash: RwLock<String>,
    pub speedtest_target: RwLock<String>,
    pub ip_preference: RwLock<IpPreference>,
    pub auth_sessions: RwLock<VecDeque<String>>,
    pub prev_cpu_stat: Mutex<Option<(u64, u64)>>,
    pub latencies_ms: RwLock<HashMap<String, i64>>,
    pub speedtest_progress: RwLock<SpeedtestProgress>,
    pub pool: Arc<FakeIpPool>,
    pub rules: Arc<DomainRules>,
    pub ip_rules: Arc<IpRules>,
    pub active_conns: AtomicU64,
    pub total_conns: AtomicU64,
    pub failed_conns: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub tproxy_enabled: AtomicBool,
    pub recent_conns: RwLock<VecDeque<ConnRecord>>,
    pub recent_conns_lease_until_ms: AtomicU64,
    pub recent_conns_limit: AtomicUsize,
    pub next_conn_id: AtomicU64,
    pub max_active_conns: u64,
    pub urltest_concurrency: usize,
    pub target_speedtest_cancels: Mutex<HashMap<String, Arc<tokio::sync::Notify>>>,
}

pub struct TargetSpeedtestGuard<'a> {
    state: &'a AppState,
    key: Option<String>,
}

impl Drop for TargetSpeedtestGuard<'_> {
    fn drop(&mut self) {
        if let Some(ref key) = self.key {
            if let Ok(mut map) = self.state.target_speedtest_cancels.lock() {
                map.remove(key);
            }
        }
    }
}

impl AppState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        nodes: Vec<ProxyNode>,
        outbound_groups: Vec<OutboundGroup>,
        subscriptions: Vec<Subscription>,
        default_tag: Option<String>,
        admin_password_hash: String,
        pool: Arc<FakeIpPool>,
        rules: Arc<DomainRules>,
        lan_if: String,
        dns_port: u16,
        tcp_port: u16,
        mixed_port: u16,
        state_path: Option<String>,
    ) -> Self {
        let active_tag = default_tag
            .filter(|t| nodes.iter().any(|n| n.tag == *t && n.supported))
            .or_else(|| nodes.iter().find(|n| n.supported).map(|n| n.tag.clone()))
            .unwrap_or_default();
        let norm_groups: Vec<OutboundGroup> = outbound_groups
            .into_iter()
            .map(|g| {
                let mut ng = normalize_outbound_group(g);
                if ng.group_mode == "static" && ng.static_nodes.is_empty() && !ng.members.is_empty()
                {
                    for m in &ng.members {
                        if let Some(n) = nodes.iter().find(|x| x.tag == *m) {
                            ng.static_nodes.push(n.clone());
                        }
                    }
                }
                ng
            })
            .collect();
        let norm_subs: Vec<Subscription> = subscriptions
            .into_iter()
            .map(normalize_subscription)
            .collect();
        Self {
            started_at: Instant::now(),
            lan_if,
            dns_port,
            tcp_port,
            tcp_v6_port: None,
            mixed_listen_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            mixed_port: AtomicU16::new(mixed_port),
            mixed_enabled: AtomicBool::new(false),
            mixed_task: tokio::sync::Mutex::new(None),
            state_path,
            nodes: RwLock::new(nodes),
            outbound_groups: RwLock::new(norm_groups),
            subscriptions: RwLock::new(norm_subs),
            active_node_tag: RwLock::new(active_tag),
            admin_password_hash: RwLock::new(admin_password_hash),
            speedtest_target: RwLock::new("google".to_string()),
            ip_preference: RwLock::new(IpPreference::default()),
            auth_sessions: RwLock::new(VecDeque::with_capacity(16)),
            prev_cpu_stat: Mutex::new(None),
            latencies_ms: RwLock::new(HashMap::new()),
            speedtest_progress: RwLock::new(SpeedtestProgress::default()),
            pool,
            rules,
            ip_rules: Arc::new(IpRules::new(Vec::new())),
            active_conns: AtomicU64::new(0),
            total_conns: AtomicU64::new(0),
            failed_conns: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            tproxy_enabled: AtomicBool::new(false),
            recent_conns: RwLock::new(VecDeque::new()),
            recent_conns_lease_until_ms: AtomicU64::new(0),
            recent_conns_limit: AtomicUsize::new(MAX_RECENT_CONNS),
            next_conn_id: AtomicU64::new(1),
            max_active_conns: MAX_ACTIVE_CONNS,
            urltest_concurrency: 8,
            target_speedtest_cancels: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_ip_rules(mut self, ip_rules: Arc<IpRules>, tcp_v6_port: Option<u16>) -> Self {
        self.ip_rules = ip_rules;
        self.tcp_v6_port = tcp_v6_port;
        self
    }

    pub fn with_mixed_listen_ip(mut self, ip: std::net::IpAddr) -> Self {
        self.mixed_listen_ip = ip;
        self
    }

    pub fn with_max_active_conns(mut self, max_conns: u64) -> Self {
        self.max_active_conns = max_conns.max(256);
        self
    }

    pub fn with_urltest_concurrency(mut self, concurrency: usize) -> Self {
        self.urltest_concurrency = concurrency.max(1);
        self
    }

    pub fn register_target_speedtest(
        &self,
        test_id: Option<&str>,
    ) -> (Arc<tokio::sync::Notify>, TargetSpeedtestGuard<'_>) {
        let notify = Arc::new(tokio::sync::Notify::new());
        let key = test_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        if let Some(ref k) = key {
            if let Ok(mut map) = self.target_speedtest_cancels.lock() {
                if let Some(prev) = map.insert(k.clone(), Arc::clone(&notify)) {
                    prev.notify_waiters();
                }
            }
        }
        (notify, TargetSpeedtestGuard { state: self, key })
    }

    pub fn cancel_target_speedtest(&self, test_id: &str) -> usize {
        let tid = test_id.trim();
        let mut map = match self.target_speedtest_cancels.lock() {
            Ok(g) => g,
            Err(_) => return 0,
        };
        if tid.is_empty() {
            let count = map.len();
            for (_, notify) in map.drain() {
                notify.notify_waiters();
            }
            count
        } else if let Some(notify) = map.remove(tid) {
            notify.notify_waiters();
            1
        } else {
            0
        }
    }

    /// Returns `Some(iface)` for gateway forwarding mode, or `None` for generic Linux host `OUTPUT` mode.
    pub fn tproxy_lan_if(&self) -> Option<&str> {
        let s = self.lan_if.trim();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }

    pub fn get_mixed_port(&self) -> u16 {
        self.mixed_port.load(Ordering::Relaxed)
    }

    /// Dynamically start or stop the `:2334` mixed HTTP/SOCKS5 proxy listener.
    pub async fn set_mixed_enabled(self: &Arc<Self>, enabled: bool) -> Result<bool, String> {
        let mut guard = self.mixed_task.lock().await;
        if enabled {
            if let Some(ref handle) = *guard {
                if !handle.is_finished() {
                    self.mixed_enabled.store(true, Ordering::Relaxed);
                    return Ok(true);
                }
            }
            let base_port = self.mixed_port.load(Ordering::Relaxed);
            let mut bound: Option<(TcpListener, SocketAddr)> = None;
            let mut last_err = None;
            for offset in 0..=10u16 {
                let Some(p) = base_port.checked_add(offset) else {
                    break;
                };
                let try_addr = SocketAddr::new(self.mixed_listen_ip, p);
                match TcpListener::bind(try_addr).await {
                    Ok(l) => {
                        bound = Some((l, try_addr));
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(e) => {
                        return Err(format!("绑定混合代理端口 {} 失败: {}", try_addr, e));
                    }
                }
            }
            let (listener, actual_addr) = bound.ok_or_else(|| {
                format!(
                    "混合代理端口 {}..={} 均已被占用 ({})",
                    base_port,
                    base_port.saturating_add(10),
                    last_err
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "addr in use".to_string())
                )
            })?;
            self.mixed_port.store(actual_addr.port(), Ordering::Relaxed);
            self.mixed_enabled.store(true, Ordering::Relaxed);
            let st = Arc::clone(self);
            let handle = tokio::spawn(async move {
                if let Err(e) = run_mixed_proxy(listener, st).await {
                    eprintln!("[mixed] fatal: {}", e);
                }
            });
            *guard = Some(handle);
            Ok(true)
        } else {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
            self.mixed_enabled.store(false, Ordering::Relaxed);
            Ok(false)
        }
    }

    pub fn verify_admin_password(&self, pw: &str) -> bool {
        let stored = self.admin_password_hash.read().unwrap();
        verify_password(pw, &stored)
    }

    pub fn is_default_password(&self) -> bool {
        self.admin_password_hash.read().unwrap().trim().is_empty()
    }

    pub fn change_admin_password(&self, old_pw: &str, new_pw: &str) -> Result<(), String> {
        if !self.verify_admin_password(old_pw) {
            return Err("当前密码不正确".to_string());
        }
        let trimmed = new_pw.trim();
        if trimmed.len() < 4 {
            return Err("新密码长度至少为 4 位".to_string());
        }
        let hashed = hash_password(trimmed);
        *self.admin_password_hash.write().unwrap() = hashed;
        Ok(())
    }

    pub fn create_session(&self) -> String {
        let mut raw = [0u8; 16];
        let _ = getrandom::getrandom(&mut raw);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut token = String::with_capacity(32);
        for b in raw {
            token.push(HEX[(b >> 4) as usize] as char);
            token.push(HEX[(b & 0x0f) as usize] as char);
        }
        let mut sessions = self.auth_sessions.write().unwrap();
        if sessions.len() >= 16 {
            sessions.pop_front();
        }
        sessions.push_back(token.clone());
        token
    }

    pub fn validate_session(&self, token: &str) -> bool {
        if token.is_empty() {
            return false;
        }
        self.auth_sessions
            .read()
            .unwrap()
            .iter()
            .any(|s| s == token)
    }

    pub fn revoke_session(&self, token: &str) {
        let mut sessions = self.auth_sessions.write().unwrap();
        sessions.retain(|s| s != token);
    }

    pub fn get_speedtest_target(&self) -> String {
        self.speedtest_target.read().unwrap().clone()
    }

    pub fn set_speedtest_target(&self, raw: &str) {
        *self.speedtest_target.write().unwrap() = normalize_speedtest_target(raw).to_string();
    }

    pub fn get_ip_preference(&self) -> IpPreference {
        *self.ip_preference.read().unwrap()
    }

    pub fn set_ip_preference(&self, pref: IpPreference) {
        *self.ip_preference.write().unwrap() = pref;
    }

    pub fn set_node_ip_preference(
        &self,
        tag: &str,
        pref: Option<IpPreference>,
    ) -> Result<(), String> {
        let mut nodes = self.nodes.write().unwrap();
        let node = nodes
            .iter_mut()
            .find(|n| n.tag == tag)
            .ok_or_else(|| format!("未找到节点 {}", tag))?;
        node.ip_preference = pref;
        Ok(())
    }

    pub fn persist_state(&self) {
        if let Some(ref path) = self.state_path {
            let saved = SavedState {
                active_node_tag: self.active_node_tag.read().unwrap().clone(),
                nodes: self.nodes.read().unwrap().clone(),
                groups: self.rules.get_groups(),
                ip_groups: self.ip_rules.get_groups(),
                outbound_groups: self.outbound_groups.read().unwrap().clone(),
                subscriptions: self.subscriptions.read().unwrap().clone(),
                admin_password_hash: self.admin_password_hash.read().unwrap().clone(),
                speedtest_target: self.speedtest_target.read().unwrap().clone(),
                ip_preference: *self.ip_preference.read().unwrap(),
                mixed_enabled: self.mixed_enabled.load(Ordering::Relaxed),
            };
            if let Err(e) = save_state_atomic(path, &saved) {
                eprintln!("[state] save {} failed: {}", path, e);
            }
        }
    }

    pub fn current_default_node(&self) -> Option<ProxyNode> {
        let tag = self.active_node_tag.read().unwrap().clone();
        let nodes = self.nodes.read().unwrap();
        nodes
            .iter()
            .find(|n| n.tag == tag && n.supported)
            .or_else(|| nodes.iter().find(|n| n.supported))
            .cloned()
    }

    pub fn find_supported_node(&self, tag: &str) -> Option<ProxyNode> {
        let nodes = self.nodes.read().unwrap();
        nodes.iter().find(|n| n.tag == tag && n.supported).cloned()
    }

    pub fn find_node_by_tag(&self, tag: &str) -> Option<ProxyNode> {
        let nodes = self.nodes.read().unwrap();
        nodes.iter().find(|n| n.tag == tag).cloned()
    }

    /// Replace an existing node by `original_tag`, cascading tag renames across all references.
    pub fn update_node_by_tag(&self, original_tag: &str, updated: ProxyNode) -> Result<(), String> {
        let new_tag = updated.tag.clone();
        {
            let mut nodes = self.nodes.write().unwrap();
            let pos = nodes
                .iter()
                .position(|n| n.tag == original_tag)
                .ok_or_else(|| format!("未找到节点: {}", original_tag))?;
            if new_tag != original_tag && nodes.iter().any(|n| n.tag == new_tag) {
                return Err(format!("节点名称「{}」已存在，请换一个名称", new_tag));
            }
            nodes[pos] = updated;
        }
        if new_tag != original_tag {
            {
                let mut active = self.active_node_tag.write().unwrap();
                if *active == original_tag {
                    *active = new_tag.clone();
                }
            }
            {
                let mut ogs = self.outbound_groups.write().unwrap();
                for g in ogs.iter_mut() {
                    for m in g.members.iter_mut() {
                        if *m == original_tag {
                            *m = new_tag.clone();
                        }
                    }
                    if g.selected.as_deref() == Some(original_tag) {
                        g.selected = Some(new_tag.clone());
                    }
                }
            }
            {
                let mut dgs = self.rules.get_groups();
                let mut changed = false;
                for dg in dgs.iter_mut() {
                    if dg.outbound == original_tag {
                        dg.outbound = new_tag.clone();
                        changed = true;
                    }
                }
                if changed {
                    self.rules.set_groups(dgs);
                }
            }
            let mut lats = self.latencies_ms.write().unwrap();
            if let Some(v) = lats.remove(original_tag) {
                lats.insert(new_tag, v);
            }
        }
        Ok(())
    }

    pub fn get_outbound_groups(&self) -> Vec<OutboundGroup> {
        self.outbound_groups.read().unwrap().clone()
    }

    pub fn set_outbound_groups(&self, incoming: Vec<OutboundGroup>) {
        let existing = self.outbound_groups.read().unwrap().clone();
        let global_nodes = self.nodes.read().unwrap().clone();
        let lats = self.latencies_ms.read().unwrap().clone();
        let mut next = Vec::with_capacity(incoming.len());
        for raw in incoming {
            let mut g = normalize_outbound_group(raw);
            let old_opt = existing.iter().find(|x| x.name == g.name);

            if g.group_mode == "dynamic" {
                g.static_nodes.clear();
                g.members = global_nodes
                    .iter()
                    .filter(|n| g.matches_dynamic(n))
                    .map(|n| n.tag.clone())
                    .collect();
            } else {
                if g.auto_prune_deleted {
                    g.members
                        .retain(|m| global_nodes.iter().any(|n| n.tag == *m));
                }
                // Static group: snapshot ProxyNode definitions so deleting global nodes does not break this group.
                let mut snaps = Vec::with_capacity(g.members.len());
                for m in &g.members {
                    if let Some(sn) = g.static_nodes.iter().find(|n| n.tag == *m) {
                        snaps.push(sn.clone());
                    } else if let Some(sn) = global_nodes.iter().find(|n| n.tag == *m) {
                        snaps.push(sn.clone());
                    } else if let Some(old) = old_opt {
                        if let Some(sn) = old.static_nodes.iter().find(|n| n.tag == *m) {
                            snaps.push(sn.clone());
                        }
                    }
                }
                g.static_nodes = snaps;
            }

            // Preserve runtime selection/timestamp if group already existed and selection is still valid
            if let Some(old) = old_opt {
                if g.selected.is_none() {
                    if let Some(ref old_sel) = old.selected {
                        if g.members.contains(old_sel) {
                            g.selected = Some(old_sel.clone());
                        }
                    }
                }
                if g.last_tested_unix == 0 {
                    g.last_tested_unix = old.last_tested_unix;
                }
            }
            if let Some(ref sel) = g.selected {
                if !g.members.contains(sel) {
                    g.selected = None;
                }
            }
            if g.selected.is_none() {
                g.selected = pick_best_member_from_latencies(&g.members, &lats);
            }
            if !next.iter().any(|x: &OutboundGroup| x.name == g.name) {
                next.push(g);
            }
        }
        *self.outbound_groups.write().unwrap() = next;
        self.reconcile_domain_groups();
    }

    pub fn resolve_group_member_node(&self, group: &OutboundGroup, tag: &str) -> Option<ProxyNode> {
        if group.group_mode == "static" {
            if let Some(n) = group
                .static_nodes
                .iter()
                .find(|n| n.tag == tag && n.supported)
            {
                return Some(n.clone());
            }
        }
        self.find_supported_node(tag)
    }

    pub fn resolve_outbound_group_node(&self, group_name: &str) -> Option<ProxyNode> {
        let group = {
            let groups = self.outbound_groups.read().unwrap();
            groups.iter().find(|g| g.name == group_name).cloned()
        }?;
        if let Some(ref sel) = group.selected {
            if let Some(node) = self.resolve_group_member_node(&group, sel) {
                return Some(node);
            }
        }
        for member in &group.members {
            if let Some(node) = self.resolve_group_member_node(&group, member) {
                return Some(node);
            }
        }
        None
    }

    pub fn select_node_by_tag(&self, tag: &str) -> Result<(), String> {
        let nodes = self.nodes.read().unwrap();
        let node = nodes
            .iter()
            .find(|n| n.tag == tag)
            .ok_or_else(|| format!("未找到节点: {}", tag))?;
        if !node.supported {
            return Err("该节点配置不完整，暂不支持启用".to_string());
        }
        *self.active_node_tag.write().unwrap() = node.tag.clone();
        Ok(())
    }

    pub fn delete_node_by_tag(&self, tag: &str) -> Result<(), String> {
        let deleted = self.delete_nodes_by_tags(&[tag.to_string()])?;
        if deleted == 0 {
            return Err(format!("未找到节点: {}", tag));
        }
        Ok(())
    }

    pub fn delete_nodes_by_tags(&self, tags: &[String]) -> Result<usize, String> {
        let tag_set: std::collections::HashSet<&str> = tags
            .iter()
            .map(|t| t.as_str())
            .filter(|t| !t.is_empty())
            .collect();
        if tag_set.is_empty() {
            return Err("未选择要删除的节点".to_string());
        }

        let deleted_count;
        {
            let mut nodes = self.nodes.write().unwrap();
            let before = nodes.len();
            nodes.retain(|n| !tag_set.contains(n.tag.as_str()));
            deleted_count = before - nodes.len();
            if deleted_count == 0 {
                return Err("未找到要删除的节点".to_string());
            }
            let mut active = self.active_node_tag.write().unwrap();
            if tag_set.contains(active.as_str()) {
                *active = nodes
                    .iter()
                    .find(|n| n.supported)
                    .map(|n| n.tag.clone())
                    .unwrap_or_default();
            }
        }
        {
            let lats = self.latencies_ms.read().unwrap().clone();
            let mut og = self.outbound_groups.write().unwrap();
            for g in og.iter_mut() {
                // Static groups keep embedded snapshots unless auto_prune_deleted is enabled.
                if g.group_mode == "dynamic" || g.auto_prune_deleted {
                    g.members.retain(|m| !tag_set.contains(m.as_str()));
                    g.static_nodes.retain(|n| !tag_set.contains(n.tag.as_str()));
                    if let Some(ref sel) = g.selected {
                        if tag_set.contains(sel.as_str()) {
                            g.selected = pick_best_member_from_latencies(&g.members, &lats);
                        }
                    }
                }
            }
        }
        {
            let mut lats = self.latencies_ms.write().unwrap();
            for tag in &tag_set {
                lats.remove(*tag);
            }
        }
        self.reconcile_domain_groups();
        Ok(deleted_count)
    }

    fn reconcile_rule_outbound(
        outbound: &mut String,
        fallback: &str,
        nodes: &[ProxyNode],
        ogs: &[OutboundGroup],
        has_any_supported: bool,
    ) -> bool {
        if outbound == "__direct__" {
            return false;
        }
        if outbound == "__default__" {
            if !has_any_supported {
                *outbound = "__direct__".to_string();
                return true;
            }
            return false;
        }
        let valid = if let Some(og_name) = outbound.strip_prefix(OUTBOUND_GROUP_PREFIX) {
            ogs.iter()
                .find(|g| g.name == og_name)
                .map(|g| !g.members.is_empty())
                .unwrap_or(false)
        } else {
            nodes.iter().any(|n| n.tag == *outbound && n.supported)
        };
        if !valid {
            *outbound = if fallback == "default" && has_any_supported {
                "__default__".to_string()
            } else {
                "__direct__".to_string()
            };
            return true;
        }
        false
    }

    /// Reconcile domain groups and IP groups after node/outbound-group updates:
    /// if a group's bound node no longer exists or its bound outbound group is missing/empty,
    /// fall back its outbound according to `fallback` ("default" -> "__default__", otherwise "__direct__").
    /// If no supported global nodes remain at all, "__default__" also falls back to "__direct__".
    pub fn reconcile_domain_groups(&self) -> usize {
        let nodes = self.nodes.read().unwrap().clone();
        let ogs = self.outbound_groups.read().unwrap().clone();
        let has_any_supported = nodes.iter().any(|n| n.supported);
        let mut dgs = self.rules.get_groups();
        let mut changed = 0usize;
        for dg in dgs.iter_mut() {
            if Self::reconcile_rule_outbound(
                &mut dg.outbound,
                &dg.fallback,
                &nodes,
                &ogs,
                has_any_supported,
            ) {
                changed += 1;
            }
        }
        if changed > 0 {
            self.rules.set_groups(dgs);
        }

        let mut igs = self.ip_rules.get_groups();
        let mut ip_changed = 0usize;
        for ig in igs.iter_mut() {
            if Self::reconcile_rule_outbound(
                &mut ig.outbound,
                &ig.fallback,
                &nodes,
                &ogs,
                has_any_supported,
            ) {
                ip_changed += 1;
            }
        }
        if ip_changed > 0 {
            self.ip_rules.set_groups(igs);
        }
        changed + ip_changed
    }

    /// Refresh dynamic outbound groups from current global nodes.
    /// If `updated_sub_id` is Some(id), only groups triggered by "any_sub" or that specific sub are updated;
    /// if None, all dynamic groups are refreshed.
    pub fn refresh_dynamic_groups(&self, updated_sub_id: Option<&str>) {
        let global_nodes = self.nodes.read().unwrap().clone();
        let lats = self.latencies_ms.read().unwrap().clone();
        let mut ogs = self.outbound_groups.write().unwrap();
        for g in ogs.iter_mut() {
            if g.group_mode != "dynamic" {
                continue;
            }
            if let Some(sub_id) = updated_sub_id {
                if g.dyn_update_trigger == "specific_sub" && g.dyn_trigger_sub_id != sub_id {
                    continue;
                }
            }
            g.members = global_nodes
                .iter()
                .filter(|n| g.matches_dynamic(n))
                .map(|n| n.tag.clone())
                .collect();
            let valid_sel = g
                .selected
                .as_ref()
                .map(|sel| g.members.contains(sel))
                .unwrap_or(false);
            if !valid_sel {
                g.selected = pick_best_member_from_latencies(&g.members, &lats);
            }
        }
    }

    /// Check or apply batch node import (`mode`: "check" | "overwrite" | "skip" | "coexist").
    pub fn import_nodes(&self, incoming: Vec<ProxyNode>, mode: &str) -> ImportSummary {
        let mut nodes = self.nodes.write().unwrap();
        let mut new_tags = Vec::new();
        let mut duplicate_tags = Vec::new();
        let mut unsupported_tags = Vec::new();
        let mut added = 0usize;
        let mut overwritten = 0usize;
        let mut skipped = 0usize;
        let ts_suffix = format_local_timestamp(now_unix_secs());

        let mut deduped: Vec<ProxyNode> = Vec::new();
        for n in incoming {
            if mode == "coexist" {
                deduped.push(n);
            } else if let Some(pos) = deduped.iter().position(|x| x.tag == n.tag) {
                deduped[pos] = n;
            } else {
                deduped.push(n);
            }
        }
        let total = deduped.len();

        for mut n in deduped {
            if !n.supported {
                unsupported_tags.push(n.tag.clone());
            }
            if nodes.iter().any(|x| x.tag == n.tag) {
                duplicate_tags.push(n.tag.clone());
                if mode == "overwrite" {
                    if let Some(pos) = nodes.iter().position(|x| x.tag == n.tag) {
                        nodes[pos] = n;
                    }
                    overwritten += 1;
                } else if mode == "coexist" {
                    let base = n.tag.clone();
                    let mut candidate = format!("{}{}", base, ts_suffix);
                    let mut idx = 2usize;
                    while nodes.iter().any(|x| x.tag == candidate) {
                        candidate = format!("{}{}_{}", base, ts_suffix, idx);
                        idx += 1;
                    }
                    n.tag = candidate.clone();
                    new_tags.push(candidate);
                    nodes.push(n);
                    added += 1;
                } else if mode == "skip" {
                    skipped += 1;
                }
            } else {
                new_tags.push(n.tag.clone());
                if mode == "overwrite" || mode == "skip" || mode == "coexist" {
                    nodes.push(n);
                    added += 1;
                }
            }
        }

        if mode == "overwrite" || mode == "skip" || mode == "coexist" {
            nodes.sort_by_key(|n| !n.supported);
            let mut active = self.active_node_tag.write().unwrap();
            if active.is_empty() {
                if let Some(first) = nodes.iter().find(|n| n.supported) {
                    *active = first.tag.clone();
                }
            }
        }
        drop(nodes);

        if mode == "overwrite" || mode == "skip" || mode == "coexist" {
            self.refresh_dynamic_groups(None);
            self.reconcile_domain_groups();
        }

        ImportSummary {
            total,
            added,
            overwritten,
            skipped,
            new_tags,
            duplicate_tags,
            unsupported_tags,
        }
    }

    pub fn get_subscriptions(&self) -> Vec<Subscription> {
        self.subscriptions.read().unwrap().clone()
    }

    pub fn upsert_subscription(&self, mut sub: Subscription) -> Subscription {
        if sub.id.trim().is_empty() {
            sub.id = format!("sub_{}", now_unix_secs());
        }
        sub = normalize_subscription(sub);
        let mut subs = self.subscriptions.write().unwrap();
        if let Some(pos) = subs.iter().position(|s| s.id == sub.id) {
            let old = &subs[pos];
            if sub.last_updated_unix == 0 {
                sub.last_updated_unix = old.last_updated_unix;
            }
            if sub.last_status.is_empty() {
                sub.last_status = old.last_status.clone();
                sub.last_error = old.last_error.clone();
            }
            if sub.node_count == 0 {
                sub.node_count = old.node_count;
            }
            if sub.userinfo.is_none() && sub.url == old.url {
                sub.userinfo = old.userinfo.clone();
            }
            subs[pos] = sub.clone();
        } else {
            subs.push(sub.clone());
        }
        sub
    }

    pub fn delete_subscription(&self, id: &str) -> bool {
        let removed_sub = {
            let mut subs = self.subscriptions.write().unwrap();
            let before = subs.len();
            subs.retain(|s| s.id != id);
            subs.len() != before
        };
        if !removed_sub {
            return false;
        }
        let removed_tags: Vec<String> = {
            let mut nodes = self.nodes.write().unwrap();
            let mut tags = Vec::new();
            nodes.retain(|n| {
                if n.source_sub.as_deref() == Some(id) {
                    tags.push(n.tag.clone());
                    false
                } else {
                    true
                }
            });
            if !tags.is_empty() {
                let mut active = self.active_node_tag.write().unwrap();
                if tags.iter().any(|t| t == &*active) {
                    *active = nodes
                        .iter()
                        .find(|n| n.supported)
                        .map(|n| n.tag.clone())
                        .unwrap_or_default();
                }
            }
            tags
        };
        if !removed_tags.is_empty() {
            let lats = self.latencies_ms.read().unwrap().clone();
            {
                let mut og = self.outbound_groups.write().unwrap();
                for g in og.iter_mut() {
                    // Static groups keep their embedded node snapshots unless auto_prune_deleted is enabled.
                    if g.group_mode == "dynamic" || g.auto_prune_deleted {
                        g.members.retain(|m| !removed_tags.contains(m));
                        g.static_nodes.retain(|n| !removed_tags.contains(&n.tag));
                        if let Some(ref sel) = g.selected {
                            if removed_tags.contains(sel) {
                                g.selected = pick_best_member_from_latencies(&g.members, &lats);
                            }
                        }
                    }
                }
            }
            {
                let mut map = self.latencies_ms.write().unwrap();
                for t in &removed_tags {
                    map.remove(t);
                }
            }
            self.reconcile_domain_groups();
        }
        true
    }

    pub fn apply_subscription_result(
        &self,
        sub_id: &str,
        result: Result<Vec<ProxyNode>, String>,
        userinfo: Option<SubscriptionUserInfo>,
    ) -> Result<ImportSummary, String> {
        let (strategy, exists) = {
            let subs = self.subscriptions.read().unwrap();
            match subs.iter().find(|s| s.id == sub_id) {
                Some(s) => (s.dup_strategy.clone(), true),
                None => (String::new(), false),
            }
        };
        if !exists {
            return Err(format!("未找到订阅: {}", sub_id));
        }
        let now = now_unix_secs();
        match result {
            Ok(mut nodes) => {
                let count = nodes.len();
                for n in nodes.iter_mut() {
                    n.source_sub = Some(sub_id.to_string());
                }
                let summary = self.import_nodes(nodes, &strategy);
                // Ensure refresh_dynamic_groups runs with specific sub_id too
                self.refresh_dynamic_groups(Some(sub_id));
                self.reconcile_domain_groups();
                {
                    let mut subs = self.subscriptions.write().unwrap();
                    if let Some(s) = subs.iter_mut().find(|s| s.id == sub_id) {
                        s.last_updated_unix = now;
                        s.last_status = "ok".to_string();
                        s.last_error.clear();
                        s.node_count = count;
                        s.userinfo = userinfo;
                    }
                }
                self.persist_state();
                Ok(summary)
            }
            Err(err) => {
                {
                    let mut subs = self.subscriptions.write().unwrap();
                    if let Some(s) = subs.iter_mut().find(|s| s.id == sub_id) {
                        s.last_updated_unix = now;
                        s.last_status = "error".to_string();
                        s.last_error = err.clone();
                    }
                }
                self.persist_state();
                Err(err)
            }
        }
    }

    fn resolve_group_route(&self, group_name: String, outbound: &str) -> RouteDecision {
        if outbound == "__direct__" {
            return RouteDecision::Direct(group_name);
        }
        if let Some(og_name) = outbound.strip_prefix(OUTBOUND_GROUP_PREFIX) {
            if let Some(node) = self.resolve_outbound_group_node(og_name) {
                return RouteDecision::Proxy(Box::new(node), group_name);
            }
        } else if outbound != "__default__" {
            if let Some(node) = self.find_supported_node(outbound) {
                return RouteDecision::Proxy(Box::new(node), group_name);
            }
        }
        match self.current_default_node() {
            Some(node) => RouteDecision::Proxy(Box::new(node), group_name),
            None => RouteDecision::Direct(group_name),
        }
    }

    pub fn resolve_route(&self, target: &TargetAddr) -> Result<RouteDecision, String> {
        match target {
            TargetAddr::Domain(host, _) => {
                if let Some((group_name, outbound)) = self.rules.match_group(host) {
                    return Ok(self.resolve_group_route(group_name, &outbound));
                }
                Ok(RouteDecision::Direct("默认直连".to_string()))
            }
            TargetAddr::Ip(ip, _) => {
                if let Some((group_name, outbound)) = self.ip_rules.match_group(*ip) {
                    return Ok(self.resolve_group_route(group_name, &outbound));
                }
                if is_private_ip(*ip) {
                    return Ok(RouteDecision::Direct("局域网".to_string()));
                }
                Ok(RouteDecision::Direct("默认直连".to_string()))
            }
        }
    }

    /// Diagnostic domain check: explains exact DNS + traffic path for any input domain/URL.
    pub fn check_domain(&self, raw_input: &str) -> Result<DomainCheckResult, String> {
        let domain = normalize_check_domain(raw_input)
            .ok_or_else(|| "请输入有效的域名（例如 openai.com 或 www.baidu.com）".to_string())?;

        match self.rules.match_group(&domain) {
            Some((group_name, outbound)) if outbound == "__direct__" => Ok(DomainCheckResult {
                domain,
                action: "direct_group".to_string(),
                matched_group: Some(group_name.clone()),
                configured_outbound: "直连 DIRECT".to_string(),
                resolved_node: None,
                dns_behavior: "正常 DNS 解析（返回真实 IP）".to_string(),
                traffic_path: "走路由器原厂 FFE 硬件高速通道（0% CPU 直连）".to_string(),
                summary: format!(
                    "命中直连分组「{}」：DNS 返回正常真实 IP，流量走路由器硬件高速通道。",
                    group_name
                ),
            }),
            Some((group_name, outbound)) => {
                let (configured_outbound, resolved_node) =
                    if let Some(og_name) = outbound.strip_prefix(OUTBOUND_GROUP_PREFIX) {
                        let node_tag = self
                            .resolve_outbound_group_node(og_name)
                            .or_else(|| self.current_default_node())
                            .map(|n| n.tag);
                        (format!("出口分组「{}」", og_name), node_tag)
                    } else if outbound == "__default__" {
                        let node_tag = self.current_default_node().map(|n| n.tag);
                        ("跟随默认节点".to_string(), node_tag)
                    } else {
                        let node_tag = self
                            .find_supported_node(&outbound)
                            .or_else(|| self.current_default_node())
                            .map(|n| n.tag);
                        (format!("指定节点「{}」", outbound), node_tag)
                    };
                let exit_desc = match &resolved_node {
                    Some(tag) => format!("{}（实际出口：{}）", configured_outbound, tag),
                    None => format!("{}（当前无可用节点）", configured_outbound),
                };
                Ok(DomainCheckResult {
                    domain,
                    action: "proxy".to_string(),
                    matched_group: Some(group_name.clone()),
                    configured_outbound,
                    resolved_node,
                    dns_behavior: "返回 Fake-IP (198.19.240.x)".to_string(),
                    traffic_path: format!("走代理出口：{}", exit_desc),
                    summary: format!(
                        "命中代理分组「{}」：DNS 一律返回 Fake-IP，流量走指定代理出口 {}。",
                        group_name, exit_desc
                    ),
                })
            }
            None => Ok(DomainCheckResult {
                domain,
                action: "unmatched_direct".to_string(),
                matched_group: None,
                configured_outbound: "未匹配（系统默认直连）".to_string(),
                resolved_node: None,
                dns_behavior: "正常 DNS 解析（返回真实 IP）".to_string(),
                traffic_path: "走原本系统高速硬件通道（原厂 FFE 转发）".to_string(),
                summary: "未匹配任何域名分组：DNS 返回正常真实 IP，流量走原本系统高速硬件通道。"
                    .to_string(),
            }),
        }
    }

    /// Diagnostic IP check: explains exact traffic path for any input IPv4/IPv6 address.
    pub fn check_ip(&self, raw_input: &str) -> Result<IpCheckResult, String> {
        let cleaned = raw_input
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let ip: IpAddr = cleaned.parse().map_err(|_| {
            "请输入有效的 IPv4 或 IPv6 地址（例如 149.154.167.91 或 2001:67c:4e8::1）".to_string()
        })?;

        match self.ip_rules.match_group(ip) {
            Some((group_name, outbound)) if outbound == "__direct__" => Ok(IpCheckResult {
                ip: ip.to_string(),
                action: "direct_group".to_string(),
                matched_group: Some(group_name.clone()),
                configured_outbound: "直连 DIRECT".to_string(),
                resolved_node: None,
                traffic_path: "走路由器原厂 FFE 硬件高速通道（0% CPU 直连）".to_string(),
                summary: format!(
                    "命中直连 IP 分组「{}」：流量走路由器硬件高速通道。",
                    group_name
                ),
            }),
            Some((group_name, outbound)) => {
                let (configured_outbound, resolved_node) =
                    if let Some(og_name) = outbound.strip_prefix(OUTBOUND_GROUP_PREFIX) {
                        let node_tag = self
                            .resolve_outbound_group_node(og_name)
                            .or_else(|| self.current_default_node())
                            .map(|n| n.tag);
                        (format!("出口分组「{}」", og_name), node_tag)
                    } else if outbound == "__default__" {
                        let node_tag = self.current_default_node().map(|n| n.tag);
                        ("跟随默认节点".to_string(), node_tag)
                    } else {
                        let node_tag = self
                            .find_supported_node(&outbound)
                            .or_else(|| self.current_default_node())
                            .map(|n| n.tag);
                        (format!("指定节点「{}」", outbound), node_tag)
                    };
                let exit_desc = match &resolved_node {
                    Some(tag) => format!("{}（实际出口：{}）", configured_outbound, tag),
                    None => format!("{}（当前无可用节点）", configured_outbound),
                };
                Ok(IpCheckResult {
                    ip: ip.to_string(),
                    action: "proxy".to_string(),
                    matched_group: Some(group_name.clone()),
                    configured_outbound,
                    resolved_node,
                    traffic_path: format!("走代理出口：{}", exit_desc),
                    summary: format!(
                        "命中代理 IP 分组「{}」：流量走指定代理出口 {}。",
                        group_name, exit_desc
                    ),
                })
            }
            None if is_private_ip(ip) => Ok(IpCheckResult {
                ip: ip.to_string(),
                action: "private_direct".to_string(),
                matched_group: None,
                configured_outbound: "局域网直连".to_string(),
                resolved_node: None,
                traffic_path: "局域网内网直连".to_string(),
                summary: "局域网/保留地址：直接走内网直连通道。".to_string(),
            }),
            None => Ok(IpCheckResult {
                ip: ip.to_string(),
                action: "unmatched_direct".to_string(),
                matched_group: None,
                configured_outbound: "未匹配（系统默认直连）".to_string(),
                resolved_node: None,
                traffic_path: "走原本系统高速硬件通道（原厂 FFE 转发）".to_string(),
                summary: "未匹配任何 IP 分组：流量走原本系统高速硬件通道。".to_string(),
            }),
        }
    }

    pub fn is_conn_capture_active(&self) -> bool {
        let until = self.recent_conns_lease_until_ms.load(Ordering::Relaxed);
        if until == 0 {
            return false;
        }
        let now_ms = self.started_at.elapsed().as_millis() as u64;
        now_ms <= until
    }

    pub fn renew_conn_capture(&self, limit: usize) {
        let clamped = limit.clamp(1, MAX_RECENT_CONNS);
        self.recent_conns_limit.store(clamped, Ordering::Relaxed);
        let now_ms = self.started_at.elapsed().as_millis() as u64;
        self.recent_conns_lease_until_ms.store(
            now_ms.saturating_add(RECENT_CONNS_LEASE_TTL_MS),
            Ordering::Relaxed,
        );
        let mut q = self.recent_conns.write().unwrap();
        while q.len() > clamped {
            q.pop_front();
        }
    }

    pub fn pause_conn_capture(&self) {
        self.recent_conns_lease_until_ms.store(0, Ordering::Relaxed);
        let mut q = self.recent_conns.write().unwrap();
        if !q.is_empty() || q.capacity() > 0 {
            q.clear();
            q.shrink_to_fit();
        }
    }

    pub fn push_conn(
        &self,
        mode: &str,
        peer: String,
        target: String,
        group: String,
        node: String,
        status: String,
    ) -> u64 {
        if !self.is_conn_capture_active() {
            if self.recent_conns_lease_until_ms.load(Ordering::Relaxed) != 0 {
                self.pause_conn_capture();
            }
            return 0;
        }
        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let limit = self
            .recent_conns_limit
            .load(Ordering::Relaxed)
            .clamp(1, MAX_RECENT_CONNS);
        let mut q = self.recent_conns.write().unwrap();
        while q.len() >= limit {
            q.pop_front();
        }
        q.push_back(ConnRecord {
            id,
            ts_secs: self.started_at.elapsed().as_secs(),
            ts_unix: now_unix_secs(),
            mode: mode.to_string(),
            peer,
            target,
            group,
            node,
            status,
        });
        id
    }

    pub fn update_conn_status(&self, conn_id: u64, status: String) {
        if conn_id == 0 || !self.is_conn_capture_active() {
            return;
        }
        let mut q = self.recent_conns.write().unwrap();
        if let Some(rec) = q.iter_mut().rev().find(|r| r.id == conn_id) {
            rec.status = status;
        }
    }
}

/// Pick the fastest remaining member using cached latency test results (ignoring timeouts < 0);
/// falls back to the first member if no valid latency measurement exists.
fn pick_best_member_from_latencies(
    members: &[String],
    latencies: &HashMap<String, i64>,
) -> Option<String> {
    members
        .iter()
        .filter_map(|m| {
            latencies
                .get(m)
                .copied()
                .filter(|&ms| ms >= 0)
                .map(|ms| (ms, m))
        })
        .min_by_key(|(ms, _)| *ms)
        .map(|(_, m)| m.clone())
        .or_else(|| members.first().cloned())
}

pub fn is_valid_domain_name(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || domain.parse::<IpAddr>().is_ok() {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    // TLD must not be all numeric (catches malformed IPv4-like strings such as 1.2.3.4 or 999.999)
    let tld = labels.last().copied().unwrap_or("");
    !tld.bytes().all(|b| b.is_ascii_digit())
}

pub fn normalize_check_domain(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
    {
        s = rest;
    }
    if s.contains("://") || s.contains('@') {
        return None;
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host;
    }
    if let Some((host, _)) = s.split_once('?') {
        s = host;
    }
    if let Some((host, _)) = s.split_once('#') {
        s = host;
    }
    if let Some((host, _)) = s.split_once(':') {
        s = host;
    }
    let cleaned = s.trim_matches('.').to_ascii_lowercase();
    if is_valid_domain_name(&cleaned) {
        Some(cleaned)
    } else {
        None
    }
}

/// Resolve the effective speedtest target for an OutboundGroup.
/// Dynamic groups can override the global speedtest target; static or empty overrides inherit `global_target`.
pub fn effective_group_speedtest_target(group: &OutboundGroup, global_target: &str) -> String {
    if group.group_mode == "dynamic" && !group.speedtest_target.trim().is_empty() {
        normalize_speedtest_target(&group.speedtest_target).to_string()
    } else {
        normalize_speedtest_target(global_target).to_string()
    }
}

/// Run urltest (204 latency) for a single OutboundGroup, selecting the lowest-latency healthy member.
pub async fn run_urltest_for_group(
    state: &Arc<AppState>,
    group_name: &str,
) -> Option<GroupTestResult> {
    let group = {
        let groups = state.outbound_groups.read().unwrap();
        groups.iter().find(|g| g.name == group_name).cloned()
    }?;

    let target_nodes: Vec<ProxyNode> = group
        .members
        .iter()
        .filter_map(|tag| state.resolve_group_member_node(&group, tag))
        .collect();

    let target_id = effective_group_speedtest_target(&group, &state.get_speedtest_target());
    let global_pref = state.get_ip_preference();
    let sem = Arc::new(tokio::sync::Semaphore::new(
        state.urltest_concurrency.max(1),
    ));
    let mut handles = Vec::with_capacity(target_nodes.len());
    for node in target_nodes {
        let tid = target_id.clone();
        let sem_c = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = sem_c.acquire_owned().await;
            let tag = node.tag.clone();
            let res = test_node_latency_with_target_and_pref(&node, &tid, global_pref).await;
            (tag, res)
        }));
    }

    let mut best: Option<(String, u64)> = None;
    let mut updates = Vec::new();
    let mut tested = 0usize;

    for h in handles {
        if let Ok((tag, res)) = h.await {
            tested += 1;
            match res {
                Ok(ms) => {
                    updates.push((tag.clone(), ms as i64));
                    if best.as_ref().map(|(_, b)| ms < *b).unwrap_or(true) {
                        best = Some((tag, ms));
                    }
                }
                Err(_) => {
                    updates.push((tag, -1));
                }
            }
        }
    }

    {
        let mut lat_map = state.latencies_ms.write().unwrap();
        for (tag, ms) in updates {
            lat_map.insert(tag, ms);
        }
    }

    let now = now_unix_secs();
    let (selected, best_ms) = match best {
        Some((tag, ms)) => (Some(tag), Some(ms as i64)),
        None => (None, None),
    };

    let final_selected = {
        let mut groups = state.outbound_groups.write().unwrap();
        let g = groups.iter_mut().find(|g| g.name == group_name)?;
        if let Some(ref best_tag) = selected {
            g.selected = Some(best_tag.clone());
        } else if g.selected.is_none() {
            g.selected = g.members.first().cloned();
        }
        g.last_tested_unix = now;
        g.selected.clone()
    };

    state.persist_state();
    eprintln!(
        "[urltest] group [{}] tested {} nodes -> selected {:?} ({:?} ms)",
        group_name, tested, final_selected, best_ms
    );

    Some(GroupTestResult {
        group_name: group_name.to_string(),
        selected: final_selected,
        best_latency_ms: best_ms,
        tested,
        last_tested_unix: now,
    })
}

pub fn is_group_due_for_urltest(g: &OutboundGroup, now_unix: u64) -> bool {
    if g.members.is_empty() {
        return false;
    }
    if g.schedule_mode == "daily" {
        let (target_h, target_m) = parse_daily_hm(&g.daily_time).unwrap_or((4, 0));
        let target_min = target_h * 60 + target_m;
        let now_cst = now_unix.saturating_add(CST_OFFSET_SECS);
        let today_day = now_cst / 86_400;
        let cur_min = ((now_cst % 86_400) / 60) as u32;
        let last_day = if g.last_tested_unix == 0 {
            0
        } else {
            g.last_tested_unix.saturating_add(CST_OFFSET_SECS) / 86_400
        };
        today_day > last_day && cur_min >= target_min
    } else {
        let interval = g.interval_secs.max(MIN_URLTEST_INTERVAL_SECS);
        g.last_tested_unix == 0 || now_unix.saturating_sub(g.last_tested_unix) >= interval
    }
}

/// Returns true if an OutboundGroup is referenced by the active default outbound
/// or by at least one enabled domain/IP routing group.
pub fn is_outbound_group_in_use(state: &AppState, group_name: &str) -> bool {
    let target = format!("{}{}", OUTBOUND_GROUP_PREFIX, group_name);
    if *state.active_node_tag.read().unwrap() == target {
        return true;
    }
    if state
        .rules
        .get_groups()
        .iter()
        .any(|g| g.enabled && g.outbound == target)
    {
        return true;
    }
    state
        .ip_rules
        .get_groups()
        .iter()
        .any(|g| g.enabled && g.outbound == target)
}

fn collect_referenced_ovpn_keys(
    state: &AppState,
) -> std::collections::HashSet<crate::protocol::openvpn::OvpnPoolKey> {
    use crate::protocol::openvpn::ovpn_pool_key;
    use std::collections::HashSet;

    let mut keys = HashSet::new();
    let active = state.active_node_tag.read().unwrap().clone();
    let mut outbounds: Vec<String> = Vec::new();
    if !active.is_empty() {
        outbounds.push(active.clone());
    }
    for g in state.rules.get_groups() {
        if g.enabled {
            outbounds.push(if g.outbound == "__default__" {
                active.clone()
            } else {
                g.outbound
            });
        }
    }
    for g in state.ip_rules.get_groups() {
        if g.enabled {
            outbounds.push(if g.outbound == "__default__" {
                active.clone()
            } else {
                g.outbound
            });
        }
    }

    let nodes = state.nodes.read().unwrap();
    let groups = state.outbound_groups.read().unwrap();
    for ob in outbounds {
        if ob == "__direct__" || ob.is_empty() {
            continue;
        }
        if let Some(og_name) = ob.strip_prefix(OUTBOUND_GROUP_PREFIX) {
            if let Some(og) = groups.iter().find(|g| g.name == og_name) {
                for m in &og.members {
                    if let Some(n) = og
                        .static_nodes
                        .iter()
                        .find(|n| n.tag == *m)
                        .or_else(|| nodes.iter().find(|n| n.tag == *m))
                    {
                        if n.protocol == "openvpn" {
                            keys.insert(ovpn_pool_key(n));
                        }
                    }
                }
            }
        } else if let Some(n) = nodes.iter().find(|n| n.tag == ob) {
            if n.protocol == "openvpn" {
                keys.insert(ovpn_pool_key(n));
            }
        }
    }
    keys
}

/// Background scheduler that triggers urltest for OutboundGroups on interval or daily schedule.
pub async fn run_urltest_scheduler(state: Arc<AppState>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(20));
    // Skip immediate tick at t=0 so startup finishes cleanly first
    ticker.tick().await;
    loop {
        ticker.tick().await;
        let now = now_unix_secs();
        let due_names: Vec<String> = {
            let groups = state.outbound_groups.read().unwrap();
            groups
                .iter()
                .filter(|g| {
                    is_group_due_for_urltest(g, now) && is_outbound_group_in_use(&state, &g.name)
                })
                .map(|g| g.name.clone())
                .collect()
        };
        for name in due_names {
            let _ = run_urltest_for_group(&state, &name).await;
        }
        let keep_ovpn = collect_referenced_ovpn_keys(&state);
        crate::protocol::openvpn::close_idle_unreferenced_tunnels(&keep_ovpn).await;
        crate::protocol::hy2::close_idle_connections().await;
    }
}

pub fn is_subscription_due(sub: &Subscription, now_unix: u64) -> bool {
    if sub.url.trim().is_empty() || sub.schedule_mode == "off" {
        return false;
    }
    if sub.schedule_mode == "daily" {
        let (target_h, target_m) = parse_daily_hm(&sub.daily_time).unwrap_or((4, 0));
        let target_min = target_h * 60 + target_m;
        let now_cst = now_unix.saturating_add(CST_OFFSET_SECS);
        let today_day = now_cst / 86_400;
        let cur_min = ((now_cst % 86_400) / 60) as u32;
        let last_day = if sub.last_updated_unix == 0 {
            0
        } else {
            sub.last_updated_unix.saturating_add(CST_OFFSET_SECS) / 86_400
        };
        today_day > last_day && cur_min >= target_min
    } else if sub.schedule_mode == "interval" {
        let interval = sub.interval_secs.max(3600);
        sub.last_updated_unix == 0 || now_unix.saturating_sub(sub.last_updated_unix) >= interval
    } else {
        false
    }
}

pub async fn run_subscription_scheduler(state: Arc<AppState>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(30));
    ticker.tick().await;
    loop {
        ticker.tick().await;
        let now = now_unix_secs();
        let due_subs: Vec<Subscription> = {
            let subs = state.subscriptions.read().unwrap();
            subs.iter()
                .filter(|s| is_subscription_due(s, now))
                .cloned()
                .collect()
        };
        for sub in due_subs {
            let (fetched, userinfo) =
                match crate::parser::fetch_and_parse_subscription(&sub.url).await {
                    Ok(res) => (Ok(res.nodes), res.userinfo),
                    Err(e) => (Err(e), None),
                };
            match state.apply_subscription_result(&sub.id, fetched, userinfo) {
                Ok(sum) => eprintln!(
                    "[sub] auto-updated [{}]: added={}, overwritten={}, skipped={}",
                    sub.name, sum.added, sum.overwritten, sum.skipped
                ),
                Err(e) => eprintln!("[sub] auto-update [{}] failed: {}", sub.name, e),
            }
        }
    }
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

async fn connect_direct_with_pref(
    target: &TargetAddr,
    pref: IpPreference,
) -> io::Result<TcpStream> {
    match target {
        TargetAddr::Ip(ip, port) => {
            let addr = SocketAddr::new(*ip, *port);
            tokio::time::timeout(Duration::from_secs(6), crate::sys::connect_tcp_marked(addr))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timeout"))?
        }
        TargetAddr::Domain(host, port) => dial_tcp_with_pref(host.as_str(), *port, pref).await,
    }
}

const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

async fn relay_with_idle_timeout<A, B>(
    inbound: &mut A,
    outbound: &mut B,
    activity: &AtomicBool,
    idle_timeout: Duration,
) where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let check_interval = (idle_timeout / 5).max(Duration::from_millis(20));
    tokio::select! {
        _ = copy_bidirectional_with_sizes(inbound, outbound, 4096, 4096) => {}
        _ = async {
            let mut idle_elapsed = Duration::ZERO;
            let mut ticker = tokio::time::interval(check_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if activity.swap(false, Ordering::Relaxed) {
                    idle_elapsed = Duration::ZERO;
                } else {
                    idle_elapsed += check_interval;
                    if idle_elapsed >= idle_timeout {
                        break;
                    }
                }
            }
        } => {}
    }
}

async fn relay_target(
    mut inbound: TcpStream,
    peer: SocketAddr,
    target: TargetAddr,
    mode: &'static str,
    state: Arc<AppState>,
) {
    state.active_conns.fetch_add(1, Ordering::Relaxed);
    state.total_conns.fetch_add(1, Ordering::Relaxed);
    crate::sys::set_tcp_keepalive(&inbound, 60, 15, 4);

    let target_disp = target.display();
    let global_pref = state.get_ip_preference();
    match state.resolve_route(&target) {
        Ok(RouteDecision::Direct(group)) => {
            let conn_id = state.push_conn(
                mode,
                peer.ip().to_string(),
                target_disp,
                group,
                "DIRECT".to_string(),
                "connecting".to_string(),
            );
            match connect_direct_with_pref(&target, global_pref).await {
                Ok(mut outbound) => {
                    let _ = outbound.set_nodelay(true);
                    crate::sys::set_tcp_keepalive(&outbound, 60, 15, 4);
                    state.update_conn_status(conn_id, "ok".to_string());
                    let activity = AtomicBool::new(true);
                    let mut counted = CountingStream::new(
                        &mut inbound,
                        &state.bytes_up,
                        &state.bytes_down,
                        &activity,
                    );
                    relay_with_idle_timeout(
                        &mut counted,
                        &mut outbound,
                        &activity,
                        RELAY_IDLE_TIMEOUT,
                    )
                    .await;
                }
                Err(e) => {
                    state.failed_conns.fetch_add(1, Ordering::Relaxed);
                    state.update_conn_status(conn_id, format!("err: {}", e));
                }
            }
        }
        Ok(RouteDecision::Proxy(node, group)) => {
            let conn_id = state.push_conn(
                mode,
                peer.ip().to_string(),
                target_disp.clone(),
                group,
                node.tag.clone(),
                "connecting".to_string(),
            );
            match ProxyStream::connect_with_pref(&node, &target, global_pref).await {
                Ok(mut outbound) => {
                    state.update_conn_status(conn_id, "ok".to_string());
                    let activity = AtomicBool::new(true);
                    let mut counted = CountingStream::new(
                        &mut inbound,
                        &state.bytes_up,
                        &state.bytes_down,
                        &activity,
                    );
                    relay_with_idle_timeout(
                        &mut counted,
                        &mut outbound,
                        &activity,
                        RELAY_IDLE_TIMEOUT,
                    )
                    .await;
                }
                Err(e) => {
                    state.failed_conns.fetch_add(1, Ordering::Relaxed);
                    state.update_conn_status(conn_id, format!("err: {}", e));
                    eprintln!(
                        "[{}] {} -> {} via [{}] failed: {}",
                        mode, peer, target_disp, node.tag, e
                    );
                }
            }
        }
        Err(e) => {
            state.failed_conns.fetch_add(1, Ordering::Relaxed);
            state.push_conn(
                mode,
                peer.ip().to_string(),
                target_disp,
                "-".to_string(),
                "-".to_string(),
                format!("err: {}", e),
            );
        }
    }

    state.active_conns.fetch_sub(1, Ordering::Relaxed);
}

const MAX_ACTIVE_CONNS: u64 = 1024;

/// Transparent TCP proxy listener using iptables/ip6tables REDIRECT + SO_ORIGINAL_DST.
pub async fn run_transparent_proxy(listener: TcpListener, state: Arc<AppState>) -> io::Result<()> {
    let listen_addr = listener.local_addr()?;
    eprintln!("[tproxy] transparent REDIRECT listener on {}", listen_addr);

    loop {
        let (inbound, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[tproxy] accept error: {}", e);
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if peer.is_ipv4() && !is_lan_ipv4(peer.ip()) {
            drop(inbound);
            continue;
        }
        if state.active_conns.load(Ordering::Relaxed) >= state.max_active_conns {
            drop(inbound);
            continue;
        }
        let _ = inbound.set_nodelay(true);

        let target = if peer.is_ipv4() {
            let orig_dst = match get_original_dst_v4(&inbound) {
                Ok(dst) => dst,
                Err(e) => {
                    eprintln!("[tproxy] SO_ORIGINAL_DST failed for {}: {}", peer, e);
                    continue;
                }
            };
            if orig_dst.port() == listen_addr.port() {
                drop(inbound);
                continue;
            }
            if state.pool.contains(*orig_dst.ip()) {
                match state.pool.lookup_domain(*orig_dst.ip()) {
                    Some(domain) => TargetAddr::Domain(domain, orig_dst.port()),
                    None => {
                        eprintln!("[tproxy] unknown Fake-IP {} from {}", orig_dst, peer);
                        continue;
                    }
                }
            } else if state.ip_rules.is_proxy(IpAddr::V4(*orig_dst.ip())) {
                TargetAddr::Ip(IpAddr::V4(*orig_dst.ip()), orig_dst.port())
            } else {
                drop(inbound);
                continue;
            }
        } else {
            let orig_dst = match get_original_dst_v6(&inbound) {
                Ok(dst) => dst,
                Err(e) => {
                    eprintln!("[tproxy6] IP6T_SO_ORIGINAL_DST failed for {}: {}", peer, e);
                    continue;
                }
            };
            if orig_dst.port() == listen_addr.port()
                || !state.ip_rules.is_proxy(IpAddr::V6(*orig_dst.ip()))
            {
                drop(inbound);
                continue;
            }
            TargetAddr::Ip(IpAddr::V6(*orig_dst.ip()), orig_dst.port())
        };

        let st = Arc::clone(&state);
        tokio::spawn(async move {
            relay_target(inbound, peer, target, "tproxy", st).await;
        });
    }
}

const MIXED_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

fn normalize_peer_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Lightweight Mixed SOCKS5 + HTTP CONNECT proxy (e.g. :2334).
pub async fn run_mixed_proxy(listener: TcpListener, state: Arc<AppState>) -> io::Result<()> {
    let listen_addr = listener.local_addr()?;
    eprintln!("[mixed] SOCKS5/HTTP proxy listener on {}", listen_addr);

    loop {
        let (stream, mut peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[mixed] accept error: {}", e);
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let normalized_ip = normalize_peer_ip(peer.ip());
        if !is_lan_ipv4(normalized_ip) {
            drop(stream);
            continue;
        }
        peer.set_ip(normalized_ip);
        if state.active_conns.load(Ordering::Relaxed) >= state.max_active_conns {
            drop(stream);
            continue;
        }
        let _ = stream.set_nodelay(true);
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = handle_mixed_client(stream, peer, st).await;
        });
    }
}

async fn read_http_proxy_head(
    stream: &mut TcpStream,
    first_byte: u8,
) -> io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::with_capacity(512);
    buf.push(first_byte);
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 8192 {
            return Ok(Some(buf));
        }
    }
}

async fn handle_mixed_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> io::Result<()> {
    let mut first = [0u8; 1];
    tokio::time::timeout(MIXED_HANDSHAKE_TIMEOUT, stream.read_exact(&mut first))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "mixed handshake timeout"))??;

    if first[0] == 0x05 {
        let target = tokio::time::timeout(MIXED_HANDSHAKE_TIMEOUT, async {
            let mut nmethods = [0u8; 1];
            stream.read_exact(&mut nmethods).await?;
            let n = nmethods[0] as usize;
            let mut methods = [0u8; 255];
            stream.read_exact(&mut methods[..n]).await?;
            if !methods[..n].contains(&0x00) {
                let _ = stream.write_all(&[0x05, 0xFF]).await;
                return Ok(None);
            }
            stream.write_all(&[0x05, 0x00]).await?;

            let mut hdr = [0u8; 4];
            stream.read_exact(&mut hdr).await?;
            if hdr[0] != 0x05 || hdr[1] != 0x01 {
                stream
                    .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await?;
                return Ok(None);
            }
            let target = match hdr[3] {
                0x01 => {
                    let mut ip = [0u8; 4];
                    let mut port = [0u8; 2];
                    stream.read_exact(&mut ip).await?;
                    stream.read_exact(&mut port).await?;
                    TargetAddr::Ip(IpAddr::V4(Ipv4Addr::from(ip)), u16::from_be_bytes(port))
                }
                0x03 => {
                    let mut len = [0u8; 1];
                    stream.read_exact(&mut len).await?;
                    let dlen = len[0] as usize;
                    let mut host = [0u8; 255];
                    let mut port = [0u8; 2];
                    stream.read_exact(&mut host[..dlen]).await?;
                    stream.read_exact(&mut port).await?;
                    let domain = String::from_utf8_lossy(&host[..dlen]).to_string();
                    TargetAddr::Domain(domain, u16::from_be_bytes(port))
                }
                0x04 => {
                    let mut ip = [0u8; 16];
                    let mut port = [0u8; 2];
                    stream.read_exact(&mut ip).await?;
                    stream.read_exact(&mut port).await?;
                    TargetAddr::Ip(IpAddr::V6(Ipv6Addr::from(ip)), u16::from_be_bytes(port))
                }
                _ => {
                    stream
                        .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await?;
                    return Ok(None);
                }
            };
            Ok::<Option<TargetAddr>, io::Error>(Some(target))
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 handshake timeout"))??;

        let Some(target) = target else {
            return Ok(());
        };

        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        relay_target(stream, peer, target, "socks5", state).await;
    } else {
        let Some(buf) = tokio::time::timeout(
            MIXED_HANDSHAKE_TIMEOUT,
            read_http_proxy_head(&mut stream, first[0]),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http proxy header timeout"))??
        else {
            return Ok(());
        };
        let text = String::from_utf8_lossy(&buf);
        let first_line = text.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let uri = parts.next().unwrap_or("");

        if method.eq_ignore_ascii_case("CONNECT") {
            let (host, port) = parse_host_port(uri, 443);
            if host.is_empty() {
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Ok(());
            }
            let target = host_to_target(host, port);
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            relay_target(stream, peer, target, "http", state).await;
        } else if let Some(rest) = uri.strip_prefix("http://") {
            let (authority, path) = match rest.find('/') {
                Some(i) => (&rest[..i], &rest[i..]),
                None => (rest, "/"),
            };
            let (host, port) = parse_host_port(authority, 80);
            if host.is_empty() {
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Ok(());
            }
            let target = host_to_target(host, port);
            let mut rebuilt = format!("{} {} HTTP/1.1\r\n", method, path);
            if let Some(pos) = text.find("\r\n") {
                rebuilt.push_str(&text[pos + 2..]);
            }

            state.active_conns.fetch_add(1, Ordering::Relaxed);
            state.total_conns.fetch_add(1, Ordering::Relaxed);
            let target_disp = target.display();
            let global_pref = state.get_ip_preference();
            match state.resolve_route(&target) {
                Ok(RouteDecision::Direct(group)) => {
                    let conn_id = state.push_conn(
                        "http",
                        peer.ip().to_string(),
                        target_disp,
                        group,
                        "DIRECT".into(),
                        "connecting".into(),
                    );
                    match connect_direct_with_pref(&target, global_pref).await {
                        Ok(mut out) => {
                            crate::sys::set_tcp_keepalive(&stream, 60, 15, 4);
                            crate::sys::set_tcp_keepalive(&out, 60, 15, 4);
                            let _ = out.write_all(rebuilt.as_bytes()).await;
                            state.update_conn_status(conn_id, "ok".into());
                            let activity = AtomicBool::new(true);
                            let mut counted = CountingStream::new(
                                &mut stream,
                                &state.bytes_up,
                                &state.bytes_down,
                                &activity,
                            );
                            relay_with_idle_timeout(
                                &mut counted,
                                &mut out,
                                &activity,
                                RELAY_IDLE_TIMEOUT,
                            )
                            .await;
                        }
                        Err(e) => {
                            state.failed_conns.fetch_add(1, Ordering::Relaxed);
                            state.update_conn_status(conn_id, format!("err: {}", e));
                            let _ = stream
                                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        }
                    }
                }
                Ok(RouteDecision::Proxy(node, group)) => {
                    let conn_id = state.push_conn(
                        "http",
                        peer.ip().to_string(),
                        target_disp,
                        group,
                        node.tag.clone(),
                        "connecting".into(),
                    );
                    match ProxyStream::connect_with_pref(&node, &target, global_pref).await {
                        Ok(mut out) => {
                            crate::sys::set_tcp_keepalive(&stream, 60, 15, 4);
                            let _ = out.write_all(rebuilt.as_bytes()).await;
                            state.update_conn_status(conn_id, "ok".into());
                            let activity = AtomicBool::new(true);
                            let mut counted = CountingStream::new(
                                &mut stream,
                                &state.bytes_up,
                                &state.bytes_down,
                                &activity,
                            );
                            relay_with_idle_timeout(
                                &mut counted,
                                &mut out,
                                &activity,
                                RELAY_IDLE_TIMEOUT,
                            )
                            .await;
                        }
                        Err(e) => {
                            state.failed_conns.fetch_add(1, Ordering::Relaxed);
                            state.update_conn_status(conn_id, format!("err: {}", e));
                            let _ = stream
                                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        }
                    }
                }
                Err(_) => {
                    state.failed_conns.fetch_add(1, Ordering::Relaxed);
                    let _ = stream
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                        .await;
                }
            }
            state.active_conns.fetch_sub(1, Ordering::Relaxed);
        }
    }
    Ok(())
}

fn parse_host_port(s: &str, default_port: u16) -> (&str, u16) {
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = &rest[..end];
            if let Some(port_str) = rest[end + 1..].strip_prefix(':') {
                if let Ok(p) = port_str.parse::<u16>() {
                    return (host, p);
                }
            }
            return (host, default_port);
        }
    }
    if s.parse::<std::net::Ipv6Addr>().is_ok() {
        return (s, default_port);
    }
    if let Some(idx) = s.rfind(':') {
        if let Ok(p) = s[idx + 1..].parse::<u16>() {
            return (&s[..idx], p);
        }
    }
    (s, default_port)
}

fn host_to_target(host: &str, port: u16) -> TargetAddr {
    if let Ok(ip) = host.parse::<IpAddr>() {
        TargetAddr::Ip(ip, port)
    } else {
        TargetAddr::Domain(host.to_string(), port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DomainGroup;
    use crate::routing::find_duplicate_domains;

    fn dummy_node(tag: &str) -> ProxyNode {
        ProxyNode {
            protocol: "http".into(),
            tag: tag.into(),
            server: "1.2.3.4".into(),
            server_port: 443,
            uuid: [0u8; 16],
            uuid_str: String::new(),
            flow: String::new(),
            username: String::new(),
            password: String::new(),
            tls_enabled: true,
            tls_insecure: false,
            sni: "1.2.3.4".into(),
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
        }
    }

    #[test]
    fn test_domain_check_three_cases_and_outbound_group() {
        let nodes = vec![dummy_node("HK-1"), dummy_node("JP-1")];
        let og = vec![OutboundGroup {
            name: "高速优选".into(),
            members: vec!["HK-1".into(), "JP-1".into()],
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
            interval_secs: 3600,
            daily_time: "04:00".into(),
            selected: Some("JP-1".into()),
            last_tested_unix: 100,
        }];
        let rules = Arc::new(DomainRules::new(vec![
            DomainGroup {
                name: "直连白名单".into(),
                outbound: "__direct__".into(),
                domains: vec!["baidu.com".into()],
                fallback: "direct".into(),
                enabled: true,
            },
            DomainGroup {
                name: "AI 服务".into(),
                outbound: "group:高速优选".into(),
                domains: vec!["openai.com".into()],
                fallback: "direct".into(),
                enabled: true,
            },
        ]));
        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096));
        let st = AppState::new(
            nodes,
            og,
            vec![],
            Some("HK-1".into()),
            String::new(),
            pool,
            rules,
            "br0".into(),
            15353,
            12345,
            2334,
            None,
        );

        let r1 = st.check_domain("https://www.baidu.com/s?wd=1").unwrap();
        assert_eq!(r1.action, "direct_group");
        assert_eq!(r1.matched_group.as_deref(), Some("直连白名单"));

        let r2 = st.check_domain("api.openai.com").unwrap();
        assert_eq!(r2.action, "proxy");
        assert_eq!(r2.matched_group.as_deref(), Some("AI 服务"));
        assert_eq!(r2.resolved_node.as_deref(), Some("JP-1"));

        let r3 = st.check_domain("qq.com").unwrap();
        assert_eq!(r3.action, "unmatched_direct");
        assert_eq!(r3.matched_group, None);

        assert!(normalize_check_domain("https://https://www.baidu.com").is_none());
        assert!(normalize_check_domain("1.2.3.4").is_none());
        assert!(normalize_check_domain("abc").is_none());
        assert!(normalize_check_domain("-bad.com").is_none());
        assert!(normalize_check_domain("999.999").is_none());
    }

    #[test]
    fn test_duplicate_domains_and_urltest_schedule() {
        let dups = find_duplicate_domains(&[
            DomainGroup {
                name: "组A".into(),
                outbound: "__default__".into(),
                domains: vec!["openai.com".into(), "google.com".into()],
                fallback: "direct".into(),
                enabled: true,
            },
            DomainGroup {
                name: "组B".into(),
                outbound: "__default__".into(),
                domains: vec![".OpenAI.com.".into(), "github.com".into()],
                fallback: "direct".into(),
                enabled: true,
            },
        ]);
        assert_eq!(dups.len(), 1);
        assert_eq!(dups[0].domain, "openai.com");
        assert_eq!(dups[0].groups, vec!["组A", "组B"]);

        // Daily schedule test: 2026-01-01 04:05 CST = 2025-12-31 20:05 UTC
        let base_day_utc_midnight = 20_454u64 * 86_400; // arbitrary day
        let cst_04_05 = base_day_utc_midnight + 4 * 3600 + 5 * 60 - CST_OFFSET_SECS;
        let g = OutboundGroup {
            name: "g".into(),
            members: vec!["n1".into()],
            group_mode: "static".into(),
            static_nodes: vec![],
            auto_prune_deleted: false,
            dyn_sub_id: String::new(),
            dyn_name_keyword: String::new(),
            dyn_host_keyword: String::new(),
            dyn_update_trigger: "any_sub".into(),
            dyn_trigger_sub_id: String::new(),
            speedtest_target: String::new(),
            schedule_mode: "daily".into(),
            interval_secs: 3600,
            daily_time: "04:00".into(),
            selected: None,
            last_tested_unix: 0,
        };
        assert!(is_group_due_for_urltest(&g, cst_04_05));
        let mut g_done = g.clone();
        g_done.last_tested_unix = cst_04_05;
        assert!(!is_group_due_for_urltest(&g_done, cst_04_05 + 60));
    }

    #[test]
    fn test_static_group_isolation_dynamic_group_and_domain_fallback() {
        let mut n1 = dummy_node("HK-1");
        n1.source_sub = Some("sub_a".into());
        n1.server = "hk1.example.com".into();
        let mut n2 = dummy_node("JP-1");
        n2.source_sub = Some("sub_b".into());
        n2.server = "jp1.example.com".into();

        let rules = Arc::new(DomainRules::new(vec![
            DomainGroup {
                name: "DirectNodeBind".into(),
                outbound: "HK-1".into(),
                domains: vec!["openai.com".into()],
                fallback: "direct".into(),
                enabled: true,
            },
            DomainGroup {
                name: "DynGroupBind".into(),
                outbound: "group:动态日本".into(),
                domains: vec!["youtube.com".into()],
                fallback: "direct".into(),
                enabled: true,
            },
            DomainGroup {
                name: "StaticGroupBind".into(),
                outbound: "group:静态香港".into(),
                domains: vec!["google.com".into()],
                fallback: "direct".into(),
                enabled: true,
            },
        ]));
        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096));
        let st = AppState::new(
            vec![n1.clone(), n2.clone()],
            vec![],
            vec![],
            Some("HK-1".into()),
            String::new(),
            pool,
            rules,
            "br0".into(),
            15353,
            12345,
            2334,
            None,
        );

        st.set_outbound_groups(vec![
            OutboundGroup {
                name: "静态香港".into(),
                members: vec!["HK-1".into()],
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
                interval_secs: 3600,
                daily_time: "04:00".into(),
                selected: None,
                last_tested_unix: 0,
            },
            OutboundGroup {
                name: "动态日本".into(),
                members: vec![],
                group_mode: "dynamic".into(),
                static_nodes: vec![],
                auto_prune_deleted: false,
                dyn_sub_id: "sub_b".into(),
                dyn_name_keyword: "JP".into(),
                dyn_host_keyword: "jp1".into(),
                dyn_update_trigger: "any_sub".into(),
                dyn_trigger_sub_id: String::new(),
                speedtest_target: String::new(),
                schedule_mode: "interval".into(),
                interval_secs: 3600,
                daily_time: "04:00".into(),
                selected: None,
                last_tested_unix: 0,
            },
        ]);

        // Dynamic group should have matched JP-1
        let ogs = st.get_outbound_groups();
        assert_eq!(ogs[1].members, vec!["JP-1"]);

        // Delete HK-1 and JP-1 from global nodes
        st.delete_node_by_tag("HK-1").unwrap();
        st.delete_node_by_tag("JP-1").unwrap();

        // Static group still resolves HK-1 from its embedded snapshot!
        assert_eq!(
            st.resolve_outbound_group_node("静态香港").map(|n| n.tag),
            Some("HK-1".to_string())
        );

        // Domain groups bound to deleted HK-1 or emptied 动态日本 must fall back to __direct__
        let dgs = st.rules.get_groups();
        assert_eq!(dgs[0].outbound, "__direct__");
        assert_eq!(dgs[1].outbound, "__direct__");
        assert_eq!(dgs[2].outbound, "group:静态香港");

        // Coexist import test
        let sum = st.import_nodes(vec![dummy_node("SG-1")], "coexist");
        assert_eq!(sum.added, 1);
        let sum2 = st.import_nodes(vec![dummy_node("SG-1")], "coexist");
        assert_eq!(sum2.added, 1);
        assert_eq!(sum2.duplicate_tags, vec!["SG-1"]);
        assert!(sum2.new_tags[0].starts_with("SG-1"));
        assert!(sum2.new_tags[0].len() > "SG-1".len());
    }

    #[test]
    fn test_fallback_to_default_and_auto_prune_static_group() {
        let rules = Arc::new(DomainRules::new(vec![
            DomainGroup {
                name: "FallbackDefault".into(),
                outbound: "group:自动清理静态".into(),
                domains: vec!["openai.com".into()],
                fallback: "default".into(),
                enabled: true,
            },
            DomainGroup {
                name: "FallbackDirect".into(),
                outbound: "HK-1".into(),
                domains: vec!["google.com".into()],
                fallback: "direct".into(),
                enabled: true,
            },
        ]));
        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096));
        let st = AppState::new(
            vec![dummy_node("HK-1"), dummy_node("US-1")],
            vec![],
            vec![],
            Some("US-1".into()),
            String::new(),
            pool,
            rules,
            "br0".into(),
            15353,
            12345,
            2334,
            None,
        );

        st.set_outbound_groups(vec![OutboundGroup {
            name: "自动清理静态".into(),
            members: vec!["HK-1".into()],
            group_mode: "static".into(),
            static_nodes: vec![],
            auto_prune_deleted: true,
            dyn_sub_id: String::new(),
            dyn_name_keyword: String::new(),
            dyn_host_keyword: String::new(),
            dyn_update_trigger: "any_sub".into(),
            dyn_trigger_sub_id: String::new(),
            speedtest_target: String::new(),
            schedule_mode: "interval".into(),
            interval_secs: 3600,
            daily_time: "04:00".into(),
            selected: None,
            last_tested_unix: 0,
        }]);

        // Deleting HK-1 prunes the static group to empty, so FallbackDefault -> __default__ and FallbackDirect -> __direct__
        st.delete_node_by_tag("HK-1").unwrap();
        let ogs = st.get_outbound_groups();
        assert!(ogs[0].members.is_empty());
        assert!(ogs[0].static_nodes.is_empty());

        let dgs = st.rules.get_groups();
        assert_eq!(dgs[0].outbound, "__default__");
        assert_eq!(dgs[1].outbound, "__direct__");

        // Deleting the last remaining global node US-1 forces __default__ -> __direct__ as well
        st.delete_node_by_tag("US-1").unwrap();
        let dgs_after = st.rules.get_groups();
        assert_eq!(dgs_after[0].outbound, "__direct__");
    }

    #[test]
    fn test_static_group_reselects_fastest_or_first_when_selected_removed() {
        let rules = Arc::new(DomainRules::new(vec![]));
        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096));
        let st = AppState::new(
            vec![dummy_node("N1"), dummy_node("N2"), dummy_node("N3")],
            vec![],
            vec![],
            Some("N1".into()),
            String::new(),
            pool,
            rules,
            "br0".into(),
            15353,
            12345,
            2334,
            None,
        );

        {
            let mut lats = st.latencies_ms.write().unwrap();
            lats.insert("N1".into(), 30);
            lats.insert("N2".into(), 180);
            lats.insert("N3".into(), 55);
        }

        st.set_outbound_groups(vec![OutboundGroup {
            name: "静态优选".into(),
            members: vec!["N1".into(), "N2".into(), "N3".into()],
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
            interval_secs: 3600,
            daily_time: "04:00".into(),
            selected: Some("N1".into()),
            last_tested_unix: 100,
        }]);

        // User removes N1 from the static group via edit -> should immediately select N3 (55 ms < 180 ms)
        st.set_outbound_groups(vec![OutboundGroup {
            name: "静态优选".into(),
            members: vec!["N2".into(), "N3".into()],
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
            interval_secs: 3600,
            daily_time: "04:00".into(),
            selected: Some("N1".into()),
            last_tested_unix: 100,
        }]);
        assert_eq!(st.get_outbound_groups()[0].selected.as_deref(), Some("N3"));

        // If remaining members have no latency data, pick the first remaining member
        st.latencies_ms.write().unwrap().clear();
        st.set_outbound_groups(vec![OutboundGroup {
            name: "静态优选".into(),
            members: vec!["N2".into(), "N1".into()],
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
            interval_secs: 3600,
            daily_time: "04:00".into(),
            selected: Some("N3".into()),
            last_tested_unix: 100,
        }]);
        assert_eq!(st.get_outbound_groups()[0].selected.as_deref(), Some("N2"));
    }

    #[test]
    fn test_delete_subscription_removes_nodes_but_keeps_static_group_snapshots() {
        let mut n1 = dummy_node("SUB-HK");
        n1.source_sub = Some("sub_1".into());
        let mut n2 = dummy_node("SUB-JP");
        n2.source_sub = Some("sub_1".into());
        let n3 = dummy_node("MANUAL-US");

        let sub = crate::config::Subscription {
            id: "sub_1".into(),
            name: "测试订阅".into(),
            url: "https://example.com/sub".into(),
            dup_strategy: "overwrite".into(),
            schedule_mode: "off".into(),
            interval_secs: 86400,
            daily_time: "04:00".into(),
            last_updated_unix: 0,
            last_status: String::new(),
            last_error: String::new(),
            node_count: 2,
            userinfo: None,
        };
        let rules = Arc::new(DomainRules::new(vec![
            DomainGroup {
                name: "DirectSubNode".into(),
                outbound: "SUB-HK".into(),
                domains: vec!["openai.com".into()],
                fallback: "direct".into(),
                enabled: true,
            },
            DomainGroup {
                name: "StaticSubGroup".into(),
                outbound: "group:静态保留".into(),
                domains: vec!["google.com".into()],
                fallback: "direct".into(),
                enabled: true,
            },
        ]));
        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096));
        let st = AppState::new(
            vec![n1, n2, n3],
            vec![],
            vec![sub],
            Some("SUB-HK".into()),
            String::new(),
            pool,
            rules,
            "br0".into(),
            15353,
            12345,
            2334,
            None,
        );

        st.set_outbound_groups(vec![OutboundGroup {
            name: "静态保留".into(),
            members: vec!["SUB-HK".into()],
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
            interval_secs: 3600,
            daily_time: "04:00".into(),
            selected: Some("SUB-HK".into()),
            last_tested_unix: 0,
        }]);

        assert!(st.delete_subscription("sub_1"));
        assert!(st.get_subscriptions().is_empty());
        // Only MANUAL-US should remain in global nodes
        let remaining_tags: Vec<String> = st
            .nodes
            .read()
            .unwrap()
            .iter()
            .map(|n| n.tag.clone())
            .collect();
        assert_eq!(remaining_tags, vec!["MANUAL-US"]);
        // Active node falls back to MANUAL-US
        assert_eq!(*st.active_node_tag.read().unwrap(), "MANUAL-US");
        // Static group keeps its embedded snapshot of SUB-HK!
        assert_eq!(
            st.resolve_outbound_group_node("静态保留").map(|n| n.tag),
            Some("SUB-HK".to_string())
        );
        // Domain group bound to SUB-HK falls back to __direct__, while StaticSubGroup stays intact
        let dgs = st.rules.get_groups();
        assert_eq!(dgs[0].outbound, "__direct__");
        assert_eq!(dgs[1].outbound, "group:静态保留");
    }

    #[test]
    fn test_subscription_userinfo_lifecycle() {
        let rules = Arc::new(DomainRules::new(vec![]));
        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096));
        let st = AppState::new(
            vec![],
            vec![],
            vec![],
            None,
            String::new(),
            pool,
            rules,
            "br0".into(),
            15353,
            12345,
            2334,
            None,
        );

        let sub = crate::config::Subscription {
            id: "sub_ui".into(),
            name: "机场".into(),
            url: "https://example.com/sub1".into(),
            dup_strategy: "overwrite".into(),
            schedule_mode: "off".into(),
            interval_secs: 86400,
            daily_time: "04:00".into(),
            last_updated_unix: 0,
            last_status: String::new(),
            last_error: String::new(),
            node_count: 0,
            userinfo: None,
        };
        st.upsert_subscription(sub.clone());

        let ui = SubscriptionUserInfo {
            upload: 100,
            download: 200,
            total: 1000,
            expire: 1800000000,
        };
        st.apply_subscription_result("sub_ui", Ok(vec![dummy_node("N1")]), Some(ui.clone()))
            .unwrap();
        assert_eq!(st.get_subscriptions()[0].userinfo, Some(ui.clone()));

        // Transient error preserves previous userinfo
        assert!(st
            .apply_subscription_result("sub_ui", Err("timeout".into()), None)
            .is_err());
        assert_eq!(st.get_subscriptions()[0].userinfo, Some(ui.clone()));

        // Editing name with same URL preserves userinfo
        let mut edited = sub.clone();
        edited.name = "新名称".into();
        st.upsert_subscription(edited);
        assert_eq!(st.get_subscriptions()[0].userinfo, Some(ui));

        // Changing URL clears userinfo until next update
        let mut changed_url = sub;
        changed_url.url = "https://example.com/sub2".into();
        st.upsert_subscription(changed_url);
        assert_eq!(st.get_subscriptions()[0].userinfo, None);
    }

    #[test]
    fn test_batch_delete_nodes_by_tags() {
        let rules = Arc::new(DomainRules::new(vec![DomainGroup {
            name: "G1".into(),
            outbound: "TIMEOUT-1".into(),
            domains: vec!["example.com".into()],
            fallback: "direct".into(),
            enabled: true,
        }]));
        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096));
        let st = AppState::new(
            vec![
                dummy_node("TIMEOUT-1"),
                dummy_node("TIMEOUT-2"),
                dummy_node("ALIVE-1"),
            ],
            vec![],
            vec![],
            Some("TIMEOUT-1".into()),
            String::new(),
            pool,
            rules,
            "br0".into(),
            15353,
            12345,
            2334,
            None,
        );
        st.latencies_ms
            .write()
            .unwrap()
            .insert("TIMEOUT-1".into(), -1);
        st.latencies_ms
            .write()
            .unwrap()
            .insert("TIMEOUT-2".into(), -1);
        st.latencies_ms
            .write()
            .unwrap()
            .insert("ALIVE-1".into(), 42);

        let deleted = st
            .delete_nodes_by_tags(&[
                "TIMEOUT-1".into(),
                "TIMEOUT-2".into(),
                "NON-EXISTENT".into(),
            ])
            .unwrap();
        assert_eq!(deleted, 2);
        let remaining: Vec<String> = st
            .nodes
            .read()
            .unwrap()
            .iter()
            .map(|n| n.tag.clone())
            .collect();
        assert_eq!(remaining, vec!["ALIVE-1"]);
        assert_eq!(*st.active_node_tag.read().unwrap(), "ALIVE-1");
        assert!(!st.latencies_ms.read().unwrap().contains_key("TIMEOUT-1"));
        assert!(st.latencies_ms.read().unwrap().contains_key("ALIVE-1"));
        assert_eq!(st.rules.get_groups()[0].outbound, "__direct__");
    }

    #[test]
    fn test_ip_preference_global_and_per_node_override() {
        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 64));
        let rules = Arc::new(DomainRules::new(vec![]));
        let st = AppState::new(
            vec![dummy_node("N1")],
            vec![],
            vec![],
            Some("N1".into()),
            String::new(),
            pool,
            rules,
            "br0".into(),
            15353,
            12345,
            2334,
            None,
        );
        assert_eq!(st.get_ip_preference(), IpPreference::PreferV4);
        st.set_ip_preference(IpPreference::Auto);
        assert_eq!(st.get_ip_preference(), IpPreference::Auto);

        st.set_node_ip_preference("N1", Some(IpPreference::PreferV6))
            .unwrap();
        assert_eq!(
            st.find_node_by_tag("N1").unwrap().ip_preference,
            Some(IpPreference::PreferV6)
        );
        assert!(st
            .set_node_ip_preference("MISSING", Some(IpPreference::Auto))
            .is_err());
    }

    #[test]
    fn test_ip_groups_routing_check_reconcile_and_conn_log() {
        let rules = Arc::new(DomainRules::new(vec![]));
        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096));
        let ip_rules = Arc::new(IpRules::new(vec![
            crate::config::IpGroup {
                name: "直连例外".into(),
                outbound: "__direct__".into(),
                cidrs: vec!["91.108.1.0/24".into()],
                fallback: "direct".into(),
                enabled: true,
            },
            crate::config::IpGroup {
                name: "Telegram".into(),
                outbound: "N1".into(),
                cidrs: vec![
                    "149.154.160.0/20".into(),
                    "2001:67c:4e8::/48".into(),
                    "91.108.0.0/16".into(),
                ],
                fallback: "default".into(),
                enabled: true,
            },
        ]));
        let st = AppState::new(
            vec![dummy_node("N1"), dummy_node("N2")],
            vec![],
            vec![],
            Some("N2".into()),
            String::new(),
            pool,
            rules,
            "br0".into(),
            15353,
            12345,
            2334,
            None,
        )
        .with_ip_rules(ip_rules, Some(12346));

        // Direct exception
        match st
            .resolve_route(&TargetAddr::Ip("91.108.1.10".parse().unwrap(), 443))
            .unwrap()
        {
            RouteDecision::Direct(g) => assert_eq!(g, "直连例外"),
            _ => panic!("expected Direct for 91.108.1.10"),
        }

        // IPv4 & IPv6 Telegram match
        match st
            .resolve_route(&TargetAddr::Ip("149.154.167.91".parse().unwrap(), 443))
            .unwrap()
        {
            RouteDecision::Proxy(n, g) => {
                assert_eq!(n.tag, "N1");
                assert_eq!(g, "Telegram");
            }
            _ => panic!("expected Proxy for 149.154.167.91"),
        }
        match st
            .resolve_route(&TargetAddr::Ip("2001:67c:4e8::1".parse().unwrap(), 443))
            .unwrap()
        {
            RouteDecision::Proxy(n, g) => {
                assert_eq!(n.tag, "N1");
                assert_eq!(g, "Telegram");
            }
            _ => panic!("expected Proxy for 2001:67c:4e8::1"),
        }

        // Diagnostic check_ip
        let chk_proxy = st.check_ip("2001:67c:4e8::1").unwrap();
        assert_eq!(chk_proxy.action, "proxy");
        assert_eq!(chk_proxy.resolved_node.as_deref(), Some("N1"));
        let chk_priv = st.check_ip("192.168.0.1").unwrap();
        assert_eq!(chk_priv.action, "private_direct");
        let chk_unmatched = st.check_ip("8.8.8.8").unwrap();
        assert_eq!(chk_unmatched.action, "unmatched_direct");
        assert!(st.check_ip("not-an-ip").is_err());

        // Connection log records IP access when capture is active
        st.renew_conn_capture(MAX_RECENT_CONNS);
        st.push_conn(
            "tproxy",
            "192.168.0.10".into(),
            "149.154.167.91:443".into(),
            "Telegram".into(),
            "N1".into(),
            "ok".into(),
        );
        let logs = st.recent_conns.read().unwrap();
        assert_eq!(logs.back().unwrap().target, "149.154.167.91:443");
        assert_eq!(logs.back().unwrap().group, "Telegram");
        drop(logs);

        // Reconcile ip_groups when bound node N1 is deleted
        st.nodes.write().unwrap().retain(|n| n.tag != "N1");
        let changed = st.reconcile_domain_groups();
        assert_eq!(changed, 1);
        let igs = st.ip_rules.get_groups();
        assert_eq!(igs[1].outbound, "__default__");
    }

    #[test]
    fn test_strict_route_isolation_for_openvpn_and_other_nodes() {
        let mut office = dummy_node("office-vpn");
        office.protocol = "openvpn".to_string();
        let default_n = dummy_node("hk-default");
        let rules = Arc::new(DomainRules::new(vec![
            DomainGroup {
                name: "办公直连".into(),
                outbound: "__direct__".into(),
                domains: vec!["public.corp.example.com".into()],
                fallback: "direct".into(),
                enabled: true,
            },
            DomainGroup {
                name: "办公内网".into(),
                outbound: "office-vpn".into(),
                domains: vec!["corp.example.com".into()],
                fallback: "direct".into(),
                enabled: true,
            },
            DomainGroup {
                name: "日常代理".into(),
                outbound: "__default__".into(),
                domains: vec!["google.com".into()],
                fallback: "direct".into(),
                enabled: true,
            },
        ]));
        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096));
        let ip_rules = Arc::new(IpRules::new(vec![crate::config::IpGroup {
            name: "公司网段".into(),
            outbound: "office-vpn".into(),
            cidrs: vec!["10.10.0.0/16".into()],
            fallback: "direct".into(),
            enabled: true,
        }]));
        let st = AppState::new(
            vec![default_n, office],
            vec![],
            vec![],
            Some("hk-default".into()),
            String::new(),
            pool,
            rules,
            "br0".into(),
            15353,
            12345,
            2334,
            None,
        )
        .with_ip_rules(ip_rules, None);

        // 1. Matched corporate domain & IP -> office-vpn
        match st
            .resolve_route(&TargetAddr::Domain("git.corp.example.com".into(), 443))
            .unwrap()
        {
            RouteDecision::Proxy(n, g) => {
                assert_eq!(n.tag, "office-vpn");
                assert_eq!(g, "办公内网");
            }
            _ => panic!("expected office-vpn for git.corp.example.com"),
        }
        match st
            .resolve_route(&TargetAddr::Ip("10.10.1.5".parse().unwrap(), 443))
            .unwrap()
        {
            RouteDecision::Proxy(n, g) => {
                assert_eq!(n.tag, "office-vpn");
                assert_eq!(g, "公司网段");
            }
            _ => panic!("expected office-vpn for 10.10.1.5"),
        }

        // 2. Direct override above corporate rule -> Direct (never enters office-vpn)
        assert!(matches!(
            st.resolve_route(&TargetAddr::Domain("public.corp.example.com".into(), 443))
                .unwrap(),
            RouteDecision::Direct(_)
        ));

        // 3. Other proxy domain -> hk-default (never enters office-vpn)
        match st
            .resolve_route(&TargetAddr::Domain("www.google.com".into(), 443))
            .unwrap()
        {
            RouteDecision::Proxy(n, _) => assert_eq!(n.tag, "hk-default"),
            _ => panic!("expected hk-default for www.google.com"),
        }

        // 4. Unmatched domain & IP -> Direct (never enters office-vpn or hk-default)
        assert!(matches!(
            st.resolve_route(&TargetAddr::Domain("www.baidu.com".into(), 443))
                .unwrap(),
            RouteDecision::Direct(_)
        ));
        assert!(matches!(
            st.resolve_route(&TargetAddr::Ip("8.8.8.8".parse().unwrap(), 443))
                .unwrap(),
            RouteDecision::Direct(_)
        ));
        assert!(matches!(
            st.resolve_route(&TargetAddr::Ip("192.168.1.1".parse().unwrap(), 80))
                .unwrap(),
            RouteDecision::Direct(_)
        ));

        // 5. Disabling domain & IP groups immediately stops routing to office-vpn without deleting them
        let mut dgs = st.rules.get_groups();
        dgs[1].enabled = false;
        st.rules.set_groups(dgs);
        let mut igs = st.ip_rules.get_groups();
        igs[0].enabled = false;
        st.ip_rules.set_groups(igs);
        assert!(matches!(
            st.resolve_route(&TargetAddr::Domain("git.corp.example.com".into(), 443))
                .unwrap(),
            RouteDecision::Direct(_)
        ));
        assert!(matches!(
            st.resolve_route(&TargetAddr::Ip("10.10.1.5".parse().unwrap(), 443))
                .unwrap(),
            RouteDecision::Direct(_)
        ));

        // Re-enabling restores routing to office-vpn
        let mut dgs = st.rules.get_groups();
        dgs[1].enabled = true;
        st.rules.set_groups(dgs);
        let mut igs = st.ip_rules.get_groups();
        igs[0].enabled = true;
        st.ip_rules.set_groups(igs);
        assert!(matches!(
            st.resolve_route(&TargetAddr::Domain("git.corp.example.com".into(), 443))
                .unwrap(),
            RouteDecision::Proxy(ref n, _) if n.tag == "office-vpn"
        ));

        // 6. Deleting office-vpn with fallback="direct" -> falls back to Direct, never leaks to hk-default
        st.delete_node_by_tag("office-vpn").unwrap();
        assert!(matches!(
            st.resolve_route(&TargetAddr::Domain("git.corp.example.com".into(), 443))
                .unwrap(),
            RouteDecision::Direct(_)
        ));
        assert!(matches!(
            st.resolve_route(&TargetAddr::Ip("10.10.1.5".parse().unwrap(), 443))
                .unwrap(),
            RouteDecision::Direct(_)
        ));
    }

    #[test]
    fn test_recent_conns_limit_100() {
        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096));
        let st = AppState::new(
            vec![dummy_node("N1")],
            vec![],
            vec![],
            Some("N1".into()),
            String::new(),
            pool,
            Arc::new(DomainRules::new(Vec::new())),
            "br0".into(),
            15353,
            12345,
            2334,
            None,
        );
        st.renew_conn_capture(MAX_RECENT_CONNS);
        for i in 0..125 {
            st.push_conn(
                "mixed",
                format!("192.168.0.{}", i % 250),
                format!("host{}.example.com:443", i),
                "__default__".into(),
                "N1".into(),
                "ok".into(),
            );
        }
        let logs = st.recent_conns.read().unwrap();
        assert_eq!(logs.len(), MAX_RECENT_CONNS);
        assert_eq!(logs.front().unwrap().target, "host25.example.com:443");
        assert_eq!(logs.back().unwrap().target, "host124.example.com:443");
    }

    #[test]
    fn test_recent_conns_capture_disabled_by_default_and_pause_frees() {
        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096));
        let st = AppState::new(
            vec![dummy_node("N1")],
            vec![],
            vec![],
            Some("N1".into()),
            String::new(),
            pool,
            Arc::new(DomainRules::new(Vec::new())),
            "br0".into(),
            15353,
            12345,
            2334,
            None,
        );
        assert!(!st.is_conn_capture_active());
        st.push_conn(
            "tproxy",
            "192.168.0.10".into(),
            "example.com:443".into(),
            "__default__".into(),
            "N1".into(),
            "ok".into(),
        );
        assert!(st.recent_conns.read().unwrap().is_empty());

        // Enable with limit 20, push 30 -> keeps latest 20
        st.renew_conn_capture(20);
        assert!(st.is_conn_capture_active());
        for i in 0..30 {
            st.push_conn(
                "tproxy",
                "192.168.0.10".into(),
                format!("h{}.example.com:443", i),
                "__default__".into(),
                "N1".into(),
                "ok".into(),
            );
        }
        assert_eq!(st.recent_conns.read().unwrap().len(), 20);
        assert_eq!(
            st.recent_conns.read().unwrap().front().unwrap().target,
            "h10.example.com:443"
        );

        // Lowering limit to 10 trims immediately
        st.renew_conn_capture(10);
        assert_eq!(st.recent_conns.read().unwrap().len(), 10);
        assert_eq!(
            st.recent_conns.read().unwrap().front().unwrap().target,
            "h20.example.com:443"
        );

        // Pausing immediately disables capture and clears memory
        st.pause_conn_capture();
        assert!(!st.is_conn_capture_active());
        assert!(st.recent_conns.read().unwrap().is_empty());
        assert_eq!(st.recent_conns.read().unwrap().capacity(), 0);
    }

    #[test]
    fn test_recent_conns_lease_expiry_clears_buffer() {
        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096));
        let st = AppState::new(
            vec![dummy_node("N1")],
            vec![],
            vec![],
            Some("N1".into()),
            String::new(),
            pool,
            Arc::new(DomainRules::new(Vec::new())),
            "br0".into(),
            15353,
            12345,
            2334,
            None,
        );
        st.renew_conn_capture(50);
        st.push_conn(
            "socks5",
            "192.168.0.2".into(),
            "a.com:443".into(),
            "__default__".into(),
            "N1".into(),
            "ok".into(),
        );
        assert_eq!(st.recent_conns.read().unwrap().len(), 1);

        // Simulate expired lease (non-zero deadline already in the past)
        std::thread::sleep(Duration::from_millis(5));
        st.recent_conns_lease_until_ms.store(1, Ordering::Relaxed);
        assert!(!st.is_conn_capture_active());

        // Next push_conn sees expired lease, clears stale logs, and does not record
        st.push_conn(
            "socks5",
            "192.168.0.2".into(),
            "b.com:443".into(),
            "__default__".into(),
            "N1".into(),
            "ok".into(),
        );
        assert_eq!(st.recent_conns_lease_until_ms.load(Ordering::Relaxed), 0);
        assert!(st.recent_conns.read().unwrap().is_empty());
    }

    #[test]
    fn test_disabled_groups_skip_urltest_and_ovpn_keep_keys() {
        let mut ovpn_node = dummy_node("OVPN-1");
        ovpn_node.protocol = "openvpn".to_string();
        ovpn_node.server = "10.0.0.1".to_string();
        ovpn_node.server_port = 1194;
        ovpn_node.username = "alice".to_string();

        let og = OutboundGroup {
            name: "G-OVPN".to_string(),
            group_mode: "urltest".to_string(),
            members: vec!["OVPN-1".to_string()],
            selected: Some("OVPN-1".to_string()),
            static_nodes: vec![],
            auto_prune_deleted: false,
            dyn_sub_id: String::new(),
            dyn_name_keyword: String::new(),
            dyn_host_keyword: String::new(),
            dyn_update_trigger: "any_sub".to_string(),
            dyn_trigger_sub_id: String::new(),
            speedtest_target: String::new(),
            interval_secs: 60,
            schedule_mode: "interval".to_string(),
            daily_time: "04:00".to_string(),
            last_tested_unix: 0,
        };

        let dg_disabled = crate::config::DomainGroup {
            name: "Corp".to_string(),
            outbound: "group:G-OVPN".to_string(),
            domains: vec!["corp.example.com".to_string()],
            enabled: false,
            fallback: "direct".to_string(),
        };

        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096));
        let st = AppState::new(
            vec![dummy_node("N1"), ovpn_node],
            vec![og],
            vec![],
            Some("N1".into()),
            String::new(),
            pool,
            Arc::new(DomainRules::new(vec![dg_disabled])),
            "br0".into(),
            15353,
            12345,
            2334,
            None,
        );

        assert!(!is_outbound_group_in_use(&st, "G-OVPN"));
        assert!(collect_referenced_ovpn_keys(&st).is_empty());

        // Enable the domain group -> now both urltest and ovpn keep keys include it
        let mut groups = st.rules.get_groups();
        groups[0].enabled = true;
        st.rules.set_groups(groups);

        assert!(is_outbound_group_in_use(&st, "G-OVPN"));
        assert_eq!(collect_referenced_ovpn_keys(&st).len(), 1);
    }

    #[test]
    fn test_effective_group_speedtest_target() {
        let mut g = OutboundGroup {
            name: "dyn".into(),
            members: vec![],
            group_mode: "dynamic".into(),
            static_nodes: vec![],
            auto_prune_deleted: false,
            dyn_sub_id: String::new(),
            dyn_name_keyword: String::new(),
            dyn_host_keyword: String::new(),
            dyn_update_trigger: "any_sub".into(),
            dyn_trigger_sub_id: String::new(),
            speedtest_target: "cloudflare".into(),
            schedule_mode: "interval".into(),
            interval_secs: 3600,
            daily_time: "04:00".into(),
            selected: None,
            last_tested_unix: 0,
        };
        assert_eq!(effective_group_speedtest_target(&g, "google"), "cloudflare");

        g.speedtest_target.clear();
        assert_eq!(
            effective_group_speedtest_target(&g, "cloudflare"),
            "cloudflare"
        );
        assert_eq!(effective_group_speedtest_target(&g, "anything"), "google");

        g.group_mode = "static".into();
        g.speedtest_target = "cloudflare".into();
        assert_eq!(effective_group_speedtest_target(&g, "google"), "google");
    }

    #[test]
    fn test_parse_host_port_and_normalize_peer_ip() {
        assert_eq!(
            parse_host_port("example.com:8443", 443),
            ("example.com", 8443)
        );
        assert_eq!(parse_host_port("example.com", 443), ("example.com", 443));
        assert_eq!(parse_host_port("1.2.3.4:8080", 80), ("1.2.3.4", 8080));
        assert_eq!(
            parse_host_port("[2001:db8::1]:443", 80),
            ("2001:db8::1", 443)
        );
        assert_eq!(parse_host_port("[2001:db8::1]", 443), ("2001:db8::1", 443));
        assert_eq!(parse_host_port("2001:db8::1", 443), ("2001:db8::1", 443));

        let mapped: IpAddr = "::ffff:192.168.1.50".parse().unwrap();
        assert_eq!(
            normalize_peer_ip(mapped),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))
        );
        assert!(is_lan_ipv4(normalize_peer_ip(mapped)));
    }

    #[tokio::test]
    async fn test_mixed_proxy_socks5_and_http_connect_local_roundtrip() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 4];
                if s.read_exact(&mut buf).await.is_ok() {
                    let _ = s.write_all(&buf).await;
                }
            }
        });

        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 64));
        let rules = Arc::new(DomainRules::new(vec![]));
        let state = Arc::new(AppState::new(
            vec![],
            vec![],
            vec![],
            None,
            String::new(),
            pool,
            rules,
            String::new(),
            15353,
            12345,
            0,
            None,
        ));

        let mixed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mixed_addr = mixed_listener.local_addr().unwrap();
        let st = Arc::clone(&state);
        let server = tokio::spawn(async move {
            let _ = run_mixed_proxy(mixed_listener, st).await;
        });

        // 1. SOCKS5 unsupported auth method -> 0x05 0xFF
        let mut s_bad = TcpStream::connect(mixed_addr).await.unwrap();
        s_bad.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut resp = [0u8; 2];
        s_bad.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0xFF]);

        // 2. HTTP CONNECT with empty host -> 400 Bad Request
        let mut h_bad = TcpStream::connect(mixed_addr).await.unwrap();
        h_bad
            .write_all(b"CONNECT :443 HTTP/1.1\r\nHost: :443\r\n\r\n")
            .await
            .unwrap();
        let mut h_buf = [0u8; 64];
        let n = h_bad.read(&mut h_buf).await.unwrap();
        assert!(std::str::from_utf8(&h_buf[..n])
            .unwrap()
            .starts_with("HTTP/1.1 400"));

        // 3. SOCKS5 no-auth IPv4 connect & echo roundtrip
        let mut s_ok = TcpStream::connect(mixed_addr).await.unwrap();
        s_ok.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut auth = [0u8; 2];
        s_ok.read_exact(&mut auth).await.unwrap();
        assert_eq!(auth, [0x05, 0x00]);
        let IpAddr::V4(ip4) = echo_addr.ip() else {
            unreachable!();
        };
        let port_be = echo_addr.port().to_be_bytes();
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip4.octets());
        req.extend_from_slice(&port_be);
        s_ok.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s_ok.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[..2], [0x05, 0x00]);
        s_ok.write_all(b"ping").await.unwrap();
        let mut pong = [0u8; 4];
        s_ok.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"ping");

        server.abort();
    }

    #[test]
    fn test_push_conn_and_update_conn_status_lifecycle() {
        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096));
        let st = AppState::new(
            vec![dummy_node("N1")],
            vec![],
            vec![],
            Some("N1".into()),
            String::new(),
            pool,
            Arc::new(DomainRules::new(Vec::new())),
            "br0".into(),
            15353,
            12345,
            2334,
            None,
        );

        // Inactive capture returns 0 and ignores status updates
        let inactive_id = st.push_conn(
            "tproxy",
            "192.168.0.10".into(),
            "chatgpt.com:443".into(),
            "Openai".into(),
            "N1".into(),
            "connecting".into(),
        );
        assert_eq!(inactive_id, 0);
        st.update_conn_status(inactive_id, "ok".into());
        assert!(st.recent_conns.read().unwrap().is_empty());

        // Active capture assigns monotonic IDs and updates status in-place
        st.renew_conn_capture(2);
        let id1 = st.push_conn(
            "tproxy",
            "192.168.0.10".into(),
            "chatgpt.com:443".into(),
            "Openai".into(),
            "N1".into(),
            "connecting".into(),
        );
        let id2 = st.push_conn(
            "tproxy",
            "192.168.0.10".into(),
            "challenges.cloudflare.com:443".into(),
            "Openai".into(),
            "N1".into(),
            "connecting".into(),
        );
        assert_eq!(id1, 1);
        assert_eq!(id2, 2);
        assert_eq!(st.recent_conns.read().unwrap().len(), 2);

        st.update_conn_status(id1, "ok".into());
        st.update_conn_status(id2, "err: timeout".into());
        {
            let q = st.recent_conns.read().unwrap();
            assert_eq!(q.len(), 2);
            assert_eq!(q[0].id, 1);
            assert_eq!(q[0].status, "ok");
            assert_eq!(q[1].id, 2);
            assert_eq!(q[1].status, "err: timeout");
        }

        // Evicting id1 via limit=2 and pushing id3: updating evicted id1 is a safe no-op
        let id3 = st.push_conn(
            "http",
            "192.168.0.10".into(),
            "oaistatic.com:443".into(),
            "Openai".into(),
            "N1".into(),
            "connecting".into(),
        );
        assert_eq!(id3, 3);
        st.update_conn_status(id1, "err: stale".into());
        let q = st.recent_conns.read().unwrap();
        assert_eq!(q.len(), 2);
        assert_eq!(q[0].id, 2);
        assert_eq!(q[1].id, 3);
    }

    #[test]
    fn test_openai_preset_domains_route_to_proxy() {
        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096));
        let rules = Arc::new(DomainRules::new(vec![DomainGroup {
            name: "Openai".into(),
            outbound: "__default__".into(),
            domains: vec![
                "openai.com".into(),
                "chatgpt.com".into(),
                "oaistatic.com".into(),
                "oaiusercontent.com".into(),
                "challenges.cloudflare.com".into(),
                "statsigapi.net".into(),
                "featuregates.org".into(),
            ],
            fallback: "direct".into(),
            enabled: true,
        }]));
        let st = AppState::new(
            vec![dummy_node("US-1")],
            vec![],
            vec![],
            Some("US-1".into()),
            String::new(),
            pool,
            rules,
            "br0".into(),
            15353,
            12345,
            2334,
            None,
        );

        for host in [
            "chatgpt.com",
            "ab.chatgpt.com",
            "cdn.oaistatic.com",
            "challenges.cloudflare.com",
            "prodregistryv2.org.statsigapi.net",
            "featuregates.org",
        ] {
            let dec = st
                .resolve_route(&TargetAddr::Domain(host.into(), 443))
                .unwrap();
            assert!(
                matches!(dec, RouteDecision::Proxy(ref n, ref g) if n.tag == "US-1" && g == "Openai"),
                "expected {} to route via Openai proxy",
                host
            );
        }
        // Unrelated cloudflare domain must remain direct
        let dec_cf = st
            .resolve_route(&TargetAddr::Domain("dash.cloudflare.com".into(), 443))
            .unwrap();
        assert!(matches!(dec_cf, RouteDecision::Direct(_)));
    }

    #[tokio::test]
    async fn test_relay_with_idle_timeout_closes_silent_streams() {
        let (mut client, server_in) = tokio::io::duplex(256);
        let (mut server_out, _remote) = tokio::io::duplex(256);
        let up = AtomicU64::new(0);
        let down = AtomicU64::new(0);
        let activity = AtomicBool::new(true);
        let mut counted = CountingStream::new(server_in, &up, &down, &activity);

        let start = Instant::now();
        relay_with_idle_timeout(
            &mut counted,
            &mut server_out,
            &activity,
            Duration::from_millis(120),
        )
        .await;
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(100) && elapsed < Duration::from_secs(2),
            "expected idle timeout around 120ms, got {:?}",
            elapsed
        );
        drop(client.shutdown().await);
    }

    #[tokio::test]
    async fn test_relay_with_idle_timeout_keeps_active_stream_alive() {
        let (mut client, server_in) = tokio::io::duplex(256);
        let (mut server_out, mut remote) = tokio::io::duplex(256);
        let up = AtomicU64::new(0);
        let down = AtomicU64::new(0);
        let activity = AtomicBool::new(true);

        let relay_task = tokio::spawn(async move {
            let mut counted = CountingStream::new(server_in, &up, &down, &activity);
            relay_with_idle_timeout(
                &mut counted,
                &mut server_out,
                &activity,
                Duration::from_millis(120),
            )
            .await;
            (up.load(Ordering::Relaxed), down.load(Ordering::Relaxed))
        });

        // Send periodic traffic for 240ms (> 2x idle_timeout) so it must stay alive
        for _ in 0..6 {
            tokio::time::sleep(Duration::from_millis(40)).await;
            client.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            remote.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
        }
        assert!(!relay_task.is_finished(), "active stream closed early");

        // Closing client ends the relay cleanly
        drop(client);
        let (up_bytes, _down_bytes) = relay_task.await.unwrap();
        assert_eq!(up_bytes, 24);
    }
}
