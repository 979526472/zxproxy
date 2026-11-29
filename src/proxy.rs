use crate::config::{save_state_atomic, SavedState, VlessNode};
use crate::fakeip::{DomainRules, FakeIpPool};
use crate::sys::get_original_dst_v4;
use crate::vless::{TargetAddr, VlessStream};
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone, Serialize)]
pub struct ConnRecord {
    pub ts_secs: u64,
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

pub enum RouteDecision {
    Direct(String),
    Vless(VlessNode, String),
}

pub struct AppState {
    pub started_at: Instant,
    pub lan_if: String,
    pub dns_port: u16,
    pub tcp_port: u16,
    pub state_path: Option<String>,
    pub nodes: RwLock<Vec<VlessNode>>,
    pub active_node_tag: RwLock<String>,
    pub latencies_ms: RwLock<HashMap<String, i64>>,
    pub pool: Arc<FakeIpPool>,
    pub rules: Arc<DomainRules>,
    pub active_conns: AtomicU64,
    pub total_conns: AtomicU64,
    pub failed_conns: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub recent_conns: RwLock<VecDeque<ConnRecord>>,
}

impl AppState {
    pub fn new(
        nodes: Vec<VlessNode>,
        default_tag: Option<String>,
        pool: Arc<FakeIpPool>,
        rules: Arc<DomainRules>,
        lan_if: String,
        dns_port: u16,
        tcp_port: u16,
        state_path: Option<String>,
    ) -> Self {
        let active_tag = default_tag
            .filter(|t| nodes.iter().any(|n| n.tag == *t && n.supported))
            .or_else(|| nodes.iter().find(|n| n.supported).map(|n| n.tag.clone()))
            .unwrap_or_default();
        Self {
            started_at: Instant::now(),
            lan_if,
            dns_port,
            tcp_port,
            state_path,
            nodes: RwLock::new(nodes),
            active_node_tag: RwLock::new(active_tag),
            latencies_ms: RwLock::new(HashMap::new()),
            pool,
            rules,
            active_conns: AtomicU64::new(0),
            total_conns: AtomicU64::new(0),
            failed_conns: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            recent_conns: RwLock::new(VecDeque::with_capacity(32)),
        }
    }

    pub fn persist_state(&self) {
        if let Some(ref path) = self.state_path {
            let saved = SavedState {
                active_node_tag: self.active_node_tag.read().unwrap().clone(),
                nodes: self.nodes.read().unwrap().clone(),
                groups: self.rules.get_groups(),
            };
            if let Err(e) = save_state_atomic(path, &saved) {
                eprintln!("[state] save {} failed: {}", path, e);
            }
        }
    }

    pub fn current_default_node(&self) -> Option<VlessNode> {
        let tag = self.active_node_tag.read().unwrap().clone();
        let nodes = self.nodes.read().unwrap();
        nodes
            .iter()
            .find(|n| n.tag == tag && n.supported)
            .or_else(|| nodes.iter().find(|n| n.supported))
            .cloned()
    }

    pub fn find_supported_node(&self, tag: &str) -> Option<VlessNode> {
        let nodes = self.nodes.read().unwrap();
        nodes.iter().find(|n| n.tag == tag && n.supported).cloned()
    }

    pub fn select_node_by_tag(&self, tag: &str) -> Result<(), String> {
        let nodes = self.nodes.read().unwrap();
        let node = nodes
            .iter()
            .find(|n| n.tag == tag)
            .ok_or_else(|| format!("未找到节点: {}", tag))?;
        if !node.supported {
            return Err("该节点为 REALITY，当前版本仅支持 VLESS+TLS/WS 节点".to_string());
        }
        *self.active_node_tag.write().unwrap() = node.tag.clone();
        Ok(())
    }

    pub fn delete_node_by_tag(&self, tag: &str) -> Result<(), String> {
        let mut nodes = self.nodes.write().unwrap();
        let before = nodes.len();
        nodes.retain(|n| n.tag != tag);
        if nodes.len() == before {
            return Err(format!("未找到节点: {}", tag));
        }
        let mut active = self.active_node_tag.write().unwrap();
        if *active == tag {
            *active = nodes
                .iter()
                .find(|n| n.supported)
                .map(|n| n.tag.clone())
                .unwrap_or_default();
        }
        self.latencies_ms.write().unwrap().remove(tag);
        Ok(())
    }

    /// Check or apply batch VLESS node import (`mode`: "check" | "overwrite" | "skip").
    pub fn import_nodes(&self, incoming: Vec<VlessNode>, mode: &str) -> ImportSummary {
        let mut nodes = self.nodes.write().unwrap();
        let mut new_tags = Vec::new();
        let mut duplicate_tags = Vec::new();
        let mut unsupported_tags = Vec::new();
        let mut added = 0usize;
        let mut overwritten = 0usize;
        let mut skipped = 0usize;

        // Deduplicate incoming list by tag (last wins within the same batch)
        let mut deduped: Vec<VlessNode> = Vec::new();
        for n in incoming {
            if let Some(pos) = deduped.iter().position(|x| x.tag == n.tag) {
                deduped[pos] = n;
            } else {
                deduped.push(n);
            }
        }
        let total = deduped.len();

        for n in deduped {
            if !n.supported {
                unsupported_tags.push(n.tag.clone());
            }
            if let Some(pos) = nodes.iter().position(|x| x.tag == n.tag) {
                duplicate_tags.push(n.tag.clone());
                if mode == "overwrite" {
                    nodes[pos] = n;
                    overwritten += 1;
                } else if mode == "skip" {
                    skipped += 1;
                }
            } else {
                new_tags.push(n.tag.clone());
                if mode == "overwrite" || mode == "skip" {
                    nodes.push(n);
                    added += 1;
                }
            }
        }

        if mode == "overwrite" || mode == "skip" {
            nodes.sort_by_key(|n| !n.supported);
            let mut active = self.active_node_tag.write().unwrap();
            if active.is_empty() {
                if let Some(first) = nodes.iter().find(|n| n.supported) {
                    *active = first.tag.clone();
                }
            }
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

    pub fn resolve_route(&self, target: &TargetAddr) -> Result<RouteDecision, String> {
        match target {
            TargetAddr::Domain(host, _) => {
                if let Some((group_name, outbound)) = self.rules.match_group(host) {
                    if outbound == "__direct__" {
                        return Ok(RouteDecision::Direct(group_name));
                    }
                    if outbound != "__default__" {
                        if let Some(node) = self.find_supported_node(&outbound) {
                            return Ok(RouteDecision::Vless(node, group_name));
                        }
                    }
                    let node = self
                        .current_default_node()
                        .ok_or_else(|| "没有可用的 VLESS 节点".to_string())?;
                    return Ok(RouteDecision::Vless(node, group_name));
                }
                Ok(RouteDecision::Direct("默认直连".to_string()))
            }
            TargetAddr::Ip(ip, _) => {
                if is_private_ip(*ip) {
                    return Ok(RouteDecision::Direct("局域网".to_string()));
                }
                Ok(RouteDecision::Direct("默认直连".to_string()))
            }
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
    ) {
        let mut q = self.recent_conns.write().unwrap();
        if q.len() >= 30 {
            q.pop_front();
        }
        q.push_back(ConnRecord {
            ts_secs: self.started_at.elapsed().as_secs(),
            mode: mode.to_string(),
            peer,
            target,
            group,
            node,
            status,
        });
    }
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

async fn connect_direct_prefer_v4(target: &TargetAddr) -> io::Result<TcpStream> {
    match target {
        TargetAddr::Ip(ip, port) => {
            let addr = SocketAddr::new(*ip, *port);
            tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(addr))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timeout"))?
        }
        TargetAddr::Domain(host, port) => {
            let addrs: Vec<SocketAddr> = tokio::time::timeout(
                Duration::from_secs(4),
                tokio::net::lookup_host((host.as_str(), *port)),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns timeout"))??
            .collect();
            let chosen = addrs
                .iter()
                .find(|a| a.is_ipv4())
                .or_else(|| addrs.first())
                .copied()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no ip resolved"))?;
            tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(chosen))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timeout"))?
        }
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

    let target_disp = target.display();
    match state.resolve_route(&target) {
        Ok(RouteDecision::Direct(group)) => match connect_direct_prefer_v4(&target).await {
            Ok(mut outbound) => {
                let _ = outbound.set_nodelay(true);
                state.push_conn(
                    mode,
                    peer.ip().to_string(),
                    target_disp,
                    group,
                    "DIRECT".to_string(),
                    "ok".to_string(),
                );
                if let Ok((up, down)) = copy_bidirectional(&mut inbound, &mut outbound).await {
                    state.bytes_up.fetch_add(up, Ordering::Relaxed);
                    state.bytes_down.fetch_add(down, Ordering::Relaxed);
                }
            }
            Err(e) => {
                state.failed_conns.fetch_add(1, Ordering::Relaxed);
                state.push_conn(
                    mode,
                    peer.ip().to_string(),
                    target_disp,
                    group,
                    "DIRECT".to_string(),
                    format!("err: {}", e),
                );
            }
        },
        Ok(RouteDecision::Vless(node, group)) => match VlessStream::connect(&node, &target).await {
            Ok(mut outbound) => {
                state.push_conn(
                    mode,
                    peer.ip().to_string(),
                    target_disp,
                    group,
                    node.tag.clone(),
                    "ok".to_string(),
                );
                if let Ok((up, down)) = copy_bidirectional(&mut inbound, &mut outbound).await {
                    state.bytes_up.fetch_add(up, Ordering::Relaxed);
                    state.bytes_down.fetch_add(down, Ordering::Relaxed);
                }
            }
            Err(e) => {
                state.failed_conns.fetch_add(1, Ordering::Relaxed);
                state.push_conn(
                    mode,
                    peer.ip().to_string(),
                    target_disp.clone(),
                    group,
                    node.tag.clone(),
                    format!("err: {}", e),
                );
                eprintln!(
                    "[{}] {} -> {} via [{}] failed: {}",
                    mode, peer, target_disp, node.tag, e
                );
            }
        },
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

/// Transparent TCP proxy listener using iptables REDIRECT + SO_ORIGINAL_DST.
pub async fn run_transparent_proxy(listen_addr: SocketAddr, state: Arc<AppState>) -> io::Result<()> {
    let listener = TcpListener::bind(listen_addr).await?;
    eprintln!("[tproxy] transparent REDIRECT listener on {}", listen_addr);

    loop {
        let (inbound, peer) = listener.accept().await?;
        let _ = inbound.set_nodelay(true);
        let orig_dst = match get_original_dst_v4(&inbound) {
            Ok(dst) => dst,
            Err(e) => {
                eprintln!("[tproxy] SO_ORIGINAL_DST failed for {}: {}", peer, e);
                continue;
            }
        };

        if orig_dst.port() == listen_addr.port() && orig_dst.ip().is_loopback() {
            continue;
        }

        let target = if state.pool.contains(*orig_dst.ip()) {
            match state.pool.lookup_domain(*orig_dst.ip()) {
                Some(domain) => TargetAddr::Domain(domain, orig_dst.port()),
                None => {
                    eprintln!("[tproxy] unknown Fake-IP {} from {}", orig_dst, peer);
                    continue;
                }
            }
        } else {
            TargetAddr::Ip(IpAddr::V4(*orig_dst.ip()), orig_dst.port())
        };

        let st = Arc::clone(&state);
        tokio::spawn(async move {
            relay_target(inbound, peer, target, "tproxy", st).await;
        });
    }
}

/// Lightweight Mixed SOCKS5 + HTTP CONNECT proxy (e.g. :2334).
pub async fn run_mixed_proxy(listen_addr: SocketAddr, state: Arc<AppState>) -> io::Result<()> {
    let listener = TcpListener::bind(listen_addr).await?;
    eprintln!("[mixed] SOCKS5/HTTP proxy listener on {}", listen_addr);

    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = handle_mixed_client(stream, peer, st).await;
        });
    }
}

async fn handle_mixed_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> io::Result<()> {
    let mut first = [0u8; 1];
    stream.read_exact(&mut first).await?;

    if first[0] == 0x05 {
        // SOCKS5
        let mut nmethods = [0u8; 1];
        stream.read_exact(&mut nmethods).await?;
        let mut methods = vec![0u8; nmethods[0] as usize];
        stream.read_exact(&mut methods).await?;
        stream.write_all(&[0x05, 0x00]).await?;

        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 || hdr[1] != 0x01 {
            stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Ok(());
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
                let mut host = vec![0u8; len[0] as usize];
                let mut port = [0u8; 2];
                stream.read_exact(&mut host).await?;
                stream.read_exact(&mut port).await?;
                let domain = String::from_utf8_lossy(&host).to_string();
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
                return Ok(());
            }
        };

        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        relay_target(stream, peer, target, "socks5", state).await;
    } else {
        // HTTP CONNECT or plain HTTP proxy
        let mut buf = vec![first[0]];
        let mut tmp = [0u8; 1024];
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 8192 {
                break;
            }
        }
        let text = String::from_utf8_lossy(&buf);
        let first_line = text.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let uri = parts.next().unwrap_or("");

        if method.eq_ignore_ascii_case("CONNECT") {
            let (host, port) = parse_host_port(uri, 443);
            let target = host_to_target(host, port);
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            relay_target(stream, peer, target, "http", state).await;
        } else if uri.starts_with("http://") {
            let rest = &uri[7..];
            let (authority, path) = match rest.find('/') {
                Some(i) => (&rest[..i], &rest[i..]),
                None => (rest, "/"),
            };
            let (host, port) = parse_host_port(authority, 80);
            let target = host_to_target(host, port);
            let mut rebuilt = format!("{} {} HTTP/1.1\r\n", method, path);
            if let Some(pos) = text.find("\r\n") {
                rebuilt.push_str(&text[pos + 2..]);
            }

            state.active_conns.fetch_add(1, Ordering::Relaxed);
            state.total_conns.fetch_add(1, Ordering::Relaxed);
            let target_disp = target.display();
            match state.resolve_route(&target) {
                Ok(RouteDecision::Direct(group)) => {
                    if let Ok(mut out) = connect_direct_prefer_v4(&target).await {
                        let _ = out.write_all(rebuilt.as_bytes()).await;
                        state.push_conn(
                            "http",
                            peer.ip().to_string(),
                            target_disp,
                            group,
                            "DIRECT".into(),
                            "ok".into(),
                        );
                        if let Ok((up, down)) = copy_bidirectional(&mut stream, &mut out).await {
                            state.bytes_up.fetch_add(up, Ordering::Relaxed);
                            state.bytes_down.fetch_add(down, Ordering::Relaxed);
                        }
                    } else {
                        state.failed_conns.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Ok(RouteDecision::Vless(node, group)) => {
                    if let Ok(mut out) = VlessStream::connect(&node, &target).await {
                        let _ = out.write_all(rebuilt.as_bytes()).await;
                        state.push_conn(
                            "http",
                            peer.ip().to_string(),
                            target_disp,
                            group,
                            node.tag,
                            "ok".into(),
                        );
                        if let Ok((up, down)) = copy_bidirectional(&mut stream, &mut out).await {
                            state.bytes_up.fetch_add(up, Ordering::Relaxed);
                            state.bytes_down.fetch_add(down, Ordering::Relaxed);
                        }
                    } else {
                        state.failed_conns.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(_) => {
                    state.failed_conns.fetch_add(1, Ordering::Relaxed);
                }
            }
            state.active_conns.fetch_sub(1, Ordering::Relaxed);
        }
    }
    Ok(())
}

fn parse_host_port(s: &str, default_port: u16) -> (&str, u16) {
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
