mod config;
mod parser;
mod protocol;
mod proxy;
mod routing;
mod sys;
mod web;

use proxy::AppState;
use routing::{dns, DomainRules, FakeIpPool, IpRules};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::{TcpListener, UdpSocket};

pub const VERSION: &str = env!("ZXPROXY_VERSION");
pub const RELEASE_TIME: &str = env!("ZXPROXY_RELEASE_TIME");

const MAX_PORT_BIND_RETRIES: u16 = 10;

async fn bind_tcp_with_fallback(
    name: &str,
    addr: SocketAddr,
) -> Result<(TcpListener, SocketAddr), String> {
    let base_port = addr.port();
    let mut last_port = base_port;
    for offset in 0..=MAX_PORT_BIND_RETRIES {
        let Some(port) = base_port.checked_add(offset) else {
            break;
        };
        last_port = port;
        let try_addr = SocketAddr::new(addr.ip(), port);
        match TcpListener::bind(try_addr).await {
            Ok(listener) => {
                if offset > 0 {
                    eprintln!(
                        "[{}] port {} already in use, switched to {}",
                        name, base_port, try_addr
                    );
                }
                return Ok((listener, try_addr));
            }
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
            Err(e) => return Err(format!("[{}] failed to bind {}: {}", name, try_addr, e)),
        }
    }
    Err(format!(
        "[{}] fatal: ports {}..={} are all in use, exiting",
        name, base_port, last_port
    ))
}

async fn bind_udp_with_fallback(
    name: &str,
    addr: SocketAddr,
) -> Result<(UdpSocket, SocketAddr), String> {
    let base_port = addr.port();
    let mut last_port = base_port;
    for offset in 0..=MAX_PORT_BIND_RETRIES {
        let Some(port) = base_port.checked_add(offset) else {
            break;
        };
        last_port = port;
        let try_addr = SocketAddr::new(addr.ip(), port);
        match UdpSocket::bind(try_addr).await {
            Ok(sock) => {
                if offset > 0 {
                    eprintln!(
                        "[{}] port {} already in use, switched to {}",
                        name, base_port, try_addr
                    );
                }
                return Ok((sock, try_addr));
            }
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
            Err(e) => return Err(format!("[{}] failed to bind {}: {}", name, try_addr, e)),
        }
    }
    Err(format!(
        "[{}] fatal: ports {}..={} are all in use, exiting",
        name, base_port, last_port
    ))
}

struct ResourceProfile {
    workers: usize,
    max_blocking_threads: usize,
    max_active_conns: u64,
    urltest_concurrency: usize,
    nofile_limit: u64,
}

impl ResourceProfile {
    fn from_cores(cores: usize, workers_override: Option<usize>) -> Self {
        let c = cores.max(1);
        let workers = workers_override
            .filter(|&w| w >= 1)
            .unwrap_or_else(|| c.clamp(1, 8));
        let max_blocking_threads = c.saturating_mul(4).clamp(8, 32);
        let max_active_conns = (c as u64).saturating_mul(512).clamp(1024, 8192);
        let urltest_concurrency = c.saturating_mul(4).clamp(8, 24);
        let nofile_limit = max_active_conns
            .saturating_mul(2)
            .saturating_add(1024)
            .clamp(8192, 32768);
        Self {
            workers,
            max_blocking_threads,
            max_active_conns,
            urltest_concurrency,
            nofile_limit,
        }
    }
}

fn parse_arg(args: &[String], flag: &str, default: &str) -> String {
    for i in 0..args.len() {
        if args[i] == flag && i + 1 < args.len() {
            return args[i + 1].clone();
        }
    }
    default.to_string()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    sys::tune_allocator();
    let args: Vec<String> = std::env::args().collect();

    // 1. Unlock dual-core CPU affinity (critical on SR7410 where dlspeed/dropbear pins CPU 0)
    match sys::unlock_cpu_affinity() {
        Ok(n) => eprintln!("[sys] CPU affinity unlocked across {} cores", n),
        Err(e) => eprintln!("[sys] warn: sched_setaffinity failed: {}", e),
    }

    let detected_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .max(1);
    let workers_override = parse_arg(&args, "--workers", "")
        .parse::<usize>()
        .ok()
        .filter(|&n| n >= 1);
    let profile = ResourceProfile::from_cores(detected_cores, workers_override);

    // 2. Raise open file descriptor limit adaptively based on hardware capacity
    match sys::raise_nofile_limit(profile.nofile_limit) {
        Ok(n) => eprintln!("[sys] RLIMIT_NOFILE raised to {}", n),
        Err(e) => eprintln!("[sys] warn: raise RLIMIT_NOFILE failed: {}", e),
    }

    let config_path = parse_arg(&args, "--config", "");
    let state_arg = parse_arg(&args, "--state", "");
    let state_path = if state_arg.is_empty() {
        None
    } else {
        Some(state_arg)
    };

    // CLI helper: reset Web UI admin password back to default ("admin")
    if args.iter().any(|a| a == "--reset-password") {
        let Some(ref sp) = state_path else {
            eprintln!("[auth] --state <path> is required with --reset-password");
            std::process::exit(1);
        };
        if let Some(mut st) = config::load_saved_state(sp) {
            st.admin_password_hash.clear();
            config::save_state_atomic(sp, &st)?;
            println!("[auth] admin password reset to default (admin) in {}", sp);
        } else {
            println!(
                "[auth] no saved state at {}, password is already default (admin)",
                sp
            );
        }
        return Ok(());
    }

    // CLI helper: clean up any leftover ZXPROXY iptables rules and exit
    if args.iter().any(|a| a == "--cleanup") {
        let lan_arg = parse_arg(&args, "--lan-if", "");
        let lan_opt = sys::detect_tproxy_lan_if(if lan_arg.is_empty() {
            None
        } else {
            Some(lan_arg.as_str())
        });
        sys::cleanup_all_tproxy(lan_opt.as_deref());
        println!("[sys] cleaned up all ZXPROXY transparent proxy rules");
        return Ok(());
    }

    let loaded = if config_path.is_empty() {
        config::LoadedConfig {
            nodes: Vec::new(),
            domain_groups: Vec::new(),
            dns_upstream: "119.29.29.29:53".to_string(),
        }
    } else {
        config::load_singbox_config_or_empty(&config_path)?
    };
    let (
        nodes,
        groups,
        ip_groups,
        outbound_groups,
        subscriptions,
        saved_active,
        saved_pw_hash,
        saved_speedtest_target,
        saved_ip_preference,
        saved_mixed_enabled,
    ) = if let Some(ref sp) = state_path {
        if let Some(st) = config::load_saved_state(sp) {
            eprintln!(
                    "[state] restored {} nodes, {} outbound groups, {} subscriptions, {} domain groups, {} ip groups from {}",
                    st.nodes.len(),
                    st.outbound_groups.len(),
                    st.subscriptions.len(),
                    st.groups.len(),
                    st.ip_groups.len(),
                    sp
                );
            (
                st.nodes,
                st.groups,
                st.ip_groups,
                st.outbound_groups,
                st.subscriptions,
                Some(st.active_node_tag),
                st.admin_password_hash,
                st.speedtest_target,
                st.ip_preference,
                st.mixed_enabled,
            )
        } else {
            (
                loaded.nodes,
                loaded.domain_groups,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                None,
                String::new(),
                "google".to_string(),
                config::IpPreference::default(),
                false,
            )
        }
    } else {
        (
            loaded.nodes,
            loaded.domain_groups,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            None,
            String::new(),
            "google".to_string(),
            config::IpPreference::default(),
            false,
        )
    };

    let lan_arg = parse_arg(&args, "--lan-if", "");
    let lan_if_opt = sys::detect_tproxy_lan_if(if lan_arg.is_empty() {
        None
    } else {
        Some(lan_arg.as_str())
    });
    let lan_if = lan_if_opt.clone().unwrap_or_default();
    if lan_if_opt.is_none() {
        sys::set_outbound_mark(sys::LOCAL_OUTBOUND_MARK);
        eprintln!("[sys] generic Linux host mode (OUTPUT + SO_MARK)");
    } else {
        sys::set_outbound_mark(0);
        eprintln!("[sys] gateway forwarding mode on interface {}", lan_if);
    }
    // Always ensure transparent proxy starts clean (OFF) on boot/restart
    sys::disable_tproxy(lan_if_opt.as_deref());

    let dns_listen_arg = parse_arg(&args, "--dns-listen", "");
    let dns_listen: SocketAddr = if dns_listen_arg.is_empty() {
        if lan_if_opt.is_none() {
            "127.0.0.1:15353".parse()?
        } else {
            "0.0.0.0:15353".parse()?
        }
    } else if lan_if_opt.is_none() && dns_listen_arg == "0.0.0.0:15353" {
        // In generic Linux host mode, bind loopback so nftables OUTPUT redirect conntrack replies match
        "127.0.0.1:15353".parse()?
    } else {
        dns_listen_arg.parse()?
    };
    let raw_dns_upstream = parse_arg(&args, "--dns-upstream", &loaded.dns_upstream);
    let dns_upstream: SocketAddr =
        sys::resolve_safe_dns_upstream(&raw_dns_upstream, lan_if_opt.is_none());
    let tcp_listen: SocketAddr = parse_arg(&args, "--tcp-listen", "0.0.0.0:12345").parse()?;
    let mixed_listen: SocketAddr = parse_arg(&args, "--mixed-listen", "0.0.0.0:2334").parse()?;
    let web_listen: SocketAddr = parse_arg(&args, "--web-listen", "0.0.0.0:9090").parse()?;

    let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096));
    let rules = Arc::new(DomainRules::new(groups));
    let ip_rules = Arc::new(IpRules::new(ip_groups));

    sys::trim_heap();
    eprintln!(
        "[sys] profile: cores={}, workers={}, blocking={}, max_conns={}, urltest_conc={}",
        detected_cores,
        profile.workers,
        profile.max_blocking_threads,
        profile.max_active_conns,
        profile.urltest_concurrency
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(profile.workers)
        // Blocking threads are spawned lazily on demand (e.g. lookup_host) and
        // exit automatically after 10s idle, so scaling with cores costs 0 at rest
        // while preventing DNS/blocking bottlenecks on busy multi-core gateways.
        .max_blocking_threads(profile.max_blocking_threads)
        // Linux commits stack pages on demand (virtual only until touched), so 1 MiB
        // protects deep TLS/PQ/JSON stacks without increasing idle RSS.
        .thread_stack_size(1024 * 1024)
        .enable_all()
        .build()?;

    rt.block_on(async move {
        let (dns_sock, dns_bound) = match bind_udp_with_fallback("dns", dns_listen).await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{}", e);
                std::process::exit(1);
            }
        };
        let (tproxy_listener, tproxy_bound) =
            match bind_tcp_with_fallback("tproxy", tcp_listen).await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{}", e);
                    std::process::exit(1);
                }
            };
        let (web_listener, _web_bound) = match bind_tcp_with_fallback("web", web_listen).await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{}", e);
                std::process::exit(1);
            }
        };

        let tproxy_v6_listener = (1..=16u16)
            .filter_map(|off| tproxy_bound.port().checked_add(off))
            .find_map(|p| {
                sys::bind_tcp_v6_only(p).ok().and_then(|std_l| {
                    tokio::net::TcpListener::from_std(std_l)
                        .ok()
                        .map(|l| (l, p))
                })
            });
        let tcp_v6_port = tproxy_v6_listener.as_ref().map(|(_, p)| *p);

        let state = Arc::new(
            AppState::new(
                nodes,
                outbound_groups,
                subscriptions,
                saved_active,
                saved_pw_hash,
                Arc::clone(&pool),
                Arc::clone(&rules),
                lan_if.clone(),
                dns_bound.port(),
                tproxy_bound.port(),
                mixed_listen.port(),
                state_path,
            )
            .with_ip_rules(ip_rules, tcp_v6_port)
            .with_mixed_listen_ip(mixed_listen.ip())
            .with_max_active_conns(profile.max_active_conns)
            .with_urltest_concurrency(profile.urltest_concurrency),
        );
        state.set_speedtest_target(&saved_speedtest_target);
        state.set_ip_preference(saved_ip_preference);
        if saved_mixed_enabled {
            if let Err(e) = state.set_mixed_enabled(true).await {
                eprintln!("[mixed] warn: failed to restore mixed proxy: {}", e);
            }
        }

        let is_local_host = state.tproxy_lan_if().is_none();
        let auto_host_dns = is_local_host
            && (raw_dns_upstream.trim().is_empty()
                || raw_dns_upstream.trim() == sys::DEFAULT_DNS_UPSTREAM
                || raw_dns_upstream
                    .trim()
                    .parse::<SocketAddr>()
                    .map(|a| a.ip().is_loopback())
                    .unwrap_or(true));
        let dns_task = tokio::spawn(async move {
            if let Err(e) = dns::run_dns_server(
                dns_sock,
                dns_upstream,
                pool,
                rules,
                is_local_host,
                auto_host_dns,
            )
            .await
            {
                eprintln!("[dns] fatal: {}", e);
            }
        });

        let st_tproxy = Arc::clone(&state);
        let tproxy_task = tokio::spawn(async move {
            if let Err(e) = proxy::run_transparent_proxy(tproxy_listener, st_tproxy).await {
                eprintln!("[tproxy] fatal: {}", e);
            }
        });

        let tproxy_v6_task = tproxy_v6_listener.map(|(l, _)| {
            let st_tproxy6 = Arc::clone(&state);
            tokio::spawn(async move {
                if let Err(e) = proxy::run_transparent_proxy(l, st_tproxy6).await {
                    eprintln!("[tproxy6] fatal: {}", e);
                }
            })
        });
        let _ = &tproxy_v6_task;

        let st_urltest = Arc::clone(&state);
        let urltest_task = tokio::spawn(async move {
            proxy::run_urltest_scheduler(st_urltest).await;
        });

        let st_sub = Arc::clone(&state);
        let sub_task = tokio::spawn(async move {
            proxy::run_subscription_scheduler(st_sub).await;
        });

        let st_web = Arc::clone(&state);
        let web_task = tokio::spawn(async move {
            if let Err(e) = web::run_web_server(web_listener, st_web).await {
                eprintln!("[web] fatal: {}", e);
            }
        });

        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                eprintln!("[sys] SIGINT received, shutting down cleanly.");
            }
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                eprintln!("[sys] SIGTERM received, shutting down cleanly.");
            }
        }
        // Always clean up transparent proxy iptables chain on exit so traffic is never stranded
        sys::disable_tproxy(state.tproxy_lan_if());
        let _ = state.set_mixed_enabled(false).await;
        dns_task.abort();
        tproxy_task.abort();
        urltest_task.abort();
        sub_task.abort();
        web_task.abort();
    });

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn test_version_and_release_time_constants() {
        assert!(!VERSION.is_empty());
        assert_eq!(env!("CARGO_PKG_VERSION"), "0.0.0-dev");
        assert!(RELEASE_TIME.len() >= 20);
        assert_eq!(&RELEASE_TIME[4..5], "-");
        assert_eq!(&RELEASE_TIME[7..8], "-");
        assert_eq!(&RELEASE_TIME[10..11], "T");
        assert_eq!(&RELEASE_TIME[13..14], ":");
        assert_eq!(&RELEASE_TIME[16..17], ":");
        assert!(
            RELEASE_TIME.ends_with('Z')
                || RELEASE_TIME[19..].starts_with('+')
                || RELEASE_TIME[19..].starts_with('-'),
            "unexpected RELEASE_TIME format: {}",
            RELEASE_TIME
        );
    }

    #[tokio::test]
    async fn test_port_bind_fallback_and_exhaustion() {
        let holder = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p0 = holder.local_addr().unwrap().port();
        let (_bound, bound_addr) = bind_tcp_with_fallback(
            "test-tcp",
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p0),
        )
        .await
        .expect("should fall back to next port");
        assert!(bound_addr.port() > p0 && bound_addr.port() <= p0 + MAX_PORT_BIND_RETRIES);

        // Bind a contiguous range of 11 UDP ports and verify exhaustion fails cleanly
        let base_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let base_p = base_sock.local_addr().unwrap().port();
        let mut guards = vec![base_sock];
        let mut all_bound = true;
        for off in 1..=MAX_PORT_BIND_RETRIES {
            match UdpSocket::bind(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                base_p + off,
            ))
            .await
            {
                Ok(s) => guards.push(s),
                Err(_) => {
                    all_bound = false;
                    break;
                }
            }
        }
        if all_bound {
            let err = bind_udp_with_fallback(
                "test-udp",
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_p),
            )
            .await
            .unwrap_err();
            assert!(err.contains("are all in use"));
        }
    }

    #[test]
    fn test_resource_profile_adapts_to_hardware() {
        // 2-core router: minimal footprint, safe connection cap
        let router = ResourceProfile::from_cores(2, None);
        assert_eq!(router.workers, 2);
        assert_eq!(router.max_blocking_threads, 8);
        assert_eq!(router.max_active_conns, 1024);
        assert_eq!(router.urltest_concurrency, 8);
        assert_eq!(router.nofile_limit, 8192);

        // 6-core PC: balanced parallelism and higher connection capacity
        let pc = ResourceProfile::from_cores(6, None);
        assert_eq!(pc.workers, 6);
        assert_eq!(pc.max_blocking_threads, 24);
        assert_eq!(pc.max_active_conns, 3072);
        assert_eq!(pc.urltest_concurrency, 24);
        assert_eq!(pc.nofile_limit, 8192);

        // 10c/16t server/gateway: workers capped at 8 to stay lightweight at rest,
        // while blocking/conns/nofile scale up for high-concurrency traffic
        let srv = ResourceProfile::from_cores(16, None);
        assert_eq!(srv.workers, 8);
        assert_eq!(srv.max_blocking_threads, 32);
        assert_eq!(srv.max_active_conns, 8192);
        assert_eq!(srv.urltest_concurrency, 24);
        assert_eq!(srv.nofile_limit, 17408);

        // Explicit --workers override is respected
        let custom = ResourceProfile::from_cores(16, Some(12));
        assert_eq!(custom.workers, 12);
    }
}
