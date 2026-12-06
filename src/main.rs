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

fn parse_arg(args: &[String], flag: &str, default: &str) -> String {
    for i in 0..args.len() {
        if args[i] == flag && i + 1 < args.len() {
            return args[i + 1].clone();
        }
    }
    default.to_string()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();

    // 1. Unlock dual-core CPU affinity (critical on SR7410 where dlspeed/dropbear pins CPU 0)
    match sys::unlock_cpu_affinity() {
        Ok(n) => eprintln!("[sys] CPU affinity unlocked across {} cores", n),
        Err(e) => eprintln!("[sys] warn: sched_setaffinity failed: {}", e),
    }

    // 2. Raise open file descriptor limit (default 1024 -> 8192)
    match sys::raise_nofile_limit(8192) {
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
        )
    };

    let lan_if = parse_arg(&args, "--lan-if", "br0");
    // Always ensure transparent proxy starts clean (OFF) on boot/restart
    sys::disable_tproxy(&lan_if);

    let dns_listen: SocketAddr = parse_arg(&args, "--dns-listen", "0.0.0.0:15353").parse()?;
    let dns_upstream: SocketAddr =
        parse_arg(&args, "--dns-upstream", &loaded.dns_upstream).parse()?;
    let tcp_listen: SocketAddr = parse_arg(&args, "--tcp-listen", "0.0.0.0:12345").parse()?;
    let mixed_listen: SocketAddr = parse_arg(&args, "--mixed-listen", "0.0.0.0:2334").parse()?;
    let web_listen: SocketAddr = parse_arg(&args, "--web-listen", "0.0.0.0:9090").parse()?;

    let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096));
    let rules = Arc::new(DomainRules::new(groups));
    let ip_rules = Arc::new(IpRules::new(ip_groups));

    // Pin Tokio worker threads to 2 (exact match for Dual Cortex-A53)
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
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
        let (mixed_listener, mixed_bound) =
            match bind_tcp_with_fallback("mixed", mixed_listen).await {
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
                mixed_bound.port(),
                state_path,
            )
            .with_ip_rules(ip_rules, tcp_v6_port),
        );
        state.set_speedtest_target(&saved_speedtest_target);
        state.set_ip_preference(saved_ip_preference);

        let dns_task = tokio::spawn(async move {
            if let Err(e) = dns::run_dns_server(dns_sock, dns_upstream, pool, rules).await {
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

        let st_mixed = Arc::clone(&state);
        let mixed_task = tokio::spawn(async move {
            if let Err(e) = proxy::run_mixed_proxy(mixed_listener, st_mixed).await {
                eprintln!("[mixed] fatal: {}", e);
            }
        });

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
        // Always clean up transparent proxy iptables chain on exit so router traffic is never stranded
        sys::disable_tproxy(&lan_if);
        dns_task.abort();
        tproxy_task.abort();
        mixed_task.abort();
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
}
