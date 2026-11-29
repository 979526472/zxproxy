mod config;
mod dns;
mod fakeip;
mod proxy;
mod reality;
mod sys;
mod vless;
mod web;

use fakeip::{DomainRules, FakeIpPool};
use proxy::AppState;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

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

    let config_path = parse_arg(&args, "--config", "sing-box-config.json");
    let state_arg = parse_arg(&args, "--state", "");
    let state_path = if state_arg.is_empty() {
        None
    } else {
        Some(state_arg)
    };

    let loaded = config::load_singbox_config(&config_path)?;
    let (nodes, groups, saved_active) = if let Some(ref sp) = state_path {
        if let Some(st) = config::load_saved_state(sp) {
            eprintln!(
                "[state] restored {} nodes, {} domain groups from {}",
                st.nodes.len(),
                st.groups.len(),
                sp
            );
            (st.nodes, st.groups, Some(st.active_node_tag))
        } else {
            (loaded.vless_nodes, loaded.domain_groups, None)
        }
    } else {
        (loaded.vless_nodes, loaded.domain_groups, None)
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
    let state = Arc::new(AppState::new(
        nodes,
        saved_active,
        Arc::clone(&pool),
        Arc::clone(&rules),
        lan_if.clone(),
        dns_listen.port(),
        tcp_listen.port(),
        state_path,
    ));

    // Pin Tokio worker threads to 2 (exact match for Dual Cortex-A53)
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    rt.block_on(async move {
        let dns_task = tokio::spawn(async move {
            if let Err(e) = dns::run_dns_server(dns_listen, dns_upstream, pool, rules).await {
                eprintln!("[dns] fatal: {}", e);
            }
        });

        let st_tproxy = Arc::clone(&state);
        let tproxy_task = tokio::spawn(async move {
            if let Err(e) = proxy::run_transparent_proxy(tcp_listen, st_tproxy).await {
                eprintln!("[tproxy] fatal: {}", e);
            }
        });

        let st_mixed = Arc::clone(&state);
        let mixed_task = tokio::spawn(async move {
            if let Err(e) = proxy::run_mixed_proxy(mixed_listen, st_mixed).await {
                eprintln!("[mixed] fatal: {}", e);
            }
        });

        let st_web = Arc::clone(&state);
        let web_task = tokio::spawn(async move {
            if let Err(e) = web::run_web_server(web_listen, st_web).await {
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
        web_task.abort();
    });

    Ok(())
}
