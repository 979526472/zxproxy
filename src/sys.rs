use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::os::unix::io::AsRawFd;
use std::process::Command;

/// Unlock CPU affinity so the process can utilize all online cores (0..num_cpus),
/// overcoming SR7410's default single-core (CPU 0) lock inherited from dlspeed/dropbear.
pub fn unlock_cpu_affinity() -> io::Result<usize> {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .max(2);
        for cpu in 0..cpus {
            libc::CPU_SET(cpu, &mut set);
        }
        let ret = libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(cpus)
    }
}

/// Raise RLIMIT_NOFILE from SR7410's default 1024 to `target` (e.g. 8192).
pub fn raise_nofile_limit(target: u64) -> io::Result<u64> {
    unsafe {
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) != 0 {
            return Err(io::Error::last_os_error());
        }
        let new_cur = target.min(rl.rlim_max.max(target));
        let new_max = rl.rlim_max.max(target);
        let req = libc::rlimit {
            rlim_cur: new_cur,
            rlim_max: new_max,
        };
        if libc::setrlimit(libc::RLIMIT_NOFILE, &req) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(new_cur)
    }
}

/// Query Linux netfilter `SO_ORIGINAL_DST` on an accepted TCP stream (for iptables REDIRECT).
pub fn get_original_dst_v4<T: AsRawFd>(sock: &T) -> io::Result<SocketAddrV4> {
    const SO_ORIGINAL_DST: libc::c_int = 80;
    unsafe {
        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let ret = libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            &mut addr as *mut libc::sockaddr_in as *mut libc::c_void,
            &mut len,
        );
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
        let port = u16::from_be(addr.sin_port);
        Ok(SocketAddrV4::new(ip, port))
    }
}

/// Strictly allow only private / loopback IPv4 addresses (blocks WAN & IPv6).
pub fn is_lan_ipv4(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(_) => false,
    }
}

fn run_iptables(args: &[&str]) -> bool {
    Command::new("iptables")
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Query kernel iptables to check if the `ZXPROXY` chain is currently active.
pub fn is_tproxy_enabled() -> bool {
    run_iptables(&[
        "-t",
        "nat",
        "-C",
        "PREROUTING",
        "-i",
        "br0",
        "-j",
        "ZXPROXY",
    ])
}

/// Cleanly remove all ZXPROXY transparent proxy iptables rules (idempotent, safe to call anytime).
pub fn disable_tproxy(lan_if: &str) {
    while run_iptables(&[
        "-t",
        "nat",
        "-D",
        "PREROUTING",
        "-i",
        lan_if,
        "-j",
        "ZXPROXY",
    ]) {}
    let _ = run_iptables(&["-t", "nat", "-F", "ZXPROXY"]);
    let _ = run_iptables(&["-t", "nat", "-X", "ZXPROXY"]);
    while run_iptables(&[
        "-D",
        "FORWARD",
        "-i",
        lan_if,
        "-p",
        "udp",
        "-d",
        "198.19.240.0/20",
        "--dport",
        "443",
        "-j",
        "REJECT",
    ]) {}
}

/// Install incremental, LAN-only transparent proxy rules:
/// - Only intercepts `lan_if` UDP/53 -> Fake-IP DNS (`dns_port`)
/// - Only redirects `lan_if` TCP to `198.19.240.0/20` (Fake-IP pool) -> `tcp_port`
/// - Rejects UDP/443 (QUIC) to `198.19.240.0/20` so browsers fall back to TCP/443
///   Unmatched domains receive real IPs from DNS and flow 100% through stock FFE hardware offload.
pub fn enable_tproxy(lan_if: &str, dns_port: u16, tcp_port: u16) -> Result<(), String> {
    disable_tproxy(lan_if);

    let dns_p = dns_port.to_string();
    let tcp_p = tcp_port.to_string();

    if !run_iptables(&["-t", "nat", "-N", "ZXPROXY"]) {
        return Err("创建 iptables 链 ZXPROXY 失败（需要 root 权限）".to_string());
    }
    let ok = run_iptables(&[
        "-t",
        "nat",
        "-A",
        "ZXPROXY",
        "-p",
        "udp",
        "--dport",
        "53",
        "-j",
        "REDIRECT",
        "--to-ports",
        &dns_p,
    ]) && run_iptables(&[
        "-t",
        "nat",
        "-A",
        "ZXPROXY",
        "-p",
        "tcp",
        "-d",
        "198.19.240.0/20",
        "-j",
        "REDIRECT",
        "--to-ports",
        &tcp_p,
    ]) && run_iptables(&[
        "-t",
        "nat",
        "-I",
        "PREROUTING",
        "1",
        "-i",
        lan_if,
        "-j",
        "ZXPROXY",
    ]);

    if !ok {
        disable_tproxy(lan_if);
        return Err("写入 iptables 透明代理规则失败，已自动回滚".to_string());
    }

    // Best-effort QUIC fallback for Fake-IP range only
    let _ = run_iptables(&[
        "-I",
        "FORWARD",
        "1",
        "-i",
        lan_if,
        "-p",
        "udp",
        "-d",
        "198.19.240.0/20",
        "--dport",
        "443",
        "-j",
        "REJECT",
    ]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_lan_ipv4() {
        assert!(is_lan_ipv4(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 7))));
        assert!(is_lan_ipv4(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(is_lan_ipv4(IpAddr::V4(Ipv4Addr::new(172, 16, 1, 1))));
        assert!(is_lan_ipv4(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_lan_ipv4(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!is_lan_ipv4(IpAddr::V4(Ipv4Addr::new(100, 68, 96, 172))));
        assert!(!is_lan_ipv4(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)));
    }
}
