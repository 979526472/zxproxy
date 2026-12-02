use crate::routing::TproxyCidrRule;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::os::unix::io::{AsRawFd, FromRawFd};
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

/// Query Linux netfilter `IP6T_SO_ORIGINAL_DST` on an accepted IPv6 TCP stream (for ip6tables REDIRECT).
pub fn get_original_dst_v6<T: AsRawFd>(sock: &T) -> io::Result<SocketAddrV6> {
    const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;
    unsafe {
        let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        let ret = libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_IPV6,
            IP6T_SO_ORIGINAL_DST,
            &mut addr as *mut libc::sockaddr_in6 as *mut libc::c_void,
            &mut len,
        );
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
        let port = u16::from_be(addr.sin6_port);
        Ok(SocketAddrV6::new(
            ip,
            port,
            addr.sin6_flowinfo,
            addr.sin6_scope_id,
        ))
    }
}

/// Bind an IPv6-only (`IPV6_V6ONLY = 1`) non-blocking TCP listener on `[::]:port`.
pub fn bind_tcp_v6_only(port: u16) -> io::Result<std::net::TcpListener> {
    unsafe {
        let fd = libc::socket(
            libc::AF_INET6,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let yes: libc::c_int = 1;
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &yes as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        if libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            &yes as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) != 0
        {
            let err = io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }
        let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
        addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        addr.sin6_port = port.to_be();
        if libc::bind(
            fd,
            &addr as *const libc::sockaddr_in6 as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        ) != 0
        {
            let err = io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }
        if libc::listen(fd, 1024) != 0 {
            let err = io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }
        Ok(std::net::TcpListener::from_raw_fd(fd))
    }
}

/// Strictly allow only private / loopback IPv4 addresses (blocks WAN & IPv6).
pub fn is_lan_ipv4(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(_) => false,
    }
}

fn run_iptables_cmd(bin: &str, args: &[&str]) -> bool {
    Command::new(bin)
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn run_iptables(args: &[&str]) -> bool {
    run_iptables_cmd("iptables", args)
}

fn run_ip6tables(args: &[&str]) -> bool {
    run_iptables_cmd("ip6tables", args)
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

/// Cleanly remove all ZXPROXY transparent proxy iptables/ip6tables rules (idempotent, safe to call anytime).
pub fn disable_tproxy(lan_if: &str) {
    for bin in ["iptables", "ip6tables"] {
        while run_iptables_cmd(
            bin,
            &[
                "-t",
                "nat",
                "-D",
                "PREROUTING",
                "-i",
                lan_if,
                "-j",
                "ZXPROXY",
            ],
        ) {}
        let _ = run_iptables_cmd(bin, &["-t", "nat", "-F", "ZXPROXY"]);
        let _ = run_iptables_cmd(bin, &["-t", "nat", "-X", "ZXPROXY"]);

        while run_iptables_cmd(bin, &["-D", "FORWARD", "-i", lan_if, "-j", "ZXPROXY_FWD"]) {}
        let _ = run_iptables_cmd(bin, &["-F", "ZXPROXY_FWD"]);
        let _ = run_iptables_cmd(bin, &["-X", "ZXPROXY_FWD"]);
    }
    // Legacy single-rule cleanup for smooth upgrades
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
/// - Redirects `lan_if` TCP matching ordered IPv4/IPv6 CIDR rules & Fake-IP (`198.19.240.0/20`) -> `tcp_port` / `tcp_v6_port`
/// - Rejects UDP/443 (QUIC) for proxied CIDRs & Fake-IP range so browsers fall back to TCP/443
///   Unmatched traffic receives real IPs from DNS and flows 100% through stock FFE hardware offload.
pub fn enable_tproxy(
    lan_if: &str,
    dns_port: u16,
    tcp_port: u16,
    tcp_v6_port: Option<u16>,
    v4_rules: &[TproxyCidrRule],
    v6_rules: &[TproxyCidrRule],
) -> Result<(), String> {
    disable_tproxy(lan_if);

    let dns_p = dns_port.to_string();
    let tcp_p = tcp_port.to_string();

    if !run_iptables(&["-t", "nat", "-N", "ZXPROXY"]) {
        return Err("创建 iptables 链 ZXPROXY 失败（需要 root 权限）".to_string());
    }
    let mut ok = run_iptables(&[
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
    ]);
    if ok {
        for r in v4_rules {
            let step = if r.is_direct {
                run_iptables(&[
                    "-t", "nat", "-A", "ZXPROXY", "-p", "tcp", "-d", &r.cidr, "-j", "RETURN",
                ])
            } else {
                run_iptables(&[
                    "-t",
                    "nat",
                    "-A",
                    "ZXPROXY",
                    "-p",
                    "tcp",
                    "-d",
                    &r.cidr,
                    "-j",
                    "REDIRECT",
                    "--to-ports",
                    &tcp_p,
                ])
            };
            if !step {
                ok = false;
                break;
            }
        }
    }
    ok =
        ok && run_iptables(&[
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

    // Best-effort QUIC fallback for proxied IPv4 CIDRs + Fake-IP range
    if run_iptables(&["-N", "ZXPROXY_FWD"]) {
        for r in v4_rules {
            if r.is_direct {
                let _ = run_iptables(&[
                    "-A",
                    "ZXPROXY_FWD",
                    "-p",
                    "udp",
                    "-d",
                    &r.cidr,
                    "--dport",
                    "443",
                    "-j",
                    "RETURN",
                ]);
            } else {
                let _ = run_iptables(&[
                    "-A",
                    "ZXPROXY_FWD",
                    "-p",
                    "udp",
                    "-d",
                    &r.cidr,
                    "--dport",
                    "443",
                    "-j",
                    "REJECT",
                ]);
            }
        }
        let _ = run_iptables(&[
            "-A",
            "ZXPROXY_FWD",
            "-p",
            "udp",
            "-d",
            "198.19.240.0/20",
            "--dport",
            "443",
            "-j",
            "REJECT",
        ]);
        let _ = run_iptables(&["-I", "FORWARD", "1", "-i", lan_if, "-j", "ZXPROXY_FWD"]);
    }

    // Best-effort IPv6 transparent proxy (only installed when at least one non-direct IPv6 rule exists)
    if let Some(v6_p_num) = tcp_v6_port {
        if v6_rules.iter().any(|r| !r.is_direct) && run_ip6tables(&["-t", "nat", "-N", "ZXPROXY"]) {
            let v6_p = v6_p_num.to_string();
            let mut v6_ok = true;
            for r in v6_rules {
                let step = if r.is_direct {
                    run_ip6tables(&[
                        "-t", "nat", "-A", "ZXPROXY", "-p", "tcp", "-d", &r.cidr, "-j", "RETURN",
                    ])
                } else {
                    run_ip6tables(&[
                        "-t",
                        "nat",
                        "-A",
                        "ZXPROXY",
                        "-p",
                        "tcp",
                        "-d",
                        &r.cidr,
                        "-j",
                        "REDIRECT",
                        "--to-ports",
                        &v6_p,
                    ])
                };
                if !step {
                    v6_ok = false;
                    break;
                }
            }
            if v6_ok
                && run_ip6tables(&[
                    "-t",
                    "nat",
                    "-I",
                    "PREROUTING",
                    "1",
                    "-i",
                    lan_if,
                    "-j",
                    "ZXPROXY",
                ])
            {
                if run_ip6tables(&["-N", "ZXPROXY_FWD"]) {
                    for r in v6_rules {
                        let target = if r.is_direct { "RETURN" } else { "REJECT" };
                        let _ = run_ip6tables(&[
                            "-A",
                            "ZXPROXY_FWD",
                            "-p",
                            "udp",
                            "-d",
                            &r.cidr,
                            "--dport",
                            "443",
                            "-j",
                            target,
                        ]);
                    }
                    let _ =
                        run_ip6tables(&["-I", "FORWARD", "1", "-i", lan_if, "-j", "ZXPROXY_FWD"]);
                }
            } else {
                let _ = run_ip6tables(&["-t", "nat", "-F", "ZXPROXY"]);
                let _ = run_ip6tables(&["-t", "nat", "-X", "ZXPROXY"]);
            }
        }
    }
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
