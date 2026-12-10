use crate::routing::TproxyCidrRule;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

/// Kernel fwmark (`SO_MARK`) applied to `zxproxy`'s own outbound sockets in local host mode
/// so `OUTPUT` iptables rules can bypass them without creating a routing loop.
/// Remains `0` in router `gateway` mode to avoid interfering with hardware offload marks.
pub const LOCAL_OUTBOUND_MARK: u32 = 0x2334;
const LOCAL_OUTBOUND_MARK_HEX: &str = "0x2334";

static OUTBOUND_MARK: AtomicU32 = AtomicU32::new(0);

pub fn set_outbound_mark(mark: u32) {
    OUTBOUND_MARK.store(mark, Ordering::Relaxed);
}

pub fn get_outbound_mark() -> u32 {
    OUTBOUND_MARK.load(Ordering::Relaxed)
}

/// Apply `SO_MARK` to a socket file descriptor when local outbound marking is active.
pub fn apply_outbound_mark<T: AsRawFd>(sock: &T) -> io::Result<()> {
    let mark = get_outbound_mark();
    if mark == 0 {
        return Ok(());
    }
    let val: libc::c_uint = mark;
    let ret = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &val as *const libc::c_uint as *const libc::c_void,
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Enable TCP keepalive on a socket (best-effort, Linux only) to detect dead peers.
pub fn set_tcp_keepalive<T: AsRawFd>(_sock: &T, _idle_secs: u32, _interval_secs: u32, _count: u32) {
    #[cfg(target_os = "linux")]
    unsafe {
        let fd = _sock.as_raw_fd();
        let on: libc::c_int = 1;
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            &on as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let idle = _idle_secs as libc::c_int;
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPIDLE,
            &idle as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let intvl = _interval_secs as libc::c_int;
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPINTVL,
            &intvl as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let cnt = _count as libc::c_int;
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPCNT,
            &cnt as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

/// Connect a TCP stream, applying `SO_MARK` before `connect()` when local outbound marking is active.
pub async fn connect_tcp_marked(addr: SocketAddr) -> io::Result<tokio::net::TcpStream> {
    if get_outbound_mark() == 0 {
        return tokio::net::TcpStream::connect(addr).await;
    }
    let sock = match addr {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    apply_outbound_mark(&sock)?;
    sock.connect(addr).await
}

/// Bind a standard non-blocking UDP socket, applying `SO_MARK` when local outbound marking is active.
pub fn bind_std_udp_marked(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let sock = std::net::UdpSocket::bind(addr)?;
    sock.set_nonblocking(true)?;
    apply_outbound_mark(&sock)?;
    Ok(sock)
}

/// Bind a Tokio UDP socket, applying `SO_MARK` when local outbound marking is active.
pub async fn bind_udp_marked(addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    let std_sock = bind_std_udp_marked(addr)?;
    tokio::net::UdpSocket::from_std(std_sock)
}

fn read_ip_forward_enabled() -> bool {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

fn read_default_route_ifaces() -> Vec<String> {
    let mut out = Vec::new();
    let Ok(content) = std::fs::read_to_string("/proc/net/route") else {
        return out;
    };
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 8 && cols[1] == "00000000" && cols[7] == "00000000" {
            let iface = cols[0].to_string();
            if !out.contains(&iface) {
                out.push(iface);
            }
        }
    }
    out
}

fn read_local_subnet_ifaces() -> Vec<String> {
    let mut out = Vec::new();
    let Ok(content) = std::fs::read_to_string("/proc/net/route") else {
        return out;
    };
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // Non-default direct subnet route (Destination != 00000000 and Gateway == 00000000)
        if cols.len() >= 8 && cols[1] != "00000000" && cols[2] == "00000000" {
            let iface = cols[0].to_string();
            if !out.contains(&iface) {
                out.push(iface);
            }
        }
    }
    out
}

fn read_sysfs_u32(path: &std::path::Path) -> Option<u32> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn is_router_firmware() -> bool {
    std::path::Path::new("/etc/openwrt_release").exists()
        || std::path::Path::new("/Plugin").exists()
        || std::path::Path::new("/status").exists()
}

/// Kernel `ARPHRD_ETHER` (`type == 1`) filters out `lo` (772), `tun`/`NodeBabyLink` (65534),
/// `ppp` (512), `sit` (776), etc. by kernel device type rather than interface name.
fn is_ethernet_iface(iface_path: &std::path::Path) -> bool {
    read_sysfs_u32(&iface_path.join("type")) == Some(1)
}

/// `veth` / cross-netns container links have `ifindex != iflink`.
fn is_same_netns_iface(iface_path: &std::path::Path) -> bool {
    match (
        read_sysfs_u32(&iface_path.join("ifindex")),
        read_sysfs_u32(&iface_path.join("iflink")),
    ) {
        (Some(idx), Some(lnk)) => idx == lnk,
        _ => true,
    }
}

fn is_wlan_uevent(iface_path: &std::path::Path) -> bool {
    std::fs::read_to_string(iface_path.join("uevent"))
        .map(|s| s.lines().any(|l| l.trim() == "DEVTYPE=wlan"))
        .unwrap_or(false)
}

fn is_hardware_lan_port(port_path: &std::path::Path) -> bool {
    is_ethernet_iface(port_path)
        && is_same_netns_iface(port_path)
        && (port_path.join("device").exists()
            || port_path.join("wireless").exists()
            || is_wlan_uevent(port_path))
}

fn has_real_bridge_port(bridge_path: &std::path::Path, router_fw: bool) -> bool {
    let Ok(entries) = std::fs::read_dir(bridge_path.join("brif")) else {
        return false;
    };
    for entry in entries.flatten() {
        let port = entry.file_name().to_string_lossy().to_string();
        let port_path = std::path::Path::new("/sys/class/net").join(&port);
        if !is_ethernet_iface(&port_path) || !is_same_netns_iface(&port_path) {
            continue;
        }
        // On dedicated router firmware (e.g. SoC switch drivers), switch ports may lack `device/`
        if router_fw || is_hardware_lan_port(&port_path) {
            return true;
        }
    }
    false
}

fn is_iface_up(name: &str) -> bool {
    let state_path = format!("/sys/class/net/{}/operstate", name);
    match std::fs::read_to_string(state_path) {
        Ok(s) => {
            let st = s.trim();
            st == "up" || st == "unknown"
        }
        Err(_) => false,
    }
}

/// Auto-detect a router/gateway LAN interface from system role, `/proc/net/route`,
/// and `/sys/class/net` kernel attributes (no interface-name blacklist):
/// 1. Detect whether the system is dedicated router firmware (OpenWrt / ZTE) or generic Linux.
/// 2. Any UP non-WAN Ethernet bridge (`type == 1`) containing real local LAN ports.
/// 3. Otherwise, if `ip_forward=1`, any UP non-WAN physical wired NIC with a local subnet route.
fn auto_detect_router_lan_if() -> Option<String> {
    let router_fw = is_router_firmware();
    let wan_ifaces = read_default_route_ifaces();
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return None;
    };

    let mut bridges = Vec::new();
    let mut physicals = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if wan_ifaces.iter().any(|w| w == &name) || !is_iface_up(&name) {
            continue;
        }
        let path = entry.path();
        if !is_ethernet_iface(&path) || !is_same_netns_iface(&path) {
            continue;
        }
        if path.join("bridge").exists() {
            if has_real_bridge_port(&path, router_fw) {
                bridges.push(name);
            }
        } else if path.join("device").exists() && !path.join("wireless").exists() {
            physicals.push(name);
        }
    }
    bridges.sort();
    if let Some(br) = bridges.into_iter().next() {
        return Some(br);
    }
    if read_ip_forward_enabled() {
        let subnet_ifaces = read_local_subnet_ifaces();
        physicals.retain(|n| subnet_ifaces.iter().any(|s| s == n));
        physicals.sort();
        return physicals.into_iter().next();
    }
    None
}

/// Resolve the transparent proxy LAN interface:
/// - Explicit `--lan-if <iface>` (except `"auto"` or empty) uses gateway forwarding on `<iface>`.
/// - Otherwise auto-detects any router LAN bridge/interface (e.g. `br-lan`, `br0`, `eth1`).
/// - Returns `None` on single-host Linux PCs, meaning host `OUTPUT` chain hijacking.
pub fn detect_tproxy_lan_if(cli_lan_if: Option<&str>) -> Option<String> {
    if let Some(iface) = cli_lan_if.map(str::trim).filter(|s| !s.is_empty()) {
        if !iface.eq_ignore_ascii_case("auto") {
            return Some(iface.to_string());
        }
    }
    auto_detect_router_lan_if()
}

pub const DEFAULT_DNS_UPSTREAM: &str = "119.29.29.29:53";

/// Read the first non-loopback IPv4 nameserver from the host's resolv.conf files.
pub fn read_host_resolv_ipv4_dns() -> Option<SocketAddr> {
    for resolv_path in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"] {
        if let Ok(content) = std::fs::read_to_string(resolv_path) {
            for line in content.lines() {
                let line = line.split('#').next().unwrap_or("").trim();
                if let Some(rest) = line.strip_prefix("nameserver") {
                    if let Ok(ip) = rest.trim().parse::<IpAddr>() {
                        if !ip.is_loopback() && ip.is_ipv4() {
                            return Some(SocketAddr::new(ip, 53));
                        }
                    }
                }
            }
        }
    }
    None
}

/// Choose a safe DNS upstream address.
///
/// In generic Linux host mode (`is_local_host == true`), if the configured upstream is a
/// loopback stub (such as `127.0.0.53:53`) or just the built-in default (`119.29.29.29:53`),
/// prefer the host's actual non-loopback IPv4 DNS from `/etc/resolv.conf` (so intranet/LAN
/// domains continue to resolve via local DNS), falling back to `119.29.29.29:53`.
pub fn resolve_safe_dns_upstream(configured: &str, is_local_host: bool) -> SocketAddr {
    let fallback: SocketAddr = DEFAULT_DNS_UPSTREAM.parse().unwrap();
    let trimmed = configured.trim();
    let parsed = trimmed.parse::<SocketAddr>().unwrap_or(fallback);
    if !is_local_host {
        return parsed;
    }
    if parsed.ip().is_loopback() || trimmed.is_empty() || trimmed == DEFAULT_DNS_UPSTREAM {
        return read_host_resolv_ipv4_dns().unwrap_or(fallback);
    }
    parsed
}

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

/// Tune glibc's ptmalloc2 allocator on Linux to limit per-thread arena bloat and
/// return freed temporary buffers (e.g. subscription imports, JSON responses) promptly.
/// No-op on musl or non-Linux targets.
pub fn tune_allocator() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 2);
        libc::mallopt(libc::M_TRIM_THRESHOLD, 64 * 1024);
        libc::mallopt(libc::M_MMAP_THRESHOLD, 64 * 1024);
    }
}

/// Ask glibc to release free top-of-heap pages back to the kernel.
/// No-op on musl or non-Linux targets.
pub fn trim_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::malloc_trim(0);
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

fn has_cmd(bin: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {} >/dev/null 2>&1", bin)])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run_nft_script(script: &str) -> bool {
    use std::io::Write;
    let Ok(mut child) = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(script.as_bytes());
    }
    child.wait().map(|s| s.success()).unwrap_or(false)
}

fn run_iptables(args: &[&str]) -> bool {
    run_iptables_cmd("iptables", args)
}

fn run_ip6tables(args: &[&str]) -> bool {
    run_iptables_cmd("ip6tables", args)
}

/// Query kernel iptables/nftables to check if the `ZXPROXY` or `ZXPROXY_OUT` chain is currently active.
pub fn is_tproxy_enabled(lan_if: Option<&str>) -> bool {
    match lan_if {
        Some(iface) => run_iptables(&[
            "-t",
            "nat",
            "-C",
            "PREROUTING",
            "-i",
            iface,
            "-j",
            "ZXPROXY",
        ]),
        None => {
            run_iptables(&["-t", "nat", "-C", "OUTPUT", "-j", "ZXPROXY_OUT"])
                || run_iptables_cmd("nft", &["list", "table", "inet", "zxproxy"])
        }
    }
}

fn disable_gateway_tproxy(lan_if: &str) {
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

        while run_iptables_cmd(bin, &["-D", "INPUT", "-i", lan_if, "-j", "ZXPROXY_IN"]) {}
        let _ = run_iptables_cmd(bin, &["-F", "ZXPROXY_IN"]);
        let _ = run_iptables_cmd(bin, &["-X", "ZXPROXY_IN"]);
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

fn disable_local_tproxy() {
    let _ = run_iptables_cmd("nft", &["delete", "table", "inet", "zxproxy"]);
    for bin in ["iptables", "ip6tables"] {
        while run_iptables_cmd(bin, &["-t", "nat", "-D", "OUTPUT", "-j", "ZXPROXY_OUT"]) {}
        let _ = run_iptables_cmd(bin, &["-t", "nat", "-F", "ZXPROXY_OUT"]);
        let _ = run_iptables_cmd(bin, &["-t", "nat", "-X", "ZXPROXY_OUT"]);

        while run_iptables_cmd(bin, &["-D", "OUTPUT", "-j", "ZXPROXY_OUT_FWD"]) {}
        let _ = run_iptables_cmd(bin, &["-F", "ZXPROXY_OUT_FWD"]);
        let _ = run_iptables_cmd(bin, &["-X", "ZXPROXY_OUT_FWD"]);
    }
}

/// Cleanly remove ZXPROXY transparent proxy iptables/ip6tables rules (idempotent, safe to call anytime).
pub fn disable_tproxy(lan_if: Option<&str>) {
    match lan_if {
        Some(iface) => disable_gateway_tproxy(iface),
        None => disable_local_tproxy(),
    }
}

/// Remove both gateway and local transparent proxy rules (used by `--cleanup`).
pub fn cleanup_all_tproxy(lan_if: Option<&str>) {
    disable_local_tproxy();
    if let Some(iface) = lan_if {
        disable_gateway_tproxy(iface);
    }
    // Only scan other interfaces if a ZXPROXY chain still exists
    let chain_remains = run_iptables(&["-t", "nat", "-L", "ZXPROXY", "-n"])
        || run_ip6tables(&["-t", "nat", "-L", "ZXPROXY", "-n"]);
    if chain_remains {
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let path = entry.path();
                if Some(name.as_str()) != lan_if && is_ethernet_iface(&path) {
                    disable_gateway_tproxy(&name);
                }
            }
        }
    }
}

fn build_local_nftables_script(
    dns_port: u16,
    tcp_port: u16,
    tcp_v6_port: Option<u16>,
    v4_rules: &[TproxyCidrRule],
    v6_rules: &[TproxyCidrRule],
) -> String {
    let mut s = String::new();
    s.push_str("table inet zxproxy {\n");
    s.push_str("  chain output_nat {\n");
    s.push_str("    type nat hook output priority -100; policy accept;\n");
    s.push_str(&format!(
        "    meta mark {} return\n",
        LOCAL_OUTBOUND_MARK_HEX
    ));
    s.push_str(&format!(
        "    meta nfproto ipv4 udp dport 53 redirect to :{}\n",
        dns_port
    ));
    s.push_str("    ip daddr { 127.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 } meta l4proto tcp return\n");
    for r in v4_rules {
        if r.is_direct {
            s.push_str(&format!(
                "    ip daddr {} meta l4proto tcp return\n",
                r.cidr
            ));
        } else {
            s.push_str(&format!(
                "    ip daddr {} meta l4proto tcp redirect to :{}\n",
                r.cidr, tcp_port
            ));
        }
    }
    s.push_str(&format!(
        "    ip daddr 198.19.240.0/20 meta l4proto tcp redirect to :{}\n",
        tcp_port
    ));
    if let Some(v6_p) = tcp_v6_port {
        if v6_rules.iter().any(|r| !r.is_direct) {
            for r in v6_rules {
                if r.is_direct {
                    s.push_str(&format!(
                        "    ip6 daddr {} meta l4proto tcp return\n",
                        r.cidr
                    ));
                } else {
                    s.push_str(&format!(
                        "    ip6 daddr {} meta l4proto tcp redirect to :{}\n",
                        r.cidr, v6_p
                    ));
                }
            }
        }
    }
    s.push_str("  }\n");
    s.push_str("  chain output_fwd {\n");
    s.push_str("    type filter hook output priority 0; policy accept;\n");
    s.push_str(&format!(
        "    meta mark {} return\n",
        LOCAL_OUTBOUND_MARK_HEX
    ));
    s.push_str("    meta nfproto ipv6 udp dport 53 reject\n");
    for r in v4_rules {
        let act = if r.is_direct { "return" } else { "reject" };
        s.push_str(&format!("    ip daddr {} udp dport 443 {}\n", r.cidr, act));
    }
    s.push_str("    ip daddr 198.19.240.0/20 udp dport 443 reject\n");
    if tcp_v6_port.is_some() && v6_rules.iter().any(|r| !r.is_direct) {
        for r in v6_rules {
            let act = if r.is_direct { "return" } else { "reject" };
            s.push_str(&format!("    ip6 daddr {} udp dport 443 {}\n", r.cidr, act));
        }
    }
    s.push_str("  }\n");
    s.push_str("}\n");
    s
}

fn enable_local_tproxy_nft(
    dns_port: u16,
    tcp_port: u16,
    tcp_v6_port: Option<u16>,
    v4_rules: &[TproxyCidrRule],
    v6_rules: &[TproxyCidrRule],
) -> Result<(), String> {
    let s = build_local_nftables_script(dns_port, tcp_port, tcp_v6_port, v4_rules, v6_rules);

    if !run_nft_script(&s) {
        disable_local_tproxy();
        return Err(
            "写入 nftables 本机透明代理规则失败（需要 root 或 CAP_NET_ADMIN 权限）".to_string(),
        );
    }
    Ok(())
}

fn enable_local_tproxy(
    dns_port: u16,
    tcp_port: u16,
    tcp_v6_port: Option<u16>,
    v4_rules: &[TproxyCidrRule],
    v6_rules: &[TproxyCidrRule],
) -> Result<(), String> {
    disable_local_tproxy();

    if has_cmd("nft") {
        return enable_local_tproxy_nft(dns_port, tcp_port, tcp_v6_port, v4_rules, v6_rules);
    }

    let dns_p = dns_port.to_string();
    let tcp_p = tcp_port.to_string();

    if !run_iptables(&["-t", "nat", "-N", "ZXPROXY_OUT"]) {
        return Err(
            "创建 iptables 链 ZXPROXY_OUT 失败（需要 root 或 CAP_NET_ADMIN 权限）".to_string(),
        );
    }

    // 1. Always bypass zxproxy's own outbound & upstream DNS traffic first
    let mut ok = run_iptables(&[
        "-t",
        "nat",
        "-A",
        "ZXPROXY_OUT",
        "-m",
        "mark",
        "--mark",
        LOCAL_OUTBOUND_MARK_HEX,
        "-j",
        "RETURN",
    ]);

    // 2. Intercept local DNS (UDP/53, including 127.0.0.53) -> Fake-IP DNS
    ok = ok
        && run_iptables(&[
            "-t",
            "nat",
            "-A",
            "ZXPROXY_OUT",
            "-p",
            "udp",
            "--dport",
            "53",
            "-j",
            "REDIRECT",
            "--to-ports",
            &dns_p,
        ]);

    // 3. Bypass local/private/multicast TCP destinations so LAN & loopback traffic is untouched
    if ok {
        for cidr in [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "224.0.0.0/4",
        ] {
            if !run_iptables(&[
                "-t",
                "nat",
                "-A",
                "ZXPROXY_OUT",
                "-p",
                "tcp",
                "-d",
                cidr,
                "-j",
                "RETURN",
            ]) {
                ok = false;
                break;
            }
        }
    }

    // 4. Ordered IPv4 CIDR rules
    if ok {
        for r in v4_rules {
            let step = if r.is_direct {
                run_iptables(&[
                    "-t",
                    "nat",
                    "-A",
                    "ZXPROXY_OUT",
                    "-p",
                    "tcp",
                    "-d",
                    &r.cidr,
                    "-j",
                    "RETURN",
                ])
            } else {
                run_iptables(&[
                    "-t",
                    "nat",
                    "-A",
                    "ZXPROXY_OUT",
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

    // 5. Fake-IP TCP -> transparent proxy port
    ok =
        ok && run_iptables(&[
            "-t",
            "nat",
            "-A",
            "ZXPROXY_OUT",
            "-p",
            "tcp",
            "-d",
            "198.19.240.0/20",
            "-j",
            "REDIRECT",
            "--to-ports",
            &tcp_p,
        ]) && run_iptables(&["-t", "nat", "-I", "OUTPUT", "1", "-j", "ZXPROXY_OUT"]);

    if !ok {
        disable_local_tproxy();
        return Err("写入本机 OUTPUT 透明代理规则失败，已自动回滚".to_string());
    }

    // Best-effort QUIC fallback on OUTPUT for proxied IPv4 CIDRs + Fake-IP range
    if run_iptables(&["-N", "ZXPROXY_OUT_FWD"]) {
        let _ = run_iptables(&[
            "-A",
            "ZXPROXY_OUT_FWD",
            "-m",
            "mark",
            "--mark",
            LOCAL_OUTBOUND_MARK_HEX,
            "-j",
            "RETURN",
        ]);
        for r in v4_rules {
            let target = if r.is_direct { "RETURN" } else { "REJECT" };
            let _ = run_iptables(&[
                "-A",
                "ZXPROXY_OUT_FWD",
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
        let _ = run_iptables(&[
            "-A",
            "ZXPROXY_OUT_FWD",
            "-p",
            "udp",
            "-d",
            "198.19.240.0/20",
            "--dport",
            "443",
            "-j",
            "REJECT",
        ]);
        let _ = run_iptables(&["-I", "OUTPUT", "1", "-j", "ZXPROXY_OUT_FWD"]);
    }

    // Best-effort IPv6 local transparent proxy + IPv6 DNS (UDP/53) rejection so dual-stack
    // hosts always route DNS through local IPv4 Fake-IP DNS instead of leaking AAAA/real IPs.
    let mut v6_nat_active = false;
    if let Some(v6_p_num) = tcp_v6_port {
        if v6_rules.iter().any(|r| !r.is_direct)
            && run_ip6tables(&["-t", "nat", "-N", "ZXPROXY_OUT"])
        {
            let v6_p = v6_p_num.to_string();
            let mut v6_ok = run_ip6tables(&[
                "-t",
                "nat",
                "-A",
                "ZXPROXY_OUT",
                "-m",
                "mark",
                "--mark",
                LOCAL_OUTBOUND_MARK_HEX,
                "-j",
                "RETURN",
            ]);
            if v6_ok {
                for r in v6_rules {
                    let step = if r.is_direct {
                        run_ip6tables(&[
                            "-t",
                            "nat",
                            "-A",
                            "ZXPROXY_OUT",
                            "-p",
                            "tcp",
                            "-d",
                            &r.cidr,
                            "-j",
                            "RETURN",
                        ])
                    } else {
                        run_ip6tables(&[
                            "-t",
                            "nat",
                            "-A",
                            "ZXPROXY_OUT",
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
            }
            if v6_ok && run_ip6tables(&["-t", "nat", "-I", "OUTPUT", "1", "-j", "ZXPROXY_OUT"]) {
                v6_nat_active = true;
            } else {
                let _ = run_ip6tables(&["-t", "nat", "-F", "ZXPROXY_OUT"]);
                let _ = run_ip6tables(&["-t", "nat", "-X", "ZXPROXY_OUT"]);
            }
        }
    }
    if run_ip6tables(&["-N", "ZXPROXY_OUT_FWD"]) {
        let _ = run_ip6tables(&[
            "-A",
            "ZXPROXY_OUT_FWD",
            "-m",
            "mark",
            "--mark",
            LOCAL_OUTBOUND_MARK_HEX,
            "-j",
            "RETURN",
        ]);
        let _ = run_ip6tables(&[
            "-A",
            "ZXPROXY_OUT_FWD",
            "-p",
            "udp",
            "--dport",
            "53",
            "-j",
            "REJECT",
        ]);
        if v6_nat_active {
            for r in v6_rules {
                let target = if r.is_direct { "RETURN" } else { "REJECT" };
                let _ = run_ip6tables(&[
                    "-A",
                    "ZXPROXY_OUT_FWD",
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
        }
        let _ = run_ip6tables(&["-I", "OUTPUT", "1", "-j", "ZXPROXY_OUT_FWD"]);
    }

    Ok(())
}

/// Install transparent proxy rules:
/// - When `lan_if` is `Some(iface)`: gateway mode (`PREROUTING -i <iface>` + `FORWARD -i <iface>`),
///   preserving 100% stock FFE hardware offload on routers.
/// - When `lan_if` is `None`: generic Linux host mode (`OUTPUT` chain + `SO_MARK` bypass).
pub fn enable_tproxy(
    lan_if: Option<&str>,
    dns_port: u16,
    tcp_port: u16,
    tcp_v6_port: Option<u16>,
    v4_rules: &[TproxyCidrRule],
    v6_rules: &[TproxyCidrRule],
) -> Result<(), String> {
    let Some(lan_if) = lan_if else {
        return enable_local_tproxy(dns_port, tcp_port, tcp_v6_port, v4_rules, v6_rules);
    };
    disable_gateway_tproxy(lan_if);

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
        disable_gateway_tproxy(lan_if);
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
    let mut v6_nat_active = false;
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
                v6_nat_active = true;
            } else {
                let _ = run_ip6tables(&["-t", "nat", "-F", "ZXPROXY"]);
                let _ = run_ip6tables(&["-t", "nat", "-X", "ZXPROXY"]);
            }
        }
    }

    // Best-effort IPv6 DNS (UDP/53) rejection on LAN INPUT & FORWARD so dual-stack LAN clients
    // fall back to IPv4 DNS (redirected to ZXProxy Fake-IP DNS) instead of leaking AAAA/real IPs.
    // On IPv4-only routers where ip6tables is unavailable, these calls are harmless no-ops.
    if run_ip6tables(&["-N", "ZXPROXY_IN"]) {
        let _ = run_ip6tables(&[
            "-A",
            "ZXPROXY_IN",
            "-p",
            "udp",
            "--dport",
            "53",
            "-j",
            "REJECT",
        ]);
        let _ = run_ip6tables(&["-I", "INPUT", "1", "-i", lan_if, "-j", "ZXPROXY_IN"]);
    }
    if run_ip6tables(&["-N", "ZXPROXY_FWD"]) {
        let _ = run_ip6tables(&[
            "-A",
            "ZXPROXY_FWD",
            "-p",
            "udp",
            "--dport",
            "53",
            "-j",
            "REJECT",
        ]);
        if v6_nat_active {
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
        }
        let _ = run_ip6tables(&["-I", "FORWARD", "1", "-i", lan_if, "-j", "ZXPROXY_FWD"]);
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

    #[test]
    fn test_detect_tproxy_lan_if_explicit_override() {
        assert_eq!(detect_tproxy_lan_if(Some("eth1")).as_deref(), Some("eth1"));
        assert_eq!(
            detect_tproxy_lan_if(Some(" br-lan ")).as_deref(),
            Some("br-lan")
        );
    }

    #[test]
    fn test_resolve_safe_dns_upstream() {
        assert_eq!(
            resolve_safe_dns_upstream("223.5.5.5:53", true),
            "223.5.5.5:53".parse::<SocketAddr>().unwrap()
        );
        // In gateway mode, loopback is preserved as configured
        assert_eq!(
            resolve_safe_dns_upstream("127.0.0.1:53", false),
            "127.0.0.1:53".parse::<SocketAddr>().unwrap()
        );
        // In local host mode, loopback stub must never be returned
        let resolved = resolve_safe_dns_upstream("127.0.0.53:53", true);
        assert!(!resolved.ip().is_loopback());
        // In local host mode, default upstream should prefer host resolv.conf if present
        let resolved_default = resolve_safe_dns_upstream(DEFAULT_DNS_UPSTREAM, true);
        assert!(!resolved_default.ip().is_loopback());
        // In gateway mode, default upstream is preserved as-is
        assert_eq!(
            resolve_safe_dns_upstream(DEFAULT_DNS_UPSTREAM, false),
            DEFAULT_DNS_UPSTREAM.parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn test_local_host_sysfs_detection() {
        // On a normal Linux host (without router firmware), any local Docker/VPN virtual
        // interfaces must not be misidentified as a router LAN interface.
        if !is_router_firmware() && std::path::Path::new("/sys/class/net/docker0").exists() {
            assert!(!has_real_bridge_port(
                std::path::Path::new("/sys/class/net/docker0"),
                false
            ));
        }
        if std::path::Path::new("/sys/class/net/lo").exists() {
            assert!(!is_ethernet_iface(std::path::Path::new(
                "/sys/class/net/lo"
            )));
        }
    }

    #[test]
    fn test_build_nftables_script_blocks_ipv6_dns_and_fakeip_quic() {
        let v4 = vec![TproxyCidrRule {
            cidr: "10.0.0.0/8".into(),
            is_direct: true,
        }];
        let v6 = vec![TproxyCidrRule {
            cidr: "2001:db8::/32".into(),
            is_direct: false,
        }];
        let script = build_local_nftables_script(15353, 12345, Some(12346), &v4, &v6);
        assert!(script.contains("meta nfproto ipv4 udp dport 53 redirect to :15353"));
        assert!(script.contains("meta nfproto ipv6 udp dport 53 reject"));
        assert!(script.contains("ip daddr 198.19.240.0/20 udp dport 443 reject"));
        assert!(script.contains("ip6 daddr 2001:db8::/32 udp dport 443 reject"));
    }
}
