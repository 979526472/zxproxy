use super::fakeip::{DomainRules, FakeIpPool};
use crate::sys::is_lan_ipv4;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;
const QTYPE_SVCB: u16 = 64;
const QTYPE_HTTPS: u16 = 65;
const QCLASS_IN: u16 = 1;

#[derive(Debug, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub end_offset: usize,
}

/// Parse the first question from a standard RFC 1035 DNS packet.
pub fn parse_question(pkt: &[u8]) -> Option<DnsQuestion> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    let mut jumped = false;
    let mut end_offset = 0usize;
    let mut guard = 0usize;

    loop {
        if pos >= pkt.len() || guard > 64 {
            return None;
        }
        guard += 1;
        let len = pkt[pos];
        if len == 0 {
            if !jumped {
                end_offset = pos + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            if !jumped {
                end_offset = pos + 2;
                jumped = true;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            pos = ptr;
            continue;
        }
        let l = len as usize;
        if pos + 1 + l > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[pos + 1..pos + 1 + l]).ok()?;
        labels.push(label.to_string());
        pos += 1 + l;
    }

    if end_offset + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[end_offset], pkt[end_offset + 1]]);
    let qclass = u16::from_be_bytes([pkt[end_offset + 2], pkt[end_offset + 3]]);
    Some(DnsQuestion {
        name: labels.join("."),
        qtype,
        qclass,
        end_offset: end_offset + 4,
    })
}

/// Build a minimal DNS A-record response with short TTL (5s) for a Fake-IP.
pub fn build_fake_a_response(req: &[u8], q: &DnsQuestion, ip: Ipv4Addr) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q.end_offset + 16);
    // Header (12 bytes)
    resp.extend_from_slice(&req[0..2]); // ID
    let rd = req[2] & 0x01;
    resp.push(0x81 | rd); // QR=1, Opcode=0, RD copied
    resp.push(0x80); // RA=1, RCODE=0 (NOERROR)
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
                                                 // Copy original question section
    resp.extend_from_slice(&req[12..q.end_offset]);
    // Answer: pointer to name at offset 12 (0xC00C)
    resp.extend_from_slice(&[0xC0, 0x0C]);
    resp.extend_from_slice(&QTYPE_A.to_be_bytes());
    resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
    resp.extend_from_slice(&5u32.to_be_bytes()); // TTL = 5s
    resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH = 4
    resp.extend_from_slice(&ip.octets());
    resp
}

/// Build a NODATA (NOERROR, ANCOUNT=0) response (used for AAAA on proxy domains).
pub fn build_nodata_response(req: &[u8], q: &DnsQuestion) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q.end_offset);
    resp.extend_from_slice(&req[0..2]);
    let rd = req[2] & 0x01;
    resp.push(0x81 | rd);
    resp.push(0x80);
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&req[12..q.end_offset]);
    resp
}

pub async fn run_dns_server(
    sock: UdpSocket,
    upstream_addr: SocketAddr,
    pool: Arc<FakeIpPool>,
    rules: Arc<DomainRules>,
    local_host_mode: bool,
    auto_host_dns: bool,
) -> std::io::Result<()> {
    let listen_addr = sock.local_addr()?;
    let sock = Arc::new(sock);
    eprintln!(
        "[dns] listening on {} (upstream: {}, auto_host_dns: {})",
        listen_addr, upstream_addr, auto_host_dns
    );

    let mut current_upstream = upstream_addr;
    let mut last_resolv_refresh = Instant::now();
    let mut buf = [0u8; 2048];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[dns] recv_from error: {}", e);
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if !local_host_mode && !is_lan_ipv4(peer.ip()) {
            continue;
        }
        if local_host_mode && !peer.ip().is_ipv4() {
            continue;
        }
        let req_slice = &buf[..n];
        if let Some(q) = parse_question(req_slice) {
            if q.qclass == QCLASS_IN && rules.is_proxy(&q.name) {
                if q.qtype == QTYPE_A {
                    let fake_ip = pool.get_or_alloc(&q.name);
                    let resp = build_fake_a_response(req_slice, &q, fake_ip);
                    let _ = sock.send_to(&resp, peer).await;
                    eprintln!(
                        "[dns] PROXY  {} -> {} (from {})",
                        q.name,
                        fake_ip,
                        peer.ip()
                    );
                    continue;
                } else if matches!(q.qtype, QTYPE_AAAA | QTYPE_SVCB | QTYPE_HTTPS) {
                    let resp = build_nodata_response(req_slice, &q);
                    let _ = sock.send_to(&resp, peer).await;
                    continue;
                }
            }
        }

        // DIRECT: forward transparently to upstream DNS (stock dnsmasq or host resolv.conf)
        if auto_host_dns && last_resolv_refresh.elapsed() >= Duration::from_secs(5) {
            last_resolv_refresh = Instant::now();
            if let Some(host_dns) = crate::sys::read_host_resolv_ipv4_dns() {
                current_upstream = host_dns;
            }
        }
        let target_upstream = current_upstream;
        let req = req_slice.to_vec();
        let sock_clone = Arc::clone(&sock);
        tokio::spawn(async move {
            if let Ok(up) = crate::sys::bind_udp_marked("0.0.0.0:0".parse().unwrap()).await {
                if up.send_to(&req, target_upstream).await.is_ok() {
                    let mut rbuf = [0u8; 2048];
                    if let Ok(Ok((rn, _))) =
                        tokio::time::timeout(Duration::from_secs(3), up.recv_from(&mut rbuf)).await
                    {
                        let _ = sock_clone.send_to(&rbuf[..rn], peer).await;
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_and_build_dns() {
        // Minimal DNS query for "example.com" A IN
        let query: Vec<u8> = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x',
            b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        let q = parse_question(&query).expect("valid query");
        assert_eq!(q.name, "example.com");
        assert_eq!(q.qtype, QTYPE_A);
        assert_eq!(q.qclass, QCLASS_IN);

        let resp = build_fake_a_response(&query, &q, Ipv4Addr::new(198, 19, 240, 1));
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(&resp[resp.len() - 4..], &[198, 19, 240, 1]);

        let nodata = build_nodata_response(&query, &q);
        assert_eq!(&nodata[0..2], &[0x12, 0x34]);
        // ANCOUNT == 0
        assert_eq!(&nodata[6..8], &[0x00, 0x00]);
    }

    #[test]
    fn test_parse_question_truncated_or_invalid() {
        assert!(parse_question(&[]).is_none());
        assert!(parse_question(&[0u8; 11]).is_none());
        // Pointer compression in question section is rejected
        let mut bad = vec![0u8; 14];
        bad[4] = 0x00;
        bad[5] = 0x01;
        bad[12] = 0xc0;
        assert!(parse_question(&bad).is_none());
    }

    #[tokio::test]
    async fn test_dns_server_fakeip_and_aaaa_nodata() {
        use crate::config::DomainGroup;

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = sock.local_addr().unwrap();
        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 64));
        let rules = Arc::new(DomainRules::new(vec![DomainGroup {
            name: "Proxy".into(),
            outbound: "__default__".into(),
            domains: vec!["example.com".into()],
            fallback: "direct".into(),
            enabled: true,
        }]));
        let upstream: SocketAddr = "127.0.0.1:59999".parse().unwrap();
        let srv = tokio::spawn(async move {
            let _ = run_dns_server(sock, upstream, pool, rules, false, false).await;
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // A query for example.com
        let q_a: Vec<u8> = vec![
            0xaa, 0xbb, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x',
            b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        client.send_to(&q_a, dns_addr).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[0..2], &[0xaa, 0xbb]);
        assert_eq!(&buf[n - 4..n - 1], &[198, 19, 240]);

        // AAAA / HTTPS / SVCB queries for example.com -> NODATA (ANCOUNT=0)
        for (idx, qtype) in [QTYPE_AAAA, QTYPE_HTTPS, QTYPE_SVCB].iter().enumerate() {
            let mut q_nodata = q_a.clone();
            q_nodata[0] = 0xcc + idx as u8;
            q_nodata[1] = 0xdd;
            let qtype_idx = q_nodata.len() - 3;
            q_nodata[qtype_idx] = *qtype as u8;
            client.send_to(&q_nodata, dns_addr).await.unwrap();
            let (n2, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n2 >= 12);
            assert_eq!(&buf[0..2], &[0xcc + idx as u8, 0xdd]);
            assert_eq!(&buf[6..8], &[0x00, 0x00]);
        }

        srv.abort();
    }
}
