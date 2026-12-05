use crate::config::IpGroup;
use serde::Serialize;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::RwLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpNet {
    V4 { net: u32, mask: u32, prefix: u8 },
    V6 { net: u128, mask: u128, prefix: u8 },
}

impl IpNet {
    #[cfg(test)]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (IpNet::V4 { net, mask, .. }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *net,
            (IpNet::V6 { net, mask, .. }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *net,
            _ => false,
        }
    }

    pub fn canonical_cidr(&self) -> String {
        match self {
            IpNet::V4 { net, prefix, .. } => format!("{}/{}", Ipv4Addr::from(*net), prefix),
            IpNet::V6 { net, prefix, .. } => format!("{}/{}", Ipv6Addr::from(*net), prefix),
        }
    }

    #[cfg(test)]
    pub fn is_v6(&self) -> bool {
        matches!(self, IpNet::V6 { .. })
    }
}

/// Parse an IPv4/IPv6 CIDR string or single IP address into a normalized `IpNet`.
/// Single IPs default to `/32` (IPv4) or `/128` (IPv6).
pub fn parse_cidr(raw: &str) -> Option<IpNet> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some((addr_str, prefix_str)) = s.split_once('/') {
        let addr: IpAddr = addr_str.trim().parse().ok()?;
        let prefix: u8 = prefix_str.trim().parse().ok()?;
        match addr {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                let net = u32::from(v4) & mask;
                Some(IpNet::V4 { net, mask, prefix })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                let net = u128::from(v6) & mask;
                Some(IpNet::V6 { net, mask, prefix })
            }
        }
    } else {
        let addr: IpAddr = s.parse().ok()?;
        match addr {
            IpAddr::V4(v4) => Some(IpNet::V4 {
                net: u32::from(v4),
                mask: u32::MAX,
                prefix: 32,
            }),
            IpAddr::V6(v6) => Some(IpNet::V6 {
                net: u128::from(v6),
                mask: u128::MAX,
                prefix: 128,
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DuplicateCidr {
    pub cidr: String,
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TproxyCidrRule {
    pub is_direct: bool,
    pub cidr: String,
}

#[derive(Debug, Clone)]
struct CompiledIpGroup {
    name: String,
    outbound: String,
    v4: Vec<(u32, u32, String)>,
    v6: Vec<(u128, u128, String)>,
}

#[derive(Debug, Clone)]
struct CompiledIpState {
    groups: Vec<IpGroup>,
    compiled: Vec<CompiledIpGroup>,
}

/// Thread-safe, in-memory IP/CIDR router.
/// Parses CIDRs into `(net, mask)` integers on write so lookup is zero-allocation bitmask matching.
pub struct IpRules {
    inner: RwLock<CompiledIpState>,
}

fn normalize_and_compile_group(mut g: IpGroup) -> (IpGroup, CompiledIpGroup) {
    g.name = g.name.trim().to_string();
    if g.name.is_empty() {
        g.name = "未命名 IP 分组".to_string();
    }
    g.outbound = g.outbound.trim().to_string();
    if g.outbound.is_empty() {
        g.outbound = "__default__".to_string();
    }
    g.fallback = if g.fallback == "default" {
        "default".to_string()
    } else {
        "direct".to_string()
    };

    let mut cidrs = Vec::new();
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();

    for raw in g.cidrs.iter() {
        if let Some(net) = parse_cidr(raw) {
            let canon = net.canonical_cidr();
            if !cidrs.contains(&canon) {
                cidrs.push(canon.clone());
                match net {
                    IpNet::V4 { net, mask, .. } => v4.push((net, mask, canon)),
                    IpNet::V6 { net, mask, .. } => v6.push((net, mask, canon)),
                }
            }
        }
    }
    g.cidrs = cidrs;

    let compiled = CompiledIpGroup {
        name: g.name.clone(),
        outbound: g.outbound.clone(),
        v4,
        v6,
    };
    (g, compiled)
}

fn compile_all(groups: Vec<IpGroup>) -> CompiledIpState {
    let mut norm_groups = Vec::with_capacity(groups.len());
    let mut compiled = Vec::with_capacity(groups.len());
    for g in groups {
        let (ng, cg) = normalize_and_compile_group(g);
        if ng.enabled {
            compiled.push(cg);
        }
        norm_groups.push(ng);
    }
    CompiledIpState {
        groups: norm_groups,
        compiled,
    }
}

impl IpRules {
    pub fn new(groups: Vec<IpGroup>) -> Self {
        Self {
            inner: RwLock::new(compile_all(groups)),
        }
    }

    /// Return `(group_name, outbound)` for the first matching group.
    pub fn match_group(&self, ip: IpAddr) -> Option<(String, String)> {
        let guard = self.inner.read().unwrap();
        match ip {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                for g in &guard.compiled {
                    for (net, mask, _) in &g.v4 {
                        if (bits & *mask) == *net {
                            return Some((g.name.clone(), g.outbound.clone()));
                        }
                    }
                }
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                for g in &guard.compiled {
                    for (net, mask, _) in &g.v6 {
                        if (bits & *mask) == *net {
                            return Some((g.name.clone(), g.outbound.clone()));
                        }
                    }
                }
            }
        }
        None
    }

    /// True if `ip` matches a non-direct group.
    pub fn is_proxy(&self, ip: IpAddr) -> bool {
        match self.match_group(ip) {
            Some((_, ob)) => ob != "__direct__",
            None => false,
        }
    }

    pub fn get_groups(&self) -> Vec<IpGroup> {
        self.inner.read().unwrap().groups.clone()
    }

    pub fn set_groups(&self, groups: Vec<IpGroup>) {
        let next = compile_all(groups);
        *self.inner.write().unwrap() = next;
    }

    pub fn total_cidrs(&self) -> usize {
        self.inner
            .read()
            .unwrap()
            .groups
            .iter()
            .map(|g| g.cidrs.len())
            .sum()
    }

    /// Ordered IPv4 CIDR rules for `iptables` `ZXPROXY` / `ZXPROXY_FWD` chains.
    pub fn tproxy_rules_v4(&self) -> Vec<TproxyCidrRule> {
        let guard = self.inner.read().unwrap();
        let mut out = Vec::new();
        for g in &guard.compiled {
            let is_direct = g.outbound == "__direct__";
            for (_, _, cidr) in &g.v4 {
                out.push(TproxyCidrRule {
                    is_direct,
                    cidr: cidr.clone(),
                });
            }
        }
        out
    }

    /// Ordered IPv6 CIDR rules for `ip6tables` `ZXPROXY` / `ZXPROXY_FWD` chains.
    pub fn tproxy_rules_v6(&self) -> Vec<TproxyCidrRule> {
        let guard = self.inner.read().unwrap();
        let mut out = Vec::new();
        for g in &guard.compiled {
            let is_direct = g.outbound == "__direct__";
            for (_, _, cidr) in &g.v6 {
                out.push(TproxyCidrRule {
                    is_direct,
                    cidr: cidr.clone(),
                });
            }
        }
        out
    }
}

/// Detect duplicate CIDRs across multiple IP groups (useful for UI warning).
pub fn find_duplicate_cidrs(groups: &[IpGroup]) -> Vec<DuplicateCidr> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for g in groups {
        for c in &g.cidrs {
            if let Some(net) = parse_cidr(c) {
                let canon = net.canonical_cidr();
                let entry = map.entry(canon).or_default();
                if !entry.contains(&g.name) {
                    entry.push(g.name.clone());
                }
            }
        }
    }
    let mut dups: Vec<DuplicateCidr> = map
        .into_iter()
        .filter(|(_, gs)| gs.len() > 1)
        .map(|(cidr, groups)| DuplicateCidr { cidr, groups })
        .collect();
    dups.sort_by(|a, b| a.cidr.cmp(&b.cidr));
    dups
}

/// Collect trimmed non-empty entries across all groups that are not valid IPv4/IPv6 IPs or CIDRs.
pub fn collect_invalid_cidrs(groups: &[IpGroup]) -> Vec<String> {
    let mut invalid = Vec::new();
    for g in groups {
        for raw in &g.cidrs {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && parse_cidr(trimmed).is_none() {
                let s = trimmed.to_string();
                if !invalid.contains(&s) {
                    invalid.push(s);
                }
            }
        }
    }
    invalid
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cidr_and_canonicalize() {
        let v4 = parse_cidr("149.154.160.5/20").expect("valid v4 cidr");
        assert_eq!(v4.canonical_cidr(), "149.154.160.0/20");
        assert!(!v4.is_v6());
        assert!(v4.contains("149.154.167.99".parse().unwrap()));
        assert!(!v4.contains("149.154.176.1".parse().unwrap()));

        let single_v4 = parse_cidr("109.239.140.10").expect("single v4");
        assert_eq!(single_v4.canonical_cidr(), "109.239.140.10/32");

        let v6 = parse_cidr("2a0a:f280::1/29").expect("valid v6 cidr");
        assert_eq!(v6.canonical_cidr(), "2a0a:f280::/29");
        assert!(v6.is_v6());
        assert!(v6.contains("2a0a:f287:ffff::1".parse().unwrap()));
        assert!(!v6.contains("2a0a:f288::1".parse().unwrap()));

        assert!(parse_cidr("not-an-ip").is_none());
        assert!(parse_cidr("1.2.3.4/33").is_none());
        assert!(parse_cidr("2001::/129").is_none());
        assert!(parse_cidr("hello 1.1.1.1").is_none());
    }

    #[test]
    fn test_collect_invalid_cidrs_and_filter_on_save() {
        let groups = vec![IpGroup {
            name: "Mixed".into(),
            outbound: "__default__".into(),
            cidrs: vec![
                "149.154.160.0/20".into(),
                "abc".into(),
                "999.999.1.1/24".into(),
                "2001:67c:4e8::/48".into(),
                "telegram.org".into(),
            ],
            fallback: "direct".into(),
            enabled: true,
        }];
        let invalid = collect_invalid_cidrs(&groups);
        assert_eq!(invalid, vec!["abc", "999.999.1.1/24", "telegram.org"]);

        let rules = IpRules::new(groups);
        assert_eq!(rules.total_cidrs(), 2);
        let saved = rules.get_groups();
        assert_eq!(
            saved[0].cidrs,
            vec!["149.154.160.0/20", "2001:67c:4e8::/48"]
        );
    }

    #[test]
    fn test_ip_rules_priority_and_telegram_cidrs() {
        let tg_cidrs = vec![
            "109.239.140.0/24",
            "149.154.160.0/20",
            "2001:67c:4e8::/48",
            "2001:b28:f23c::/47",
            "2001:b28:f23f::/48",
            "2a0a:f280::/29",
            "5.28.192.0/18",
            "91.108.0.0/16",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let rules = IpRules::new(vec![
            IpGroup {
                name: "直连例外".into(),
                outbound: "__direct__".into(),
                cidrs: vec!["91.108.1.0/24".into()],
                fallback: "direct".into(),
                enabled: true,
            },
            IpGroup {
                name: "Telegram".into(),
                outbound: "__default__".into(),
                cidrs: tg_cidrs,
                fallback: "direct".into(),
                enabled: true,
            },
        ]);

        assert_eq!(rules.total_cidrs(), 9);
        assert_eq!(
            rules.match_group("91.108.1.50".parse().unwrap()),
            Some(("直连例外".into(), "__direct__".into()))
        );
        assert!(!rules.is_proxy("91.108.1.50".parse().unwrap()));

        assert_eq!(
            rules.match_group("91.108.56.1".parse().unwrap()),
            Some(("Telegram".into(), "__default__".into()))
        );
        assert!(rules.is_proxy("149.154.167.91".parse().unwrap()));
        assert!(rules.is_proxy("2001:67c:4e8::1".parse().unwrap()));
        assert!(rules.is_proxy("2001:b28:f23d::1".parse().unwrap()));
        assert!(rules.is_proxy("2a0a:f280::5".parse().unwrap()));
        assert!(!rules.is_proxy("8.8.8.8".parse().unwrap()));

        let v4_rules = rules.tproxy_rules_v4();
        assert!(v4_rules[0].is_direct);
        assert_eq!(v4_rules[0].cidr, "91.108.1.0/24");
        assert!(!v4_rules[1].is_direct);
        assert_eq!(rules.tproxy_rules_v6().len(), 4);
    }

    #[test]
    fn test_find_duplicate_cidrs() {
        let groups = vec![
            IpGroup {
                name: "G1".into(),
                outbound: "__default__".into(),
                cidrs: vec!["149.154.160.0/20".into(), "1.1.1.1".into()],
                fallback: "direct".into(),
                enabled: true,
            },
            IpGroup {
                name: "G2".into(),
                outbound: "__direct__".into(),
                cidrs: vec!["149.154.160.1/20".into()],
                fallback: "direct".into(),
                enabled: true,
            },
        ];
        let dups = find_duplicate_cidrs(&groups);
        assert_eq!(dups.len(), 1);
        assert_eq!(dups[0].cidr, "149.154.160.0/20");
        assert_eq!(dups[0].groups, vec!["G1", "G2"]);
    }

    #[test]
    fn test_disabled_ip_group_excluded_from_match_and_tproxy() {
        let rules = IpRules::new(vec![IpGroup {
            name: "OfficeNet".into(),
            outbound: "office-vpn".into(),
            cidrs: vec!["10.10.0.0/16".into(), "2001:db8:1::/48".into()],
            fallback: "direct".into(),
            enabled: false,
        }]);
        assert_eq!(rules.get_groups().len(), 1);
        assert_eq!(rules.match_group("10.10.1.5".parse().unwrap()), None);
        assert!(!rules.is_proxy("10.10.1.5".parse().unwrap()));
        assert!(rules.tproxy_rules_v4().is_empty());
        assert!(rules.tproxy_rules_v6().is_empty());

        // Re-enabling restores matching and tproxy rules
        let mut g = rules.get_groups();
        g[0].enabled = true;
        rules.set_groups(g);
        assert_eq!(
            rules.match_group("10.10.1.5".parse().unwrap()),
            Some(("OfficeNet".into(), "office-vpn".into()))
        );
        assert_eq!(rules.tproxy_rules_v4().len(), 1);
        assert_eq!(rules.tproxy_rules_v6().len(), 1);
    }
}
