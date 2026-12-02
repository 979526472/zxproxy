pub mod dns;
pub mod fakeip;
pub mod ip;

pub use fakeip::{find_duplicate_domains, DomainRules, DuplicateDomain, FakeIpPool};
pub use ip::{collect_invalid_cidrs, find_duplicate_cidrs, DuplicateCidr, IpRules, TproxyCidrRule};
