pub mod dns;
pub mod fakeip;

pub use fakeip::{find_duplicate_domains, DomainRules, DuplicateDomain, FakeIpPool};
