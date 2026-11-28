//! Compiled matchers for routing rules.
//!
//! `geoip:cn` and `geosite:cn` expand to tens of thousands of entries, and with XUDP every UDP
//! packet is routed. Scanning entries one by one cost 150-230 µs per decision; these
//! structures answer in about a microsecond.

use std::collections::HashSet;
use std::net::IpAddr;

use aho_corasick::AhoCorasick;
use anyhow::{bail, Context, Result};
use regex::RegexSet;

/// Set of IPv4/IPv6 CIDRs stored as sorted, merged inclusive ranges.
#[derive(Debug, Default)]
pub struct IpSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpSet {
    /// Builds the set from IP or CIDR strings.
    pub fn from_cidrs<'a>(entries: impl IntoIterator<Item = &'a str>) -> Result<Self> {
        let mut set = IpSet::default();
        for raw in entries {
            let (ip, prefix) = match raw.trim().split_once('/') {
                Some((ip, p)) => (ip, Some(p)),
                None => (raw.trim(), None),
            };
            let ip: IpAddr = ip
                .parse()
                .with_context(|| format!("invalid IP in '{raw}'"))?;
            match ip {
                IpAddr::V4(v4) => {
                    let p: u32 = prefix.map_or(Ok(32), str::parse)?;
                    if p > 32 {
                        bail!("invalid prefix in '{raw}'");
                    }
                    let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
                    let start = u32::from(v4) & mask;
                    set.v4.push((start, start | !mask));
                }
                IpAddr::V6(v6) => {
                    let p: u32 = prefix.map_or(Ok(128), str::parse)?;
                    if p > 128 {
                        bail!("invalid prefix in '{raw}'");
                    }
                    let mask = if p == 0 { 0 } else { u128::MAX << (128 - p) };
                    let start = u128::from(v6) & mask;
                    set.v6.push((start, start | !mask));
                }
            }
        }
        merge(&mut set.v4);
        merge(&mut set.v6);
        Ok(set)
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => lookup(&self.v4, u32::from(v4)),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => lookup(&self.v4, u32::from(v4)),
                None => lookup(&self.v6, u128::from(v6)),
            },
        }
    }
}

fn merge<T: Ord + Copy + num_like::Succ>(ranges: &mut Vec<(T, T)>) {
    ranges.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for &(s, e) in ranges.iter() {
        match out.last_mut() {
            Some(last) if s <= last.1.succ_saturating() => {
                if e > last.1 {
                    last.1 = e;
                }
            }
            _ => out.push((s, e)),
        }
    }
    *ranges = out;
}

fn lookup<T: Ord + Copy>(ranges: &[(T, T)], x: T) -> bool {
    // Last range whose start <= x.
    let idx = ranges.partition_point(|&(s, _)| s <= x);
    idx > 0 && x <= ranges[idx - 1].1
}

mod num_like {
    pub trait Succ {
        fn succ_saturating(self) -> Self;
    }
    impl Succ for u32 {
        fn succ_saturating(self) -> Self {
            self.saturating_add(1)
        }
    }
    impl Succ for u128 {
        fn succ_saturating(self) -> Self {
            self.saturating_add(1)
        }
    }
}

/// One domain entry before compilation, with Xray's semantics.
#[derive(Debug, Clone)]
pub enum DomainEntry {
    /// `full:` exact match.
    Full(String),
    /// `domain:` the domain itself or any subdomain.
    Suffix(String),
    /// plain / `keyword:` substring.
    Keyword(String),
    /// `regexp:` pattern.
    Regex(String),
}

/// Compiled set of domain entries.
#[derive(Debug, Default)]
pub struct DomainSet {
    full: HashSet<String>,
    suffix: HashSet<String>,
    keywords: Option<AhoCorasick>,
    regexes: Option<RegexSet>,
}

impl DomainSet {
    pub fn build(entries: Vec<DomainEntry>) -> Result<Self> {
        let mut set = DomainSet::default();
        let mut keywords = Vec::new();
        let mut regexes = Vec::new();
        for e in entries {
            match e {
                DomainEntry::Full(d) => {
                    set.full.insert(d.to_ascii_lowercase());
                }
                DomainEntry::Suffix(d) => {
                    set.suffix.insert(d.to_ascii_lowercase());
                }
                DomainEntry::Keyword(k) => keywords.push(k.to_ascii_lowercase()),
                DomainEntry::Regex(r) => regexes.push(r),
            }
        }
        if !keywords.is_empty() {
            set.keywords = Some(AhoCorasick::new(&keywords).context("invalid keyword set")?);
        }
        if !regexes.is_empty() {
            set.regexes = Some(RegexSet::new(&regexes).context("invalid regexp in domain rule")?);
        }
        Ok(set)
    }

    pub fn is_empty(&self) -> bool {
        self.full.is_empty()
            && self.suffix.is_empty()
            && self.keywords.is_none()
            && self.regexes.is_none()
    }

    pub fn matches(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        if self.full.contains(&h) {
            return true;
        }
        if !self.suffix.is_empty() {
            let mut rest = h.as_str();
            loop {
                if self.suffix.contains(rest) {
                    return true;
                }
                match rest.find('.') {
                    Some(i) => rest = &rest[i + 1..],
                    None => break,
                }
            }
        }
        if let Some(ac) = &self.keywords {
            if ac.is_match(&h) {
                return true;
            }
        }
        if let Some(rs) = &self.regexes {
            if rs.is_match(&h) {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_set_merges_and_looks_up() {
        let set = IpSet::from_cidrs([
            "10.0.0.0/8",
            "10.1.0.0/16",
            "192.168.0.0/24",
            "192.168.1.0/24",
            "8.8.8.8",
            "fc00::/7",
        ])
        .unwrap();
        assert_eq!(set.v4.len(), 3, "overlapping and adjacent ranges merge");
        for ip in [
            "10.255.0.1",
            "192.168.1.200",
            "8.8.8.8",
            "fd00::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(set.contains(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["11.0.0.0", "192.168.2.1", "8.8.8.9", "2001:db8::1"] {
            assert!(!set.contains(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn domain_set_follows_xray_semantics() {
        let set = DomainSet::build(vec![
            DomainEntry::Full("exact.example.com".into()),
            DomainEntry::Suffix("google.com".into()),
            DomainEntry::Keyword("tracker".into()),
            DomainEntry::Regex(r"^ads\d+\.".into()),
        ])
        .unwrap();
        for host in [
            "exact.example.com",
            "google.com",
            "mail.google.com",
            "Mail.Google.com.",
            "my-tracker.net",
            "ads12.example.org",
        ] {
            assert!(set.matches(host), "{host}");
        }
        for host in [
            "sub.exact.example.com",
            "notgoogle.com",
            "google.com.evil.net",
            "ads.example.org",
        ] {
            assert!(!set.matches(host), "{host}");
        }
    }
}
