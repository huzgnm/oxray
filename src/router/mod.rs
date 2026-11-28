use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{anyhow, bail, Result};

use crate::config::{OutboundConfig, PortRuleSpec, RoutingConfig, RoutingRule};
use crate::net::addr::{Address, Destination, Network};
use crate::outbound::{address_matches_ip_rule, Outbound};

#[derive(Debug)]
pub struct Router {
    outbounds: HashMap<String, Arc<Outbound>>,
    default_outbound: Arc<Outbound>,
    rules: Vec<CompiledRule>,
}

#[derive(Debug)]
struct CompiledRule {
    inbound_tags: Vec<String>,
    domains: Vec<DomainMatcher>,
    ips: Vec<String>,
    ports: Vec<(u16, u16)>,
    networks: Vec<Network>,
    outbound_tag: String,
}

#[derive(Debug)]
enum DomainMatcher {
    Full(String),
    DomainSuffix(String),
    Substr(String),
}

impl DomainMatcher {
    fn parse(raw: &str) -> Result<Self> {
        let lower = raw.trim().to_ascii_lowercase();
        let matcher = if let Some(rest) = lower.strip_prefix("full:") {
            DomainMatcher::Full(rest.to_string())
        } else if let Some(rest) = lower.strip_prefix("domain:") {
            DomainMatcher::DomainSuffix(rest.to_string())
        } else if let Some(rest) = lower.strip_prefix("keyword:") {
            DomainMatcher::Substr(rest.to_string())
        } else if let Some((prefix, _)) = lower.split_once(':') {
            // geosite:, regexp:, ext:, dotless: ... would otherwise be treated as a plain
            // substring and silently never match.
            bail!("domain rule '{raw}': '{prefix}:' matching is not supported yet");
        } else {
            DomainMatcher::Substr(lower)
        };
        Ok(matcher)
    }

    fn matches(&self, host: &str) -> bool {
        let h = host.to_ascii_lowercase();
        match self {
            DomainMatcher::Full(d) => h == *d,
            DomainMatcher::DomainSuffix(d) => {
                h == *d
                    || (h.ends_with(d) && h.as_bytes().get(h.len() - d.len() - 1) == Some(&b'.'))
            }
            DomainMatcher::Substr(k) => h.contains(k),
        }
    }
}

impl Router {
    pub fn build(
        outbound_cfgs: &[OutboundConfig],
        routing: Option<&RoutingConfig>,
    ) -> Result<Self> {
        if outbound_cfgs.is_empty() {
            bail!("at least one outbound is required");
        }

        let mut outbounds = HashMap::new();
        let mut default_outbound: Option<Arc<Outbound>> = None;

        for (idx, cfg) in outbound_cfgs.iter().enumerate() {
            let ob = Arc::new(Outbound::from_config(cfg, idx)?);
            if default_outbound.is_none() {
                default_outbound = Some(Arc::clone(&ob));
            }
            outbounds.insert(ob.tag().to_string(), ob);
        }

        let mut rules = Vec::new();
        if let Some(rcfg) = routing {
            for r in &rcfg.rules {
                if !outbounds.contains_key(&r.outbound_tag) {
                    bail!(
                        "routing rule references unknown outboundTag '{}'",
                        r.outbound_tag
                    );
                }
                rules.push(compile_rule(r)?);
            }
        }

        Ok(Self {
            outbounds,
            default_outbound: default_outbound
                .ok_or_else(|| anyhow!("missing default outbound"))?,
            rules,
        })
    }

    pub fn route(&self, inbound_tag: &str, dest: &Destination) -> Arc<Outbound> {
        for rule in &self.rules {
            if rule.matches(inbound_tag, dest) {
                if let Some(ob) = self.outbounds.get(&rule.outbound_tag) {
                    return Arc::clone(ob);
                }
            }
        }
        Arc::clone(&self.default_outbound)
    }
}

impl CompiledRule {
    fn matches(&self, inbound_tag: &str, dest: &Destination) -> bool {
        if !self.inbound_tags.is_empty() && !self.inbound_tags.iter().any(|t| t == inbound_tag) {
            return false;
        }
        if !self.networks.is_empty() && !self.networks.contains(&dest.network) {
            return false;
        }
        if !self.ports.is_empty()
            && !self
                .ports
                .iter()
                .any(|&(lo, hi)| dest.port >= lo && dest.port <= hi)
        {
            return false;
        }
        if !self.domains.is_empty() {
            match &dest.address {
                Address::Domain(d) => {
                    if !self.domains.iter().any(|m| m.matches(d)) {
                        return false;
                    }
                }
                _ => return false,
            }
        }
        self.ips.is_empty()
            || self
                .ips
                .iter()
                .any(|ip_rule| address_matches_ip_rule(&dest.address, ip_rule))
    }
}

/// Equivalent of Xray's `geoip:private` set (RFC 1918, loopback, link-local, CGNAT,
/// documentation, benchmarking, multicast and reserved ranges).
const GEOIP_PRIVATE: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// Expands one `ip` entry of a routing rule into concrete IP / CIDR strings,
/// rejecting anything that would otherwise never match.
fn expand_ip_rule(raw: &str) -> Result<Vec<String>> {
    let entry = raw.trim();
    if entry.eq_ignore_ascii_case("geoip:private") {
        return Ok(GEOIP_PRIVATE.iter().map(|s| s.to_string()).collect());
    }
    let lower = entry.to_ascii_lowercase();
    if lower.starts_with("geoip:") || lower.starts_with("ext:") || lower.starts_with('!') {
        bail!("ip rule '{raw}': only IP, CIDR and geoip:private are supported yet");
    }

    let valid = match entry.split_once('/') {
        Some((ip, prefix)) => match (ip.parse::<IpAddr>(), prefix.parse::<u8>()) {
            (Ok(IpAddr::V4(_)), Ok(p)) => p <= 32,
            (Ok(IpAddr::V6(_)), Ok(p)) => p <= 128,
            _ => false,
        },
        None => entry.parse::<IpAddr>().is_ok(),
    };
    if !valid {
        bail!("ip rule '{raw}': not a valid IP address or CIDR");
    }
    Ok(vec![entry.to_string()])
}

/// Checks that a routing rule only uses matchers oxray can evaluate.
pub fn check_rule(rule: &RoutingRule) -> Result<()> {
    compile_rule(rule).map(|_| ())
}

fn compile_rule(rule: &RoutingRule) -> Result<CompiledRule> {
    let domains = rule
        .domain
        .iter()
        .map(|d| DomainMatcher::parse(d))
        .collect::<Result<Vec<_>>>()?;

    let mut ips = Vec::new();
    for raw in &rule.ip {
        ips.extend(expand_ip_rule(raw)?);
    }

    let mut ports = Vec::new();
    if let Some(spec) = &rule.port {
        match spec {
            PortRuleSpec::Number(p) => ports.push((*p, *p)),
            PortRuleSpec::String(s) => {
                for part in s.split(',') {
                    let part = part.trim();
                    if part.is_empty() {
                        continue;
                    }
                    if let Some((a, b)) = part.split_once('-') {
                        let lo: u16 = a.trim().parse()?;
                        let hi: u16 = b.trim().parse()?;
                        ports.push((lo, hi));
                    } else {
                        let p: u16 = part.parse()?;
                        ports.push((p, p));
                    }
                }
            }
        }
    }

    let mut networks = Vec::new();
    if let Some(net) = &rule.network {
        for part in net.split(',') {
            match part.trim().to_ascii_lowercase().as_str() {
                "tcp" => networks.push(Network::Tcp),
                "udp" => networks.push(Network::Udp),
                "" => {}
                other => bail!("unsupported network '{other}' in routing rule"),
            }
        }
    }

    Ok(CompiledRule {
        inbound_tags: rule.inbound_tag.clone(),
        domains,
        ips,
        ports,
        networks,
        outbound_tag: rule.outbound_tag.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::XrayConfig;
    use std::net::Ipv4Addr;

    #[test]
    fn routes_private_cidr_to_blackhole() {
        let cfg = XrayConfig::from_json_str(
            r#"{
                "inbounds": [{
                    "tag": "vless-in",
                    "port": 443,
                    "protocol": "vless",
                    "settings": { "clients": [{ "id": "11111111-2222-3333-4444-555555555555" }] }
                }],
                "outbounds": [
                    { "tag": "direct", "protocol": "freedom" },
                    { "tag": "block", "protocol": "blackhole" }
                ],
                "routing": {
                    "rules": [
                        { "ip": ["127.0.0.0/8", "10.0.0.0/8"], "outboundTag": "block" },
                        { "domain": ["domain:ads.example.com"], "outboundTag": "block" }
                    ]
                }
            }"#,
        )
        .unwrap();

        let router = Router::build(&cfg.outbounds, cfg.routing.as_ref()).unwrap();

        let loopback = Destination::tcp(Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1)), 80);
        assert_eq!(router.route("vless-in", &loopback).tag(), "block");

        let public_ip = Destination::tcp(Address::Ipv4(Ipv4Addr::new(1, 1, 1, 1)), 443);
        assert_eq!(router.route("vless-in", &public_ip).tag(), "direct");

        let ad_sub = Destination::tcp(Address::Domain("track.ads.example.com".into()), 443);
        assert_eq!(router.route("vless-in", &ad_sub).tag(), "block");

        let normal = Destination::tcp(Address::Domain("example.com".into()), 443);
        assert_eq!(router.route("vless-in", &normal).tag(), "direct");
    }

    fn config_with_rule(rule: &str) -> anyhow::Result<XrayConfig> {
        let cfg = XrayConfig::from_json_str(&format!(
            r#"{{
                "inbounds": [{{
                    "tag": "in",
                    "port": 443,
                    "protocol": "vless",
                    "settings": {{ "clients": [{{ "id": "11111111-2222-3333-4444-555555555555" }}] }}
                }}],
                "outbounds": [
                    {{ "tag": "direct", "protocol": "freedom" }},
                    {{ "tag": "block", "protocol": "blackhole" }}
                ],
                "routing": {{ "rules": [{rule}] }}
            }}"#
        ))?;
        cfg.validate()?;
        Ok(cfg)
    }

    #[test]
    fn geoip_private_blocks_lan_and_loopback() {
        let cfg =
            config_with_rule(r#"{ "ip": ["geoip:private"], "outboundTag": "block" }"#).unwrap();
        let router = Router::build(&cfg.outbounds, cfg.routing.as_ref()).unwrap();

        for ip in [
            "192.168.1.1",
            "10.1.2.3",
            "127.0.0.1",
            "169.254.169.254",
            "fd00::1",
            "::1",
        ] {
            let dest = Destination::tcp(
                match ip.parse::<IpAddr>().unwrap() {
                    IpAddr::V4(v4) => Address::Ipv4(v4),
                    IpAddr::V6(v6) => Address::Ipv6(v6),
                },
                80,
            );
            assert_eq!(router.route("in", &dest).tag(), "block", "{ip}");
        }

        let public = Destination::tcp(Address::Ipv4(Ipv4Addr::new(8, 8, 8, 8)), 53);
        assert_eq!(router.route("in", &public).tag(), "direct");
    }

    #[test]
    fn unsupported_matchers_are_rejected_instead_of_ignored() {
        for rule in [
            r#"{ "ip": ["geoip:cn"], "outboundTag": "block" }"#,
            r#"{ "ip": ["10.0.0.0/33"], "outboundTag": "block" }"#,
            r#"{ "ip": ["not-an-ip"], "outboundTag": "block" }"#,
            r#"{ "domain": ["geosite:category-ads-all"], "outboundTag": "block" }"#,
            r#"{ "domain": ["regexp:^ads\\."], "outboundTag": "block" }"#,
            r#"{ "ip": ["1.1.1.1"], "outboundTag": "missing" }"#,
        ] {
            assert!(config_with_rule(rule).is_err(), "should reject: {rule}");
        }
    }
}
