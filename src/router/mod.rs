use std::collections::HashMap;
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
    fn parse(raw: &str) -> Self {
        let lower = raw.trim().to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("full:") {
            DomainMatcher::Full(rest.to_string())
        } else if let Some(rest) = lower.strip_prefix("domain:") {
            DomainMatcher::DomainSuffix(rest.to_string())
        } else if let Some(rest) = lower.strip_prefix("keyword:") {
            DomainMatcher::Substr(rest.to_string())
        } else {
            DomainMatcher::Substr(lower)
        }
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

fn compile_rule(rule: &RoutingRule) -> Result<CompiledRule> {
    let domains = rule
        .domain
        .iter()
        .map(|d| DomainMatcher::parse(d))
        .collect();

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
        ips: rule.ip.clone(),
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
}
