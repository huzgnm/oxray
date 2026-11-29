pub mod geodata;
pub mod matcher;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use anyhow::{anyhow, bail, Context, Result};
use rand::Rng;

use crate::config::{BalancerConfig, OutboundConfig, PortRuleSpec, RoutingConfig, RoutingRule};
use crate::net::addr::{Address, Destination, Network};
use crate::outbound::observatory::ObservatoryState;
use crate::outbound::Outbound;
use crate::router::geodata::{
    load_geoip_cidrs, load_geosite_domains, resolve_asset_path, GeoSiteDomain,
};
use crate::router::matcher::{DomainEntry, DomainSet, IpSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutingDomainStrategy {
    AsIs,
    IpIfNonMatch,
    IpOnDemand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BalancerStrategy {
    Random,
    RoundRobin,
    LeastPing,
}

#[derive(Debug)]
struct CompiledBalancer {
    candidates: Vec<String>,
    fallback: Option<String>,
    strategy: BalancerStrategy,
    rr_cursor: AtomicUsize,
}

impl CompiledBalancer {
    fn from_config(cfg: &BalancerConfig, ordered_tags: &[String]) -> Self {
        let mut candidates = Vec::new();
        for tag in ordered_tags {
            if cfg.selector.iter().any(|pfx| tag.starts_with(pfx)) {
                candidates.push(tag.clone());
            }
        }
        let strategy = match cfg
            .strategy
            .as_ref()
            .map(|s| s.strategy_type.to_ascii_lowercase())
            .as_deref()
        {
            Some("roundrobin") => BalancerStrategy::RoundRobin,
            Some("leastping") | Some("leastload") => BalancerStrategy::LeastPing,
            _ => BalancerStrategy::Random,
        };
        Self {
            candidates,
            fallback: cfg.fallback_tag.clone().filter(|s| !s.is_empty()),
            strategy,
            rr_cursor: AtomicUsize::new(0),
        }
    }

    fn pick(&self, observatory: &ObservatoryState) -> Option<&str> {
        if self.candidates.is_empty() {
            return self.fallback.as_deref();
        }

        // Filter candidates to alive ones (never-probed candidates are considered alive).
        let alive: Vec<&str> = self
            .candidates
            .iter()
            .filter(|tag| observatory.get(tag).is_none_or(|h| h.alive))
            .map(|s| s.as_str())
            .collect();

        if alive.is_empty() {
            // All candidates probed dead: auto-failover to fallbackTag if configured.
            return self
                .fallback
                .as_deref()
                .or_else(|| self.candidates.first().map(|s| s.as_str()));
        }

        match self.strategy {
            BalancerStrategy::Random => {
                let idx = rand::thread_rng().gen_range(0..alive.len());
                Some(alive[idx])
            }
            BalancerStrategy::RoundRobin => {
                let idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % alive.len();
                Some(alive[idx])
            }
            BalancerStrategy::LeastPing => {
                let mut best_tag = alive[0];
                let mut best_rtt = u64::MAX;
                for &tag in &alive {
                    let score = observatory
                        .get(tag)
                        .map(|h| h.rtt_ms)
                        .unwrap_or(u64::MAX / 2);
                    if score < best_rtt {
                        best_rtt = score;
                        best_tag = tag;
                    }
                }
                Some(best_tag)
            }
        }
    }
}

/// Hot-swappable `Router` wrapper enabling zero-downtime config/rule/outbound reloads.
#[derive(Debug, Clone)]
pub struct HotRouter {
    inner: Arc<RwLock<Arc<Router>>>,
}

impl HotRouter {
    pub fn new(router: Arc<Router>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(router)),
        }
    }

    pub fn current(&self) -> Arc<Router> {
        self.inner.read().expect("HotRouter lock poisoned").clone()
    }

    pub fn swap(&self, next: Arc<Router>) {
        if let Ok(mut guard) = self.inner.write() {
            *guard = next;
        }
    }
}

#[derive(Debug)]
pub struct Router {
    outbounds: HashMap<String, Arc<Outbound>>,
    ordered_outbounds: Vec<Arc<Outbound>>,
    balancers: HashMap<String, CompiledBalancer>,
    observatory: Arc<ObservatoryState>,
    default_outbound: Arc<Outbound>,
    rules: Vec<CompiledRule>,
    domain_strategy: RoutingDomainStrategy,
}

#[derive(Debug)]
enum RuleTarget {
    Outbound(String),
    Balancer(String),
}

#[derive(Debug)]
struct CompiledRule {
    inbound_tags: Vec<String>,
    /// `None` when the rule has no `domain` list. An empty set (a list that expanded to
    /// nothing) matches nothing rather than everything.
    domains: Option<DomainSet>,
    ips: Option<IpSet>,
    protocols: Vec<String>,
    ports: Vec<(u16, u16)>,
    networks: Vec<Network>,
    target: RuleTarget,
}

/// Parses rule strings (`full:`, `domain:`, `keyword:`, `regexp:`, plain, `geosite:`, `ext:`).
struct DomainMatcher;

const GEOSITE_PRIVATE: &[&str] = &[
    "full:localhost",
    "domain:local",
    "domain:lan",
    "domain:internal",
    "domain:home.arpa",
    "domain:localdomain",
];

impl DomainMatcher {
    fn from_geosite_domain(d: GeoSiteDomain) -> Result<DomainEntry> {
        Ok(match d {
            GeoSiteDomain::Plain(v) => DomainEntry::Keyword(v),
            GeoSiteDomain::Domain(v) => DomainEntry::Suffix(v),
            GeoSiteDomain::Full(v) => DomainEntry::Full(v),
            GeoSiteDomain::Regex(v) => DomainEntry::Regex(v),
        })
    }

    fn parse_many(raw: &str) -> Result<Vec<DomainEntry>> {
        let trimmed = raw.trim();
        let lower = trimmed.to_ascii_lowercase();

        if let Some(rest) = lower.strip_prefix("geosite:") {
            let (cat, attr) = match rest.split_once('@') {
                Some((c, a)) => (c, Some(a)),
                None => (rest, None),
            };
            if let Some(path) = resolve_asset_path("geosite.dat") {
                if let Ok(domains) = load_geosite_domains(&path, cat, attr) {
                    return domains.into_iter().map(Self::from_geosite_domain).collect();
                }
            }
            if cat == "private" && attr.is_none() {
                let mut out = Vec::with_capacity(GEOSITE_PRIVATE.len());
                for entry in GEOSITE_PRIVATE {
                    out.extend(Self::parse_many(entry)?);
                }
                return Ok(out);
            }
            bail!(
                "domain rule '{raw}': geosite.dat not found (set XRAY_LOCATION_ASSET) or category '{cat}' missing"
            );
        }

        if let Some(rest) = trimmed
            .strip_prefix("ext:")
            .or_else(|| trimmed.strip_prefix("EXT:"))
        {
            let Some((file, tag)) = rest.split_once(':') else {
                bail!("domain rule '{raw}': expected ext:<file>:<tag>");
            };
            let (cat, attr) = match tag.split_once('@') {
                Some((c, a)) => (c, Some(a)),
                None => (tag, None),
            };
            let path = resolve_asset_path(file)
                .ok_or_else(|| anyhow!("domain rule '{raw}': asset file '{file}' not found"))?;
            let domains = load_geosite_domains(&path, cat, attr)?;
            return domains.into_iter().map(Self::from_geosite_domain).collect();
        }

        let entry = if let Some(rest) = lower.strip_prefix("full:") {
            DomainEntry::Full(rest.to_string())
        } else if let Some(rest) = lower.strip_prefix("domain:") {
            DomainEntry::Suffix(rest.to_string())
        } else if let Some(rest) = lower.strip_prefix("keyword:") {
            DomainEntry::Keyword(rest.to_string())
        } else if let Some(pattern) = trimmed
            .strip_prefix("regexp:")
            .or_else(|| trimmed.strip_prefix("REGEXP:"))
        {
            regex::Regex::new(pattern)
                .with_context(|| format!("invalid regex in domain rule '{raw}'"))?;
            DomainEntry::Regex(pattern.to_string())
        } else if let Some((prefix, _)) = lower.split_once(':') {
            bail!("domain rule '{raw}': '{prefix}:' matching is not supported yet");
        } else {
            DomainEntry::Keyword(lower)
        };
        Ok(vec![entry])
    }
}

/// Parses one Xray domain rule (as used in routing rules and `dns.servers[].domains`).
pub fn parse_domain_rule(raw: &str) -> Result<Vec<DomainEntry>> {
    DomainMatcher::parse_many(raw)
}

impl Router {
    pub fn build(
        outbound_cfgs: &[OutboundConfig],
        routing: Option<&RoutingConfig>,
    ) -> Result<Self> {
        Self::build_with_observatory(outbound_cfgs, routing, Arc::new(ObservatoryState::new()))
    }

    pub fn build_with_observatory(
        outbound_cfgs: &[OutboundConfig],
        routing: Option<&RoutingConfig>,
        observatory: Arc<ObservatoryState>,
    ) -> Result<Self> {
        if outbound_cfgs.is_empty() {
            bail!("at least one outbound is required");
        }

        let mut outbounds = HashMap::new();
        let mut ordered_tags = Vec::with_capacity(outbound_cfgs.len());
        let mut ordered_outbounds = Vec::with_capacity(outbound_cfgs.len());
        let mut default_outbound: Option<Arc<Outbound>> = None;

        for (idx, cfg) in outbound_cfgs.iter().enumerate() {
            let ob = Arc::new(Outbound::from_config(cfg, idx)?);
            if default_outbound.is_none() {
                default_outbound = Some(Arc::clone(&ob));
            }
            ordered_tags.push(ob.tag().to_string());
            ordered_outbounds.push(Arc::clone(&ob));
            outbounds.insert(ob.tag().to_string(), ob);
        }

        let mut balancers = HashMap::new();
        let mut rules = Vec::new();
        if let Some(rcfg) = routing {
            for b in &rcfg.balancers {
                balancers.insert(
                    b.tag.clone(),
                    CompiledBalancer::from_config(b, &ordered_tags),
                );
            }
            for r in &rcfg.rules {
                let valid = if let Some(ref btag) = r.balancer_tag {
                    balancers.contains_key(btag)
                } else {
                    outbounds.contains_key(&r.outbound_tag)
                };
                if !valid {
                    continue;
                }
                rules.push(compile_rule(r)?);
            }
        }

        let domain_strategy = match routing
            .and_then(|r| r.domain_strategy.as_deref())
            .unwrap_or("AsIs")
            .to_ascii_lowercase()
            .as_str()
        {
            "ipifnonmatch" => RoutingDomainStrategy::IpIfNonMatch,
            "ipondemand" => RoutingDomainStrategy::IpOnDemand,
            _ => RoutingDomainStrategy::AsIs,
        };

        Ok(Self {
            outbounds,
            ordered_outbounds,
            balancers,
            observatory,
            default_outbound: default_outbound
                .ok_or_else(|| anyhow!("missing default outbound"))?,
            rules,
            domain_strategy,
        })
    }

    pub fn outbounds_list(&self) -> &[Arc<Outbound>] {
        &self.ordered_outbounds
    }

    pub fn observatory(&self) -> &Arc<ObservatoryState> {
        &self.observatory
    }

    fn resolve_target(&self, target: &RuleTarget) -> Option<Arc<Outbound>> {
        match target {
            RuleTarget::Outbound(tag) => self.outbounds.get(tag).cloned(),
            RuleTarget::Balancer(btag) => {
                let bal = self.balancers.get(btag)?;
                let chosen = bal.pick(&self.observatory)?;
                self.outbounds.get(chosen).cloned()
            }
        }
    }

    pub fn route(&self, inbound_tag: &str, dest: &Destination) -> Arc<Outbound> {
        self.route_with_protocol(inbound_tag, dest, None)
    }

    pub fn route_with_protocol(
        &self,
        inbound_tag: &str,
        dest: &Destination,
        sniffed_protocol: Option<&str>,
    ) -> Arc<Outbound> {
        for rule in &self.rules {
            if rule.matches(inbound_tag, dest, sniffed_protocol) {
                if let Some(ob) = self.resolve_target(&rule.target) {
                    return ob;
                }
            }
        }
        Arc::clone(&self.default_outbound)
    }

    /// Async routing supporting `domainStrategy: "IPIfNonMatch"` and `"IPOnDemand"` via `dns`.
    pub async fn route_async(
        &self,
        inbound_tag: &str,
        dest: &Destination,
        sniffed_protocol: Option<&str>,
        dns: Option<&crate::net::dns::DnsResolver>,
    ) -> Arc<Outbound> {
        // First pass: evaluate rules directly against original destination
        for rule in &self.rules {
            if rule.matches(inbound_tag, dest, sniffed_protocol) {
                if let Some(ob) = self.resolve_target(&rule.target) {
                    return ob;
                }
            }
        }

        // Second pass for IPIfNonMatch / IPOnDemand: resolve domain to IP(s) and re-evaluate IP rules
        if matches!(
            self.domain_strategy,
            RoutingDomainStrategy::IpIfNonMatch | RoutingDomainStrategy::IpOnDemand
        ) {
            if let Address::Domain(ref domain) = dest.address {
                let resolved_ips: Vec<IpAddr> = if let Some(resolver) = dns {
                    resolver.resolve(domain).await.unwrap_or_default()
                } else {
                    tokio::net::lookup_host((domain.as_str(), dest.port))
                        .await
                        .map(|it| it.map(|sa| sa.ip()).collect())
                        .unwrap_or_default()
                };

                for ip in resolved_ips {
                    let ip_addr = match ip {
                        IpAddr::V4(v4) => Address::Ipv4(v4),
                        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                            Some(v4) => Address::Ipv4(v4),
                            None => Address::Ipv6(v6),
                        },
                    };
                    let ip_dest = Destination {
                        address: ip_addr,
                        port: dest.port,
                        network: dest.network,
                    };
                    for rule in &self.rules {
                        if rule.ips.is_some()
                            && rule.matches(inbound_tag, &ip_dest, sniffed_protocol)
                        {
                            if let Some(ob) = self.resolve_target(&rule.target) {
                                return ob;
                            }
                        }
                    }
                }
            }
        }

        Arc::clone(&self.default_outbound)
    }
}

impl CompiledRule {
    fn matches(
        &self,
        inbound_tag: &str,
        dest: &Destination,
        sniffed_protocol: Option<&str>,
    ) -> bool {
        if !self.inbound_tags.is_empty() && !self.inbound_tags.iter().any(|t| t == inbound_tag) {
            return false;
        }
        if !self.networks.is_empty() && !self.networks.contains(&dest.network) {
            return false;
        }
        if !self.protocols.is_empty() {
            match sniffed_protocol {
                Some(p) if self.protocols.iter().any(|rp| rp.eq_ignore_ascii_case(p)) => {}
                _ => return false,
            }
        }
        if !self.ports.is_empty()
            && !self
                .ports
                .iter()
                .any(|&(lo, hi)| dest.port >= lo && dest.port <= hi)
        {
            return false;
        }
        if let Some(domains) = &self.domains {
            match &dest.address {
                Address::Domain(d) if domains.matches(d) => {}
                _ => return false,
            }
        }
        let Some(ips) = &self.ips else {
            return true;
        };
        match &dest.address {
            Address::Ipv4(v4) => ips.contains(IpAddr::V4(*v4)),
            Address::Ipv6(v6) => ips.contains(IpAddr::V6(*v6)),
            Address::Domain(_) => false,
        }
    }
}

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

fn expand_ip_rule(raw: &str) -> Result<Vec<String>> {
    let entry = raw.trim();
    let lower = entry.to_ascii_lowercase();

    if let Some(code) = lower.strip_prefix("geoip:") {
        if let Some(path) = resolve_asset_path("geoip.dat") {
            if let Ok(cidrs) = load_geoip_cidrs(&path, code) {
                return Ok(cidrs);
            }
        }
        if code == "private" {
            return Ok(GEOIP_PRIVATE.iter().map(|s| s.to_string()).collect());
        }
        bail!(
            "ip rule '{raw}': geoip.dat not found (set XRAY_LOCATION_ASSET) or country code '{code}' missing"
        );
    }

    if let Some(rest) = entry
        .strip_prefix("ext:")
        .or_else(|| entry.strip_prefix("EXT:"))
    {
        let Some((file, code)) = rest.split_once(':') else {
            bail!("ip rule '{raw}': expected ext:<file>:<country_code>");
        };
        let path = resolve_asset_path(file)
            .ok_or_else(|| anyhow!("ip rule '{raw}': asset file '{file}' not found"))?;
        return load_geoip_cidrs(&path, code);
    }

    if lower.starts_with('!') {
        bail!("ip rule '{raw}': negated geoip rules are not supported yet");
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

pub fn check_rule(rule: &RoutingRule) -> Result<()> {
    compile_rule(rule).map(|_| ())
}

fn compile_rule(rule: &RoutingRule) -> Result<CompiledRule> {
    let mut domain_entries = Vec::new();
    for d in &rule.domain {
        domain_entries.extend(DomainMatcher::parse_many(d)?);
    }
    let domains = if rule.domain.is_empty() {
        None
    } else {
        Some(DomainSet::build(domain_entries)?)
    };

    let mut cidrs = Vec::new();
    for raw in &rule.ip {
        cidrs.extend(expand_ip_rule(raw)?);
    }
    let ips = if rule.ip.is_empty() {
        None
    } else {
        Some(IpSet::from_cidrs(cidrs.iter().map(String::as_str))?)
    };

    let mut protocols = Vec::new();
    for p in &rule.protocol {
        let lower = p.trim().to_ascii_lowercase();
        match lower.as_str() {
            "http" | "tls" | "bittorrent" => protocols.push(lower),
            other => {
                bail!("unsupported protocol matcher '{other}' (supported: http, tls, bittorrent)")
            }
        }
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

    let target = if let Some(ref btag) = rule.balancer_tag {
        RuleTarget::Balancer(btag.clone())
    } else {
        RuleTarget::Outbound(rule.outbound_tag.clone())
    };

    Ok(CompiledRule {
        inbound_tags: rule.inbound_tag.clone(),
        domains,
        ips,
        protocols,
        ports,
        networks,
        target,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::XrayConfig;
    use std::net::Ipv4Addr;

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
    fn routes_regexp_geosite_private_and_bittorrent_protocol() {
        let cfg = XrayConfig::from_json_str(
            r#"{
                "inbounds": [{
                    "tag": "in",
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
                        { "domain": ["regexp:^ads\\.[a-z]+\\.com$"], "outboundTag": "block" },
                        { "domain": ["geosite:private"], "outboundTag": "block" },
                        { "protocol": ["bittorrent"], "outboundTag": "block" }
                    ]
                }
            }"#,
        )
        .unwrap();
        cfg.validate().unwrap();
        let router = Router::build(&cfg.outbounds, cfg.routing.as_ref()).unwrap();

        let ad = Destination::tcp(Address::Domain("ads.tracker.com".into()), 443);
        assert_eq!(router.route("in", &ad).tag(), "block");

        let lan = Destination::tcp(Address::Domain("nas.local".into()), 80);
        assert_eq!(router.route("in", &lan).tag(), "block");

        let peer = Destination::tcp(Address::Ipv4(Ipv4Addr::new(1, 2, 3, 4)), 6881);
        assert_eq!(
            router
                .route_with_protocol("in", &peer, Some("bittorrent"))
                .tag(),
            "block"
        );
    }

    #[test]
    fn unsupported_matchers_are_rejected_instead_of_ignored() {
        for rule in [
            r#"{ "ip": ["geoip:nonexistent_cc_zzz"], "outboundTag": "block" }"#,
            r#"{ "ip": ["10.0.0.0/33"], "outboundTag": "block" }"#,
            r#"{ "ip": ["not-an-ip"], "outboundTag": "block" }"#,
            r#"{ "domain": ["geosite:nonexistent_cat_zzz"], "outboundTag": "block" }"#,
            r#"{ "domain": ["regexp:[invalid"], "outboundTag": "block" }"#,
            r#"{ "protocol": ["unknown_proto"], "outboundTag": "block" }"#,
            r#"{ "ip": ["1.1.1.1"], "outboundTag": "missing" }"#,
        ] {
            assert!(config_with_rule(rule).is_err(), "should reject: {rule}");
        }
    }
}
