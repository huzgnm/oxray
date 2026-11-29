pub mod jsonc;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::Deserialize;
use uuid::Uuid;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XrayConfig {
    pub log: Option<LogConfig>,
    pub dns: Option<DnsConfig>,
    pub stats: Option<serde_json::Value>,
    pub api: Option<ApiConfig>,
    pub policy: Option<PolicyConfig>,
    pub observatory: Option<ObservatoryConfig>,
    pub burst_observatory: Option<BurstObservatoryConfig>,
    #[serde(default)]
    pub inbounds: Vec<InboundConfig>,
    #[serde(default)]
    pub outbounds: Vec<OutboundConfig>,
    pub routing: Option<RoutingConfig>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ObservatoryConfig {
    #[serde(default)]
    pub subject_selector: Vec<String>,
    pub probe_url: Option<String>,
    pub probe_interval: Option<String>,
    #[serde(default)]
    pub enable_concurrency: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct BurstObservatoryConfig {
    #[serde(default)]
    pub subject_selector: Vec<String>,
    pub ping_config: Option<BurstPingConfig>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct BurstPingConfig {
    pub destination: Option<String>,
    pub interval: Option<String>,
    pub sampling: Option<usize>,
    pub timeout: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DnsConfig {
    #[serde(default)]
    pub hosts: HashMap<String, HostSpec>,
    #[serde(default)]
    pub servers: Vec<DnsServerSpec>,
    pub query_strategy: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum HostSpec {
    Single(String),
    Multiple(Vec<String>),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum DnsServerSpec {
    Address(String),
    Object {
        address: String,
        #[serde(default)]
        port: Option<u16>,
        #[serde(default)]
        domains: Vec<String>,
    },
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PolicyConfig {
    #[serde(default)]
    pub levels: HashMap<String, PolicyLevel>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PolicyLevel {
    pub handshake: Option<u64>,
    pub conn_idle: Option<u64>,
    pub uplink_only: Option<u64>,
    pub downlink_only: Option<u64>,
    pub max_connections: Option<usize>,
    pub max_ips: Option<usize>,
    /// Per-user uplink bandwidth limit in bytes/sec (0 or None = unlimited).
    pub uplink_rate_limit: Option<u64>,
    /// Per-user downlink bandwidth limit in bytes/sec (0 or None = unlimited).
    pub downlink_rate_limit: Option<u64>,
    /// Per-user cumulative traffic quota (uplink + downlink) in bytes (0 or None = unlimited).
    pub traffic_quota: Option<u64>,
}

impl XrayConfig {
    pub fn handshake_timeout(&self) -> Duration {
        self.policy
            .as_ref()
            .and_then(|p| p.levels.get("0"))
            .and_then(|l| l.handshake)
            .filter(|&s| s > 0)
            .map(Duration::from_secs)
            .unwrap_or(crate::net::idle::HANDSHAKE_TIMEOUT)
    }

    pub fn conn_idle_timeout(&self) -> Duration {
        self.policy
            .as_ref()
            .and_then(|p| p.levels.get("0"))
            .and_then(|l| l.conn_idle)
            .filter(|&s| s > 0)
            .map(Duration::from_secs)
            .unwrap_or(crate::net::idle::CONN_IDLE_TIMEOUT)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiConfig {
    #[serde(default = "default_api_tag")]
    pub tag: String,
    pub listen: Option<String>,
    #[serde(default)]
    pub services: Vec<String>,
}

fn default_api_tag() -> String {
    "api".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogConfig {
    pub loglevel: Option<String>,
    pub access: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InboundConfig {
    pub tag: Option<String>,
    pub listen: Option<String>,
    pub port: PortSpec,
    pub protocol: String,
    #[serde(default)]
    pub settings: serde_json::Value,
    pub stream_settings: Option<StreamSettings>,
    pub sniffing: Option<SniffingConfig>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SniffingConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub dest_override: Vec<String>,
    #[serde(default)]
    pub route_only: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum PortSpec {
    Number(u16),
    String(String),
}

impl PortSpec {
    pub fn as_u16(&self) -> Result<u16> {
        let ports = self.to_ports()?;
        if ports.len() != 1 {
            bail!("expected a single port, got {} ports", ports.len());
        }
        Ok(ports[0])
    }

    /// Expands a single port (`443`, `"443"`), comma-separated list (`"8443,9443"`),
    /// or inclusive range (`"10000-10005"`) into concrete port numbers.
    pub fn to_ports(&self) -> Result<Vec<u16>> {
        match self {
            PortSpec::Number(p) => Ok(vec![*p]),
            PortSpec::String(s) => {
                let mut ports = Vec::new();
                for part in s.split(',') {
                    let part = part.trim();
                    if part.is_empty() {
                        continue;
                    }
                    if let Some((a, b)) = part.split_once('-') {
                        let lo: u16 = a
                            .trim()
                            .parse()
                            .with_context(|| format!("invalid port range start '{a}'"))?;
                        let hi: u16 = b
                            .trim()
                            .parse()
                            .with_context(|| format!("invalid port range end '{b}'"))?;
                        if lo > hi {
                            bail!("invalid port range '{part}': start > end");
                        }
                        if (hi - lo) > 1024 {
                            bail!("port range '{part}' exceeds safety limit of 1024 ports");
                        }
                        for p in lo..=hi {
                            ports.push(p);
                        }
                    } else {
                        let p: u16 = part
                            .parse()
                            .with_context(|| format!("invalid port value '{part}'"))?;
                        ports.push(p);
                    }
                }
                if ports.is_empty() {
                    bail!("empty port specification");
                }
                Ok(ports)
            }
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VlessInboundSettings {
    #[serde(default)]
    pub clients: Vec<VlessClientConfig>,
    pub decryption: Option<String>,
    #[serde(default)]
    pub fallbacks: Vec<FallbackConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VlessClientConfig {
    pub id: String,
    pub email: Option<String>,
    #[serde(default)]
    pub level: u32,
    #[serde(default)]
    pub flow: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrojanInboundSettings {
    #[serde(default)]
    pub clients: Vec<TrojanClientConfig>,
    #[serde(default)]
    pub fallbacks: Vec<FallbackConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrojanClientConfig {
    pub password: String,
    pub email: Option<String>,
    #[serde(default)]
    pub level: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShadowsocksInboundSettings {
    pub method: String,
    /// Single-user PSK, or the server identity PSK (iPSK) when `clients` is set.
    pub password: String,
    pub email: Option<String>,
    #[serde(default)]
    pub level: u32,
    pub network: Option<String>,
    /// Multi-user mode (SIP023 identity headers), as configured by 3x-ui and Marzban.
    #[serde(default)]
    pub clients: Vec<ShadowsocksClientConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShadowsocksClientConfig {
    /// The user's PSK (uPSK), standard base64, same length as the method key.
    pub password: String,
    pub email: Option<String>,
    #[serde(default)]
    pub level: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VmessInboundSettings {
    #[serde(default)]
    pub clients: Vec<VmessClientConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VmessClientConfig {
    pub id: String,
    #[serde(default)]
    pub alter_id: u16,
    pub email: Option<String>,
    #[serde(default)]
    pub level: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FallbackConfig {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub alpn: String,
    #[serde(default)]
    pub path: String,
    pub dest: FallbackDest,
    #[serde(default)]
    pub xver: u8,
}

pub type VlessFallbackConfig = FallbackConfig;

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum FallbackDest {
    Port(u16),
    Address(String),
}

impl FallbackDest {
    pub fn to_socket_target(&self) -> String {
        match self {
            FallbackDest::Port(p) => format!("127.0.0.1:{p}"),
            FallbackDest::Address(s) => {
                if s.parse::<u16>().is_ok() {
                    format!("127.0.0.1:{s}")
                } else {
                    s.clone()
                }
            }
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct StreamSettings {
    pub network: Option<String>,
    pub security: Option<String>,
    pub tls_settings: Option<TlsSettings>,
    pub reality_settings: Option<RealitySettings>,
    #[serde(alias = "rawSettings")]
    pub tcp_settings: Option<TcpSettings>,
    pub ws_settings: Option<WsSettings>,
    pub httpupgrade_settings: Option<HttpUpgradeSettings>,
    pub grpc_settings: Option<GrpcSettings>,
    #[serde(alias = "splithttpSettings")]
    pub xhttp_settings: Option<XhttpSettings>,
    pub sockopt: Option<SockoptConfig>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TcpSettings {
    #[serde(default)]
    pub accept_proxy_protocol: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TlsSettings {
    pub server_name: Option<String>,
    #[serde(default)]
    pub alpn: Vec<String>,
    pub min_version: Option<String>,
    pub max_version: Option<String>,
    #[serde(default)]
    pub allow_insecure: bool,
    #[serde(default)]
    pub certificates: Vec<TlsCertificateConfig>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TlsCertificateConfig {
    pub certificate_file: Option<String>,
    pub key_file: Option<String>,
    pub certificate: Option<Vec<String>>,
    pub key: Option<Vec<String>>,
    pub usage: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RealitySettings {
    #[serde(default)]
    pub show: bool,
    #[serde(alias = "target")]
    pub dest: Option<FallbackDest>,
    #[serde(default)]
    pub xver: u8,
    #[serde(default)]
    pub server_names: Vec<String>,
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub min_client_ver: String,
    #[serde(default)]
    pub max_client_ver: String,
    #[serde(default)]
    pub max_time_diff: u64,
    #[serde(default)]
    pub short_ids: Vec<String>,
    // Client-side REALITY outbound fields
    pub server_name: Option<String>,
    pub public_key: Option<String>,
    pub short_id: Option<String>,
    pub fingerprint: Option<String>,
    pub mldsa65_verify: Option<String>,
}

impl RealitySettings {
    pub fn decode_private_key(&self) -> Result<[u8; 32]> {
        let trimmed = self.private_key.trim();
        let bytes = URL_SAFE_NO_PAD
            .decode(trimmed)
            .or_else(|_| STANDARD.decode(trimmed))
            .context("invalid base64 in realitySettings.privateKey")?;
        if bytes.len() != 32 {
            bail!(
                "realitySettings.privateKey must decode to 32 bytes, got {}",
                bytes.len()
            );
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    }

    pub fn decode_short_ids(&self) -> Result<Vec<[u8; 8]>> {
        if self.short_ids.is_empty() {
            return Ok(vec![[0u8; 8]]);
        }
        let mut out = Vec::with_capacity(self.short_ids.len());
        for s in &self.short_ids {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                out.push([0u8; 8]);
                continue;
            }
            if trimmed.len() > 16 || trimmed.len() % 2 != 0 {
                bail!(
                    "invalid reality shortId '{trimmed}': must be even-length hex up to 16 chars"
                );
            }
            let raw = hex::decode(trimmed)
                .with_context(|| format!("invalid hex in reality shortId '{trimmed}'"))?;
            let mut buf = [0u8; 8];
            buf[..raw.len()].copy_from_slice(&raw);
            out.push(buf);
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct WsSettings {
    pub path: Option<String>,
    pub host: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub accept_proxy_protocol: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct HttpUpgradeSettings {
    pub path: Option<String>,
    pub host: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub accept_proxy_protocol: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GrpcSettings {
    pub service_name: Option<String>,
    #[serde(default)]
    pub multi_mode: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct XhttpSettings {
    pub path: Option<String>,
    pub host: Option<String>,
    pub mode: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SockoptConfig {
    pub tcp_no_delay: Option<bool>,
    pub tcp_keep_alive_interval: Option<u64>,
    pub tcp_keep_alive_idle: Option<u64>,
    #[serde(default)]
    pub accept_proxy_protocol: bool,
    #[serde(default)]
    pub reuse_port: bool,
    pub mark: Option<u32>,
    pub interface: Option<String>,
    pub tcp_fast_open: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboundConfig {
    pub tag: Option<String>,
    pub protocol: String,
    pub send_through: Option<String>,
    #[serde(default)]
    pub settings: serde_json::Value,
    pub stream_settings: Option<StreamSettings>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct FreedomSettings {
    pub domain_strategy: Option<String>,
    pub redirect: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SocksOutboundSettings {
    pub servers: Vec<SocksServerConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SocksServerConfig {
    pub address: String,
    pub port: u16,
    #[serde(default)]
    pub users: Vec<SocksUserConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SocksUserConfig {
    pub user: String,
    pub pass: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VlessOutboundSettings {
    pub vnext: Vec<VlessVnextConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VlessVnextConfig {
    pub address: String,
    pub port: u16,
    pub users: Vec<VlessOutboundUser>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VlessOutboundUser {
    pub id: String,
    pub encryption: Option<String>,
    #[serde(default)]
    pub flow: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpOutboundSettings {
    pub servers: Vec<HttpServerConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpServerConfig {
    pub address: String,
    pub port: u16,
    #[serde(default)]
    pub users: Vec<HttpUserConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpUserConfig {
    pub user: String,
    pub pass: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrojanOutboundSettings {
    pub servers: Vec<TrojanServerConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrojanServerConfig {
    pub address: String,
    pub port: u16,
    pub password: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShadowsocksOutboundSettings {
    pub servers: Vec<ShadowsocksServerConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShadowsocksServerConfig {
    pub address: String,
    pub port: u16,
    pub method: String,
    pub password: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VmessOutboundSettings {
    pub vnext: Vec<VmessVnextConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VmessVnextConfig {
    pub address: String,
    pub port: u16,
    pub users: Vec<VmessOutboundUser>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VmessOutboundUser {
    pub id: String,
    #[serde(default)]
    pub security: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireGuardOutboundSettings {
    pub secret_key: String,
    #[serde(default)]
    pub address: Vec<String>,
    #[serde(default)]
    pub peers: Vec<WireGuardPeerConfig>,
    pub mtu: Option<u16>,
    #[serde(default)]
    pub reserved: Vec<u8>,
    pub domain_strategy: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireGuardPeerConfig {
    pub public_key: String,
    pub pre_shared_key: Option<String>,
    pub endpoint: String,
    #[serde(default, alias = "allowedIPs")]
    pub allowed_ips: Vec<String>,
    pub keep_alive: Option<u16>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RoutingConfig {
    pub domain_strategy: Option<String>,
    #[serde(default)]
    pub rules: Vec<RoutingRule>,
    #[serde(default)]
    pub balancers: Vec<BalancerConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BalancerConfig {
    pub tag: String,
    #[serde(default)]
    pub selector: Vec<String>,
    pub fallback_tag: Option<String>,
    pub strategy: Option<BalancerStrategyConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BalancerStrategyConfig {
    #[serde(rename = "type")]
    pub strategy_type: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RoutingRule {
    #[serde(rename = "type")]
    pub rule_type: Option<String>,
    #[serde(default)]
    pub inbound_tag: Vec<String>,
    #[serde(default)]
    pub domain: Vec<String>,
    #[serde(default)]
    pub ip: Vec<String>,
    #[serde(default)]
    pub protocol: Vec<String>,
    pub port: Option<PortRuleSpec>,
    pub network: Option<String>,
    #[serde(default)]
    pub outbound_tag: String,
    pub balancer_tag: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum PortRuleSpec {
    Number(u16),
    String(String),
}

impl XrayConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let raw = fs::read_to_string(path.as_ref())
            .with_context(|| format!("unable to read {}", path.as_ref().display()))?;
        Self::from_json_str(&raw)
    }

    pub fn from_json_str(raw: &str) -> Result<Self> {
        let stripped = jsonc::strip_json_comments(raw);
        let mut cfg: XrayConfig =
            serde_json::from_str(&stripped).context("failed to parse Xray JSON config")?;

        if cfg.outbounds.is_empty() {
            cfg.outbounds.push(OutboundConfig {
                tag: Some("direct".to_string()),
                protocol: "freedom".to_string(),
                send_through: None,
                settings: serde_json::Value::Null,
                stream_settings: None,
            });
        }
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.inbounds.is_empty() {
            bail!("config must define at least one inbound");
        }
        if let Some(dns) = &self.dns {
            crate::net::dns::DnsResolver::from_config(dns).context("invalid dns config")?;
        }

        let api_tag = self.api.as_ref().map(|a| a.tag.as_str());

        for (idx, inbound) in self.inbounds.iter().enumerate() {
            validate_inbound(inbound, idx, api_tag)?;
        }

        let mut outbound_tags = HashSet::with_capacity(self.outbounds.len() + 1);
        if let Some(tag) = api_tag {
            outbound_tags.insert(tag.to_string());
        }
        for (idx, outbound) in self.outbounds.iter().enumerate() {
            let tag = outbound
                .tag
                .clone()
                .unwrap_or_else(|| format!("outbound[{idx}]"));
            if let Some(st) = &outbound.send_through {
                if !st.is_empty() && st != "0.0.0.0" && st != "::" {
                    st.parse::<IpAddr>()
                        .with_context(|| format!("{tag}: invalid sendThrough IP '{st}'"))?;
                }
            }
            let proto = outbound.protocol.to_ascii_lowercase();
            validate_outbound_stream(&tag, &proto, outbound.stream_settings.as_ref())?;
            match proto.as_str() {
                "freedom" | "blackhole" => {}
                "socks" => {
                    let s: SocksOutboundSettings =
                        serde_json::from_value(outbound.settings.clone())
                            .with_context(|| format!("{tag}: invalid socks outbound settings"))?;
                    if s.servers.is_empty() {
                        bail!("{tag}: socks outbound requires at least one server");
                    }
                }
                "vless" => {
                    let v: VlessOutboundSettings =
                        serde_json::from_value(outbound.settings.clone())
                            .with_context(|| format!("{tag}: invalid vless outbound settings"))?;
                    let first = v
                        .vnext
                        .first()
                        .with_context(|| format!("{tag}: vless outbound requires vnext"))?;
                    let user = first
                        .users
                        .first()
                        .with_context(|| format!("{tag}: vless outbound vnext requires a user"))?;
                    Uuid::parse_str(&user.id)
                        .with_context(|| format!("{tag}: invalid vless outbound user UUID"))?;
                    if !user.flow.is_empty() {
                        bail!(
                            "{tag}: VLESS outbound flow '{}' is not supported yet; remove it (the upstream user must then have no flow)",
                            user.flow
                        );
                    }
                    if let Some(rs) = outbound
                        .stream_settings
                        .as_ref()
                        .filter(|ss| ss.security.as_deref().is_some_and(|x| x.eq_ignore_ascii_case("reality")))
                        .and_then(|ss| ss.reality_settings.as_ref())
                    {
                        crate::transport::reality_client::RealityClientConfig::from_settings(
                            &first.address,
                            rs,
                        )
                        .with_context(|| format!("{tag}: invalid realitySettings"))?;
                    }
                }
                "http" => {
                    let h: HttpOutboundSettings =
                        serde_json::from_value(outbound.settings.clone())
                            .with_context(|| format!("{tag}: invalid http outbound settings"))?;
                    if h.servers.is_empty() {
                        bail!("{tag}: http outbound requires at least one server");
                    }
                }
                "trojan" => {
                    let t: TrojanOutboundSettings =
                        serde_json::from_value(outbound.settings.clone())
                            .with_context(|| format!("{tag}: invalid trojan outbound settings"))?;
                    let first = t
                        .servers
                        .first()
                        .with_context(|| format!("{tag}: trojan outbound requires servers"))?;
                    if first.password.is_empty() {
                        bail!("{tag}: trojan outbound password must not be empty");
                    }
                }
                "shadowsocks" => {
                    let s: ShadowsocksOutboundSettings =
                        serde_json::from_value(outbound.settings.clone()).with_context(|| {
                            format!("{tag}: invalid shadowsocks outbound settings")
                        })?;
                    let first = s
                        .servers
                        .first()
                        .with_context(|| format!("{tag}: shadowsocks outbound requires servers"))?;
                    let cipher = crate::protocol::shadowsocks::Ss2022Cipher::parse(&first.method)?;
                    for part in first.password.split(':') {
                        let raw = STANDARD.decode(part.trim()).with_context(|| {
                            format!("{tag}: shadowsocks outbound password must be base64")
                        })?;
                        if raw.len() != cipher.key_len() {
                            bail!(
                                "{tag}: shadowsocks outbound PSK length mismatch (expected {} bytes, got {})",
                                cipher.key_len(),
                                raw.len()
                            );
                        }
                    }
                }
                "vmess" => {
                    let v: VmessOutboundSettings =
                        serde_json::from_value(outbound.settings.clone())
                            .with_context(|| format!("{tag}: invalid vmess outbound settings"))?;
                    let first = v
                        .vnext
                        .first()
                        .with_context(|| format!("{tag}: vmess outbound requires vnext"))?;
                    let user = first
                        .users
                        .first()
                        .with_context(|| format!("{tag}: vmess outbound vnext requires a user"))?;
                    Uuid::parse_str(&user.id)
                        .with_context(|| format!("{tag}: invalid vmess outbound user UUID"))?;
                }
                "wireguard" => {
                    let wg: WireGuardOutboundSettings =
                        serde_json::from_value(outbound.settings.clone())
                            .with_context(|| {
                                format!("{tag}: invalid wireguard outbound settings")
                            })?;
                    crate::outbound::wireguard::validate_settings(&wg)
                        .with_context(|| format!("{tag}: invalid wireguard settings"))?;
                }
                other => bail!(
                    "{tag}: unsupported outbound protocol '{other}' (currently supported: freedom, blackhole, socks, http, vless, trojan, shadowsocks, vmess, wireguard)"
                ),
            }
            outbound_tags.insert(tag);
        }

        if let Some(routing) = &self.routing {
            let mut balancer_tags = HashSet::with_capacity(routing.balancers.len());
            for (idx, bal) in routing.balancers.iter().enumerate() {
                if bal.tag.trim().is_empty() {
                    bail!("routing.balancers[{idx}]: tag must not be empty");
                }
                if let Some(ref fb) = bal.fallback_tag {
                    if !fb.is_empty() && !outbound_tags.contains(fb) {
                        bail!("routing.balancers[{idx}]: unknown fallbackTag '{fb}'");
                    }
                }
                if let Some(ref strat) = bal.strategy {
                    match strat.strategy_type.to_ascii_lowercase().as_str() {
                        "random" | "roundrobin" | "leastload" | "leastping" => {}
                        other => bail!(
                            "routing.balancers[{idx}]: unsupported strategy '{other}' (supported: random, roundRobin)"
                        ),
                    }
                }
                balancer_tags.insert(bal.tag.clone());
            }

            for (idx, rule) in routing.rules.iter().enumerate() {
                if let Some(ref btag) = rule.balancer_tag {
                    if !balancer_tags.contains(btag) {
                        bail!("routing.rules[{idx}]: unknown balancerTag '{btag}'");
                    }
                } else if !outbound_tags.contains(&rule.outbound_tag) {
                    bail!(
                        "routing.rules[{idx}]: unknown outboundTag '{}'",
                        rule.outbound_tag
                    );
                }
                crate::router::check_rule(rule).with_context(|| format!("routing.rules[{idx}]"))?;
            }
        }

        Ok(())
    }
}

/// Checks that an outbound's transport and security are ones oxray implements for that
/// protocol, instead of silently connecting with something else.
fn validate_outbound_stream(tag: &str, proto: &str, ss: Option<&StreamSettings>) -> Result<()> {
    let Some(ss) = ss else {
        return Ok(());
    };
    if let Some(opt) = &ss.sockopt {
        crate::net::sockopt::validate(opt).with_context(|| format!("{tag}: invalid sockopt"))?;
    }
    if matches!(proto, "freedom" | "blackhole" | "wireguard") {
        return Ok(());
    }
    let net = ss.network.as_deref().unwrap_or("tcp").to_ascii_lowercase();
    let sec = ss
        .security
        .as_deref()
        .unwrap_or("none")
        .to_ascii_lowercase();
    let ws_ok = matches!(proto, "vless" | "trojan" | "vmess");
    match net.as_str() {
        "tcp" | "raw" => {}
        "ws" | "websocket" if ws_ok => {}
        other => bail!(
            "{tag}: {proto} outbound over '{other}' is not supported (supported: tcp{})",
            if ws_ok { ", ws" } else { "" }
        ),
    }
    match sec.as_str() {
        "none" | "" => {}
        "tls" if matches!(proto, "vless" | "trojan" | "vmess" | "http") => {}
        "reality" if proto == "vless" => {
            if !matches!(net.as_str(), "tcp" | "raw") {
                bail!("{tag}: REALITY only works over tcp/raw");
            }
            if ss.reality_settings.is_none() {
                bail!("{tag}: security is 'reality' but realitySettings is missing");
            }
        }
        other => bail!("{tag}: security '{other}' is not supported on {proto} outbounds"),
    }
    Ok(())
}

/// Checks one inbound the same way a full config check does (also used for inbounds added
/// at runtime through the API).
pub fn validate_inbound(inbound: &InboundConfig, idx: usize, api_tag: Option<&str>) -> Result<()> {
    let tag = inbound
        .tag
        .clone()
        .unwrap_or_else(|| format!("inbound[{idx}]"));
    let _ports = inbound
        .port
        .to_ports()
        .with_context(|| format!("{tag}: invalid port"))?;

    if let Some(listen) = &inbound.listen {
        listen
            .parse::<IpAddr>()
            .with_context(|| format!("{tag}: invalid listen IP '{listen}'"))?;
    }

    let proto = inbound.protocol.to_ascii_lowercase();
    match proto.as_str() {
            "vless" => {
                let settings: VlessInboundSettings =
                    serde_json::from_value(inbound.settings.clone())
                        .with_context(|| format!("{tag}: invalid vless settings"))?;
                if let Some(dec) = &settings.decryption {
                    if !dec.eq_ignore_ascii_case("none") && !dec.is_empty() {
                        bail!("{tag}: unsupported VLESS decryption '{dec}', expected 'none'");
                    }
                }
                if settings.clients.is_empty() {
                    bail!("{tag}: vless inbound must have at least one client");
                }
                for c in &settings.clients {
                    Uuid::parse_str(&c.id)
                        .with_context(|| format!("{tag}: invalid client UUID '{}'", c.id))?;
                    match c.flow.as_str() {
                        "" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443" => {}
                        other => bail!(
                            "{tag}: unsupported VLESS flow '{other}' (supported: '', 'xtls-rprx-vision', 'xtls-rprx-vision-udp443')"
                        ),
                    }
                }
            }
            "trojan" => {
                let settings: TrojanInboundSettings =
                    serde_json::from_value(inbound.settings.clone())
                        .with_context(|| format!("{tag}: invalid trojan settings"))?;
                if settings.clients.is_empty() {
                    bail!("{tag}: trojan inbound must have at least one client");
                }
                for c in &settings.clients {
                    if c.password.is_empty() {
                        bail!("{tag}: trojan client password must not be empty");
                    }
                }
            }
            "shadowsocks" => {
                let settings: ShadowsocksInboundSettings =
                    serde_json::from_value(inbound.settings.clone())
                        .with_context(|| format!("{tag}: invalid shadowsocks settings"))?;
                crate::protocol::shadowsocks::validate_settings(&settings)
                    .with_context(|| format!("{tag}: invalid shadowsocks 2022 settings"))?;
            }
            "vmess" => {
                let settings: VmessInboundSettings =
                    serde_json::from_value(inbound.settings.clone())
                        .with_context(|| format!("{tag}: invalid vmess settings"))?;
                if settings.clients.is_empty() {
                    bail!("{tag}: vmess inbound must have at least one client");
                }
                for c in &settings.clients {
                    Uuid::parse_str(&c.id)
                        .with_context(|| format!("{tag}: invalid vmess UUID '{}'", c.id))?;
                    if c.alter_id != 0 {
                        bail!(
                            "{tag}: legacy VMess alterId={} is unsupported (only AEAD alterId=0 is supported)",
                            c.alter_id
                        );
                    }
                }
            }
            "dokodemo-door" if api_tag == Some(tag.as_str()) => {}
            other => bail!(
                "{tag}: unsupported inbound protocol '{other}' (currently supported: vless, vmess, trojan, shadowsocks)"
            ),
        }

    if let Some(stream) = &inbound.stream_settings {
        if let Some(opt) = &stream.sockopt {
            crate::net::sockopt::validate(opt)
                .with_context(|| format!("{tag}: invalid sockopt"))?;
        }
        let net = stream
            .network
            .as_deref()
            .unwrap_or("tcp")
            .to_ascii_lowercase();
        if !matches!(
            net.as_str(),
            "tcp" | "raw" | "ws" | "websocket" | "httpupgrade" | "grpc" | "xhttp" | "splithttp"
        ) {
            bail!(
                    "{tag}: unsupported stream network '{net}' (currently supported: tcp/raw, ws, httpupgrade, grpc, xhttp)"
                );
        }

        let sec = stream
            .security
            .as_deref()
            .unwrap_or("none")
            .to_ascii_lowercase();
        match sec.as_str() {
            "none" | "" => {}
            "tls" => {
                let tls = stream.tls_settings.as_ref().with_context(|| {
                    format!("{tag}: security is 'tls' but tlsSettings is missing")
                })?;
                if tls.certificates.is_empty() {
                    bail!("{tag}: tlsSettings.certificates must not be empty");
                }
            }
            "reality" => {
                let reality = stream.reality_settings.as_ref().with_context(|| {
                    format!("{tag}: security is 'reality' but realitySettings is missing")
                })?;
                if reality.dest.is_none() {
                    bail!("{tag}: realitySettings.dest (or target) is required");
                }
                reality
                    .decode_private_key()
                    .with_context(|| format!("{tag}: invalid reality privateKey"))?;
                reality
                    .decode_short_ids()
                    .with_context(|| format!("{tag}: invalid reality shortIds"))?;
            }
            other => bail!(
                "{tag}: unsupported security '{other}' (currently supported: none, tls, reality)"
            ),
        }
    }
    Ok(())
}
