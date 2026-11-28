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
    pub stats: Option<serde_json::Value>,
    pub api: Option<ApiConfig>,
    pub policy: Option<PolicyConfig>,
    #[serde(default)]
    pub inbounds: Vec<InboundConfig>,
    #[serde(default)]
    pub outbounds: Vec<OutboundConfig>,
    pub routing: Option<RoutingConfig>,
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
    /// Optional direct bind address (`127.0.0.1:10085`). If omitted, oxray looks for a
    /// `dokodemo-door` inbound matching `api.tag`.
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
        match self {
            PortSpec::Number(p) => Ok(*p),
            PortSpec::String(s) => s
                .trim()
                .parse::<u16>()
                .with_context(|| format!("invalid port value '{s}' (single port expected)")),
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
    pub private_key: String,
    #[serde(default)]
    pub min_client_ver: String,
    #[serde(default)]
    pub max_client_ver: String,
    #[serde(default)]
    pub max_time_diff: u64,
    #[serde(default)]
    pub short_ids: Vec<String>,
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
pub struct SockoptConfig {
    pub tcp_no_delay: Option<bool>,
    pub tcp_keep_alive_interval: Option<u64>,
    #[serde(default)]
    pub accept_proxy_protocol: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboundConfig {
    pub tag: Option<String>,
    pub protocol: String,
    pub send_through: Option<String>,
    #[serde(default)]
    pub settings: serde_json::Value,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct FreedomSettings {
    pub domain_strategy: Option<String>,
    pub redirect: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RoutingConfig {
    pub domain_strategy: Option<String>,
    #[serde(default)]
    pub rules: Vec<RoutingRule>,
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
    pub outbound_tag: String,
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
            });
        }
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.inbounds.is_empty() {
            bail!("config must define at least one inbound");
        }

        let api_tag = self.api.as_ref().map(|a| a.tag.as_str());

        for (idx, inbound) in self.inbounds.iter().enumerate() {
            let tag = inbound
                .tag
                .clone()
                .unwrap_or_else(|| format!("inbound[{idx}]"));
            let _port = inbound
                .port
                .as_u16()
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
                "dokodemo-door" if api_tag == Some(tag.as_str()) => {}
                other => bail!(
                    "{tag}: unsupported inbound protocol '{other}' (currently supported: vless, trojan, shadowsocks)"
                ),
            }

            if let Some(stream) = &inbound.stream_settings {
                let net = stream
                    .network
                    .as_deref()
                    .unwrap_or("tcp")
                    .to_ascii_lowercase();
                if !matches!(
                    net.as_str(),
                    "tcp" | "raw" | "ws" | "websocket" | "httpupgrade" | "grpc"
                ) {
                    bail!(
                        "{tag}: unsupported stream network '{net}' (currently supported: tcp/raw, ws, httpupgrade, grpc)"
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
            if proto != "freedom" && proto != "blackhole" {
                bail!(
                    "{tag}: unsupported outbound protocol '{proto}' (currently supported: freedom, blackhole)"
                );
            }
            outbound_tags.insert(tag);
        }

        if let Some(routing) = &self.routing {
            for (idx, rule) in routing.rules.iter().enumerate() {
                if !outbound_tags.contains(&rule.outbound_tag) {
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
