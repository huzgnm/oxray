pub mod proxy;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{anyhow, bail, Context, Result};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use crate::config::{
    FreedomSettings, OutboundConfig, SocksOutboundSettings, VlessOutboundSettings,
};
use crate::net::addr::{Address, Destination};
use crate::outbound::proxy::{OutboundStream, SocksOutbound, VlessOutbound};

#[derive(Debug, Clone)]
pub enum Outbound {
    Freedom(FreedomOutbound),
    Blackhole { tag: String },
    Socks(SocksOutbound),
    Vless(VlessOutbound),
}

#[derive(Debug, Clone)]
pub struct FreedomOutbound {
    pub tag: String,
    pub domain_strategy: DomainStrategy,
    pub redirect: Option<String>,
    pub send_through: Option<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainStrategy {
    AsIs,
    UseIp,
    UseIpV4,
    UseIpV6,
}

impl Outbound {
    pub fn from_config(cfg: &OutboundConfig, idx: usize) -> Result<Self> {
        let tag = cfg
            .tag
            .clone()
            .unwrap_or_else(|| format!("outbound[{idx}]"));
        let send_through = match &cfg.send_through {
            Some(s) if !s.is_empty() && s != "0.0.0.0" && s != "::" => Some(
                s.parse::<IpAddr>()
                    .with_context(|| format!("{tag}: invalid sendThrough IP '{s}'"))?,
            ),
            _ => None,
        };

        match cfg.protocol.to_ascii_lowercase().as_str() {
            "freedom" => {
                let settings: FreedomSettings = if cfg.settings.is_null() {
                    FreedomSettings::default()
                } else {
                    serde_json::from_value(cfg.settings.clone())
                        .with_context(|| format!("{tag}: invalid freedom settings"))?
                };
                let strategy = match settings
                    .domain_strategy
                    .as_deref()
                    .unwrap_or("AsIs")
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "useip" => DomainStrategy::UseIp,
                    "useipv4" => DomainStrategy::UseIpV4,
                    "useipv6" => DomainStrategy::UseIpV6,
                    _ => DomainStrategy::AsIs,
                };
                Ok(Outbound::Freedom(FreedomOutbound {
                    tag,
                    domain_strategy: strategy,
                    redirect: settings.redirect,
                    send_through,
                }))
            }
            "blackhole" => Ok(Outbound::Blackhole { tag }),
            "socks" => {
                let settings: SocksOutboundSettings = serde_json::from_value(cfg.settings.clone())
                    .with_context(|| format!("{tag}: invalid socks outbound settings"))?;
                Ok(Outbound::Socks(SocksOutbound::from_config(tag, settings)?))
            }
            "vless" => {
                let settings: VlessOutboundSettings = serde_json::from_value(cfg.settings.clone())
                    .with_context(|| format!("{tag}: invalid vless outbound settings"))?;
                Ok(Outbound::Vless(VlessOutbound::from_config(
                    tag,
                    settings,
                    cfg.stream_settings.as_ref(),
                )?))
            }
            other => bail!("{tag}: unsupported outbound protocol '{other}'"),
        }
    }

    pub fn tag(&self) -> &str {
        match self {
            Outbound::Freedom(f) => &f.tag,
            Outbound::Blackhole { tag } => tag,
            Outbound::Socks(s) => &s.tag,
            Outbound::Vless(v) => &v.tag,
        }
    }

    pub async fn dial_tcp(&self, dest: &Destination) -> Result<OutboundStream> {
        match self {
            Outbound::Blackhole { tag } => {
                bail!("connection to {dest} blocked by blackhole outbound '{tag}'")
            }
            Outbound::Freedom(f) => Ok(OutboundStream::Direct(f.dial_tcp(dest).await?)),
            Outbound::Socks(s) => s.dial_tcp(dest).await,
            Outbound::Vless(v) => v.dial_tcp(dest).await,
        }
    }

    pub async fn dial_udp(&self, dest: &Destination) -> Result<(UdpSocket, SocketAddr)> {
        match self {
            Outbound::Blackhole { tag } => {
                bail!("UDP session to {dest} blocked by blackhole outbound '{tag}'")
            }
            Outbound::Freedom(f) => f.dial_udp(dest).await,
            Outbound::Socks(s) => {
                bail!(
                    "UDP relay over SOCKS5 outbound '{}' is not supported yet",
                    s.tag
                )
            }
            Outbound::Vless(v) => {
                bail!(
                    "UDP relay over VLESS outbound '{}' is not supported yet",
                    v.tag
                )
            }
        }
    }
}

impl FreedomOutbound {
    pub async fn resolve(&self, dest: &Destination) -> Result<Vec<SocketAddr>> {
        if let Some(redirect) = &self.redirect {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host(redirect)
                .await
                .with_context(|| format!("failed to resolve freedom redirect '{redirect}'"))?
                .collect();
            return Ok(addrs);
        }

        if let Some(sa) = dest.as_socket_addr() {
            return Ok(vec![sa]);
        }

        let target = dest.to_connect_string();
        let mut addrs: Vec<SocketAddr> = tokio::net::lookup_host(&target)
            .await
            .with_context(|| format!("DNS resolution failed for '{target}'"))?
            .collect();

        match self.domain_strategy {
            DomainStrategy::UseIpV4 => addrs.retain(|a| a.is_ipv4()),
            DomainStrategy::UseIpV6 => addrs.retain(|a| a.is_ipv6()),
            DomainStrategy::AsIs | DomainStrategy::UseIp => {}
        }

        if addrs.is_empty() {
            return Err(anyhow!(
                "no matching IP addresses resolved for '{target}' with strategy {:?}",
                self.domain_strategy
            ));
        }
        Ok(addrs)
    }

    pub async fn dial_tcp(&self, dest: &Destination) -> Result<TcpStream> {
        let addrs = self.resolve(dest).await?;
        let mut last_err = None;
        for addr in addrs {
            let connect_res = match self.send_through {
                Some(bind_ip) if bind_ip.is_ipv4() == addr.is_ipv4() => {
                    let socket = if addr.is_ipv4() {
                        TcpSocket::new_v4()
                    } else {
                        TcpSocket::new_v6()
                    };
                    match socket {
                        Ok(sock) => {
                            if let Err(e) = sock.bind(SocketAddr::new(bind_ip, 0)) {
                                Err(e)
                            } else {
                                sock.connect(addr).await
                            }
                        }
                        Err(e) => Err(e),
                    }
                }
                _ => TcpStream::connect(addr).await,
            };

            match connect_res {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(anyhow!(
            "failed to connect TCP to {dest}: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no addresses".into())
        ))
    }

    pub async fn dial_udp(&self, dest: &Destination) -> Result<(UdpSocket, SocketAddr)> {
        let addrs = self.resolve(dest).await?;
        let target = addrs[0];
        let bind_addr = match (self.send_through, target.ip()) {
            (Some(st), IpAddr::V4(_)) if st.is_ipv4() => SocketAddr::new(st, 0),
            (Some(st), IpAddr::V6(_)) if st.is_ipv6() => SocketAddr::new(st, 0),
            (_, IpAddr::V4(_)) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            (_, IpAddr::V6(_)) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let socket = UdpSocket::bind(bind_addr)
            .await
            .with_context(|| format!("failed to bind UDP socket on {bind_addr}"))?;
        socket
            .connect(target)
            .await
            .with_context(|| format!("failed to connect UDP socket to {target}"))?;
        Ok((socket, target))
    }
}

/// Helper to check whether a Destination matches a CIDR or single IP rule.
pub fn address_matches_ip_rule(address: &Address, rule: &str) -> bool {
    let ip = match address {
        Address::Ipv4(v4) => IpAddr::V4(*v4),
        Address::Ipv6(v6) => IpAddr::V6(*v6),
        Address::Domain(_) => return false,
    };

    if let Some((net_str, prefix_str)) = rule.split_once('/') {
        let Ok(net_ip) = net_str.trim().parse::<IpAddr>() else {
            return false;
        };
        let Ok(prefix) = prefix_str.trim().parse::<u8>() else {
            return false;
        };
        match (ip, net_ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                (u32::from(a) & mask) == (u32::from(b) & mask)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                (u128::from(a) & mask) == (u128::from(b) & mask)
            }
            _ => false,
        }
    } else if let Ok(exact_ip) = rule.trim().parse::<IpAddr>() {
        ip == exact_ip
    } else {
        false
    }
}
