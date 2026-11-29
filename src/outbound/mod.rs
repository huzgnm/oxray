pub mod observatory;
pub mod proxy;
pub mod wireguard;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpStream, UdpSocket};

use crate::config::{
    FreedomSettings, HttpOutboundSettings, OutboundConfig, ShadowsocksOutboundSettings,
    SockoptConfig, SocksOutboundSettings, TrojanOutboundSettings, VlessOutboundSettings,
    VmessOutboundSettings, WireGuardOutboundSettings,
};
use crate::net::addr::{Address, Destination};
use crate::outbound::proxy::{
    HttpOutbound, OutboundStream, ShadowsocksOutbound, SocksOutbound, TrojanOutbound,
    TunnelUdpSocket, VlessOutbound, VmessOutbound,
};
use crate::outbound::wireguard::{WgUdpSocket, WireGuardOutbound};

/// Applies `sockopt` (`tcpNoDelay`, `tcpKeepAliveIdle`, `tcpKeepAliveInterval`) to a connected
/// `TcpStream`. `mark` / `interface` are set before connecting (see [`crate::net::sockopt`]).
pub fn apply_tcp_sockopt(stream: &TcpStream, sockopt: Option<&SockoptConfig>) {
    let nodelay = sockopt.and_then(|s| s.tcp_no_delay).unwrap_or(true);
    let _ = stream.set_nodelay(nodelay);

    let Some(opt) = sockopt else {
        return;
    };
    let sock_ref = SockRef::from(stream);
    let idle = opt.tcp_keep_alive_idle.filter(|&v| v > 0);
    let interval = opt.tcp_keep_alive_interval.filter(|&v| v > 0);
    if idle.is_some() || interval.is_some() {
        let mut ka = TcpKeepalive::new();
        if let Some(t) = idle {
            ka = ka.with_time(Duration::from_secs(t));
        } else if let Some(i) = interval {
            ka = ka.with_time(Duration::from_secs(i));
        }
        #[cfg(not(target_os = "openbsd"))]
        if let Some(i) = interval {
            ka = ka.with_interval(Duration::from_secs(i));
        }
        let _ = sock_ref.set_tcp_keepalive(&ka);
    }
}

/// Outbound UDP socket for one destination: a direct OS socket connected to it (so datagrams
/// from any other address are dropped by the kernel), userspace WireGuard UDP, or a VLESS/Trojan
/// UDP tunnel.
pub enum OutboundUdp {
    Direct(UdpSocket),
    WireGuard(WgUdpSocket),
    Tunnel(TunnelUdpSocket),
}

impl OutboundUdp {
    pub async fn send(&self, buf: &[u8]) -> io::Result<usize> {
        match self {
            OutboundUdp::Direct(s) => s.send(buf).await,
            OutboundUdp::WireGuard(s) => s.send(buf).await,
            OutboundUdp::Tunnel(s) => s.send(buf).await,
        }
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            OutboundUdp::Direct(s) => s.recv(buf).await,
            OutboundUdp::WireGuard(s) => s.recv(buf).await,
            OutboundUdp::Tunnel(s) => s.recv(buf).await,
        }
    }
}

#[derive(Debug, Clone)]
pub enum Outbound {
    Freedom(FreedomOutbound),
    Blackhole { tag: String },
    Socks(SocksOutbound),
    Http(HttpOutbound),
    Vless(VlessOutbound),
    Trojan(TrojanOutbound),
    Shadowsocks(ShadowsocksOutbound),
    Vmess(VmessOutbound),
    WireGuard(WireGuardOutbound),
}

#[derive(Debug, Clone)]
pub struct FreedomOutbound {
    pub tag: String,
    pub domain_strategy: DomainStrategy,
    pub redirect: Option<String>,
    pub send_through: Option<IpAddr>,
    pub sockopt: Option<SockoptConfig>,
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

        let sockopt = cfg.stream_settings.as_ref().and_then(|s| s.sockopt.clone());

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
                    sockopt,
                }))
            }
            "blackhole" => Ok(Outbound::Blackhole { tag }),
            "socks" => {
                let settings: SocksOutboundSettings = serde_json::from_value(cfg.settings.clone())
                    .with_context(|| format!("{tag}: invalid socks outbound settings"))?;
                {
                    let mut o = SocksOutbound::from_config(tag, settings)?;
                    o.sockopt = sockopt;
                    Ok(Outbound::Socks(o))
                }
            }
            "http" => {
                let settings: HttpOutboundSettings =
                    serde_json::from_value(cfg.settings.clone())
                        .with_context(|| format!("{tag}: invalid http outbound settings"))?;
                {
                    let mut o =
                        HttpOutbound::from_config(tag, settings, cfg.stream_settings.as_ref())?;
                    o.sockopt = sockopt;
                    Ok(Outbound::Http(o))
                }
            }
            "vless" => {
                let settings: VlessOutboundSettings = serde_json::from_value(cfg.settings.clone())
                    .with_context(|| format!("{tag}: invalid vless outbound settings"))?;
                {
                    let mut o =
                        VlessOutbound::from_config(tag, settings, cfg.stream_settings.as_ref())?;
                    o.sockopt = sockopt;
                    Ok(Outbound::Vless(o))
                }
            }
            "trojan" => {
                let settings: TrojanOutboundSettings = serde_json::from_value(cfg.settings.clone())
                    .with_context(|| format!("{tag}: invalid trojan outbound settings"))?;
                {
                    let mut o =
                        TrojanOutbound::from_config(tag, settings, cfg.stream_settings.as_ref())?;
                    o.sockopt = sockopt;
                    Ok(Outbound::Trojan(o))
                }
            }
            "shadowsocks" => {
                let settings: ShadowsocksOutboundSettings =
                    serde_json::from_value(cfg.settings.clone())
                        .with_context(|| format!("{tag}: invalid shadowsocks outbound settings"))?;
                {
                    let mut o = ShadowsocksOutbound::from_config(tag, settings)?;
                    o.sockopt = sockopt;
                    Ok(Outbound::Shadowsocks(o))
                }
            }
            "vmess" => {
                let settings: VmessOutboundSettings = serde_json::from_value(cfg.settings.clone())
                    .with_context(|| format!("{tag}: invalid vmess outbound settings"))?;
                {
                    let mut o =
                        VmessOutbound::from_config(tag, settings, cfg.stream_settings.as_ref())?;
                    o.sockopt = sockopt;
                    Ok(Outbound::Vmess(o))
                }
            }
            "wireguard" => {
                let settings: WireGuardOutboundSettings =
                    serde_json::from_value(cfg.settings.clone())
                        .with_context(|| format!("{tag}: invalid wireguard outbound settings"))?;
                {
                    let mut o = WireGuardOutbound::from_config(tag, settings)?;
                    o.sockopt = sockopt;
                    Ok(Outbound::WireGuard(o))
                }
            }
            other => bail!("{tag}: unsupported outbound protocol '{other}'"),
        }
    }

    pub fn tag(&self) -> &str {
        match self {
            Outbound::Freedom(f) => &f.tag,
            Outbound::Blackhole { tag } => tag,
            Outbound::Socks(s) => &s.tag,
            Outbound::Http(h) => &h.tag,
            Outbound::Vless(v) => &v.tag,
            Outbound::Trojan(t) => &t.tag,
            Outbound::Shadowsocks(s) => &s.tag,
            Outbound::Vmess(v) => &v.tag,
            Outbound::WireGuard(w) => &w.tag,
        }
    }

    pub async fn dial_tcp(&self, dest: &Destination) -> Result<OutboundStream> {
        match self {
            Outbound::Blackhole { tag } => {
                bail!("connection to {dest} blocked by blackhole outbound '{tag}'")
            }
            Outbound::Freedom(f) => Ok(OutboundStream::Direct(f.dial_tcp(dest).await?)),
            Outbound::Socks(s) => s.dial_tcp(dest).await,
            Outbound::Http(h) => h.dial_tcp(dest).await,
            Outbound::Vless(v) => v.dial_tcp(dest).await,
            Outbound::Trojan(t) => t.dial_tcp(dest).await,
            Outbound::Shadowsocks(s) => s.dial_tcp(dest).await,
            Outbound::Vmess(v) => v.dial_tcp(dest).await,
            Outbound::WireGuard(w) => Ok(OutboundStream::WireGuard(w.dial_tcp(dest).await?)),
        }
    }

    pub async fn dial_udp(&self, dest: &Destination) -> Result<(OutboundUdp, SocketAddr)> {
        match self {
            Outbound::Blackhole { tag } => {
                bail!("UDP session to {dest} blocked by blackhole outbound '{tag}'")
            }
            Outbound::Freedom(f) => {
                let (sock, target) = f.dial_udp(dest).await?;
                Ok((OutboundUdp::Direct(sock), target))
            }
            Outbound::WireGuard(w) => {
                let (sock, target) = w.dial_udp(dest).await?;
                Ok((OutboundUdp::WireGuard(sock), target))
            }
            Outbound::Vless(v) => {
                let (sock, target) = v.dial_udp(dest).await?;
                Ok((OutboundUdp::Tunnel(sock), target))
            }
            Outbound::Trojan(t) => {
                let (sock, target) = t.dial_udp(dest).await?;
                Ok((OutboundUdp::Tunnel(sock), target))
            }
            Outbound::Socks(s) => {
                bail!(
                    "UDP relay over SOCKS5 outbound '{}' is not supported yet",
                    s.tag
                )
            }
            Outbound::Http(h) => {
                bail!("UDP relay over HTTP outbound '{}' is not supported", h.tag)
            }
            Outbound::Shadowsocks(s) => {
                bail!(
                    "UDP relay over Shadowsocks outbound '{}' is not supported yet",
                    s.tag
                )
            }
            Outbound::Vmess(v) => {
                bail!(
                    "UDP relay over VMess outbound '{}' is not supported yet",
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
            let connect_res =
                crate::net::sockopt::connect_addr(addr, self.send_through, self.sockopt.as_ref())
                    .await;

            match connect_res {
                Ok(stream) => {
                    apply_tcp_sockopt(&stream, self.sockopt.as_ref());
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
        let socket =
            crate::net::sockopt::connected_udp(target, self.send_through, self.sockopt.as_ref())
                .await
                .with_context(|| format!("failed to open UDP socket to {target}"))?;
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
