use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha224};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::config::{FallbackConfig, SniffingConfig, TrojanInboundSettings};
use crate::net::access_log::AccessLogger;
use crate::net::addr::{Address, Destination};
use crate::net::dns::DnsResolver;
use crate::net::idle::{
    copy_bidirectional_idle, ActivityTimer, CONN_IDLE_TIMEOUT, HANDSHAKE_TIMEOUT,
};
use crate::net::sniff::sniff_stream;
use crate::router::Router;
use crate::stats::StatsRegistry;
use crate::transport::ConnectionMeta;

const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x03;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct TrojanClient {
    pub password_hash: [u8; 56],
    pub email: String,
    pub level: u32,
}

#[derive(Debug)]
pub struct TrojanHandler {
    pub tag: String,
    clients: RwLock<HashMap<[u8; 56], TrojanClient>>,
    fallbacks: Vec<FallbackConfig>,
    sniffing: SniffingConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrojanCommand {
    Tcp(Destination),
    Udp(Destination),
}

#[derive(Debug, Error)]
pub enum TrojanParseError {
    #[error("unauthorized Trojan password hash")]
    Unauthorized,
    #[error("missing CRLF delimiter in Trojan header")]
    MissingCrlf,
    #[error("unsupported Trojan command: 0x{0:02x}")]
    UnsupportedCommand(u8),
    #[error("unsupported SOCKS5 address type: 0x{0:02x}")]
    UnsupportedAddressType(u8),
    #[error("invalid UTF-8 in domain name")]
    InvalidDomain,
    #[error("I/O error while reading Trojan header: {0}")]
    Io(#[from] std::io::Error),
}

/// Computes the 56-byte lowercase ASCII hex `SHA-224(password)` used by the Trojan protocol.
pub fn trojan_password_hash(password: &str) -> [u8; 56] {
    let digest = Sha224::digest(password.as_bytes());
    let hex_str = hex::encode(digest);
    let mut out = [0u8; 56];
    out.copy_from_slice(hex_str.as_bytes());
    out
}

impl TrojanHandler {
    pub fn from_settings(
        tag: String,
        settings: TrojanInboundSettings,
        sniffing: SniffingConfig,
    ) -> Result<Self> {
        let mut clients = HashMap::with_capacity(settings.clients.len());
        for c in settings.clients {
            if c.password.is_empty() {
                bail!("{tag}: trojan client password cannot be empty");
            }
            let hash = trojan_password_hash(&c.password);
            let email = c
                .email
                .unwrap_or_else(|| format!("trojan-{}", hex::encode(&hash[..8])));
            clients.insert(
                hash,
                TrojanClient {
                    password_hash: hash,
                    email,
                    level: c.level,
                },
            );
        }

        Ok(Self {
            tag,
            clients: RwLock::new(clients),
            fallbacks: settings.fallbacks,
            sniffing,
        })
    }

    pub fn add_user(&self, password: &str, email: String, level: u32) -> Result<()> {
        if password.is_empty() {
            bail!("trojan password cannot be empty");
        }
        let hash = trojan_password_hash(password);
        let mut guard = self
            .clients
            .write()
            .map_err(|_| anyhow::anyhow!("trojan client lock poisoned"))?;
        guard.insert(
            hash,
            TrojanClient {
                password_hash: hash,
                email,
                level,
            },
        );
        Ok(())
    }

    pub fn remove_user_by_email(&self, email: &str) -> bool {
        if let Ok(mut guard) = self.clients.write() {
            let before = guard.len();
            guard.retain(|_, c| c.email != email);
            return guard.len() < before;
        }
        false
    }

    pub fn list_user_emails(&self) -> Vec<String> {
        self.clients
            .read()
            .map(|g| g.values().map(|c| c.email.clone()).collect())
            .unwrap_or_default()
    }

    fn authenticate(&self, hash: &[u8; 56]) -> Option<TrojanClient> {
        self.clients.read().ok()?.get(hash).cloned()
    }

    fn select_fallback(&self, meta: &ConnectionMeta) -> Option<&FallbackConfig> {
        if self.fallbacks.is_empty() {
            return None;
        }
        let sni = meta.sni.as_deref().unwrap_or("");
        let alpn = meta.alpn.as_deref().unwrap_or("");

        if !sni.is_empty() && !alpn.is_empty() {
            if let Some(fb) = self
                .fallbacks
                .iter()
                .find(|f| f.name.eq_ignore_ascii_case(sni) && f.alpn == alpn && f.path.is_empty())
            {
                return Some(fb);
            }
        }
        if !sni.is_empty() {
            if let Some(fb) = self.fallbacks.iter().find(|f| {
                f.name.eq_ignore_ascii_case(sni) && f.alpn.is_empty() && f.path.is_empty()
            }) {
                return Some(fb);
            }
        }
        if !alpn.is_empty() {
            if let Some(fb) = self
                .fallbacks
                .iter()
                .find(|f| f.name.is_empty() && f.alpn == alpn && f.path.is_empty())
            {
                return Some(fb);
            }
        }
        self.fallbacks
            .iter()
            .find(|f| f.name.is_empty() && f.alpn.is_empty() && f.path.is_empty())
            .or_else(|| self.fallbacks.first())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn handle_connection<S>(
        &self,
        mut stream: S,
        meta: ConnectionMeta,
        router: Arc<Router>,
        stats: Option<Arc<StatsRegistry>>,
        dns: Option<Arc<DnsResolver>>,
        access_log: Option<AccessLogger>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut recorded = Vec::with_capacity(96);
        let parsed = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            self.read_header(&mut stream, &mut recorded),
        )
        .await;

        let Ok(parsed) = parsed else {
            bail!(
                "Trojan request header not received within {}s",
                HANDSHAKE_TIMEOUT.as_secs()
            );
        };

        let (client, cmd) = match parsed {
            Ok(pair) => pair,
            Err(err) => {
                if let Some(fb) = self.select_fallback(&meta) {
                    tracing::debug!(
                        inbound = %self.tag,
                        peer = %meta.peer_addr,
                        reason = %err,
                        dest = %fb.dest.to_socket_target(),
                        "non-Trojan or unauthorized traffic; forwarding to fallback"
                    );
                    return run_fallback(stream, &recorded, &meta, fb).await;
                }
                return Err(err.into());
            }
        };

        let _online_guard = match &stats {
            Some(s) => {
                s.try_track_online_with_ip(&client.email, client.level, meta.peer_addr.ip())?
            }
            None => None,
        };

        match cmd {
            TrojanCommand::Tcp(orig_dest) => {
                let (mut stream, sniffed) = sniff_stream(stream, &self.sniffing).await;
                let mut route_dest = orig_dest.clone();
                let mut dial_dest = orig_dest;
                let sniffed_proto = sniffed.as_ref().map(|s| s.protocol.as_str());
                if let Some(ref s) = sniffed {
                    if !s.domain.is_empty() {
                        route_dest.address = Address::Domain(s.domain.clone());
                        if !self.sniffing.route_only {
                            dial_dest.address = Address::Domain(s.domain.clone());
                        }
                    }
                }

                let outbound = router
                    .route_async(&self.tag, &route_dest, sniffed_proto, dns.as_deref())
                    .await;
                if let Some(ref alog) = access_log {
                    alog.log_accepted(
                        meta.peer_addr,
                        &dial_dest,
                        &self.tag,
                        outbound.tag(),
                        &client.email,
                    );
                }
                tracing::info!(
                    inbound = %self.tag,
                    user = %client.email,
                    peer = %meta.peer_addr,
                    dest = %dial_dest,
                    outbound = %outbound.tag(),
                    "accepted Trojan TCP"
                );

                let mut remote = outbound.dial_tcp(&dial_dest).await?;
                let controls = stats
                    .as_ref()
                    .map(|s| s.session_controls(&client.email, client.level))
                    .unwrap_or_default();
                let (up, down, recorded_live) =
                    crate::net::ratelimit::copy_bidirectional_controlled(
                        &mut stream,
                        &mut remote,
                        CONN_IDLE_TIMEOUT,
                        &controls,
                        stats.as_ref(),
                        &self.tag,
                        &client.email,
                        outbound.tag(),
                    )
                    .await?;
                if !recorded_live {
                    if let Some(s) = &stats {
                        s.record_traffic(&self.tag, Some(&client.email), outbound.tag(), up, down);
                    }
                }
            }
            TrojanCommand::Udp(dest) => {
                let outbound = router.route(&self.tag, &dest);
                tracing::info!(
                    inbound = %self.tag,
                    user = %client.email,
                    peer = %meta.peer_addr,
                    dest = %dest,
                    outbound = %outbound.tag(),
                    "accepted Trojan UDP"
                );
                let (udp_socket, target_addr) = outbound.dial_udp(&dest).await?;
                let (up, down) = relay_trojan_udp(stream, udp_socket, &dest, target_addr).await?;
                if let Some(s) = &stats {
                    s.record_traffic(&self.tag, Some(&client.email), outbound.tag(), up, down);
                }
            }
        }

        Ok(())
    }

    async fn read_header<S: AsyncRead + Unpin>(
        &self,
        stream: &mut S,
        recorded: &mut Vec<u8>,
    ) -> std::result::Result<(TrojanClient, TrojanCommand), TrojanParseError> {
        let mut hash_buf = [0u8; 56];
        read_exact_recorded(stream, recorded, &mut hash_buf).await?;

        let client = self
            .authenticate(&hash_buf)
            .ok_or(TrojanParseError::Unauthorized)?;

        let mut crlf = [0u8; 2];
        read_exact_recorded(stream, recorded, &mut crlf).await?;
        if crlf != *b"\r\n" {
            return Err(TrojanParseError::MissingCrlf);
        }

        let mut cmd_buf = [0u8; 1];
        read_exact_recorded(stream, recorded, &mut cmd_buf).await?;

        let (addr, port) = read_socks5_addr(stream, recorded).await?;

        read_exact_recorded(stream, recorded, &mut crlf).await?;
        if crlf != *b"\r\n" {
            return Err(TrojanParseError::MissingCrlf);
        }

        let cmd = match cmd_buf[0] {
            CMD_TCP => TrojanCommand::Tcp(Destination::tcp(addr, port)),
            CMD_UDP => TrojanCommand::Udp(Destination::udp(addr, port)),
            other => return Err(TrojanParseError::UnsupportedCommand(other)),
        };

        Ok((client, cmd))
    }
}

async fn read_socks5_addr<S: AsyncRead + Unpin>(
    stream: &mut S,
    recorded: &mut Vec<u8>,
) -> std::result::Result<(Address, u16), TrojanParseError> {
    let mut atyp = [0u8; 1];
    read_exact_recorded(stream, recorded, &mut atyp).await?;

    let addr = match atyp[0] {
        ATYP_IPV4 => {
            let mut ip = [0u8; 4];
            read_exact_recorded(stream, recorded, &mut ip).await?;
            Address::Ipv4(Ipv4Addr::from(ip))
        }
        ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            read_exact_recorded(stream, recorded, &mut len_buf).await?;
            let mut dom = vec![0u8; len_buf[0] as usize];
            read_exact_recorded(stream, recorded, &mut dom).await?;
            let s = String::from_utf8(dom).map_err(|_| TrojanParseError::InvalidDomain)?;
            Address::Domain(s)
        }
        ATYP_IPV6 => {
            let mut ip = [0u8; 16];
            read_exact_recorded(stream, recorded, &mut ip).await?;
            let v6 = Ipv6Addr::from(ip);
            match v6.to_ipv4_mapped() {
                Some(v4) => Address::Ipv4(v4),
                None => Address::Ipv6(v6),
            }
        }
        other => return Err(TrojanParseError::UnsupportedAddressType(other)),
    };

    let mut port_buf = [0u8; 2];
    read_exact_recorded(stream, recorded, &mut port_buf).await?;
    Ok((addr, u16::from_be_bytes(port_buf)))
}

async fn read_exact_recorded<S: AsyncRead + Unpin>(
    stream: &mut S,
    recorded: &mut Vec<u8>,
    buf: &mut [u8],
) -> std::io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = stream.read(&mut buf[filled..]).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "early EOF while reading Trojan header",
            ));
        }
        recorded.extend_from_slice(&buf[filled..filled + n]);
        filled += n;
    }
    Ok(())
}

async fn relay_trojan_udp<S>(
    stream: S,
    udp_socket: crate::outbound::OutboundUdp,
    dest: &Destination,
    target_addr: std::net::SocketAddr,
) -> Result<(u64, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_read, mut client_write) = tokio::io::split(stream);
    let activity = ActivityTimer::new();
    let up_bytes = std::sync::atomic::AtomicU64::new(0);
    let down_bytes = std::sync::atomic::AtomicU64::new(0);

    let uplink = async {
        let mut scratch = Vec::new();
        let mut buf = vec![0u8; u16::MAX as usize];
        loop {
            scratch.clear();
            match read_socks5_addr(&mut client_read, &mut scratch).await {
                Ok(_) => {}
                Err(TrojanParseError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Ok(());
                }
                Err(e) => return Err(std::io::Error::other(e)),
            }
            let mut len_crlf = [0u8; 4];
            client_read.read_exact(&mut len_crlf).await?;
            let pkt_len = u16::from_be_bytes([len_crlf[0], len_crlf[1]]) as usize;
            if len_crlf[2] != b'\r' || len_crlf[3] != b'\n' {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "missing CRLF in Trojan UDP frame",
                ));
            }
            if pkt_len == 0 {
                continue;
            }
            client_read.read_exact(&mut buf[..pkt_len]).await?;
            activity.touch();
            udp_socket.send(&buf[..pkt_len]).await?;
            up_bytes.fetch_add(pkt_len as u64, std::sync::atomic::Ordering::Relaxed);
        }
    };

    let dest_encoded = encode_socks5_addr(dest);
    let downlink = async {
        let mut buf = vec![0u8; u16::MAX as usize];
        let mut frame = Vec::with_capacity(1024);
        loop {
            let n = match udp_socket.recv(&mut buf).await {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => continue,
                Err(e) => return Err(e),
            };
            activity.touch();
            frame.clear();
            frame.extend_from_slice(&dest_encoded);
            frame.extend_from_slice(&(n as u16).to_be_bytes());
            frame.extend_from_slice(b"\r\n");
            frame.extend_from_slice(&buf[..n]);
            client_write.write_all(&frame).await?;
            client_write.flush().await?;
            down_bytes.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
    };

    let res: std::io::Result<()> = tokio::select! {
        r = uplink => r,
        r = downlink => r,
        _ = activity.wait_idle(UDP_IDLE_TIMEOUT) => {
            tracing::trace!(%target_addr, "Trojan UDP session idle timeout");
            Ok(())
        }
    };

    let _ = client_write.shutdown().await;
    res?;
    Ok((
        up_bytes.load(std::sync::atomic::Ordering::Relaxed),
        down_bytes.load(std::sync::atomic::Ordering::Relaxed),
    ))
}

async fn run_fallback<S: AsyncRead + AsyncWrite + Unpin>(
    mut client: S,
    recorded: &[u8],
    meta: &ConnectionMeta,
    fallback: &FallbackConfig,
) -> Result<()> {
    let dest = fallback.dest.to_socket_target();
    let mut backend = TcpStream::connect(&dest)
        .await
        .with_context(|| format!("failed to connect to Trojan fallback '{dest}'"))?;
    let _ = backend.set_nodelay(true);

    if fallback.xver == 1 || fallback.xver == 2 {
        let hdr = crate::transport::proxy_proto::encode_proxy_protocol(
            fallback.xver,
            meta.peer_addr,
            meta.local_addr,
        );
        backend.write_all(&hdr).await?;
    }
    if !recorded.is_empty() {
        backend.write_all(recorded).await?;
    }
    let _ = copy_bidirectional_idle(&mut client, &mut backend, CONN_IDLE_TIMEOUT).await;
    Ok(())
}

pub fn encode_socks5_addr(dest: &Destination) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    match &dest.address {
        Address::Ipv4(ip) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        Address::Domain(d) => {
            out.push(ATYP_DOMAIN);
            out.push(d.len() as u8);
            out.extend_from_slice(d.as_bytes());
        }
        Address::Ipv6(ip) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&dest.port.to_be_bytes());
    out
}

/// Encodes a Trojan client request header (used in integration tests).
pub fn encode_trojan_request(password: &str, cmd: &TrojanCommand) -> Vec<u8> {
    let mut out = Vec::with_capacity(80);
    out.extend_from_slice(&trojan_password_hash(password));
    out.extend_from_slice(b"\r\n");
    match cmd {
        TrojanCommand::Tcp(d) => {
            out.push(CMD_TCP);
            out.extend_from_slice(&encode_socks5_addr(d));
        }
        TrojanCommand::Udp(d) => {
            out.push(CMD_UDP);
            out.extend_from_slice(&encode_socks5_addr(d));
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trojan_hash_is_56_lowercase_hex_chars() {
        let h = trojan_password_hash("secret123");
        assert_eq!(h.len(), 56);
        assert!(h
            .iter()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    }
}
