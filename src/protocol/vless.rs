use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use uuid::Uuid;

use crate::config::{FallbackConfig, SniffingConfig, VlessInboundSettings};
use crate::net::access_log::AccessLogger;
use crate::net::addr::{Address, Destination};
use crate::net::dns::DnsResolver;
use crate::net::idle::{
    copy_bidirectional_idle, ActivityTimer, CONN_IDLE_TIMEOUT, HANDSHAKE_TIMEOUT,
};
use crate::net::sniff::sniff_stream;
use crate::protocol::mux::serve_mux;
use crate::protocol::vision::{relay_vless_vision, FLOW_VISION, FLOW_VISION_UDP443};
use crate::router::Router;
use crate::stats::{CountingStream, StatsRegistry, TrafficCounter};
use crate::transport::{ConnectionMeta, IntoXtls};

pub const VLESS_VERSION: u8 = 0x00;

const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x02;
const CMD_MUX: u8 = 0x03;

const ADDR_TYPE_IPV4: u8 = 0x01;
const ADDR_TYPE_DOMAIN: u8 = 0x02;
const ADDR_TYPE_IPV6: u8 = 0x03;

const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct VlessClient {
    pub uuid: Uuid,
    pub email: String,
    pub level: u32,
    pub flow: String,
}

#[derive(Debug)]
pub struct VlessHandler {
    pub tag: String,
    clients: RwLock<HashMap<[u8; 16], VlessClient>>,
    fallbacks: Vec<FallbackConfig>,
    sniffing: SniffingConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VlessCommand {
    Tcp(Destination),
    Udp(Destination),
    Mux,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessRequestHeader {
    pub version: u8,
    pub uuid: [u8; 16],
    pub flow: String,
    pub command: VlessCommand,
}

#[derive(Debug, Error)]
pub enum VlessParseError {
    #[error("unsupported VLESS version: 0x{0:02x}")]
    UnsupportedVersion(u8),
    #[error("unauthorized UUID: {0}")]
    UnauthorizedUuid(Uuid),
    #[error("unsupported VLESS command: 0x{0:02x}")]
    UnsupportedCommand(u8),
    #[error("unsupported VLESS address type: 0x{0:02x}")]
    UnsupportedAddressType(u8),
    #[error("invalid UTF-8 in domain name")]
    InvalidDomain,
    #[error("I/O error while reading VLESS header: {0}")]
    Io(#[from] std::io::Error),
}

impl VlessHandler {
    pub fn from_settings(
        tag: String,
        settings: VlessInboundSettings,
        sniffing: SniffingConfig,
    ) -> Result<Self> {
        let mut clients = HashMap::with_capacity(settings.clients.len());
        for c in settings.clients {
            let uuid = Uuid::parse_str(&c.id)
                .with_context(|| format!("{tag}: invalid client UUID '{}'", c.id))?;
            let email = c.email.unwrap_or_else(|| uuid.to_string());
            clients.insert(
                *uuid.as_bytes(),
                VlessClient {
                    uuid,
                    email,
                    level: c.level,
                    flow: c.flow,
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

    pub fn add_user(&self, uuid: Uuid, email: String, level: u32, flow: String) -> Result<()> {
        let mut guard = self
            .clients
            .write()
            .map_err(|_| anyhow!("VLESS client lock poisoned"))?;
        guard.insert(
            *uuid.as_bytes(),
            VlessClient {
                uuid,
                email,
                level,
                flow,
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

    pub fn authenticate(&self, uuid_bytes: &[u8; 16]) -> Option<VlessClient> {
        self.clients.read().ok()?.get(uuid_bytes).cloned()
    }

    /// Selects the most specific fallback matching TLS SNI (`name`) and `alpn`,
    /// following Xray-core's fallback priority order.
    pub fn select_fallback(&self, meta: &ConnectionMeta) -> Option<&FallbackConfig> {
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
        S: AsyncRead + AsyncWrite + IntoXtls + Unpin + Send + 'static,
    {
        let mut recorded = Vec::with_capacity(64);
        let header_res = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            read_request_header_with_auth(&mut stream, &mut recorded, |u| self.authenticate(u)),
        )
        .await;
        let Ok(header_res) = header_res else {
            bail!(
                "VLESS request header not received within {}s",
                HANDSHAKE_TIMEOUT.as_secs()
            );
        };
        let (header, client) = match header_res {
            Ok(pair) => pair,
            Err(err) => {
                if let Some(fb) = self.select_fallback(&meta) {
                    tracing::debug!(
                        inbound = %self.tag,
                        peer = %meta.peer_addr,
                        reason = %err,
                        dest = %fb.dest.to_socket_target(),
                        "non-VLESS or unauthorized traffic; forwarding to fallback"
                    );
                    return run_fallback(stream, &recorded, &meta, fb).await;
                }
                tracing::debug!(
                    inbound = %self.tag,
                    peer = %meta.peer_addr,
                    reason = %err,
                    "rejecting invalid VLESS connection"
                );
                return Err(err.into());
            }
        };

        // Same rules as Xray's VLESS inbound: a Vision user must use Vision for TCP, and a
        // non-Vision user cannot opt into it.
        let account_vision = client.flow.starts_with(FLOW_VISION);
        let use_vision = match header.flow.as_str() {
            "" => {
                if account_vision && matches!(header.command, VlessCommand::Tcp(_)) {
                    bail!(
                        "user {} requires flow {FLOW_VISION} but the client sent none",
                        client.email
                    );
                }
                false
            }
            FLOW_VISION | FLOW_VISION_UDP443 => {
                if !account_vision {
                    bail!(
                        "user {} is not allowed to use flow {}",
                        client.email,
                        header.flow
                    );
                }
                true
            }
            other => bail!("unsupported VLESS flow '{other}'"),
        };
        let _online_guard = match &stats {
            Some(s) => {
                s.try_track_online_with_ip(&client.email, client.level, meta.peer_addr.ip())?
            }
            None => None,
        };

        match header.command {
            VlessCommand::Tcp(orig_dest) => {
                if use_vision {
                    // Sniffing is skipped here: the first bytes are Vision padding, and the
                    // stream must stay intact for the raw-TCP switch.
                    let Ok(parts) = stream.into_xtls() else {
                        bail!("XTLS Vision requires TLS or REALITY directly over TCP");
                    };
                    let outbound = router.route(&self.tag, &orig_dest);
                    tracing::info!(
                        inbound = %self.tag,
                        user = %client.email,
                        peer = %meta.peer_addr,
                        dest = %orig_dest,
                        outbound = %outbound.tag(),
                        vision = true,
                        "accepted VLESS Vision TCP"
                    );
                    let counter = TrafficCounter::for_connection(
                        stats.as_ref(),
                        &self.tag,
                        Some(&client.email),
                        outbound.tag(),
                    );
                    let remote = CountingStream::new(outbound.dial_tcp(&orig_dest).await?, counter);
                    let (up, down) =
                        relay_vless_vision(parts, remote, header.uuid, header.version).await?;
                    tracing::debug!(
                        inbound = %self.tag,
                        user = %client.email,
                        dest = %orig_dest,
                        up_bytes = up,
                        down_bytes = down,
                        "closed VLESS Vision TCP session"
                    );
                } else {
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
                        sniffed = ?sniffed_proto,
                        "accepted VLESS TCP"
                    );

                    let counter = TrafficCounter::for_connection(
                        stats.as_ref(),
                        &self.tag,
                        Some(&client.email),
                        outbound.tag(),
                    );
                    let mut remote =
                        CountingStream::new(outbound.dial_tcp(&dial_dest).await?, counter);

                    // Send VLESS v0 response header (version=0x00, addons_len=0x00)
                    stream.write_all(&[header.version, 0x00]).await?;
                    stream.flush().await?;

                    let (up, down) =
                        copy_bidirectional_idle(&mut stream, &mut remote, CONN_IDLE_TIMEOUT)
                            .await?;
                    tracing::debug!(
                        inbound = %self.tag,
                        user = %client.email,
                        dest = %dial_dest,
                        up_bytes = up,
                        down_bytes = down,
                        "closed VLESS TCP session"
                    );
                }
            }
            VlessCommand::Udp(dest) => {
                if (header.flow == FLOW_VISION || client.flow == FLOW_VISION)
                    && dest.port == 443
                    && header.flow != FLOW_VISION_UDP443
                    && client.flow != FLOW_VISION_UDP443
                {
                    bail!("XTLS-Vision rejected UDP/443 (QUIC) traffic to {dest}");
                }

                let outbound = router.route(&self.tag, &dest);
                tracing::info!(
                    inbound = %self.tag,
                    user = %client.email,
                    peer = %meta.peer_addr,
                    dest = %dest,
                    outbound = %outbound.tag(),
                    "accepted VLESS UDP"
                );

                let (udp_socket, target_addr) = outbound.dial_udp(&dest).await?;
                let counter = TrafficCounter::for_connection(
                    stats.as_ref(),
                    &self.tag,
                    Some(&client.email),
                    outbound.tag(),
                );
                let (up, down) =
                    relay_vless_udp(stream, header.version, udp_socket, target_addr, counter)
                        .await?;
                tracing::debug!(
                    inbound = %self.tag,
                    user = %client.email,
                    dest = %dest,
                    up_bytes = up,
                    down_bytes = down,
                    "closed VLESS UDP session"
                );
            }
            VlessCommand::Mux => {
                tracing::info!(
                    inbound = %self.tag,
                    user = %client.email,
                    peer = %meta.peer_addr,
                    vision = use_vision,
                    "accepted VLESS Mux"
                );
                if use_vision {
                    // Xray clients always carry UDP this way under Vision. The mux stream sits
                    // behind the Vision padding layer; TCP sessions inside it are refused.
                    let Ok(parts) = stream.into_xtls() else {
                        bail!("XTLS Vision requires TLS or REALITY directly over TCP");
                    };
                    let (vision_side, mux_side) = tokio::io::duplex(64 * 1024);
                    let mux = serve_mux(
                        mux_side,
                        self.tag.clone(),
                        client.email.clone(),
                        Arc::clone(&router),
                        stats.clone(),
                        false,
                    );
                    let vision =
                        relay_vless_vision(parts, vision_side, header.uuid, header.version);
                    let (vision_res, mux_res) = tokio::join!(vision, mux);
                    mux_res?;
                    vision_res?;
                } else {
                    stream.write_all(&[header.version, 0x00]).await?;
                    stream.flush().await?;
                    serve_mux(
                        stream,
                        self.tag.clone(),
                        client.email.clone(),
                        Arc::clone(&router),
                        stats.clone(),
                        true,
                    )
                    .await?;
                }
            }
        }

        Ok(())
    }
}

/// Reads and validates a VLESS v0 request header against a map of allowed clients.
pub async fn read_request_header<S>(
    stream: &mut S,
    recorded: &mut Vec<u8>,
    clients: &HashMap<[u8; 16], VlessClient>,
) -> std::result::Result<VlessRequestHeader, VlessParseError>
where
    S: AsyncRead + Unpin,
{
    let (hdr, _) =
        read_request_header_with_auth(stream, recorded, |u| clients.get(u).cloned()).await?;
    Ok(hdr)
}

async fn read_request_header_with_auth<S, F>(
    stream: &mut S,
    recorded: &mut Vec<u8>,
    auth_fn: F,
) -> std::result::Result<(VlessRequestHeader, VlessClient), VlessParseError>
where
    S: AsyncRead + Unpin,
    F: Fn(&[u8; 16]) -> Option<VlessClient>,
{
    let mut version_buf = [0u8; 1];
    read_exact_recorded(stream, recorded, &mut version_buf).await?;
    let version = version_buf[0];
    if version != VLESS_VERSION {
        return Err(VlessParseError::UnsupportedVersion(version));
    }

    let mut uuid_bytes = [0u8; 16];
    read_exact_recorded(stream, recorded, &mut uuid_bytes).await?;
    let client = auth_fn(&uuid_bytes)
        .ok_or_else(|| VlessParseError::UnauthorizedUuid(Uuid::from_bytes(uuid_bytes)))?;

    let mut addons_len_buf = [0u8; 1];
    read_exact_recorded(stream, recorded, &mut addons_len_buf).await?;
    let addons_len = addons_len_buf[0] as usize;
    let flow = if addons_len > 0 {
        let mut addons_buf = vec![0u8; addons_len];
        read_exact_recorded(stream, recorded, &mut addons_buf).await?;
        parse_addons_flow(&addons_buf)
    } else {
        String::new()
    };

    let mut cmd_buf = [0u8; 1];
    read_exact_recorded(stream, recorded, &mut cmd_buf).await?;
    let cmd = cmd_buf[0];

    let command = match cmd {
        CMD_TCP => {
            let (addr, port) = read_port_and_address(stream, recorded).await?;
            VlessCommand::Tcp(Destination::tcp(addr, port))
        }
        CMD_UDP => {
            let (addr, port) = read_port_and_address(stream, recorded).await?;
            VlessCommand::Udp(Destination::udp(addr, port))
        }
        CMD_MUX => VlessCommand::Mux,
        other => return Err(VlessParseError::UnsupportedCommand(other)),
    };

    Ok((
        VlessRequestHeader {
            version,
            uuid: uuid_bytes,
            flow,
            command,
        },
        client,
    ))
}

async fn read_port_and_address<S>(
    stream: &mut S,
    recorded: &mut Vec<u8>,
) -> std::result::Result<(Address, u16), VlessParseError>
where
    S: AsyncRead + Unpin,
{
    let mut port_buf = [0u8; 2];
    read_exact_recorded(stream, recorded, &mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);

    let mut addr_type_buf = [0u8; 1];
    read_exact_recorded(stream, recorded, &mut addr_type_buf).await?;

    let addr = match addr_type_buf[0] {
        ADDR_TYPE_IPV4 => {
            let mut ip = [0u8; 4];
            read_exact_recorded(stream, recorded, &mut ip).await?;
            Address::Ipv4(Ipv4Addr::from(ip))
        }
        ADDR_TYPE_DOMAIN => {
            let mut len_buf = [0u8; 1];
            read_exact_recorded(stream, recorded, &mut len_buf).await?;
            let len = len_buf[0] as usize;
            let mut domain_buf = vec![0u8; len];
            read_exact_recorded(stream, recorded, &mut domain_buf).await?;
            let domain =
                String::from_utf8(domain_buf).map_err(|_| VlessParseError::InvalidDomain)?;
            Address::Domain(domain)
        }
        ADDR_TYPE_IPV6 => {
            let mut ip = [0u8; 16];
            read_exact_recorded(stream, recorded, &mut ip).await?;
            let v6 = Ipv6Addr::from(ip);
            match v6.to_ipv4_mapped() {
                Some(v4) => Address::Ipv4(v4),
                None => Address::Ipv6(v6),
            }
        }
        other => return Err(VlessParseError::UnsupportedAddressType(other)),
    };

    Ok((addr, port))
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
                "early EOF while reading VLESS header",
            ));
        }
        recorded.extend_from_slice(&buf[filled..filled + n]);
        filled += n;
    }
    Ok(())
}

fn parse_addons_flow(data: &[u8]) -> String {
    let mut i = 0;
    while i < data.len() {
        let tag = data[i];
        i += 1;
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;
        match wire_type {
            2 => {
                let Some((len, consumed)) = decode_varint(&data[i..]) else {
                    break;
                };
                i += consumed;
                let end = i.saturating_add(len as usize);
                if end > data.len() {
                    break;
                }
                if field_number == 1 {
                    return String::from_utf8_lossy(&data[i..end]).into_owned();
                }
                i = end;
            }
            0 => {
                let Some((_, consumed)) = decode_varint(&data[i..]) else {
                    break;
                };
                i += consumed;
            }
            _ => break,
        }
    }
    String::new()
}

fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for (idx, &b) in buf.iter().enumerate() {
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some((val, idx + 1));
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

async fn relay_vless_udp<S>(
    stream: S,
    version: u8,
    udp_socket: crate::outbound::OutboundUdp,
    target_addr: std::net::SocketAddr,
    counter: TrafficCounter,
) -> Result<(u64, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_read, mut client_write) = tokio::io::split(stream);
    let activity = ActivityTimer::new();
    let up_bytes = AtomicU64::new(0);
    let down_bytes = AtomicU64::new(0);

    let uplink = async {
        let mut len_buf = [0u8; 2];
        let mut buf = vec![0u8; u16::MAX as usize];
        loop {
            match client_read.read_exact(&mut len_buf).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(e),
            }
            let pkt_len = u16::from_be_bytes(len_buf) as usize;
            if pkt_len == 0 {
                continue;
            }
            client_read.read_exact(&mut buf[..pkt_len]).await?;
            activity.touch();
            if !counter.pace_up(pkt_len).await {
                return Ok(());
            }
            udp_socket.send(&buf[..pkt_len]).await?;
            up_bytes.fetch_add(pkt_len as u64, Ordering::Relaxed);
        }
    };

    let downlink = async {
        let mut buf = vec![0u8; u16::MAX as usize];
        let mut frame = Vec::with_capacity(u16::MAX as usize + 4);
        let mut header_sent = false;
        loop {
            let n = match udp_socket.recv(&mut buf).await {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => continue,
                Err(e) => return Err(e),
            };
            activity.touch();
            if !counter.pace_down(n).await {
                return Ok(());
            }
            frame.clear();
            if !header_sent {
                frame.extend_from_slice(&[version, 0x00]);
                header_sent = true;
            }
            frame.extend_from_slice(&(n as u16).to_be_bytes());
            frame.extend_from_slice(&buf[..n]);
            client_write.write_all(&frame).await?;
            client_write.flush().await?;
            down_bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
    };

    let result: std::io::Result<()> = tokio::select! {
        res = uplink => res,
        res = downlink => res,
        _ = activity.wait_idle(UDP_IDLE_TIMEOUT) => {
            tracing::trace!(%target_addr, "VLESS UDP session idle timeout");
            Ok(())
        }
    };

    let _ = client_write.shutdown().await;
    result?;
    Ok((
        up_bytes.load(Ordering::Relaxed),
        down_bytes.load(Ordering::Relaxed),
    ))
}

async fn run_fallback<S>(
    mut client: S,
    recorded: &[u8],
    meta: &ConnectionMeta,
    fallback: &FallbackConfig,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let dest = fallback.dest.to_socket_target();
    let mut backend = TcpStream::connect(&dest)
        .await
        .with_context(|| format!("failed to connect to fallback destination '{dest}'"))?;
    let _ = backend.set_nodelay(true);

    if fallback.xver == 1 || fallback.xver == 2 {
        let header = crate::transport::proxy_proto::encode_proxy_protocol(
            fallback.xver,
            meta.peer_addr,
            meta.local_addr,
        );
        backend.write_all(&header).await?;
    }

    if !recorded.is_empty() {
        backend.write_all(recorded).await?;
    }

    let _ = copy_bidirectional_idle(&mut client, &mut backend, CONN_IDLE_TIMEOUT).await;
    Ok(())
}

/// Encodes a VLESS v0 client request header (used in tests and future client mode).
pub fn encode_request_header(uuid: &Uuid, flow: &str, command: &VlessCommand) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.push(VLESS_VERSION);
    out.extend_from_slice(uuid.as_bytes());

    if flow.is_empty() {
        out.push(0x00);
    } else {
        let flow_bytes = flow.as_bytes();
        let mut addons = Vec::with_capacity(flow_bytes.len() + 4);
        addons.push(0x0a); // field 1, wire type 2 (string)
        encode_varint(flow_bytes.len() as u64, &mut addons);
        addons.extend_from_slice(flow_bytes);
        if addons.len() > u8::MAX as usize {
            bail!("VLESS addons exceeds 255 bytes");
        }
        out.push(addons.len() as u8);
        out.extend_from_slice(&addons);
    }

    match command {
        VlessCommand::Tcp(dest) => {
            out.push(CMD_TCP);
            encode_port_and_address(dest, &mut out)?;
        }
        VlessCommand::Udp(dest) => {
            out.push(CMD_UDP);
            encode_port_and_address(dest, &mut out)?;
        }
        VlessCommand::Mux => {
            out.push(CMD_MUX);
        }
    }

    Ok(out)
}

fn encode_port_and_address(dest: &Destination, out: &mut Vec<u8>) -> Result<()> {
    out.extend_from_slice(&dest.port.to_be_bytes());
    match &dest.address {
        Address::Ipv4(ip) => {
            out.push(ADDR_TYPE_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        Address::Domain(d) => {
            let bytes = d.as_bytes();
            if bytes.len() > u8::MAX as usize {
                bail!("domain name exceeds 255 bytes");
            }
            out.push(ADDR_TYPE_DOMAIN);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
        Address::Ipv6(ip) => {
            out.push(ADDR_TYPE_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    Ok(())
}

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn roundtrip_vless_header_domain_and_addons() {
        let uuid = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
        let dest = Destination::tcp(Address::Domain("example.com".into()), 443);
        let raw =
            encode_request_header(&uuid, "xtls-rprx-vision", &VlessCommand::Tcp(dest.clone()))
                .unwrap();

        let mut clients = HashMap::new();
        clients.insert(
            *uuid.as_bytes(),
            VlessClient {
                uuid,
                email: "test@example.com".into(),
                level: 0,
                flow: String::new(),
            },
        );

        let mut cursor = Cursor::new(raw.clone());
        let mut recorded = Vec::new();
        let parsed = read_request_header(&mut cursor, &mut recorded, &clients)
            .await
            .unwrap();

        assert_eq!(parsed.version, 0);
        assert_eq!(parsed.uuid, *uuid.as_bytes());
        assert_eq!(parsed.flow, "xtls-rprx-vision");
        assert_eq!(parsed.command, VlessCommand::Tcp(dest));
        assert_eq!(recorded, raw);
    }

    #[tokio::test]
    async fn rejects_http_probe_after_first_byte() {
        let clients = HashMap::new();
        let probe = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mut cursor = Cursor::new(&probe[..]);
        let mut recorded = Vec::new();

        let err = read_request_header(&mut cursor, &mut recorded, &clients)
            .await
            .unwrap_err();
        assert!(matches!(err, VlessParseError::UnsupportedVersion(b'G')));
        assert_eq!(recorded, b"G");
    }

    #[tokio::test]
    async fn ipv4_mapped_ipv6_destination_is_normalized() {
        let uuid = Uuid::new_v4();
        let mapped: Ipv6Addr = "::ffff:127.0.0.1".parse().unwrap();
        let dest = Destination::tcp(Address::Ipv6(mapped), 22);
        let raw = encode_request_header(&uuid, "", &VlessCommand::Tcp(dest)).unwrap();

        let mut clients = HashMap::new();
        clients.insert(
            *uuid.as_bytes(),
            VlessClient {
                uuid,
                email: String::new(),
                level: 0,
                flow: String::new(),
            },
        );

        let mut recorded = Vec::new();
        let parsed = read_request_header(&mut Cursor::new(raw), &mut recorded, &clients)
            .await
            .unwrap();
        assert_eq!(
            parsed.command,
            VlessCommand::Tcp(Destination::tcp(
                Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1)),
                22
            ))
        );
    }

    #[tokio::test]
    async fn udp_relay_keeps_framing_when_downlink_interrupts_uplink() {
        use tokio::net::UdpSocket;

        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        relay_sock.connect(target_addr).await.unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();

        let (mut client, server_side) = tokio::io::duplex(4096);
        let relay = tokio::spawn(relay_vless_udp(
            server_side,
            0,
            crate::outbound::OutboundUdp::Direct(relay_sock),
            target_addr,
            TrafficCounter::default(),
        ));

        client.write_all(&[0x00]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        target.send_to(b"noise", relay_addr).await.unwrap();
        let mut resp = [0u8; 9];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0, 0, 0, 5, b'n', b'o', b'i', b's', b'e']);

        client.write_all(&[0x05]).await.unwrap();
        client.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 16];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), target.recv_from(&mut buf))
            .await
            .expect("uplink datagram lost")
            .unwrap();
        assert_eq!(&buf[..n], b"hello");

        drop(client);
        let (up, down) = relay.await.unwrap().unwrap();
        assert_eq!(up, 5);
        assert_eq!(down, 5);
    }
}
