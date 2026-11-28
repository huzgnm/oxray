use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use uuid::Uuid;

use crate::config::{VlessFallbackConfig, VlessInboundSettings};
use crate::net::addr::{Address, Destination};
use crate::protocol::vision::{relay_vless_vision, FLOW_VISION, FLOW_VISION_UDP443};
use crate::router::Router;
use crate::transport::ConnectionMeta;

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

#[derive(Debug, Clone)]
pub struct VlessHandler {
    pub tag: String,
    clients: HashMap<[u8; 16], VlessClient>,
    fallbacks: Vec<VlessFallbackConfig>,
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
    pub fn from_settings(tag: String, settings: VlessInboundSettings) -> Result<Self> {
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
            clients,
            fallbacks: settings.fallbacks,
        })
    }

    pub fn authenticate(&self, uuid_bytes: &[u8; 16]) -> Option<&VlessClient> {
        self.clients.get(uuid_bytes)
    }

    /// Selects the most specific fallback matching TLS SNI (`name`) and `alpn`,
    /// following Xray-core's fallback priority order.
    pub fn select_fallback(&self, meta: &ConnectionMeta) -> Option<&VlessFallbackConfig> {
        if self.fallbacks.is_empty() {
            return None;
        }
        let sni = meta.sni.as_deref().unwrap_or("");
        let alpn = meta.alpn.as_deref().unwrap_or("");

        // 1. Exact name + exact alpn
        if !sni.is_empty() && !alpn.is_empty() {
            if let Some(fb) = self
                .fallbacks
                .iter()
                .find(|f| f.name.eq_ignore_ascii_case(sni) && f.alpn == alpn && f.path.is_empty())
            {
                return Some(fb);
            }
        }
        // 2. Exact name + default alpn
        if !sni.is_empty() {
            if let Some(fb) = self.fallbacks.iter().find(|f| {
                f.name.eq_ignore_ascii_case(sni) && f.alpn.is_empty() && f.path.is_empty()
            }) {
                return Some(fb);
            }
        }
        // 3. Default name + exact alpn
        if !alpn.is_empty() {
            if let Some(fb) = self
                .fallbacks
                .iter()
                .find(|f| f.name.is_empty() && f.alpn == alpn && f.path.is_empty())
            {
                return Some(fb);
            }
        }
        // 4. Default fallback
        self.fallbacks
            .iter()
            .find(|f| f.name.is_empty() && f.alpn.is_empty() && f.path.is_empty())
            .or_else(|| self.fallbacks.first())
    }

    pub async fn handle_connection<S>(
        &self,
        mut stream: S,
        meta: ConnectionMeta,
        router: Arc<Router>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut recorded = Vec::with_capacity(64);
        let header = match read_request_header(&mut stream, &mut recorded, &self.clients).await {
            Ok(h) => h,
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

        let client = self
            .authenticate(&header.uuid)
            .ok_or_else(|| anyhow!("authenticated client disappeared"))?;

        let use_vision = matches!(header.flow.as_str(), FLOW_VISION | FLOW_VISION_UDP443);

        if use_vision && !client.flow.is_empty() && client.flow != header.flow {
            tracing::debug!(
                inbound = %self.tag,
                user = %client.email,
                configured_flow = %client.flow,
                requested_flow = %header.flow,
                "client requested different Vision flow variant"
            );
        }

        match header.command {
            VlessCommand::Tcp(dest) => {
                let outbound = router.route(&self.tag, &dest);
                tracing::info!(
                    inbound = %self.tag,
                    user = %client.email,
                    peer = %meta.peer_addr,
                    dest = %dest,
                    outbound = %outbound.tag(),
                    vision = use_vision,
                    "accepted VLESS TCP"
                );

                let mut remote = outbound.dial_tcp(&dest).await?;

                if use_vision {
                    if !meta.is_tls_or_reality {
                        bail!("XTLS-Vision requires outer TLS or REALITY transport");
                    }
                    let (up, down) =
                        relay_vless_vision(stream, remote, header.uuid, header.version).await?;
                    tracing::debug!(
                        inbound = %self.tag,
                        user = %client.email,
                        dest = %dest,
                        up_bytes = up,
                        down_bytes = down,
                        "closed VLESS Vision TCP session"
                    );
                } else {
                    // Send VLESS v0 response header (version=0x00, addons_len=0x00)
                    stream.write_all(&[header.version, 0x00]).await?;
                    stream.flush().await?;

                    let (up, down) =
                        tokio::io::copy_bidirectional(&mut stream, &mut remote).await?;
                    tracing::debug!(
                        inbound = %self.tag,
                        user = %client.email,
                        dest = %dest,
                        up_bytes = up,
                        down_bytes = down,
                        "closed VLESS TCP session"
                    );
                }
            }
            VlessCommand::Udp(dest) => {
                // XTLS-Vision blocks UDP/443 (QUIC) unless client explicitly uses `xtls-rprx-vision-udp443`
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
                relay_vless_udp(stream, header.version, udp_socket, target_addr).await?;
                tracing::debug!(
                    inbound = %self.tag,
                    user = %client.email,
                    dest = %dest,
                    "closed VLESS UDP session"
                );
            }
            VlessCommand::Mux => {
                bail!("VLESS Mux (0x03) is not supported yet");
            }
        }

        Ok(())
    }
}

/// Reads and validates a VLESS v0 request header, recording every consumed byte in `recorded`
/// so that fallback forwarding can replay the exact raw stream transparently.
pub async fn read_request_header<S>(
    stream: &mut S,
    recorded: &mut Vec<u8>,
    clients: &HashMap<[u8; 16], VlessClient>,
) -> std::result::Result<VlessRequestHeader, VlessParseError>
where
    S: AsyncRead + Unpin,
{
    let mut version_buf = [0u8; 1];
    read_exact_recorded(stream, recorded, &mut version_buf).await?;
    let version = version_buf[0];
    if version != VLESS_VERSION {
        return Err(VlessParseError::UnsupportedVersion(version));
    }

    let mut uuid_bytes = [0u8; 16];
    read_exact_recorded(stream, recorded, &mut uuid_bytes).await?;
    if !clients.contains_key(&uuid_bytes) {
        return Err(VlessParseError::UnauthorizedUuid(Uuid::from_bytes(
            uuid_bytes,
        )));
    }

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

    Ok(VlessRequestHeader {
        version,
        uuid: uuid_bytes,
        flow,
        command,
    })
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
            Address::Ipv6(Ipv6Addr::from(ip))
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

/// Extracts protobuf field 1 (`string Flow`) from VLESS `Addons` bytes without external protobuf runtime.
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
    udp_socket: tokio::net::UdpSocket,
    target_addr: std::net::SocketAddr,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_read, mut client_write) = tokio::io::split(stream);
    let mut recv_buf = vec![0u8; 65535];
    let mut send_buf = vec![0u8; 65535];
    let mut header_sent = false;
    let mut len_buf = [0u8; 2];

    loop {
        let timeout = tokio::time::sleep(UDP_IDLE_TIMEOUT);
        tokio::pin!(timeout);

        tokio::select! {
            _ = &mut timeout => {
                tracing::trace!(%target_addr, "VLESS UDP session idle timeout");
                break;
            }
            read_res = client_read.read_exact(&mut len_buf) => {
                match read_res {
                    Ok(_) => {
                        let pkt_len = u16::from_be_bytes(len_buf) as usize;
                        if pkt_len == 0 {
                            continue;
                        }
                        client_read.read_exact(&mut send_buf[..pkt_len]).await?;
                        udp_socket.send(&send_buf[..pkt_len]).await?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            udp_res = udp_socket.recv(&mut recv_buf) => {
                let n = udp_res?;
                if n > u16::MAX as usize {
                    continue;
                }
                if !header_sent {
                    client_write.write_all(&[version, 0x00]).await?;
                    header_sent = true;
                }
                client_write.write_all(&(n as u16).to_be_bytes()).await?;
                client_write.write_all(&recv_buf[..n]).await?;
                client_write.flush().await?;
            }
        }
    }

    let _ = client_write.shutdown().await;
    Ok(())
}

async fn run_fallback<S>(
    mut client: S,
    recorded: &[u8],
    meta: &ConnectionMeta,
    fallback: &VlessFallbackConfig,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let dest = fallback.dest.to_socket_target();
    let mut backend = TcpStream::connect(&dest)
        .await
        .with_context(|| format!("failed to connect to fallback destination '{dest}'"))?;
    let _ = backend.set_nodelay(true);

    if fallback.xver == 1 {
        let header = build_proxy_protocol_v1(meta);
        backend.write_all(header.as_bytes()).await?;
    }

    if !recorded.is_empty() {
        backend.write_all(recorded).await?;
    }

    let _ = tokio::io::copy_bidirectional(&mut client, &mut backend).await;
    Ok(())
}

fn build_proxy_protocol_v1(meta: &ConnectionMeta) -> String {
    match (meta.peer_addr.ip(), meta.local_addr.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => format!(
            "PROXY TCP4 {} {} {} {}\r\n",
            src,
            dst,
            meta.peer_addr.port(),
            meta.local_addr.port()
        ),
        (IpAddr::V6(src), IpAddr::V6(dst)) => format!(
            "PROXY TCP6 {} {} {} {}\r\n",
            src,
            dst,
            meta.peer_addr.port(),
            meta.local_addr.port()
        ),
        _ => "PROXY UNKNOWN\r\n".to_string(),
    }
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
}
