//! HAProxy PROXY protocol v1 & v2 parser (for `acceptProxyProtocol`) and encoder (for `xver: 1/2`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{bail, Result};
use tokio::io::{AsyncRead, AsyncReadExt};

const PROXY_V2_SIG: &[u8; 12] = b"\r\n\r\n\x00\r\nQUIT\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyProtocolInfo {
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

/// Reads a PROXY protocol v1 or v2 header from `stream`.
/// Returns `Ok(Some(info))` for TCP4/TCP6 connections, or `Ok(None)` for LOCAL/UNKNOWN commands.
pub async fn read_proxy_protocol<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<Option<ProxyProtocolInfo>> {
    let mut sig = [0u8; 12];
    stream.read_exact(&mut sig).await?;

    if &sig == PROXY_V2_SIG {
        return read_v2(stream).await;
    }

    if sig.starts_with(b"PROXY ") {
        return read_v1(stream, &sig).await;
    }

    bail!("invalid PROXY protocol signature")
}

async fn read_v1<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial: &[u8; 12],
) -> Result<Option<ProxyProtocolInfo>> {
    // Max v1 header is 107 bytes including CRLF
    let mut line = Vec::with_capacity(108);
    line.extend_from_slice(initial);

    while !line.ends_with(b"\r\n") {
        if line.len() >= 108 {
            bail!("PROXY protocol v1 header exceeds 107 bytes");
        }
        let mut b = [0u8; 1];
        stream.read_exact(&mut b).await?;
        line.push(b[0]);
    }

    let text = std::str::from_utf8(&line[..line.len() - 2])?;
    let parts: Vec<&str> = text.split_whitespace().collect();
    if parts.len() < 2 || parts[0] != "PROXY" {
        bail!("malformed PROXY v1 line");
    }
    if parts[1] == "UNKNOWN" {
        return Ok(None);
    }
    if parts.len() != 6 {
        bail!("unexpected PROXY v1 field count: {}", parts.len());
    }
    let src_ip: IpAddr = parts[2].parse()?;
    let dst_ip: IpAddr = parts[3].parse()?;
    let src_port: u16 = parts[4].parse()?;
    let dst_port: u16 = parts[5].parse()?;
    Ok(Some(ProxyProtocolInfo {
        src: SocketAddr::new(src_ip, src_port),
        dst: SocketAddr::new(dst_ip, dst_port),
    }))
}

async fn read_v2<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Option<ProxyProtocolInfo>> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;

    let ver_cmd = hdr[0];
    if (ver_cmd & 0xf0) != 0x20 {
        bail!("invalid PROXY v2 version nibble: 0x{ver_cmd:02x}");
    }
    let cmd = ver_cmd & 0x0f;
    let fam_proto = hdr[1];
    let payload_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
    if payload_len > 4096 {
        bail!("PROXY v2 payload length too large: {payload_len}");
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        stream.read_exact(&mut payload).await?;
    }

    // cmd == 0 is LOCAL (health check)
    if cmd == 0 {
        return Ok(None);
    }
    if cmd != 1 {
        bail!("unsupported PROXY v2 command: {cmd}");
    }

    let family = fam_proto & 0xf0;
    match family {
        0x10 if payload.len() >= 12 => {
            // AF_INET
            let src_ip = Ipv4Addr::from(<[u8; 4]>::try_from(&payload[0..4]).unwrap());
            let dst_ip = Ipv4Addr::from(<[u8; 4]>::try_from(&payload[4..8]).unwrap());
            let src_port = u16::from_be_bytes([payload[8], payload[9]]);
            let dst_port = u16::from_be_bytes([payload[10], payload[11]]);
            Ok(Some(ProxyProtocolInfo {
                src: SocketAddr::new(IpAddr::V4(src_ip), src_port),
                dst: SocketAddr::new(IpAddr::V4(dst_ip), dst_port),
            }))
        }
        0x20 if payload.len() >= 36 => {
            // AF_INET6
            let src_ip = Ipv6Addr::from(<[u8; 16]>::try_from(&payload[0..16]).unwrap());
            let dst_ip = Ipv6Addr::from(<[u8; 16]>::try_from(&payload[16..32]).unwrap());
            let src_port = u16::from_be_bytes([payload[32], payload[33]]);
            let dst_port = u16::from_be_bytes([payload[34], payload[35]]);
            Ok(Some(ProxyProtocolInfo {
                src: SocketAddr::new(IpAddr::V6(src_ip), src_port),
                dst: SocketAddr::new(IpAddr::V6(dst_ip), dst_port),
            }))
        }
        _ => Ok(None),
    }
}

/// Encodes a PROXY protocol header for `xver = 1` or `xver = 2`. Returns empty `Vec` for `xver = 0`.
pub fn encode_proxy_protocol(xver: u8, peer: SocketAddr, local: SocketAddr) -> Vec<u8> {
    match xver {
        1 => match (peer.ip(), local.ip()) {
            (IpAddr::V4(s), IpAddr::V4(d)) => format!(
                "PROXY TCP4 {} {} {} {}\r\n",
                s,
                d,
                peer.port(),
                local.port()
            )
            .into_bytes(),
            (IpAddr::V6(s), IpAddr::V6(d)) => format!(
                "PROXY TCP6 {} {} {} {}\r\n",
                s,
                d,
                peer.port(),
                local.port()
            )
            .into_bytes(),
            _ => b"PROXY UNKNOWN\r\n".to_vec(),
        },
        2 => {
            let mut out = Vec::with_capacity(52);
            out.extend_from_slice(PROXY_V2_SIG);
            out.push(0x21); // v2 + PROXY
            match (peer.ip(), local.ip()) {
                (IpAddr::V4(s), IpAddr::V4(d)) => {
                    out.push(0x11); // AF_INET + STREAM
                    out.extend_from_slice(&12u16.to_be_bytes());
                    out.extend_from_slice(&s.octets());
                    out.extend_from_slice(&d.octets());
                    out.extend_from_slice(&peer.port().to_be_bytes());
                    out.extend_from_slice(&local.port().to_be_bytes());
                }
                (IpAddr::V6(s), IpAddr::V6(d)) => {
                    out.push(0x21); // AF_INET6 + STREAM
                    out.extend_from_slice(&36u16.to_be_bytes());
                    out.extend_from_slice(&s.octets());
                    out.extend_from_slice(&d.octets());
                    out.extend_from_slice(&peer.port().to_be_bytes());
                    out.extend_from_slice(&local.port().to_be_bytes());
                }
                _ => {
                    out.push(0x00); // UNSPEC
                    out.extend_from_slice(&0u16.to_be_bytes());
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn roundtrip_proxy_v1_and_v2() {
        let src: SocketAddr = "203.0.113.5:54321".parse().unwrap();
        let dst: SocketAddr = "198.51.100.10:443".parse().unwrap();

        let v1 = encode_proxy_protocol(1, src, dst);
        let parsed_v1 = read_proxy_protocol(&mut Cursor::new(v1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parsed_v1.src, src);
        assert_eq!(parsed_v1.dst, dst);

        let v2 = encode_proxy_protocol(2, src, dst);
        let parsed_v2 = read_proxy_protocol(&mut Cursor::new(v2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parsed_v2.src, src);
        assert_eq!(parsed_v2.dst, dst);
    }
}
