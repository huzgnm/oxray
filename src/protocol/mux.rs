//! Xray Mux.Cool (`v1.mux.cool`, VLESS command `0x03`) stream multiplexer.
//! Supports multiplexing concurrent TCP and UDP sub-sessions (including XUDP global IDs)
//! over a single VLESS connection.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::net::addr::{Address, Destination, Network};
use crate::router::Router;
use crate::stats::StatsRegistry;

pub const MUX_STATUS_NEW: u8 = 0x01;
pub const MUX_STATUS_KEEP: u8 = 0x02;
pub const MUX_STATUS_END: u8 = 0x03;
pub const MUX_STATUS_KEEPALIVE: u8 = 0x04;

pub const MUX_OPT_DATA: u8 = 0x01;
pub const MUX_OPT_ERROR: u8 = 0x02;

const MUX_NET_TCP: u8 = 0x01;
const MUX_NET_UDP: u8 = 0x02;

const MUX_ADDR_IPV4: u8 = 0x01;
const MUX_ADDR_DOMAIN: u8 = 0x02;
const MUX_ADDR_IPV6: u8 = 0x03;

const MUX_SESSION_IDLE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxFrameMeta {
    pub session_id: u16,
    pub status: u8,
    pub option: u8,
    pub dest: Option<Destination>,
    pub global_id: Option<[u8; 8]>,
}

/// Runs a VLESS Mux (`0x03`) session loop, multiplexing sub-sessions over `stream`.
pub async fn handle_vless_mux<S>(
    stream: S,
    vless_version: u8,
    inbound_tag: &str,
    user_email: &str,
    router: Arc<Router>,
    stats: Option<Arc<StatsRegistry>>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut client_read, mut client_write) = tokio::io::split(stream);

    // Send VLESS v0 response header [version, 0x00] before downlink Mux frames
    client_write.write_all(&[vless_version, 0x00]).await?;
    client_write.flush().await?;

    let (down_tx, mut down_rx) = mpsc::channel::<Vec<u8>>(128);

    // Writer task serializes all Mux downlink frames onto the VLESS stream
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = down_rx.recv().await {
            if client_write.write_all(&frame).await.is_err() {
                break;
            }
            if client_write.flush().await.is_err() {
                break;
            }
        }
        let _ = client_write.shutdown().await;
    });

    let mut sessions: HashMap<u16, mpsc::Sender<Vec<u8>>> = HashMap::new();

    loop {
        let meta = match read_mux_frame_meta(&mut client_read).await {
            Ok(Some(m)) => m,
            Ok(None) => break,
            Err(e) => {
                tracing::debug!(inbound = %inbound_tag, user = %user_email, error = %e, "Mux frame read error");
                break;
            }
        };

        let payload = if (meta.option & MUX_OPT_DATA) != 0 {
            let mut len_buf = [0u8; 2];
            if client_read.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let dlen = u16::from_be_bytes(len_buf) as usize;
            let mut data = vec![0u8; dlen];
            if dlen > 0 && client_read.read_exact(&mut data).await.is_err() {
                break;
            }
            Some(data)
        } else {
            None
        };

        match meta.status {
            MUX_STATUS_NEW => {
                let Some(dest) = meta.dest else {
                    continue;
                };
                let outbound = router.route(inbound_tag, &dest);
                let sid = meta.session_id;
                let (sess_tx, sess_rx) = mpsc::channel::<Vec<u8>>(64);
                sessions.insert(sid, sess_tx.clone());

                if let Some(init_data) = payload {
                    if !init_data.is_empty() {
                        let _ = sess_tx.try_send(init_data);
                    }
                }

                let down_tx_c = down_tx.clone();
                let inbound_owned = inbound_tag.to_string();
                let email_owned = user_email.to_string();
                let stats_c = stats.clone();

                tokio::spawn(async move {
                    run_mux_subsession(
                        sid,
                        dest,
                        outbound,
                        sess_rx,
                        down_tx_c,
                        inbound_owned,
                        email_owned,
                        stats_c,
                    )
                    .await;
                });
            }
            MUX_STATUS_KEEP => {
                if let Some(data) = payload {
                    if !data.is_empty() {
                        if let Some(tx) = sessions.get(&meta.session_id) {
                            if tx.send(data).await.is_err() {
                                sessions.remove(&meta.session_id);
                            }
                        }
                    }
                }
            }
            MUX_STATUS_END => {
                sessions.remove(&meta.session_id);
            }
            MUX_STATUS_KEEPALIVE => {
                // Reply with a KeepAlive frame
                let ka = encode_mux_frame(meta.session_id, MUX_STATUS_KEEPALIVE, 0, None, None);
                let _ = down_tx.send(ka).await;
            }
            _ => {}
        }
    }

    drop(sessions);
    drop(down_tx);
    let _ = writer_task.await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_mux_subsession(
    session_id: u16,
    dest: Destination,
    outbound: Arc<crate::outbound::Outbound>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    down_tx: mpsc::Sender<Vec<u8>>,
    inbound_tag: String,
    user_email: String,
    stats: Option<Arc<StatsRegistry>>,
) {
    let mut up_total = 0u64;
    let mut down_total = 0u64;

    match dest.network {
        Network::Tcp => {
            let Ok(remote) = outbound.dial_tcp(&dest).await else {
                let end = encode_mux_frame(session_id, MUX_STATUS_END, MUX_OPT_ERROR, None, None);
                let _ = down_tx.send(end).await;
                return;
            };
            let (mut r_read, mut r_write) = tokio::io::split(remote);
            let down_tx_r = down_tx.clone();

            let uplink = async {
                let mut u = 0u64;
                while let Some(data) = rx.recv().await {
                    if r_write.write_all(&data).await.is_err() {
                        break;
                    }
                    let _ = r_write.flush().await;
                    u += data.len() as u64;
                }
                let _ = r_write.shutdown().await;
                u
            };

            let downlink = async {
                let mut d = 0u64;
                let mut buf = [0u8; 16384];
                loop {
                    match r_read.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let frame = encode_mux_frame(
                                session_id,
                                MUX_STATUS_KEEP,
                                MUX_OPT_DATA,
                                None,
                                Some(&buf[..n]),
                            );
                            if down_tx_r.send(frame).await.is_err() {
                                break;
                            }
                            d += n as u64;
                        }
                    }
                }
                d
            };

            let (u, d) = tokio::join!(uplink, downlink);
            up_total = u;
            down_total = d;
        }
        Network::Udp => {
            let Ok((udp, _)) = outbound.dial_udp(&dest).await else {
                let end = encode_mux_frame(session_id, MUX_STATUS_END, MUX_OPT_ERROR, None, None);
                let _ = down_tx.send(end).await;
                return;
            };
            let mut recv_buf = vec![0u8; u16::MAX as usize];
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(MUX_SESSION_IDLE) => break,
                    pkt = rx.recv() => {
                        let Some(data) = pkt else { break };
                        if udp.send(&data).await.is_err() {
                            break;
                        }
                        up_total += data.len() as u64;
                    }
                    res = udp.recv(&mut recv_buf) => {
                        match res {
                            Ok(n) => {
                                let frame = encode_mux_frame(
                                    session_id,
                                    MUX_STATUS_KEEP,
                                    MUX_OPT_DATA,
                                    Some(&dest),
                                    Some(&recv_buf[..n]),
                                );
                                if down_tx.send(frame).await.is_err() {
                                    break;
                                }
                                down_total += n as u64;
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => continue,
                            Err(_) => break,
                        }
                    }
                }
            }
        }
    }

    let end = encode_mux_frame(session_id, MUX_STATUS_END, 0, None, None);
    let _ = down_tx.send(end).await;

    if let Some(s) = stats {
        s.record_traffic(
            &inbound_tag,
            Some(&user_email),
            outbound.tag(),
            up_total,
            down_total,
        );
    }
}

pub async fn read_mux_frame_meta<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<MuxFrameMeta>> {
    let mut len_buf = [0u8; 2];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let meta_len = u16::from_be_bytes(len_buf) as usize;
    if meta_len < 4 {
        bail!("Mux metadata length {meta_len} < 4");
    }
    let mut buf = vec![0u8; meta_len];
    reader.read_exact(&mut buf).await?;

    let session_id = u16::from_be_bytes([buf[0], buf[1]]);
    let status = buf[2];
    let option = buf[3];

    let mut dest = None;
    let mut global_id = None;

    if buf.len() > 4 {
        let mut pos = 4;
        let net = match buf[pos] {
            MUX_NET_TCP => Network::Tcp,
            MUX_NET_UDP => Network::Udp,
            other => bail!("unsupported Mux network 0x{other:02x}"),
        };
        pos += 1;
        if pos + 3 > buf.len() {
            bail!("truncated Mux destination");
        }
        let port = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        pos += 2;
        let atyp = buf[pos];
        pos += 1;
        let addr = match atyp {
            MUX_ADDR_IPV4 => {
                if pos + 4 > buf.len() {
                    bail!("truncated Mux IPv4");
                }
                let ip: [u8; 4] = buf[pos..pos + 4].try_into().unwrap();
                pos += 4;
                Address::Ipv4(Ipv4Addr::from(ip))
            }
            MUX_ADDR_DOMAIN => {
                if pos >= buf.len() {
                    bail!("truncated Mux domain len");
                }
                let dlen = buf[pos] as usize;
                pos += 1;
                if pos + dlen > buf.len() {
                    bail!("truncated Mux domain");
                }
                let s = std::str::from_utf8(&buf[pos..pos + dlen])?.to_string();
                pos += dlen;
                Address::Domain(s)
            }
            MUX_ADDR_IPV6 => {
                if pos + 16 > buf.len() {
                    bail!("truncated Mux IPv6");
                }
                let ip: [u8; 16] = buf[pos..pos + 16].try_into().unwrap();
                pos += 16;
                let v6 = Ipv6Addr::from(ip);
                match v6.to_ipv4_mapped() {
                    Some(v4) => Address::Ipv4(v4),
                    None => Address::Ipv6(v6),
                }
            }
            other => bail!("unsupported Mux address type 0x{other:02x}"),
        };
        dest = Some(Destination {
            address: addr,
            port,
            network: net,
        });

        // Optional 8-byte XUDP GlobalID
        if buf.len() - pos == 8 {
            let mut gid = [0u8; 8];
            gid.copy_from_slice(&buf[pos..pos + 8]);
            global_id = Some(gid);
        }
    }

    Ok(Some(MuxFrameMeta {
        session_id,
        status,
        option,
        dest,
        global_id,
    }))
}

/// Encodes a single Mux.Cool frame (metadata + optional length-prefixed payload).
pub fn encode_mux_frame(
    session_id: u16,
    status: u8,
    option: u8,
    dest: Option<&Destination>,
    data: Option<&[u8]>,
) -> Vec<u8> {
    let mut meta = Vec::with_capacity(32);
    meta.extend_from_slice(&session_id.to_be_bytes());
    meta.push(status);
    meta.push(option);

    if let Some(d) = dest {
        meta.push(match d.network {
            Network::Tcp => MUX_NET_TCP,
            Network::Udp => MUX_NET_UDP,
        });
        meta.extend_from_slice(&d.port.to_be_bytes());
        match &d.address {
            Address::Ipv4(ip) => {
                meta.push(MUX_ADDR_IPV4);
                meta.extend_from_slice(&ip.octets());
            }
            Address::Domain(dom) => {
                meta.push(MUX_ADDR_DOMAIN);
                meta.push(dom.len() as u8);
                meta.extend_from_slice(dom.as_bytes());
            }
            Address::Ipv6(ip) => {
                meta.push(MUX_ADDR_IPV6);
                meta.extend_from_slice(&ip.octets());
            }
        }
    }

    let mut out = Vec::with_capacity(2 + meta.len() + data.map(|d| 2 + d.len()).unwrap_or(0));
    out.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    out.extend_from_slice(&meta);
    if let Some(payload) = data {
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn roundtrip_mux_new_frame_with_destination() {
        let dest = Destination::tcp(Address::Domain("example.com".into()), 443);
        let raw = encode_mux_frame(7, MUX_STATUS_NEW, MUX_OPT_DATA, Some(&dest), Some(b"abc"));
        let mut cursor = Cursor::new(raw);
        let meta = read_mux_frame_meta(&mut cursor).await.unwrap().unwrap();
        assert_eq!(meta.session_id, 7);
        assert_eq!(meta.status, MUX_STATUS_NEW);
        assert_eq!(meta.option, MUX_OPT_DATA);
        assert_eq!(meta.dest, Some(dest));
        let mut len_buf = [0u8; 2];
        cursor.read_exact(&mut len_buf).await.unwrap();
        assert_eq!(u16::from_be_bytes(len_buf), 3);
    }
}
