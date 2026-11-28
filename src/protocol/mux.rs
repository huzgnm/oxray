//! Mux.Cool server (VLESS command `0x03`), including the XUDP extension.
//!
//! Xray clients send UDP this way whenever XUDP is on (the default) and always when the flow is
//! XTLS Vision; users who enable `mux` in the client also send TCP this way. Wire format follows
//! Xray-core's `common/mux` (`frame.go`, `server.go`):
//!
//! ```text
//! frame    = meta_len:u16 meta [data_len:u16 data]   (data present when option & 0x01)
//! meta     = session_id:u16 status:u8 option:u8 [network:u8 port:u16 addr]
//! status   = 0x01 New | 0x02 Keep | 0x03 End | 0x04 KeepAlive
//! network  = 0x01 TCP | 0x02 UDP
//! addr     = 0x01 IPv4(4) | 0x02 domain(len:u8 + bytes) | 0x03 IPv6(16)
//! ```
//!
//! XUDP adds the packet's address to UDP `Keep` frames (both directions) and an 8-byte global
//! ID after the address of a UDP `New` frame, which lets each packet go to its own destination.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{bail, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::net::addr::{Address, Destination, Network};
use crate::net::idle::{ActivityTimer, CONN_IDLE_TIMEOUT};
use crate::outbound::Outbound;
use crate::router::Router;

const STATUS_NEW: u8 = 0x01;
const STATUS_KEEP: u8 = 0x02;
const STATUS_END: u8 = 0x03;
const STATUS_KEEP_ALIVE: u8 = 0x04;

const OPTION_DATA: u8 = 0x01;
const OPTION_ERROR: u8 = 0x02;

const NETWORK_TCP: u8 = 0x01;
const NETWORK_UDP: u8 = 0x02;

const MAX_META_LEN: usize = 512;
const MAX_SESSIONS: usize = 128;
const UDP_SESSION_IDLE: std::time::Duration = std::time::Duration::from_secs(60);

/// Parsed frame metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameMeta {
    pub session_id: u16,
    pub status: u8,
    pub option: u8,
    pub target: Option<Destination>,
}

fn parse_address(b: &[u8]) -> io::Result<(Address, u16, usize)> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "truncated mux address");
    if b.len() < 3 {
        return Err(bad());
    }
    let port = u16::from_be_bytes([b[0], b[1]]);
    let (addr, used) = match b[2] {
        0x01 => {
            let ip: [u8; 4] = b.get(3..7).ok_or_else(bad)?.try_into().unwrap();
            (Address::Ipv4(Ipv4Addr::from(ip)), 7)
        }
        0x02 => {
            let len = *b.get(3).ok_or_else(bad)? as usize;
            let raw = b.get(4..4 + len).ok_or_else(bad)?;
            let domain = String::from_utf8(raw.to_vec())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad mux domain"))?;
            (Address::Domain(domain), 4 + len)
        }
        0x03 => {
            let ip: [u8; 16] = b.get(3..19).ok_or_else(bad)?.try_into().unwrap();
            let v6 = Ipv6Addr::from(ip);
            match v6.to_ipv4_mapped() {
                Some(v4) => (Address::Ipv4(v4), 19),
                None => (Address::Ipv6(v6), 19),
            }
        }
        t => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown mux address type {t}"),
            ))
        }
    };
    Ok((addr, port, used))
}

fn encode_address(out: &mut Vec<u8>, addr: &Address, port: u16) {
    out.extend_from_slice(&port.to_be_bytes());
    match addr {
        Address::Ipv4(ip) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        Address::Domain(d) => {
            out.push(0x02);
            out.push(d.len() as u8);
            out.extend_from_slice(d.as_bytes());
        }
        Address::Ipv6(ip) => {
            out.push(0x03);
            out.extend_from_slice(&ip.octets());
        }
    }
}

/// Port of `FrameMetadata.UnmarshalFromBuffer`.
pub fn parse_meta(b: &[u8]) -> io::Result<FrameMeta> {
    if b.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short mux metadata",
        ));
    }
    let session_id = u16::from_be_bytes([b[0], b[1]]);
    let status = b[2];
    let option = b[3];
    let mut target = None;
    if status == STATUS_NEW || (status == STATUS_KEEP && b.len() > 4) {
        if b.len() < 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short mux target",
            ));
        }
        let network = b[4];
        let (addr, port, _) = parse_address(&b[5..])?;
        target = Some(match network {
            NETWORK_TCP => Destination::tcp(addr, port),
            NETWORK_UDP => Destination::udp(addr, port),
            n => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown mux network {n}"),
                ))
            }
        });
    }
    Ok(FrameMeta {
        session_id,
        status,
        option,
        target,
    })
}

/// Encodes a frame. `udp_addr` is the XUDP packet address carried by `Keep` frames.
pub fn encode_frame(
    session_id: u16,
    status: u8,
    option: u8,
    target: Option<&Destination>,
    data: Option<&[u8]>,
) -> Vec<u8> {
    let mut meta = Vec::with_capacity(32);
    meta.extend_from_slice(&session_id.to_be_bytes());
    meta.push(status);
    meta.push(option | if data.is_some() { OPTION_DATA } else { 0 });
    if let Some(t) = target {
        meta.push(match t.network {
            Network::Tcp => NETWORK_TCP,
            Network::Udp => NETWORK_UDP,
        });
        encode_address(&mut meta, &t.address, t.port);
    }
    let mut out = Vec::with_capacity(4 + meta.len() + data.map_or(0, |d| d.len()));
    out.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    out.extend_from_slice(&meta);
    if let Some(d) = data {
        out.extend_from_slice(&(d.len() as u16).to_be_bytes());
        out.extend_from_slice(d);
    }
    out
}

fn socket_dest(sa: SocketAddr) -> Destination {
    let addr = match sa.ip() {
        IpAddr::V4(v4) => Address::Ipv4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => Address::Ipv4(v4),
            None => Address::Ipv6(v6),
        },
    };
    Destination::udp(addr, sa.port())
}

enum Session {
    Tcp {
        uplink: mpsc::Sender<Vec<u8>>,
        task: JoinHandle<()>,
    },
    Udp {
        socket: Arc<UdpSession>,
        task: JoinHandle<()>,
    },
}

impl Session {
    fn abort(&self) {
        match self {
            Session::Tcp { task, .. } | Session::Udp { task, .. } => task.abort(),
        }
    }

    fn is_closed(&self) -> bool {
        match self {
            Session::Tcp { task, .. } => task.is_finished(),
            Session::Udp { socket, task } => {
                task.is_finished() || socket.closed.load(Ordering::Relaxed)
            }
        }
    }
}

struct UdpSession {
    v4: UdpSocket,
    v6: Option<UdpSocket>,
    default_dest: Destination,
    inbound_tag: String,
    router: Arc<Router>,
    activity: ActivityTimer,
    closed: AtomicBool,
}

impl UdpSession {
    /// Sends one datagram, routing each packet on its own destination so XUDP cannot reach
    /// what routing blocks for the session target.
    async fn send(&self, dest: Option<Destination>, data: &[u8]) {
        let dest = dest.unwrap_or_else(|| self.default_dest.clone());
        let outbound = self.router.route(&self.inbound_tag, &dest);
        let Outbound::Freedom(freedom) = outbound.as_ref() else {
            tracing::debug!(dest = %dest, outbound = %outbound.tag(), "mux: UDP packet dropped by routing");
            return;
        };
        let target = match freedom.resolve(&dest).await {
            Ok(addrs) => addrs[0],
            Err(e) => {
                tracing::debug!(dest = %dest, error = %e, "mux: UDP resolve failed");
                return;
            }
        };
        let socket = match target {
            SocketAddr::V4(_) => &self.v4,
            SocketAddr::V6(_) => match &self.v6 {
                Some(s) => s,
                None => return,
            },
        };
        self.activity.touch();
        if let Err(e) = socket.send_to(data, target).await {
            tracing::debug!(%target, error = %e, "mux: UDP send failed");
        }
    }
}

type FrameTx = mpsc::Sender<Vec<u8>>;

/// Serves Mux.Cool frames on `stream` until the client closes it.
/// `allow_tcp` is false under XTLS Vision, matching Xray, which refuses TCP inside Vision mux.
pub async fn serve_mux<S>(
    stream: S,
    inbound_tag: String,
    user: String,
    router: Arc<Router>,
    allow_tcp: bool,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (frame_tx, mut frame_rx) = mpsc::channel::<Vec<u8>>(256);

    let writer_task = tokio::spawn(async move {
        while let Some(frame) = frame_rx.recv().await {
            if writer.write_all(&frame).await.is_err() {
                break;
            }
            if frame_rx.is_empty() && writer.flush().await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });

    let mut sessions: HashMap<u16, Session> = HashMap::new();
    let result = read_frames(
        &mut reader,
        &mut sessions,
        &frame_tx,
        &inbound_tag,
        &user,
        &router,
        allow_tcp,
    )
    .await;

    for (_, s) in sessions.drain() {
        s.abort();
    }
    drop(frame_tx);
    let _ = writer_task.await;
    result
}

async fn read_frames<R: AsyncRead + Unpin>(
    reader: &mut R,
    sessions: &mut HashMap<u16, Session>,
    frame_tx: &FrameTx,
    inbound_tag: &str,
    user: &str,
    router: &Arc<Router>,
    allow_tcp: bool,
) -> Result<()> {
    let mut meta_buf = [0u8; MAX_META_LEN];
    loop {
        let mut len_buf = [0u8; 2];
        match reader.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        let meta_len = u16::from_be_bytes(len_buf) as usize;
        if meta_len > MAX_META_LEN {
            bail!("mux: metadata length {meta_len} too large");
        }
        reader.read_exact(&mut meta_buf[..meta_len]).await?;
        let raw_meta = &meta_buf[..meta_len];
        let meta = parse_meta(raw_meta)?;

        let data = if meta.option & OPTION_DATA != 0 {
            reader.read_exact(&mut len_buf).await?;
            let mut data = vec![0u8; u16::from_be_bytes(len_buf) as usize];
            reader.read_exact(&mut data).await?;
            Some(data)
        } else {
            None
        };

        sessions.retain(|_, s| !s.is_closed());

        match meta.status {
            STATUS_NEW => {
                let Some(target) = meta.target.clone() else {
                    continue;
                };
                if let Some(old) = sessions.remove(&meta.session_id) {
                    old.abort();
                }
                if sessions.len() >= MAX_SESSIONS {
                    send_end(frame_tx, meta.session_id, true).await;
                    continue;
                }
                tracing::info!(inbound = %inbound_tag, user = %user, dest = %target, session = meta.session_id, "mux: new session");
                let session = match target.network {
                    Network::Tcp if !allow_tcp => {
                        tracing::debug!(dest = %target, "mux: TCP session refused under XTLS Vision");
                        send_end(frame_tx, meta.session_id, true).await;
                        continue;
                    }
                    Network::Tcp => open_tcp(
                        meta.session_id,
                        target,
                        data,
                        frame_tx.clone(),
                        inbound_tag,
                        router,
                    ),
                    Network::Udp => {
                        match open_udp(
                            meta.session_id,
                            target,
                            frame_tx.clone(),
                            inbound_tag,
                            router,
                        )
                        .await
                        {
                            Ok((socket, task)) => {
                                if let Some(d) = data {
                                    socket.send(None, &d).await;
                                }
                                Session::Udp { socket, task }
                            }
                            Err(e) => {
                                tracing::debug!(error = %e, "mux: UDP session failed");
                                send_end(frame_tx, meta.session_id, true).await;
                                continue;
                            }
                        }
                    }
                };
                sessions.insert(meta.session_id, session);
            }
            STATUS_KEEP => {
                let Some(data) = data else { continue };
                match sessions.get(&meta.session_id) {
                    Some(Session::Tcp { uplink, .. }) => {
                        if uplink.send(data).await.is_err() {
                            sessions.remove(&meta.session_id);
                            send_end(frame_tx, meta.session_id, false).await;
                        }
                    }
                    Some(Session::Udp { socket, .. }) => {
                        // XUDP: the packet may name its own destination.
                        let dest = meta.target.filter(|t| t.network == Network::Udp);
                        socket.send(dest, &data).await;
                    }
                    None => send_end(frame_tx, meta.session_id, false).await,
                }
            }
            STATUS_END => {
                if let Some(s) = sessions.remove(&meta.session_id) {
                    match s {
                        // Dropping the uplink sender lets the TCP task half-close and finish.
                        Session::Tcp { .. } => {}
                        Session::Udp { task, .. } => task.abort(),
                    }
                }
            }
            STATUS_KEEP_ALIVE => {}
            other => bail!("mux: unknown session status {other}"),
        }
    }
}

async fn send_end(frame_tx: &FrameTx, session_id: u16, error: bool) {
    let option = if error { OPTION_ERROR } else { 0 };
    let _ = frame_tx
        .send(encode_frame(session_id, STATUS_END, option, None, None))
        .await;
}

fn open_tcp(
    id: u16,
    target: Destination,
    initial: Option<Vec<u8>>,
    frame_tx: FrameTx,
    inbound_tag: &str,
    router: &Arc<Router>,
) -> Session {
    let (uplink_tx, mut uplink_rx) = mpsc::channel::<Vec<u8>>(32);
    let outbound = router.route(inbound_tag, &target);
    let task = tokio::spawn(async move {
        let remote = match outbound.dial_tcp(&target).await {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!(dest = %target, error = %e, "mux: TCP dial failed");
                send_end(&frame_tx, id, true).await;
                return;
            }
        };
        let activity = ActivityTimer::new();
        let (mut remote_read, mut remote_write) = remote.into_split();
        let up = async {
            if let Some(d) = initial {
                remote_write.write_all(&d).await?;
            }
            while let Some(d) = uplink_rx.recv().await {
                activity.touch();
                remote_write.write_all(&d).await?;
            }
            remote_write.shutdown().await
        };
        let down = async {
            let mut buf = vec![0u8; 8192];
            loop {
                let n = remote_read.read(&mut buf).await?;
                if n == 0 {
                    return Ok::<(), io::Error>(());
                }
                activity.touch();
                let frame = encode_frame(id, STATUS_KEEP, 0, None, Some(&buf[..n]));
                if frame_tx.send(frame).await.is_err() {
                    return Ok(());
                }
            }
        };
        // The session ends when the remote closes (as in Xray). A client End only half-closes:
        // `up` then parks while the remote finishes sending.
        let res = tokio::select! {
            r = down => r,
            _ = async {
                let _ = up.await;
                std::future::pending::<()>().await
            } => Ok(()),
            _ = activity.wait_idle(CONN_IDLE_TIMEOUT) => Ok(()),
        };
        send_end(&frame_tx, id, res.is_err()).await;
    });
    Session::Tcp {
        uplink: uplink_tx,
        task,
    }
}

async fn open_udp(
    id: u16,
    target: Destination,
    frame_tx: FrameTx,
    inbound_tag: &str,
    router: &Arc<Router>,
) -> io::Result<(Arc<UdpSession>, JoinHandle<()>)> {
    let v4 = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    let v6 = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).await.ok();
    let session = Arc::new(UdpSession {
        v4,
        v6,
        default_dest: target,
        inbound_tag: inbound_tag.to_string(),
        router: Arc::clone(router),
        activity: ActivityTimer::new(),
        closed: AtomicBool::new(false),
    });

    let s = Arc::clone(&session);
    let task = tokio::spawn(async move {
        let mut buf4 = vec![0u8; 65535];
        let mut buf6 = vec![0u8; 65535];
        loop {
            let recv6 = async {
                match &s.v6 {
                    Some(sock) => sock.recv_from(&mut buf6).await.map(|(n, a)| (n, a, true)),
                    None => std::future::pending().await,
                }
            };
            let (n, from, is6) = tokio::select! {
                r = s.v4.recv_from(&mut buf4) => match r {
                    Ok((n, a)) => (n, a, false),
                    Err(_) => continue,
                },
                r = recv6 => match r {
                    Ok(v) => v,
                    Err(_) => continue,
                },
                _ = s.activity.wait_idle(UDP_SESSION_IDLE) => break,
            };
            s.activity.touch();
            let payload = if is6 { &buf6[..n] } else { &buf4[..n] };
            let source = socket_dest(from);
            let frame = encode_frame(id, STATUS_KEEP, 0, Some(&source), Some(payload));
            if frame_tx.send(frame).await.is_err() {
                break;
            }
        }
        s.closed.store(true, Ordering::Relaxed);
        send_end(&frame_tx, id, false).await;
    });
    Ok((session, task))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xudp_new_frame_with_global_id_parses() {
        // As Xray's client writes it: New + UDP target + 8-byte global ID, then data.
        let target = Destination::udp(Address::Domain("example.com".into()), 53);
        let mut meta = vec![0x00, 0x07, STATUS_NEW, OPTION_DATA, NETWORK_UDP];
        encode_address(&mut meta, &target.address, target.port);
        meta.extend_from_slice(&[0xaa; 8]);
        let parsed = parse_meta(&meta).unwrap();
        assert_eq!(parsed.session_id, 7);
        assert_eq!(parsed.status, STATUS_NEW);
        assert_eq!(parsed.target, Some(target));
    }

    #[test]
    fn keep_frame_roundtrip_with_packet_address() {
        let src = Destination::udp(Address::Ipv4(Ipv4Addr::new(1, 1, 1, 1)), 53);
        let frame = encode_frame(9, STATUS_KEEP, 0, Some(&src), Some(b"pong"));
        let meta_len = u16::from_be_bytes([frame[0], frame[1]]) as usize;
        let meta = parse_meta(&frame[2..2 + meta_len]).unwrap();
        assert_eq!(meta.session_id, 9);
        assert_eq!(meta.option & OPTION_DATA, OPTION_DATA);
        assert_eq!(meta.target, Some(src));
        let data = &frame[2 + meta_len..];
        assert_eq!(u16::from_be_bytes([data[0], data[1]]), 4);
        assert_eq!(&data[2..], b"pong");
    }

    async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> (FrameMeta, Option<Vec<u8>>) {
        let mut len = [0u8; 2];
        r.read_exact(&mut len).await.unwrap();
        let mut meta = vec![0u8; u16::from_be_bytes(len) as usize];
        r.read_exact(&mut meta).await.unwrap();
        let meta = parse_meta(&meta).unwrap();
        let data = if meta.option & OPTION_DATA != 0 {
            r.read_exact(&mut len).await.unwrap();
            let mut d = vec![0u8; u16::from_be_bytes(len) as usize];
            r.read_exact(&mut d).await.unwrap();
            Some(d)
        } else {
            None
        };
        (meta, data)
    }

    async fn udp_echo() -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = s.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = s.recv_from(&mut buf).await {
                let mut reply = b"echo:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = s.send_to(&reply, from).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn serves_xudp_and_tcp_sessions_with_per_packet_routing() {
        let echo_a = udp_echo().await;
        let echo_b = udp_echo().await;
        let blocked = udp_echo().await;
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = tcp.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
        });

        let cfg = crate::config::XrayConfig::from_json_str(&format!(
            r#"{{
                "inbounds": [{{ "tag": "in", "port": 1, "protocol": "vless",
                    "settings": {{ "clients": [{{ "id": "11111111-2222-3333-4444-555555555555" }}] }} }}],
                "outbounds": [{{ "tag": "direct", "protocol": "freedom" }},
                              {{ "tag": "block", "protocol": "blackhole" }}],
                "routing": {{ "rules": [{{ "port": {}, "outboundTag": "block" }}] }}
            }}"#,
            blocked.port()
        ))
        .unwrap();
        let router = Arc::new(Router::build(&cfg.outbounds, cfg.routing.as_ref()).unwrap());

        let (mut client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(serve_mux(server, "in".into(), "u".into(), router, true));

        let dest = |a: SocketAddr| socket_dest(a);

        // UDP session 1 opened towards echo_a, with data and an XUDP global ID.
        let mut new = encode_frame(1, STATUS_NEW, 0, Some(&dest(echo_a)), Some(b"one"));
        // Insert the 8-byte global ID after the address, as Xray does.
        let meta_len = u16::from_be_bytes([new[0], new[1]]) as usize;
        new.splice(2 + meta_len..2 + meta_len, [0x42u8; 8]);
        new[..2].copy_from_slice(&((meta_len + 8) as u16).to_be_bytes());
        client.write_all(&new).await.unwrap();
        let (meta, data) = read_frame(&mut client).await;
        assert_eq!((meta.session_id, meta.status), (1, STATUS_KEEP));
        assert_eq!(meta.target, Some(dest(echo_a)));
        assert_eq!(data.unwrap(), b"echo:one");

        // XUDP: same session, packet addressed to echo_b; reply carries echo_b as source.
        let keep = encode_frame(1, STATUS_KEEP, 0, Some(&dest(echo_b)), Some(b"two"));
        client.write_all(&keep).await.unwrap();
        let (meta, data) = read_frame(&mut client).await;
        assert_eq!(meta.target, Some(dest(echo_b)));
        assert_eq!(data.unwrap(), b"echo:two");

        // A packet to a destination routing blocks is dropped.
        let keep = encode_frame(1, STATUS_KEEP, 0, Some(&dest(blocked)), Some(b"nope"));
        client.write_all(&keep).await.unwrap();

        // TCP session 2 in the same mux.
        let tcp_dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), tcp_addr.port());
        let new = encode_frame(2, STATUS_NEW, 0, Some(&tcp_dest), Some(b"tcp-hello"));
        client.write_all(&new).await.unwrap();
        let mut tcp_reply = Vec::new();
        loop {
            let (meta, data) = read_frame(&mut client).await;
            assert_ne!(
                meta.target,
                Some(dest(blocked)),
                "blocked packet was relayed"
            );
            if meta.session_id == 2 {
                if meta.status == STATUS_END {
                    break;
                }
                tcp_reply.extend(data.unwrap_or_default());
            }
        }
        assert_eq!(tcp_reply, b"tcp-hello");
    }

    #[test]
    fn keep_frame_without_address_has_no_target() {
        let frame = encode_frame(3, STATUS_KEEP, 0, None, Some(b"x"));
        let meta = parse_meta(&frame[2..6]).unwrap();
        assert_eq!(meta.target, None);
    }
}
