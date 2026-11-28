//! Pure-Rust userspace WireGuard / Cloudflare WARP outbound (`protocol: "wireguard"`).
//!
//! Combines Cloudflare's `boringtun` Noise_IKpsk2 state machine with a userspace `smoltcp`
//! IP/TCP/UDP stack so an `oxray` server node can route outbound TCP and UDP sessions through
//! a WireGuard or Cloudflare WARP endpoint without requiring root privileges or kernel `wg0`.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant as StdInstant};

use anyhow::{anyhow, bail, Context as _, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use rand::RngCore;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, Notify, OnceCell};

use crate::config::WireGuardOutboundSettings;
use crate::net::addr::Destination;

const DEFAULT_WG_MTU: usize = 1420;
const WG_STREAM_BUF_CAP: usize = 128 * 1024;
const SMOL_TCP_BUF_SIZE: usize = 65536;
const WG_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Generates a random WireGuard Curve25519 keypair in standard base64 (`(private_b64, public_b64)`).
pub fn generate_wg_keypair() -> (String, String) {
    let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = PublicKey::from(&secret);
    (
        STANDARD.encode(secret.to_bytes()),
        STANDARD.encode(public.as_bytes()),
    )
}

fn decode_wg_key(b64: &str, label: &str) -> Result<[u8; 32]> {
    let raw = STANDARD
        .decode(b64.trim())
        .with_context(|| format!("invalid base64 for WireGuard {label}"))?;
    if raw.len() != 32 {
        bail!(
            "WireGuard {label} must decode to 32 bytes, got {}",
            raw.len()
        );
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn parse_cidr(raw: &str) -> Result<IpCidr> {
    let trimmed = raw.trim();
    if let Some((ip_s, pfx_s)) = trimmed.split_once('/') {
        let ip: IpAddr = ip_s
            .trim()
            .parse()
            .with_context(|| format!("invalid WireGuard address IP '{ip_s}'"))?;
        let pfx: u8 = pfx_s
            .trim()
            .parse()
            .with_context(|| format!("invalid WireGuard prefix '{pfx_s}'"))?;
        match ip {
            IpAddr::V4(v4) if pfx <= 32 => Ok(IpCidr::new(IpAddress::Ipv4(v4), pfx)),
            IpAddr::V6(v6) if pfx <= 128 => Ok(IpCidr::new(IpAddress::Ipv6(v6), pfx)),
            _ => bail!("invalid WireGuard CIDR '{raw}'"),
        }
    } else {
        let ip: IpAddr = trimmed
            .parse()
            .with_context(|| format!("invalid WireGuard address '{raw}'"))?;
        match ip {
            IpAddr::V4(v4) => Ok(IpCidr::new(IpAddress::Ipv4(v4), 32)),
            IpAddr::V6(v6) => Ok(IpCidr::new(IpAddress::Ipv6(v6), 128)),
        }
    }
}

pub fn validate_settings(settings: &WireGuardOutboundSettings) -> Result<()> {
    decode_wg_key(&settings.secret_key, "secretKey")?;
    if settings.peers.is_empty() {
        bail!("wireguard outbound requires at least one peer");
    }
    for peer in &settings.peers {
        decode_wg_key(&peer.public_key, "peer.publicKey")?;
        if let Some(ref psk) = peer.pre_shared_key {
            if !psk.trim().is_empty() {
                decode_wg_key(psk, "peer.preSharedKey")?;
            }
        }
        if peer.endpoint.trim().is_empty() {
            bail!("wireguard peer endpoint must not be empty");
        }
    }
    if settings.address.is_empty() {
        bail!("wireguard outbound requires at least one local tunnel address");
    }
    for a in &settings.address {
        parse_cidr(a)?;
    }
    if !settings.reserved.is_empty() && settings.reserved.len() != 3 {
        bail!(
            "wireguard reserved must be empty or 3 bytes, got {}",
            settings.reserved.len()
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WgDomainStrategy {
    ForceIp,
    ForceIpV4,
    ForceIpV6,
}

#[derive(Clone)]
pub struct WireGuardOutbound {
    pub tag: String,
    secret_key: [u8; 32],
    peer_public_key: [u8; 32],
    preshared_key: Option<[u8; 32]>,
    peer_endpoint: String,
    keep_alive: Option<u16>,
    local_cidrs: Vec<IpCidr>,
    mtu: usize,
    reserved: [u8; 3],
    domain_strategy: WgDomainStrategy,
    stack: Arc<OnceCell<WgStackHandle>>,
}

impl std::fmt::Debug for WireGuardOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireGuardOutbound")
            .field("tag", &self.tag)
            .field("peer_endpoint", &self.peer_endpoint)
            .field("mtu", &self.mtu)
            .field("reserved", &self.reserved)
            .finish()
    }
}

impl WireGuardOutbound {
    pub fn from_config(tag: String, settings: WireGuardOutboundSettings) -> Result<Self> {
        validate_settings(&settings)?;
        let secret_key = decode_wg_key(&settings.secret_key, "secretKey")?;
        let peer = &settings.peers[0];
        let peer_public_key = decode_wg_key(&peer.public_key, "peer.publicKey")?;
        let preshared_key = match &peer.pre_shared_key {
            Some(s) if !s.trim().is_empty() => Some(decode_wg_key(s, "peer.preSharedKey")?),
            _ => None,
        };
        let mut local_cidrs = Vec::with_capacity(settings.address.len());
        for a in &settings.address {
            local_cidrs.push(parse_cidr(a)?);
        }
        let reserved = if settings.reserved.len() == 3 {
            [
                settings.reserved[0],
                settings.reserved[1],
                settings.reserved[2],
            ]
        } else {
            [0u8; 3]
        };
        let mtu = settings
            .mtu
            .map(|m| (m as usize).clamp(576, 65000))
            .unwrap_or(DEFAULT_WG_MTU);
        let domain_strategy = match settings
            .domain_strategy
            .as_deref()
            .unwrap_or("ForceIP")
            .to_ascii_lowercase()
            .as_str()
        {
            "forceipv4" | "useipv4" => WgDomainStrategy::ForceIpV4,
            "forceipv6" | "useipv6" => WgDomainStrategy::ForceIpV6,
            _ => WgDomainStrategy::ForceIp,
        };

        Ok(Self {
            tag,
            secret_key,
            peer_public_key,
            preshared_key,
            peer_endpoint: peer.endpoint.clone(),
            keep_alive: peer.keep_alive,
            local_cidrs,
            mtu,
            reserved,
            domain_strategy,
            stack: Arc::new(OnceCell::new()),
        })
    }

    async fn get_stack(&self) -> Result<&WgStackHandle> {
        self.stack
            .get_or_try_init(|| async {
                let peer_sa = tokio::net::lookup_host(&self.peer_endpoint)
                    .await
                    .with_context(|| {
                        format!(
                            "{}: failed to resolve WireGuard peer endpoint '{}'",
                            self.tag, self.peer_endpoint
                        )
                    })?
                    .next()
                    .ok_or_else(|| {
                        anyhow!(
                            "{}: no IP resolved for WireGuard peer endpoint '{}'",
                            self.tag,
                            self.peer_endpoint
                        )
                    })?;

                let bind_addr = if peer_sa.is_ipv4() {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                } else {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                };
                let udp = UdpSocket::bind(bind_addr).await.with_context(|| {
                    format!("{}: failed to bind WireGuard UDP socket", self.tag)
                })?;
                udp.connect(peer_sa).await.with_context(|| {
                    format!(
                        "{}: failed to connect WireGuard UDP socket to {peer_sa}",
                        self.tag
                    )
                })?;

                let tunn = Tunn::new(
                    StaticSecret::from(self.secret_key),
                    PublicKey::from(self.peer_public_key),
                    self.preshared_key,
                    self.keep_alive,
                    1,
                    None,
                );

                Ok(spawn_wg_stack(
                    udp,
                    tunn,
                    self.local_cidrs.clone(),
                    self.mtu,
                    self.reserved,
                ))
            })
            .await
    }

    pub(crate) async fn resolve_target(&self, dest: &Destination) -> Result<SocketAddr> {
        let has_v4 = self
            .local_cidrs
            .iter()
            .any(|c| matches!(c.address(), IpAddress::Ipv4(_)));
        let has_v6 = self
            .local_cidrs
            .iter()
            .any(|c| matches!(c.address(), IpAddress::Ipv6(_)));

        if let Some(sa) = dest.as_socket_addr() {
            return Ok(sa);
        }

        let target = dest.to_connect_string();
        let mut addrs: Vec<SocketAddr> = tokio::net::lookup_host(&target)
            .await
            .with_context(|| format!("{}: DNS lookup failed for '{target}'", self.tag))?
            .collect();

        match self.domain_strategy {
            WgDomainStrategy::ForceIpV4 => addrs.retain(|a| a.is_ipv4()),
            WgDomainStrategy::ForceIpV6 => addrs.retain(|a| a.is_ipv6()),
            WgDomainStrategy::ForceIp => {
                if has_v4 && !has_v6 {
                    addrs.retain(|a| a.is_ipv4());
                } else if has_v6 && !has_v4 {
                    addrs.retain(|a| a.is_ipv6());
                }
            }
        }

        addrs.into_iter().next().ok_or_else(|| {
            anyhow!(
                "{}: no compatible IP address resolved for '{target}'",
                self.tag
            )
        })
    }

    pub async fn dial_tcp(&self, dest: &Destination) -> Result<WgTcpStream> {
        let remote = self.resolve_target(dest).await?;
        let stack = self.get_stack().await?;
        stack.dial_tcp(remote).await
    }

    pub async fn dial_udp(&self, dest: &Destination) -> Result<(WgUdpSocket, SocketAddr)> {
        let remote = self.resolve_target(dest).await?;
        let stack = self.get_stack().await?;
        let sock = stack.dial_udp(remote).await?;
        Ok((sock, remote))
    }
}

// ---------- In-memory smoltcp IP Device ----------

struct IpDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl IpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            mtu,
        }
    }
}

struct IpRxToken(Vec<u8>);

impl RxToken for IpRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct IpTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for IpTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for IpDevice {
    type RxToken<'a> = IpRxToken;
    type TxToken<'a> = IpTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((IpRxToken(pkt), IpTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(IpTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

// ---------- Async TCP Stream & UDP Socket over smoltcp + boringtun ----------

struct WgStreamState {
    rx_buf: VecDeque<u8>,
    tx_buf: VecDeque<u8>,
    rx_waker: Option<Waker>,
    tx_waker: Option<Waker>,
    eof_rx: bool,
    eof_tx: bool,
    dropped: bool,
    error: Option<String>,
}

impl WgStreamState {
    fn new() -> Self {
        Self {
            rx_buf: VecDeque::with_capacity(16384),
            tx_buf: VecDeque::with_capacity(16384),
            rx_waker: None,
            tx_waker: None,
            eof_rx: false,
            eof_tx: false,
            dropped: false,
            error: None,
        }
    }
}

pub struct WgTcpStream {
    state: Arc<Mutex<WgStreamState>>,
    notify: Arc<Notify>,
}

impl Drop for WgTcpStream {
    fn drop(&mut self) {
        if let Ok(mut st) = self.state.lock() {
            st.eof_tx = true;
            st.dropped = true;
        }
        self.notify.notify_one();
    }
}

impl AsyncRead for WgTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| io::Error::other("WireGuard stream lock poisoned"))?;
        if !st.rx_buf.is_empty() {
            let max = buf.remaining().min(st.rx_buf.len());
            let (a, b) = st.rx_buf.as_slices();
            let take_a = max.min(a.len());
            buf.put_slice(&a[..take_a]);
            let rem = max - take_a;
            if rem > 0 {
                buf.put_slice(&b[..rem]);
            }
            st.rx_buf.drain(..max);
            drop(st);
            self.notify.notify_one();
            return Poll::Ready(Ok(()));
        }
        if let Some(ref err) = st.error {
            return Poll::Ready(Err(io::Error::other(err.clone())));
        }
        if st.eof_rx {
            return Poll::Ready(Ok(()));
        }
        st.rx_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for WgTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| io::Error::other("WireGuard stream lock poisoned"))?;
        if let Some(ref err) = st.error {
            return Poll::Ready(Err(io::Error::other(err.clone())));
        }
        if st.eof_tx {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WireGuard stream closed for writing",
            )));
        }
        if st.tx_buf.len() >= WG_STREAM_BUF_CAP {
            st.tx_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let avail = WG_STREAM_BUF_CAP - st.tx_buf.len();
        let n = buf.len().min(avail);
        st.tx_buf.extend(&buf[..n]);
        drop(st);
        self.notify.notify_one();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.notify.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Ok(mut st) = self.state.lock() {
            st.eof_tx = true;
        }
        self.notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

/// Userspace UDP socket multiplexed over a WireGuard tunnel.
pub struct WgUdpSocket {
    tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    rx: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    default_remote: SocketAddr,
    notify: Arc<Notify>,
}

impl WgUdpSocket {
    pub async fn send(&self, data: &[u8]) -> io::Result<usize> {
        self.send_to(data, self.default_remote).await
    }

    pub async fn send_to(&self, data: &[u8], target: SocketAddr) -> io::Result<usize> {
        self.tx
            .send((data.to_vec(), target))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WireGuard UDP closed"))?;
        self.notify.notify_one();
        Ok(data.len())
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let (n, _) = self.recv_from(buf).await?;
        Ok(n)
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut rx = self.rx.lock().await;
        match rx.recv().await {
            Some((pkt, addr)) => {
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                Ok((n, addr))
            }
            None => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "WireGuard UDP socket closed",
            )),
        }
    }
}

// ---------- Background WireGuard + smoltcp Driver ----------

enum StackCommand {
    DialTcp {
        remote: SocketAddr,
        state: Arc<Mutex<WgStreamState>>,
        ready_tx: oneshot::Sender<Result<()>>,
    },
    DialUdp {
        tx_rx: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
        rx_tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
        ready_tx: oneshot::Sender<Result<()>>,
    },
}

#[derive(Clone)]
struct WgStackHandle {
    cmd_tx: mpsc::Sender<StackCommand>,
    notify: Arc<Notify>,
}

impl WgStackHandle {
    async fn dial_tcp(&self, remote: SocketAddr) -> Result<WgTcpStream> {
        let state = Arc::new(Mutex::new(WgStreamState::new()));
        let (ready_tx, ready_rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCommand::DialTcp {
                remote,
                state: Arc::clone(&state),
                ready_tx,
            })
            .await
            .map_err(|_| anyhow!("WireGuard background stack has stopped"))?;
        self.notify.notify_one();

        tokio::time::timeout(WG_CONNECT_TIMEOUT, ready_rx)
            .await
            .map_err(|_| anyhow!("WireGuard TCP connect to {remote} timed out"))?
            .map_err(|_| anyhow!("WireGuard TCP connect channel dropped"))??;

        Ok(WgTcpStream {
            state,
            notify: Arc::clone(&self.notify),
        })
    }

    async fn dial_udp(&self, remote: SocketAddr) -> Result<WgUdpSocket> {
        let (tx, tx_rx) = mpsc::channel(128);
        let (rx_tx, rx) = mpsc::channel(128);
        let (ready_tx, ready_rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCommand::DialUdp {
                tx_rx,
                rx_tx,
                ready_tx,
            })
            .await
            .map_err(|_| anyhow!("WireGuard background stack has stopped"))?;
        self.notify.notify_one();

        ready_rx
            .await
            .map_err(|_| anyhow!("WireGuard UDP dial channel dropped"))??;

        Ok(WgUdpSocket {
            tx,
            rx: tokio::sync::Mutex::new(rx),
            default_remote: remote,
            notify: Arc::clone(&self.notify),
        })
    }
}

struct ActiveTcpConn {
    state: Arc<Mutex<WgStreamState>>,
    ready_tx: Option<oneshot::Sender<Result<()>>>,
    close_sent: bool,
}

struct ActiveUdpConn {
    tx_rx: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
    rx_tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
}

#[inline]
fn apply_reserved_outbound(pkt: &mut [u8], reserved: [u8; 3]) {
    if reserved != [0, 0, 0] && pkt.len() >= 4 {
        pkt[1..4].copy_from_slice(&reserved);
    }
}

#[inline]
fn strip_reserved_inbound(pkt: &mut [u8], reserved: [u8; 3]) {
    if reserved != [0, 0, 0] && pkt.len() >= 4 {
        pkt[1..4].copy_from_slice(&[0, 0, 0]);
    }
}

fn to_smol_endpoint(sa: SocketAddr) -> IpEndpoint {
    let addr = match sa.ip() {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    };
    IpEndpoint::new(addr, sa.port())
}

fn from_smol_endpoint(ep: IpEndpoint) -> SocketAddr {
    let ip = match ep.addr {
        IpAddress::Ipv4(v4) => IpAddr::V4(v4),
        IpAddress::Ipv6(v6) => IpAddr::V6(v6),
    };
    SocketAddr::new(ip, ep.port)
}

fn spawn_wg_stack(
    udp: UdpSocket,
    mut tunn: Tunn,
    local_cidrs: Vec<IpCidr>,
    mtu: usize,
    reserved: [u8; 3],
) -> WgStackHandle {
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<StackCommand>(256);
    let notify = Arc::new(Notify::new());
    let notify_loop = Arc::clone(&notify);

    tokio::spawn(async move {
        let started_at = StdInstant::now();
        let now_smol = |start: StdInstant| -> SmolInstant {
            SmolInstant::from_millis(start.elapsed().as_millis() as i64)
        };

        let mut device = IpDevice::new(mtu);
        let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
        let mut seed_bytes = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut seed_bytes);
        iface_cfg.random_seed = u64::from_le_bytes(seed_bytes);

        let mut iface = Interface::new(iface_cfg, &mut device, now_smol(started_at));
        let mut has_v4 = false;
        let mut has_v6 = false;
        iface.update_ip_addrs(|addrs| {
            for cidr in &local_cidrs {
                match cidr.address() {
                    IpAddress::Ipv4(_) => has_v4 = true,
                    IpAddress::Ipv6(_) => has_v6 = true,
                }
                let _ = addrs.push(*cidr);
            }
        });
        if has_v4 {
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
        }
        if has_v6 {
            let _ = iface
                .routes_mut()
                .add_default_ipv6_route(Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        }

        let mut sockets = SocketSet::new(vec![]);
        let mut tcp_conns: HashMap<SocketHandle, ActiveTcpConn> = HashMap::new();
        let mut udp_conns: HashMap<SocketHandle, ActiveUdpConn> = HashMap::new();
        let mut next_ephemeral_port: u16 = 40000;

        let mut udp_in_buf = vec![0u8; 65535];
        let mut wg_scratch = vec![0u8; 65535];
        let mut wg_timer = tokio::time::interval(Duration::from_millis(250));
        wg_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            let now = now_smol(started_at);
            let wait_dur = iface
                .poll_delay(now, &sockets)
                .map(|d| Duration::from_millis(d.total_millis().clamp(1, 50)))
                .unwrap_or(Duration::from_millis(50));

            tokio::select! {
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else {
                        break;
                    };
                    match cmd {
                        StackCommand::DialTcp { remote, state, ready_tx } => {
                            let local_port = next_ephemeral_port;
                            next_ephemeral_port = if next_ephemeral_port >= 64000 { 40000 } else { next_ephemeral_port + 1 };

                            let rx_buf = tcp::SocketBuffer::new(vec![0u8; SMOL_TCP_BUF_SIZE]);
                            let tx_buf = tcp::SocketBuffer::new(vec![0u8; SMOL_TCP_BUF_SIZE]);
                            let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                            sock.set_nagle_enabled(false);
                            sock.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
                            let remote_ep = to_smol_endpoint(remote);
                            match sock.connect(iface.context(), remote_ep, local_port) {
                                Ok(()) => {
                                    let handle = sockets.add(sock);
                                    tcp_conns.insert(handle, ActiveTcpConn {
                                        state,
                                        ready_tx: Some(ready_tx),
                                        close_sent: false,
                                    });
                                }
                                Err(e) => {
                                    let _ = ready_tx.send(Err(anyhow!("smoltcp connect failed: {e:?}")));
                                }
                            }
                        }
                        StackCommand::DialUdp { tx_rx, rx_tx, ready_tx } => {
                            let local_port = next_ephemeral_port;
                            next_ephemeral_port = if next_ephemeral_port >= 64000 { 40000 } else { next_ephemeral_port + 1 };

                            let rx_buf = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0u8; 65535]);
                            let tx_buf = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0u8; 65535]);
                            let mut sock = udp::Socket::new(rx_buf, tx_buf);
                            match sock.bind(local_port) {
                                Ok(()) => {
                                    let handle = sockets.add(sock);
                                    udp_conns.insert(handle, ActiveUdpConn { tx_rx, rx_tx });
                                    let _ = ready_tx.send(Ok(()));
                                }
                                Err(e) => {
                                    let _ = ready_tx.send(Err(anyhow!("smoltcp UDP bind failed: {e:?}")));
                                }
                            }
                        }
                    }
                }
                recv_res = udp.recv(&mut udp_in_buf) => {
                    if let Ok(n) = recv_res {
                        strip_reserved_inbound(&mut udp_in_buf[..n], reserved);
                        match tunn.decapsulate(None, &udp_in_buf[..n], &mut wg_scratch) {
                            TunnResult::WriteToTunnelV4(ip_pkt, _)
                            | TunnResult::WriteToTunnelV6(ip_pkt, _) => {
                                device.rx_queue.push_back(ip_pkt.to_vec());
                            }
                            TunnResult::WriteToNetwork(wg_pkt) => {
                                apply_reserved_outbound(wg_pkt, reserved);
                                let _ = udp.send(wg_pkt).await;
                                // Drain any packets queued while handshake was completing
                                while let TunnResult::WriteToNetwork(queued) =
                                    tunn.decapsulate(None, &[], &mut wg_scratch)
                                {
                                    apply_reserved_outbound(queued, reserved);
                                    let _ = udp.send(queued).await;
                                }
                            }
                            TunnResult::Done | TunnResult::Err(_) => {}
                        }
                    }
                }
                _ = notify_loop.notified() => {}
                _ = wg_timer.tick() => {
                    if let TunnResult::WriteToNetwork(wg_pkt) = tunn.update_timers(&mut wg_scratch) {
                        apply_reserved_outbound(wg_pkt, reserved);
                        let _ = udp.send(wg_pkt).await;
                    }
                }
                _ = tokio::time::sleep(wait_dur) => {}
            }

            // Pump sockets -> smoltcp -> WireGuard UDP (two passes so immediate responses flush cleanly)
            for _ in 0..2 {
                pump_tcp_sockets(&mut sockets, &mut tcp_conns);
                pump_udp_sockets(&mut sockets, &mut udp_conns);

                let now = now_smol(started_at);
                let _ = iface.poll(now, &mut device, &mut sockets);

                while let Some(ip_pkt) = device.tx_queue.pop_front() {
                    if let TunnResult::WriteToNetwork(wg_pkt) =
                        tunn.encapsulate(&ip_pkt, &mut wg_scratch)
                    {
                        apply_reserved_outbound(wg_pkt, reserved);
                        let _ = udp.send(wg_pkt).await;
                    }
                }
            }
        }
    });

    WgStackHandle { cmd_tx, notify }
}

fn pump_tcp_sockets(sockets: &mut SocketSet<'_>, conns: &mut HashMap<SocketHandle, ActiveTcpConn>) {
    let mut to_remove = Vec::new();
    let mut tmp = [0u8; 16384];

    for (&handle, conn) in conns.iter_mut() {
        let sock = sockets.get_mut::<tcp::Socket>(handle);
        let state = sock.state();

        if conn.ready_tx.is_some() {
            if matches!(state, tcp::State::Established | tcp::State::CloseWait) {
                if let Some(tx) = conn.ready_tx.take() {
                    let _ = tx.send(Ok(()));
                }
            } else if matches!(state, tcp::State::Closed | tcp::State::TimeWait) {
                if let Some(tx) = conn.ready_tx.take() {
                    let _ = tx.send(Err(anyhow!("WireGuard TCP connection refused or reset")));
                }
                to_remove.push(handle);
                continue;
            } else {
                // Still completing the TCP 3-way handshake; do not treat `!may_recv()` as EOF.
                continue;
            }
        }

        let Ok(mut st) = conn.state.lock() else {
            to_remove.push(handle);
            continue;
        };

        // Drain outbound tx_buf -> smoltcp
        while sock.can_send() && !st.tx_buf.is_empty() {
            let (a, _) = st.tx_buf.as_slices();
            if a.is_empty() {
                break;
            }
            match sock.send_slice(a) {
                Ok(0) => break,
                Ok(n) => {
                    st.tx_buf.drain(..n);
                    if let Some(w) = st.tx_waker.take() {
                        w.wake();
                    }
                }
                Err(_) => break,
            }
        }

        // Half-close if app called shutdown and tx_buf is drained
        if st.eof_tx && st.tx_buf.is_empty() && !conn.close_sent {
            sock.close();
            conn.close_sent = true;
        }

        // Drain inbound smoltcp -> rx_buf
        while sock.can_recv() && st.rx_buf.len() < WG_STREAM_BUF_CAP {
            let space = (WG_STREAM_BUF_CAP - st.rx_buf.len()).min(tmp.len());
            match sock.recv_slice(&mut tmp[..space]) {
                Ok(0) => break,
                Ok(n) => {
                    st.rx_buf.extend(&tmp[..n]);
                    if let Some(w) = st.rx_waker.take() {
                        w.wake();
                    }
                }
                Err(_) => break,
            }
        }

        // Detect remote EOF or socket closure
        if !sock.may_recv() && !sock.can_recv() && !st.eof_rx {
            st.eof_rx = true;
            if let Some(w) = st.rx_waker.take() {
                w.wake();
            }
        }

        if state == tcp::State::Closed || (st.dropped && !sock.is_open()) {
            if !st.eof_rx {
                st.eof_rx = true;
                if let Some(w) = st.rx_waker.take() {
                    w.wake();
                }
            }
            if let Some(w) = st.tx_waker.take() {
                w.wake();
            }
            to_remove.push(handle);
        }
    }

    for h in to_remove {
        conns.remove(&h);
        sockets.remove(h);
    }
}

fn pump_udp_sockets(sockets: &mut SocketSet<'_>, conns: &mut HashMap<SocketHandle, ActiveUdpConn>) {
    let mut to_remove = Vec::new();
    for (&handle, conn) in conns.iter_mut() {
        let sock = sockets.get_mut::<udp::Socket>(handle);

        while sock.can_send() {
            match conn.tx_rx.try_recv() {
                Ok((payload, target)) => {
                    let meta = udp::UdpMetadata::from(to_smol_endpoint(target));
                    let _ = sock.send_slice(&payload, meta);
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    to_remove.push(handle);
                    break;
                }
            }
        }

        while sock.can_recv() {
            if let Ok((data, meta)) = sock.recv() {
                let src = from_smol_endpoint(meta.endpoint);
                let _ = conn.rx_tx.try_send((data.to_vec(), src));
            } else {
                break;
            }
        }
    }

    for h in to_remove {
        conns.remove(&h);
        sockets.remove(h);
    }
}
