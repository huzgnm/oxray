//! Full-cone UDP relay shared by protocols whose packets each carry a destination
//! (Mux.Cool/XUDP, Trojan UDP, Shadowsocks 2022 UDP).
//!
//! Packets routed to `freedom` leave through local sockets; packets routed to a WireGuard
//! outbound leave through one tunnel socket per outbound; packets routed to a VLESS or Trojan
//! outbound leave through one UDP tunnel per (outbound, destination). Replies from all of them
//! are merged, each labelled with the address it really came from (for tunnels: the
//! destination the tunnel was opened to).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::outbound::proxy::TunnelUdpSocket;
use crate::outbound::wireguard::WgUdpSocket;

use crate::net::addr::{Address, Destination};
use crate::net::idle::ActivityTimer;
use crate::outbound::Outbound;
use crate::router::Router;
use crate::stats::TrafficCounter;

/// A UDP association: one IPv4 and (when available) one IPv6 socket, so replies from any
/// destination come back through the same session.
pub struct UdpNat {
    v4: UdpSocket,
    v6: Option<UdpSocket>,
    inbound_tag: String,
    router: Arc<Router>,
    counter: TrafficCounter,
    activity: ActivityTimer,
    /// Resolved addresses per (outbound, destination), so a client sending a domain name in
    /// every packet does not trigger a DNS lookup per packet.
    resolved: Mutex<HashMap<(String, Destination), (SocketAddr, Instant)>>,
    /// One tunnel socket per WireGuard outbound, created on first use.
    wg_sockets: tokio::sync::Mutex<HashMap<String, Arc<WgUdpSocket>>>,
    wg_tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    wg_rx: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    wg_tasks: Mutex<Vec<JoinHandle<()>>>,
    /// VLESS / Trojan UDP tunnels, one per (outbound, destination).
    tunnels: tokio::sync::Mutex<HashMap<(String, Destination), Arc<TunnelUdpSocket>>>,
    tun_tx: mpsc::Sender<(Vec<u8>, Destination)>,
    tun_rx: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, Destination)>>,
}

impl Drop for UdpNat {
    fn drop(&mut self) {
        if let Ok(tasks) = self.wg_tasks.lock() {
            for t in tasks.iter() {
                t.abort();
            }
        }
    }
}

const RESOLVE_TTL: Duration = Duration::from_secs(60);
const RESOLVE_CACHE_MAX: usize = 256;
/// Upper bound on proxy UDP tunnels per association (each is an upstream connection).
const MAX_TUNNELS: usize = 64;

impl UdpNat {
    pub async fn bind(
        inbound_tag: &str,
        router: Arc<Router>,
        counter: TrafficCounter,
    ) -> io::Result<Self> {
        let (wg_tx, wg_rx) = mpsc::channel(256);
        let (tun_tx, tun_rx) = mpsc::channel(256);
        Ok(Self {
            v4: UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?,
            v6: UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).await.ok(),
            inbound_tag: inbound_tag.to_string(),
            router,
            counter,
            activity: ActivityTimer::new(),
            resolved: Mutex::new(HashMap::new()),
            wg_sockets: tokio::sync::Mutex::new(HashMap::new()),
            wg_tx,
            wg_rx: tokio::sync::Mutex::new(wg_rx),
            wg_tasks: Mutex::new(Vec::new()),
            tunnels: tokio::sync::Mutex::new(HashMap::new()),
            tun_tx,
            tun_rx: tokio::sync::Mutex::new(tun_rx),
        })
    }

    /// Sends one datagram. Each packet is routed on its own destination, so a client cannot
    /// reach a destination that routing blocks by naming it in a later packet.
    pub async fn send(&self, dest: &Destination, data: &[u8]) {
        let outbound = self.router.route(&self.inbound_tag, dest);
        match outbound.as_ref() {
            Outbound::Freedom(freedom) => {
                let Some(target) = self
                    .resolve_cached(outbound.tag(), dest, || async {
                        freedom.resolve(dest).await.map(|a| a[0])
                    })
                    .await
                else {
                    return;
                };
                let socket = match target {
                    SocketAddr::V4(_) => &self.v4,
                    SocketAddr::V6(_) => match &self.v6 {
                        Some(s) => s,
                        None => return,
                    },
                };
                self.activity.touch();
                if !self.counter.pace_up(data.len()).await {
                    return;
                }
                if let Err(e) = socket.send_to(data, target).await {
                    tracing::debug!(%target, error = %e, "UDP send failed");
                }
            }
            Outbound::WireGuard(wg) => {
                let Some(target) = self
                    .resolve_cached(outbound.tag(), dest, || wg.resolve_target(dest))
                    .await
                else {
                    return;
                };
                let socket = {
                    let mut sockets = self.wg_sockets.lock().await;
                    match sockets.get(outbound.tag()) {
                        Some(s) => Arc::clone(s),
                        None => {
                            let sock = match wg.dial_udp(dest).await {
                                Ok((s, _)) => Arc::new(s),
                                Err(e) => {
                                    tracing::debug!(error = %e, "WireGuard UDP socket failed");
                                    return;
                                }
                            };
                            // Forward this tunnel socket's replies into `recv`.
                            let reader = Arc::clone(&sock);
                            let tx = self.wg_tx.clone();
                            let task = tokio::spawn(async move {
                                let mut buf = vec![0u8; 65535];
                                while let Ok((n, from)) = reader.recv_from(&mut buf).await {
                                    if tx.send((buf[..n].to_vec(), from)).await.is_err() {
                                        break;
                                    }
                                }
                            });
                            if let Ok(mut tasks) = self.wg_tasks.lock() {
                                tasks.push(task);
                            }
                            sockets.insert(outbound.tag().to_string(), Arc::clone(&sock));
                            sock
                        }
                    }
                };
                self.activity.touch();
                if !self.counter.pace_up(data.len()).await {
                    return;
                }
                if let Err(e) = socket.send_to(data, target).await {
                    tracing::debug!(%target, error = %e, "WireGuard UDP send failed");
                }
            }
            Outbound::Vless(_) | Outbound::Trojan(_) => {
                let Some(tunnel) = self.tunnel(outbound.as_ref(), dest).await else {
                    return;
                };
                self.activity.touch();
                if !self.counter.pace_up(data.len()).await {
                    return;
                }
                if tunnel.send(data).await.is_err() {
                    // Upstream closed; open a new tunnel on the next packet.
                    let key = (outbound.tag().to_string(), dest.clone());
                    self.tunnels.lock().await.remove(&key);
                }
            }
            other => {
                tracing::debug!(dest = %dest, outbound = %other.tag(), "UDP packet dropped: outbound cannot carry UDP");
            }
        }
    }

    /// Returns the UDP tunnel to `dest` through `outbound`, opening it on first use.
    async fn tunnel(
        &self,
        outbound: &Outbound,
        dest: &Destination,
    ) -> Option<Arc<TunnelUdpSocket>> {
        let key = (outbound.tag().to_string(), dest.clone());
        let mut tunnels = self.tunnels.lock().await;
        if let Some(t) = tunnels.get(&key) {
            return Some(Arc::clone(t));
        }
        if tunnels.len() >= MAX_TUNNELS {
            tracing::debug!(dest = %dest, "UDP packet dropped: too many proxy UDP tunnels in one association");
            return None;
        }
        let sock = match outbound.dial_udp(dest).await {
            Ok((crate::outbound::OutboundUdp::Tunnel(s), _)) => Arc::new(s),
            Ok(_) => return None,
            Err(e) => {
                tracing::debug!(dest = %dest, outbound = %outbound.tag(), error = %e, "UDP tunnel failed");
                return None;
            }
        };
        let reader = Arc::clone(&sock);
        let tx = self.tun_tx.clone();
        let label = dest.clone();
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok(n) = reader.recv(&mut buf).await {
                if tx.send((buf[..n].to_vec(), label.clone())).await.is_err() {
                    break;
                }
            }
        });
        if let Ok(mut tasks) = self.wg_tasks.lock() {
            tasks.push(task);
        }
        tunnels.insert(key, Arc::clone(&sock));
        Some(sock)
    }

    async fn resolve_cached<F, Fut>(
        &self,
        tag: &str,
        dest: &Destination,
        resolve: F,
    ) -> Option<SocketAddr>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<SocketAddr>>,
    {
        let key = (tag.to_string(), dest.clone());
        let cached = self.resolved.lock().ok().and_then(|c| {
            c.get(&key)
                .filter(|(_, at)| at.elapsed() < RESOLVE_TTL)
                .map(|(a, _)| *a)
        });
        if cached.is_some() {
            return cached;
        }
        match resolve().await {
            Ok(addr) => {
                if let Ok(mut c) = self.resolved.lock() {
                    if c.len() >= RESOLVE_CACHE_MAX {
                        c.clear();
                    }
                    c.insert(key, (addr, Instant::now()));
                }
                Some(addr)
            }
            Err(e) => {
                tracing::debug!(dest = %dest, error = %e, "UDP resolve failed");
                None
            }
        }
    }

    /// Waits for the next reply. Returns `None` once the association has been idle for
    /// `idle`. The payload is in `buf` and the source is returned as a destination.
    pub async fn recv(&self, buf: &mut [u8], idle: Duration) -> Option<(usize, Destination)> {
        let mut buf6 = vec![0u8; if self.v6.is_some() { buf.len() } else { 0 }];
        let mut wg_rx = self.wg_rx.lock().await;
        let mut tun_rx = self.tun_rx.lock().await;
        loop {
            let recv6 = async {
                match &self.v6 {
                    Some(sock) => sock.recv_from(&mut buf6).await,
                    None => std::future::pending().await,
                }
            };
            let (n, from) = tokio::select! {
                r = self.v4.recv_from(buf) => match r {
                    Ok((n, a)) => (n, socket_dest(a)),
                    Err(_) => continue,
                },
                r = recv6 => match r {
                    Ok((n, a)) => {
                        buf[..n].copy_from_slice(&buf6[..n]);
                        (n, socket_dest(a))
                    }
                    Err(_) => continue,
                },
                Some((pkt, from)) = wg_rx.recv() => {
                    let n = pkt.len().min(buf.len());
                    buf[..n].copy_from_slice(&pkt[..n]);
                    (n, socket_dest(from))
                },
                Some((pkt, from)) = tun_rx.recv() => {
                    let n = pkt.len().min(buf.len());
                    buf[..n].copy_from_slice(&pkt[..n]);
                    (n, Destination::udp(from.address, from.port))
                },
                _ = self.activity.wait_idle(idle) => return None,
            };
            self.activity.touch();
            if !self.counter.pace_down(n).await {
                // Quota used up: end the association.
                return None;
            }
            return Some((n, from));
        }
    }
}

/// Converts a socket address to a UDP destination, unmapping `::ffff:a.b.c.d`.
pub fn socket_dest(sa: SocketAddr) -> Destination {
    let addr = match sa.ip() {
        IpAddr::V4(v4) => Address::Ipv4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => Address::Ipv4(v4),
            None => Address::Ipv6(v6),
        },
    };
    Destination::udp(addr, sa.port())
}
