//! Full-cone UDP relay shared by protocols whose packets each carry a destination
//! (Mux.Cool/XUDP, Trojan UDP).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;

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
    /// Resolved addresses per destination, so a client sending a domain name in every
    /// packet does not trigger a DNS lookup per packet.
    resolved: Mutex<HashMap<Destination, (SocketAddr, Instant)>>,
}

const RESOLVE_TTL: Duration = Duration::from_secs(60);
const RESOLVE_CACHE_MAX: usize = 256;

impl UdpNat {
    pub async fn bind(
        inbound_tag: &str,
        router: Arc<Router>,
        counter: TrafficCounter,
    ) -> io::Result<Self> {
        Ok(Self {
            v4: UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?,
            v6: UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).await.ok(),
            inbound_tag: inbound_tag.to_string(),
            router,
            counter,
            activity: ActivityTimer::new(),
            resolved: Mutex::new(HashMap::new()),
        })
    }

    /// Sends one datagram. Each packet is routed on its own destination, so a client cannot
    /// reach a destination that routing blocks by naming it in a later packet.
    pub async fn send(&self, dest: &Destination, data: &[u8]) {
        let outbound = self.router.route(&self.inbound_tag, dest);
        let Outbound::Freedom(freedom) = outbound.as_ref() else {
            tracing::debug!(dest = %dest, outbound = %outbound.tag(), "UDP packet dropped by routing");
            return;
        };
        let cached = self.resolved.lock().ok().and_then(|c| {
            c.get(dest)
                .filter(|(_, at)| at.elapsed() < RESOLVE_TTL)
                .map(|(a, _)| *a)
        });
        let target = match cached {
            Some(addr) => addr,
            None => match freedom.resolve(dest).await {
                Ok(addrs) => {
                    let addr = addrs[0];
                    if let Ok(mut c) = self.resolved.lock() {
                        if c.len() >= RESOLVE_CACHE_MAX {
                            c.clear();
                        }
                        c.insert(dest.clone(), (addr, Instant::now()));
                    }
                    addr
                }
                Err(e) => {
                    tracing::debug!(dest = %dest, error = %e, "UDP resolve failed");
                    return;
                }
            },
        };
        let socket = match target {
            SocketAddr::V4(_) => &self.v4,
            SocketAddr::V6(_) => match &self.v6 {
                Some(s) => s,
                None => return,
            },
        };
        self.activity.touch();
        self.counter.add_up(data.len() as u64);
        if let Err(e) = socket.send_to(data, target).await {
            tracing::debug!(%target, error = %e, "UDP send failed");
        }
    }

    /// Waits for the next reply. Returns `None` once the association has been idle for
    /// `idle`. The payload is in `buf` and the source is returned as a destination.
    pub async fn recv(&self, buf: &mut [u8], idle: Duration) -> Option<(usize, Destination)> {
        let mut buf6 = vec![0u8; if self.v6.is_some() { buf.len() } else { 0 }];
        loop {
            let recv6 = async {
                match &self.v6 {
                    Some(sock) => sock.recv_from(&mut buf6).await,
                    None => std::future::pending().await,
                }
            };
            let (n, from, is6) = tokio::select! {
                r = self.v4.recv_from(buf) => match r {
                    Ok((n, a)) => (n, a, false),
                    Err(_) => continue,
                },
                r = recv6 => match r {
                    Ok((n, a)) => (n, a, true),
                    Err(_) => continue,
                },
                _ = self.activity.wait_idle(idle) => return None,
            };
            if is6 {
                buf[..n].copy_from_slice(&buf6[..n]);
            }
            self.activity.touch();
            self.counter.add_down(n as u64);
            return Some((n, socket_dest(from)));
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
