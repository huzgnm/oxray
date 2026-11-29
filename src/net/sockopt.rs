//! Socket options from `streamSettings.sockopt` that must be set before a socket binds or
//! connects: `mark` (SO_MARK) and `interface` (SO_BINDTODEVICE) so the very first packet (the
//! SYN, or the first datagram) is already marked / bound, which is what tproxy loop avoidance
//! relies on, and `tcpFastOpen`. These are Linux features; elsewhere `mark` / `interface` are
//! refused with an error and `tcpFastOpen` is ignored.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use socket2::SockRef;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use crate::config::SockoptConfig;

/// Queue length for TCP Fast Open on listeners (same as Xray's default).
#[cfg(target_os = "linux")]
const TFO_QUEUE_LEN: libc::c_int = 4096;

fn has_mark(opt: &SockoptConfig) -> bool {
    opt.mark.is_some_and(|m| m > 0)
}

fn interface(opt: &SockoptConfig) -> Option<&str> {
    opt.interface.as_deref().filter(|s| !s.is_empty())
}

/// Sets `mark` and `interface` on a socket that has not connected yet.
pub fn apply_pre_connect(sock: SockRef<'_>, opt: Option<&SockoptConfig>) -> io::Result<()> {
    let Some(opt) = opt else {
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    {
        if let Some(mark) = opt.mark.filter(|&m| m > 0) {
            sock.set_mark(mark).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("sockopt mark {mark}: {e} (needs CAP_NET_ADMIN)"),
                )
            })?;
        }
        if let Some(iface) = interface(opt) {
            sock.bind_device(Some(iface.as_bytes())).map_err(|e| {
                io::Error::new(e.kind(), format!("sockopt interface '{iface}': {e}"))
            })?;
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = sock;
        if has_mark(opt) || interface(opt).is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "sockopt mark / interface are only supported on Linux",
            ));
        }
        Ok(())
    }
}

/// Checks `mark` / `interface` / `tcpFastOpen` up front so `oxray test` reports them.
pub fn validate(opt: &SockoptConfig) -> anyhow::Result<()> {
    if cfg!(not(target_os = "linux")) && (has_mark(opt) || interface(opt).is_some()) {
        anyhow::bail!("sockopt mark / interface are only supported on Linux");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_int(
    sock: SockRef<'_>,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: valid fd borrowed from `sock`, pointer and length describe a live c_int.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            name,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Enables TCP Fast Open on a listening socket (before `listen`).
pub fn apply_listener_fast_open(sock: SockRef<'_>, opt: Option<&SockoptConfig>) {
    if !opt.and_then(|o| o.tcp_fast_open).unwrap_or(false) {
        return;
    }
    #[cfg(target_os = "linux")]
    if let Err(e) = set_int(sock, libc::IPPROTO_TCP, libc::TCP_FASTOPEN, TFO_QUEUE_LEN) {
        tracing::warn!(error = %e, "could not enable TCP Fast Open on listener");
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = sock;
        tracing::debug!("tcpFastOpen is only implemented on Linux; ignored");
    }
}

fn apply_connect_fast_open(sock: SockRef<'_>, opt: Option<&SockoptConfig>) {
    if !opt.and_then(|o| o.tcp_fast_open).unwrap_or(false) {
        return;
    }
    #[cfg(target_os = "linux")]
    if let Err(e) = set_int(sock, libc::IPPROTO_TCP, libc::TCP_FASTOPEN_CONNECT, 1) {
        tracing::debug!(error = %e, "could not enable TCP Fast Open for outgoing connection");
    }
    #[cfg(not(target_os = "linux"))]
    let _ = sock;
}

/// Connects to one address with sockopt applied before the SYN.
pub async fn connect_addr(
    addr: SocketAddr,
    bind_ip: Option<IpAddr>,
    opt: Option<&SockoptConfig>,
) -> io::Result<TcpStream> {
    let sock = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    apply_pre_connect(SockRef::from(&sock), opt)?;
    apply_connect_fast_open(SockRef::from(&sock), opt);
    if let Some(ip) = bind_ip.filter(|ip| ip.is_ipv4() == addr.is_ipv4()) {
        sock.bind(SocketAddr::new(ip, 0))?;
    }
    sock.connect(addr).await
}

/// Resolves `host:port` and connects to the first address that answers, with sockopt applied
/// before each connection attempt.
pub async fn connect_host(
    host: &str,
    port: u16,
    opt: Option<&SockoptConfig>,
) -> io::Result<TcpStream> {
    let mut last_err = None;
    for addr in tokio::net::lookup_host((host, port)).await? {
        match connect_addr(addr, None, opt).await {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("no address found for {host}"),
        )
    }))
}

/// Binds a UDP socket for talking to `target` (unspecified address of the same family, or
/// `bind_ip`) with sockopt applied first, then connects it so the kernel only delivers
/// datagrams from `target`.
pub async fn connected_udp(
    target: SocketAddr,
    bind_ip: Option<IpAddr>,
    opt: Option<&SockoptConfig>,
) -> io::Result<UdpSocket> {
    let bind = match bind_ip {
        Some(ip) if ip.is_ipv4() == target.is_ipv4() => SocketAddr::new(ip, 0),
        _ if target.is_ipv4() => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        _ => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let domain = if bind.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    apply_pre_connect(SockRef::from(&sock), opt)?;
    sock.set_nonblocking(true)?;
    sock.bind(&bind.into())?;
    let udp = UdpSocket::from_std(sock.into())?;
    udp.connect(target).await?;
    Ok(udp)
}
