pub mod tls;

use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;

/// Metadata extracted from the transport layer (TCP / TLS) for protocol handlers and fallbacks.
#[derive(Debug, Clone)]
pub struct ConnectionMeta {
    pub peer_addr: SocketAddr,
    pub local_addr: SocketAddr,
    pub sni: Option<String>,
    pub alpn: Option<String>,
}

/// Unified stream type over plain TCP or TLS-wrapped TCP.
pub enum InboundStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for InboundStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            InboundStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            InboundStream::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for InboundStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            InboundStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            InboundStream::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            InboundStream::Plain(s) => Pin::new(s).poll_flush(cx),
            InboundStream::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            InboundStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            InboundStream::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}
