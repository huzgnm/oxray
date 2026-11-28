pub mod grpc;
pub mod httpupgrade;
pub mod prefixed;
pub mod proxy_proto;
pub mod reality;
pub mod tls;
pub mod ws;
pub mod xhttp;

use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;

use crate::transport::prefixed::PrefixedStream;

/// Metadata extracted from the transport layer (TCP / TLS / REALITY / PROXY protocol).
#[derive(Debug, Clone)]
pub struct ConnectionMeta {
    pub peer_addr: SocketAddr,
    pub local_addr: SocketAddr,
    pub sni: Option<String>,
    pub alpn: Option<String>,
    pub is_tls_or_reality: bool,
}

/// Unified stream type over plain TCP, TLS-wrapped TCP, or REALITY TLS 1.3 over PrefixedStream.
pub enum InboundStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
    Reality(Box<TlsStream<PrefixedStream<TcpStream>>>),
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
            InboundStream::Reality(s) => Pin::new(s).poll_read(cx, buf),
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
            InboundStream::Reality(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            InboundStream::Plain(s) => Pin::new(s).poll_flush(cx),
            InboundStream::Tls(s) => Pin::new(s).poll_flush(cx),
            InboundStream::Reality(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            InboundStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            InboundStream::Tls(s) => Pin::new(s).poll_shutdown(cx),
            InboundStream::Reality(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}
