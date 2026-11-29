pub mod grpc;
pub mod httpupgrade;
pub mod prefixed;
pub mod proxy_proto;
pub mod reality;
pub mod reality_client;
pub mod record;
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
use crate::transport::record::TlsRecordReader;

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
    Tls(Box<TlsStream<TlsRecordReader<TcpStream>>>),
    Reality(Box<TlsStream<TlsRecordReader<PrefixedStream<TcpStream>>>>),
}

/// The pieces XTLS Vision needs to leave the outer TLS layer and copy on raw TCP.
pub struct XtlsParts {
    pub conn: rustls::ServerConnection,
    pub tcp: TcpStream,
    /// Bytes already read from `tcp` but not yet fed to `conn`.
    pub pending: Vec<u8>,
}

/// Streams that can be taken apart for XTLS Vision direct copy.
pub trait IntoXtls: Sized {
    /// Returns the raw parts, or gives the stream back if it is not TLS/REALITY over raw TCP.
    fn into_xtls(self) -> Result<XtlsParts, Self>;
}

impl IntoXtls for InboundStream {
    fn into_xtls(self) -> Result<XtlsParts, Self> {
        match self {
            InboundStream::Plain(_) => Err(self),
            InboundStream::Tls(tls) => {
                let (io, conn) = tls.into_inner();
                let (tcp, pending) = io.into_parts();
                Ok(XtlsParts { conn, tcp, pending })
            }
            InboundStream::Reality(tls) => {
                let (io, conn) = tls.into_inner();
                let (prefixed, mut pending) = io.into_parts();
                let (tcp, unreplayed) = prefixed.into_parts();
                pending.extend_from_slice(&unreplayed);
                Ok(XtlsParts { conn, tcp, pending })
            }
        }
    }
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

/// HTTPUpgrade (and sniffed streams) wrap the connection; Vision cannot run underneath.
impl<S> IntoXtls for PrefixedStream<S> {
    fn into_xtls(self) -> Result<XtlsParts, Self> {
        Err(self)
    }
}

/// gRPC streams are HTTP/2-multiplexed; Vision cannot run underneath.
impl IntoXtls for tokio::io::DuplexStream {
    fn into_xtls(self) -> Result<XtlsParts, Self> {
        Err(self)
    }
}
