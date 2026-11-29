//! Outbound proxy chaining: SOCKS5 (RFC 1928 / RFC 1929) and VLESS (TCP + optional TLS)
//! so an `oxray` node can act as a transit / relay server forwarding traffic to upstream nodes.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::{anyhow, bail, Context as _, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use http::header::{HeaderName, HeaderValue};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use uuid::Uuid;

use crate::config::{
    HttpOutboundSettings, ShadowsocksOutboundSettings, SockoptConfig, SocksOutboundSettings,
    StreamSettings, TrojanOutboundSettings, VlessOutboundSettings, VmessOutboundSettings,
};
use crate::net::addr::Destination;
use crate::outbound::wireguard::WgTcpStream;
use crate::protocol::shadowsocks::{spawn_ss2022_client_bridge, Ss2022Cipher};
use crate::protocol::trojan::{encode_socks5_addr, encode_trojan_request, TrojanCommand};
use crate::protocol::vless::{encode_request_header, VlessCommand};
use crate::protocol::vmess::spawn_vmess_client_bridge;
use crate::transport::reality_client::{connect_reality, RealityClientConfig};
use crate::transport::tls::ensure_crypto_provider;
use crate::transport::ws::WsStream;

/// Unified outbound TCP stream supporting direct TCP, TLS, WebSocket, REALITY,
/// VLESS, Trojan, Shadowsocks 2022, VMess AEAD, SOCKS5, HTTP, and WireGuard.
pub enum OutboundStream {
    Direct(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
    WsPlain(Box<WsStream<TcpStream>>),
    WsTls(Box<WsStream<TlsStream<TcpStream>>>),
    VlessPlain(VlessClientStream<TcpStream>),
    VlessTls(Box<VlessClientStream<TlsStream<TcpStream>>>),
    VlessWsPlain(Box<VlessClientStream<WsStream<TcpStream>>>),
    VlessWsTls(Box<VlessClientStream<WsStream<TlsStream<TcpStream>>>>),
    VlessDuplex(VlessClientStream<tokio::io::DuplexStream>),
    WireGuard(WgTcpStream),
    Duplex(tokio::io::DuplexStream),
}

impl AsyncRead for OutboundStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            OutboundStream::Direct(s) => Pin::new(s).poll_read(cx, buf),
            OutboundStream::Tls(s) => Pin::new(s).poll_read(cx, buf),
            OutboundStream::WsPlain(s) => Pin::new(s).poll_read(cx, buf),
            OutboundStream::WsTls(s) => Pin::new(s).poll_read(cx, buf),
            OutboundStream::VlessPlain(s) => Pin::new(s).poll_read(cx, buf),
            OutboundStream::VlessTls(s) => Pin::new(s).poll_read(cx, buf),
            OutboundStream::VlessWsPlain(s) => Pin::new(s).poll_read(cx, buf),
            OutboundStream::VlessWsTls(s) => Pin::new(s).poll_read(cx, buf),
            OutboundStream::VlessDuplex(s) => Pin::new(s).poll_read(cx, buf),
            OutboundStream::WireGuard(s) => Pin::new(s).poll_read(cx, buf),
            OutboundStream::Duplex(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for OutboundStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            OutboundStream::Direct(s) => Pin::new(s).poll_write(cx, buf),
            OutboundStream::Tls(s) => Pin::new(s).poll_write(cx, buf),
            OutboundStream::WsPlain(s) => Pin::new(s).poll_write(cx, buf),
            OutboundStream::WsTls(s) => Pin::new(s).poll_write(cx, buf),
            OutboundStream::VlessPlain(s) => Pin::new(s).poll_write(cx, buf),
            OutboundStream::VlessTls(s) => Pin::new(s).poll_write(cx, buf),
            OutboundStream::VlessWsPlain(s) => Pin::new(s).poll_write(cx, buf),
            OutboundStream::VlessWsTls(s) => Pin::new(s).poll_write(cx, buf),
            OutboundStream::VlessDuplex(s) => Pin::new(s).poll_write(cx, buf),
            OutboundStream::WireGuard(s) => Pin::new(s).poll_write(cx, buf),
            OutboundStream::Duplex(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            OutboundStream::Direct(s) => Pin::new(s).poll_flush(cx),
            OutboundStream::Tls(s) => Pin::new(s).poll_flush(cx),
            OutboundStream::WsPlain(s) => Pin::new(s).poll_flush(cx),
            OutboundStream::WsTls(s) => Pin::new(s).poll_flush(cx),
            OutboundStream::VlessPlain(s) => Pin::new(s).poll_flush(cx),
            OutboundStream::VlessTls(s) => Pin::new(s).poll_flush(cx),
            OutboundStream::VlessWsPlain(s) => Pin::new(s).poll_flush(cx),
            OutboundStream::VlessWsTls(s) => Pin::new(s).poll_flush(cx),
            OutboundStream::VlessDuplex(s) => Pin::new(s).poll_flush(cx),
            OutboundStream::WireGuard(s) => Pin::new(s).poll_flush(cx),
            OutboundStream::Duplex(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            OutboundStream::Direct(s) => Pin::new(s).poll_shutdown(cx),
            OutboundStream::Tls(s) => Pin::new(s).poll_shutdown(cx),
            OutboundStream::WsPlain(s) => Pin::new(s).poll_shutdown(cx),
            OutboundStream::WsTls(s) => Pin::new(s).poll_shutdown(cx),
            OutboundStream::VlessPlain(s) => Pin::new(s).poll_shutdown(cx),
            OutboundStream::VlessTls(s) => Pin::new(s).poll_shutdown(cx),
            OutboundStream::VlessWsPlain(s) => Pin::new(s).poll_shutdown(cx),
            OutboundStream::VlessWsTls(s) => Pin::new(s).poll_shutdown(cx),
            OutboundStream::VlessDuplex(s) => Pin::new(s).poll_shutdown(cx),
            OutboundStream::WireGuard(s) => Pin::new(s).poll_shutdown(cx),
            OutboundStream::Duplex(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Async UDP socket backed by an upstream VLESS UDP or Trojan UDP proxy tunnel.
pub struct TunnelUdpSocket {
    tx: mpsc::Sender<Vec<u8>>,
    rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl TunnelUdpSocket {
    pub async fn send(&self, data: &[u8]) -> io::Result<usize> {
        self.tx
            .send(data.to_vec())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "tunneled UDP closed"))?;
        Ok(data.len())
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut rx = self.rx.lock().await;
        match rx.recv().await {
            Some(pkt) => {
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                Ok(n)
            }
            None => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "tunneled UDP closed",
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct WsClientConfig {
    pub path: String,
    pub host: String,
    pub headers: HashMap<String, String>,
}

impl WsClientConfig {
    fn from_stream_settings(default_host: &str, ss: Option<&StreamSettings>) -> Option<Self> {
        let ss = ss?;
        let net = ss.network.as_deref().unwrap_or("tcp").to_ascii_lowercase();
        if net != "ws" && net != "websocket" {
            return None;
        }
        let ws = ss.ws_settings.as_ref();
        let path = ws
            .and_then(|w| w.path.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/".to_string());
        let host = ws
            .and_then(|w| w.host.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                ws.and_then(|w| {
                    w.headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                        .map(|(_, v)| v.clone())
                })
            })
            .unwrap_or_else(|| default_host.to_string());
        let headers = ws.map(|w| w.headers.clone()).unwrap_or_default();
        Some(Self {
            path,
            host,
            headers,
        })
    }

    async fn upgrade<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        stream: S,
    ) -> Result<WsStream<S>> {
        let path = if self.path.starts_with('/') {
            self.path.clone()
        } else {
            format!("/{}", self.path)
        };
        let uri = format!("ws://{}{}", self.host, path);
        let mut req = uri
            .as_str()
            .into_client_request()
            .map_err(|e| anyhow!("invalid WebSocket outbound request URI '{uri}': {e}"))?;
        for (k, v) in &self.headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                req.headers_mut().insert(hn, hv);
            }
        }
        let (ws, _) = tokio_tungstenite::client_async(req, stream)
            .await
            .map_err(|e| anyhow!("outbound WebSocket handshake failed: {e}"))?;
        Ok(WsStream::new(ws, Vec::new()))
    }
}

/// Wraps a VLESS client connection, transparently stripping the 2-byte VLESS server response
/// header (`[version, addons_len] + addons`) on the first read.
pub struct VlessClientStream<S> {
    inner: S,
    header_done: bool,
    hdr_buf: [u8; 2],
    hdr_pos: usize,
    skip_addons: usize,
}

impl<S> VlessClientStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            header_done: false,
            hdr_buf: [0u8; 2],
            hdr_pos: 0,
            skip_addons: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessClientStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while !self.header_done {
            if self.hdr_pos < 2 {
                let mut tmp = [0u8; 2];
                let need = 2 - self.hdr_pos;
                let mut rb = ReadBuf::new(&mut tmp[..need]);
                match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        let pos = self.hdr_pos;
                        self.hdr_buf[pos..pos + n].copy_from_slice(&tmp[..n]);
                        self.hdr_pos = pos + n;
                        if self.hdr_pos == 2 {
                            self.skip_addons = self.hdr_buf[1] as usize;
                            if self.skip_addons == 0 {
                                self.header_done = true;
                            }
                        }
                    }
                }
            } else if self.skip_addons > 0 {
                let mut discard = [0u8; 256];
                let to_read = self.skip_addons.min(discard.len());
                let mut rb = ReadBuf::new(&mut discard[..to_read]);
                match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        self.skip_addons -= n;
                        if self.skip_addons == 0 {
                            self.header_done = true;
                        }
                    }
                }
            }
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessClientStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------- SOCKS5 Outbound ----------

#[derive(Debug, Clone)]
pub struct SocksOutbound {
    pub tag: String,
    pub server_addr: String,
    pub server_port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub sockopt: Option<SockoptConfig>,
}

impl SocksOutbound {
    pub fn from_config(tag: String, settings: SocksOutboundSettings) -> Result<Self> {
        let srv = settings
            .servers
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("{tag}: socks outbound needs at least one server"))?;
        let (username, password) = srv
            .users
            .into_iter()
            .next()
            .map(|u| (Some(u.user), Some(u.pass)))
            .unwrap_or((None, None));
        Ok(Self {
            sockopt: None,
            tag,
            server_addr: srv.address,
            server_port: srv.port,
            username,
            password,
        })
    }

    pub async fn dial_tcp(&self, dest: &Destination) -> Result<OutboundStream> {
        let mut stream = crate::net::sockopt::connect_host(
            &self.server_addr,
            self.server_port,
            self.sockopt.as_ref(),
        )
        .await
        .with_context(|| {
            format!(
                "{}: failed to connect to SOCKS5 server {}:{}",
                self.tag, self.server_addr, self.server_port
            )
        })?;
        let _ = stream.set_nodelay(true);

        // Method negotiation
        if self.username.is_some() {
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
        }
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await?;
        if resp[0] != 0x05 {
            bail!("{}: invalid SOCKS5 version 0x{:02x}", self.tag, resp[0]);
        }

        match resp[1] {
            0x00 => {} // No auth
            0x02 => {
                let u = self.username.as_deref().unwrap_or("");
                let p = self.password.as_deref().unwrap_or("");
                let mut auth = Vec::with_capacity(3 + u.len() + p.len());
                auth.push(0x01);
                auth.push(u.len() as u8);
                auth.extend_from_slice(u.as_bytes());
                auth.push(p.len() as u8);
                auth.extend_from_slice(p.as_bytes());
                stream.write_all(&auth).await?;
                let mut auth_resp = [0u8; 2];
                stream.read_exact(&mut auth_resp).await?;
                if auth_resp[1] != 0x00 {
                    bail!(
                        "{}: SOCKS5 username/password authentication rejected",
                        self.tag
                    );
                }
            }
            other => bail!("{}: unsupported SOCKS5 auth method 0x{other:02x}", self.tag),
        }

        // CONNECT request
        let mut req = vec![0x05, 0x01, 0x00];
        req.extend_from_slice(&encode_socks5_addr(dest));
        stream.write_all(&req).await?;
        stream.flush().await?;

        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await?;
        if reply[0] != 0x05 || reply[1] != 0x00 {
            bail!(
                "{}: SOCKS5 CONNECT rejected (rep=0x{:02x})",
                self.tag,
                reply[1]
            );
        }
        match reply[3] {
            0x01 => {
                let mut skip = [0u8; 6];
                stream.read_exact(&mut skip).await?;
            }
            0x03 => {
                let mut l = [0u8; 1];
                stream.read_exact(&mut l).await?;
                let mut skip = vec![0u8; l[0] as usize + 2];
                stream.read_exact(&mut skip).await?;
            }
            0x04 => {
                let mut skip = [0u8; 18];
                stream.read_exact(&mut skip).await?;
            }
            other => bail!("{}: unexpected SOCKS5 reply atyp 0x{other:02x}", self.tag),
        }

        Ok(OutboundStream::Direct(stream))
    }
}

// ---------- VLESS Outbound (TCP/TLS/WS/REALITY + UDP Relay) ----------

#[derive(Clone)]
pub struct VlessOutbound {
    pub tag: String,
    pub server_addr: String,
    pub server_port: u16,
    pub uuid: Uuid,
    pub tls: Option<(TlsConnector, String)>,
    pub reality: Option<RealityClientConfig>,
    pub ws: Option<WsClientConfig>,
    pub sockopt: Option<SockoptConfig>,
}

impl std::fmt::Debug for VlessOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessOutbound")
            .field("tag", &self.tag)
            .field("server_addr", &self.server_addr)
            .field("server_port", &self.server_port)
            .field("tls", &self.tls.as_ref().map(|(_, sni)| sni))
            .field("reality", &self.reality.is_some())
            .field("ws", &self.ws.as_ref().map(|w| &w.path))
            .finish()
    }
}

#[derive(Debug)]
struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

impl VlessOutbound {
    pub fn from_config(
        tag: String,
        settings: VlessOutboundSettings,
        stream_settings: Option<&StreamSettings>,
    ) -> Result<Self> {
        let vnext = settings
            .vnext
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("{tag}: vless outbound requires vnext"))?;
        let user = vnext
            .users
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("{tag}: vless outbound requires a user"))?;
        let uuid = Uuid::parse_str(&user.id)?;

        let tls = build_optional_outbound_tls(&vnext.address, stream_settings)?;
        let reality = if let Some(ss) = stream_settings {
            let sec = ss
                .security
                .as_deref()
                .unwrap_or("none")
                .to_ascii_lowercase();
            if sec == "reality" {
                let rcfg = ss.reality_settings.as_ref().ok_or_else(|| {
                    anyhow!("{tag}: security is 'reality' but realitySettings is missing")
                })?;
                Some(RealityClientConfig::from_settings(&vnext.address, rcfg)?)
            } else {
                None
            }
        } else {
            None
        };
        let ws = WsClientConfig::from_stream_settings(&vnext.address, stream_settings);

        Ok(Self {
            sockopt: None,
            tag,
            server_addr: vnext.address,
            server_port: vnext.port,
            uuid,
            tls,
            reality,
            ws,
        })
    }

    async fn connect_transport(&self) -> Result<OutboundStream> {
        let tcp = crate::net::sockopt::connect_host(
            &self.server_addr,
            self.server_port,
            self.sockopt.as_ref(),
        )
        .await
        .with_context(|| {
            format!(
                "{}: failed to connect to upstream VLESS {}:{}",
                self.tag, self.server_addr, self.server_port
            )
        })?;
        let _ = tcp.set_nodelay(true);

        if let Some(ref rcfg) = self.reality {
            let stream = connect_reality(tcp, rcfg).await?;
            return Ok(OutboundStream::Duplex(stream));
        }

        if let Some((ref connector, ref sni_str)) = self.tls {
            let sni = ServerName::try_from(sni_str.clone())
                .map_err(|_| anyhow!("{}: invalid TLS serverName '{sni_str}'", self.tag))?;
            let tls_stream = connector.connect(sni, tcp).await?;
            if let Some(ref ws_cfg) = self.ws {
                let ws_stream = ws_cfg.upgrade(tls_stream).await?;
                return Ok(OutboundStream::WsTls(Box::new(ws_stream)));
            }
            return Ok(OutboundStream::Tls(Box::new(tls_stream)));
        }

        if let Some(ref ws_cfg) = self.ws {
            let ws_stream = ws_cfg.upgrade(tcp).await?;
            return Ok(OutboundStream::WsPlain(Box::new(ws_stream)));
        }
        Ok(OutboundStream::Direct(tcp))
    }

    pub async fn dial_tcp(&self, dest: &Destination) -> Result<OutboundStream> {
        let hdr = encode_request_header(&self.uuid, "", &VlessCommand::Tcp(dest.clone()))?;
        let mut transport = self.connect_transport().await?;
        transport.write_all(&hdr).await?;
        transport.flush().await?;

        Ok(match transport {
            OutboundStream::Direct(tcp) => OutboundStream::VlessPlain(VlessClientStream::new(tcp)),
            OutboundStream::Tls(tls) => {
                OutboundStream::VlessTls(Box::new(VlessClientStream::new(*tls)))
            }
            OutboundStream::WsPlain(ws) => {
                OutboundStream::VlessWsPlain(Box::new(VlessClientStream::new(*ws)))
            }
            OutboundStream::WsTls(ws) => {
                OutboundStream::VlessWsTls(Box::new(VlessClientStream::new(*ws)))
            }
            OutboundStream::Duplex(dup) => OutboundStream::VlessDuplex(VlessClientStream::new(dup)),
            other => other,
        })
    }

    pub async fn dial_udp(&self, dest: &Destination) -> Result<(TunnelUdpSocket, SocketAddr)> {
        let hdr = encode_request_header(&self.uuid, "", &VlessCommand::Udp(dest.clone()))?;
        let mut transport = self.connect_transport().await?;
        transport.write_all(&hdr).await?;
        transport.flush().await?;

        let (tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(128);
        let (rx_tx, rx) = mpsc::channel::<Vec<u8>>(128);

        tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(transport);
            let uplink = async move {
                while let Some(pkt) = tx_rx.recv().await {
                    if pkt.len() > u16::MAX as usize {
                        continue;
                    }
                    let mut frame = Vec::with_capacity(2 + pkt.len());
                    frame.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
                    frame.extend_from_slice(&pkt);
                    if w.write_all(&frame).await.is_err() || w.flush().await.is_err() {
                        break;
                    }
                }
                let _ = w.shutdown().await;
            };
            let downlink = async move {
                let mut vless_hdr = [0u8; 2];
                if r.read_exact(&mut vless_hdr).await.is_err() {
                    return;
                }
                let addons_len = vless_hdr[1] as usize;
                if addons_len > 0 {
                    let mut skip = vec![0u8; addons_len];
                    if r.read_exact(&mut skip).await.is_err() {
                        return;
                    }
                }
                let mut len_buf = [0u8; 2];
                while r.read_exact(&mut len_buf).await.is_ok() {
                    let n = u16::from_be_bytes(len_buf) as usize;
                    let mut pkt = vec![0u8; n];
                    if r.read_exact(&mut pkt).await.is_err() {
                        break;
                    }
                    if rx_tx.send(pkt).await.is_err() {
                        break;
                    }
                }
            };
            tokio::join!(uplink, downlink);
        });

        let target = dest
            .as_socket_addr()
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), dest.port));
        Ok((
            TunnelUdpSocket {
                tx,
                rx: tokio::sync::Mutex::new(rx),
            },
            target,
        ))
    }
}

// ---------- HTTP CONNECT Outbound ----------

#[derive(Clone)]
pub struct HttpOutbound {
    pub tag: String,
    pub server_addr: String,
    pub server_port: u16,
    pub auth_header: Option<String>,
    pub tls: Option<(TlsConnector, String)>,
    pub sockopt: Option<SockoptConfig>,
}

impl std::fmt::Debug for HttpOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpOutbound")
            .field("tag", &self.tag)
            .field("server_addr", &self.server_addr)
            .field("server_port", &self.server_port)
            .field("auth", &self.auth_header.is_some())
            .field("tls", &self.tls.as_ref().map(|(_, sni)| sni))
            .finish()
    }
}

impl HttpOutbound {
    pub fn from_config(
        tag: String,
        settings: HttpOutboundSettings,
        stream_settings: Option<&StreamSettings>,
    ) -> Result<Self> {
        let srv = settings
            .servers
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("{tag}: http outbound requires at least one server"))?;
        let auth_header = srv.users.into_iter().next().map(|u| {
            let creds = format!("{}:{}", u.user, u.pass);
            format!("Basic {}", STANDARD.encode(creds.as_bytes()))
        });
        let tls = build_optional_outbound_tls(&srv.address, stream_settings)?;
        Ok(Self {
            sockopt: None,
            tag,
            server_addr: srv.address,
            server_port: srv.port,
            auth_header,
            tls,
        })
    }

    pub async fn dial_tcp(&self, dest: &Destination) -> Result<OutboundStream> {
        let tcp = crate::net::sockopt::connect_host(
            &self.server_addr,
            self.server_port,
            self.sockopt.as_ref(),
        )
        .await
        .with_context(|| {
            format!(
                "{}: failed to connect to HTTP proxy {}:{}",
                self.tag, self.server_addr, self.server_port
            )
        })?;
        let _ = tcp.set_nodelay(true);

        let authority = dest.to_connect_string();
        let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if let Some(ref auth) = self.auth_header {
            req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
        }
        req.push_str("\r\n");

        if let Some((ref connector, ref sni_str)) = self.tls {
            let sni = ServerName::try_from(sni_str.clone())
                .map_err(|_| anyhow!("{}: invalid TLS serverName '{sni_str}'", self.tag))?;
            let mut tls_stream = connector.connect(sni, tcp).await?;
            send_http_connect(&mut tls_stream, &req, &self.tag).await?;
            Ok(OutboundStream::Tls(Box::new(tls_stream)))
        } else {
            let mut tcp = tcp;
            send_http_connect(&mut tcp, &req, &self.tag).await?;
            Ok(OutboundStream::Direct(tcp))
        }
    }
}

async fn send_http_connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    req: &str,
    tag: &str,
) -> Result<()> {
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut resp = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while resp.len() < 8192 {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            bail!("{tag}: EOF reading HTTP CONNECT response");
        }
        resp.push(byte[0]);
        if resp.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let header_str = std::str::from_utf8(&resp)
        .with_context(|| format!("{tag}: non-UTF-8 HTTP CONNECT response"))?;
    let status_line = header_str.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status_code) {
        bail!("{tag}: HTTP CONNECT rejected: '{status_line}'");
    }
    Ok(())
}

fn build_optional_outbound_tls(
    default_host: &str,
    stream_settings: Option<&StreamSettings>,
) -> Result<Option<(TlsConnector, String)>> {
    let Some(ss) = stream_settings else {
        return Ok(None);
    };
    let sec = ss
        .security
        .as_deref()
        .unwrap_or("none")
        .to_ascii_lowercase();
    if sec != "tls" {
        return Ok(None);
    }
    ensure_crypto_provider();
    let tls_cfg = ss.tls_settings.as_ref();
    let sni = tls_cfg
        .and_then(|t| t.server_name.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_host.to_string());
    let allow_insecure = tls_cfg.is_some_and(|t| t.allow_insecure);

    let mut client_cfg = if allow_insecure {
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
            .with_no_client_auth()
    } else {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    if let Some(t) = tls_cfg {
        if !t.alpn.is_empty() {
            client_cfg.alpn_protocols = t.alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
        }
    }
    Ok(Some((TlsConnector::from(Arc::new(client_cfg)), sni)))
}

// ---------- Trojan Outbound (TCP/TLS/WS + UDP Relay) ----------

#[derive(Clone)]
pub struct TrojanOutbound {
    pub tag: String,
    pub server_addr: String,
    pub server_port: u16,
    pub password: String,
    pub tls: Option<(TlsConnector, String)>,
    pub ws: Option<WsClientConfig>,
    pub sockopt: Option<SockoptConfig>,
}

impl std::fmt::Debug for TrojanOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrojanOutbound")
            .field("tag", &self.tag)
            .field("server_addr", &self.server_addr)
            .field("server_port", &self.server_port)
            .field("tls", &self.tls.as_ref().map(|(_, sni)| sni))
            .field("ws", &self.ws.as_ref().map(|w| &w.path))
            .finish()
    }
}

impl TrojanOutbound {
    pub fn from_config(
        tag: String,
        settings: TrojanOutboundSettings,
        stream_settings: Option<&StreamSettings>,
    ) -> Result<Self> {
        let srv = settings
            .servers
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("{tag}: trojan outbound requires at least one server"))?;
        let tls = build_optional_outbound_tls(&srv.address, stream_settings)?;
        let ws = WsClientConfig::from_stream_settings(&srv.address, stream_settings);
        Ok(Self {
            sockopt: None,
            tag,
            server_addr: srv.address,
            server_port: srv.port,
            password: srv.password,
            tls,
            ws,
        })
    }

    async fn connect_transport(&self) -> Result<OutboundStream> {
        let tcp = crate::net::sockopt::connect_host(
            &self.server_addr,
            self.server_port,
            self.sockopt.as_ref(),
        )
        .await
        .with_context(|| {
            format!(
                "{}: failed to connect to upstream Trojan {}:{}",
                self.tag, self.server_addr, self.server_port
            )
        })?;
        let _ = tcp.set_nodelay(true);

        if let Some((ref connector, ref sni_str)) = self.tls {
            let sni = ServerName::try_from(sni_str.clone())
                .map_err(|_| anyhow!("{}: invalid TLS serverName '{sni_str}'", self.tag))?;
            let tls_stream = connector.connect(sni, tcp).await?;
            if let Some(ref ws_cfg) = self.ws {
                let ws_stream = ws_cfg.upgrade(tls_stream).await?;
                return Ok(OutboundStream::WsTls(Box::new(ws_stream)));
            }
            return Ok(OutboundStream::Tls(Box::new(tls_stream)));
        }

        if let Some(ref ws_cfg) = self.ws {
            let ws_stream = ws_cfg.upgrade(tcp).await?;
            return Ok(OutboundStream::WsPlain(Box::new(ws_stream)));
        }
        Ok(OutboundStream::Direct(tcp))
    }

    pub async fn dial_tcp(&self, dest: &Destination) -> Result<OutboundStream> {
        let hdr = encode_trojan_request(&self.password, &TrojanCommand::Tcp(dest.clone()));
        let mut transport = self.connect_transport().await?;
        transport.write_all(&hdr).await?;
        transport.flush().await?;
        Ok(transport)
    }

    pub async fn dial_udp(&self, dest: &Destination) -> Result<(TunnelUdpSocket, SocketAddr)> {
        let hdr = encode_trojan_request(&self.password, &TrojanCommand::Udp(dest.clone()));
        let mut transport = self.connect_transport().await?;
        transport.write_all(&hdr).await?;
        transport.flush().await?;

        let dest_addr_encoded = encode_socks5_addr(dest);
        let (tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(128);
        let (rx_tx, rx) = mpsc::channel::<Vec<u8>>(128);

        tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(transport);
            let uplink = async move {
                while let Some(pkt) = tx_rx.recv().await {
                    if pkt.len() > u16::MAX as usize {
                        continue;
                    }
                    let mut frame = Vec::with_capacity(dest_addr_encoded.len() + 4 + pkt.len());
                    frame.extend_from_slice(&dest_addr_encoded);
                    frame.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
                    frame.extend_from_slice(b"\r\n");
                    frame.extend_from_slice(&pkt);
                    if w.write_all(&frame).await.is_err() || w.flush().await.is_err() {
                        break;
                    }
                }
                let _ = w.shutdown().await;
            };
            let downlink = async move {
                loop {
                    let mut atyp = [0u8; 1];
                    if r.read_exact(&mut atyp).await.is_err() {
                        break;
                    }
                    let skip_len = match atyp[0] {
                        0x01 => 4 + 2,
                        0x03 => {
                            let mut dlen = [0u8; 1];
                            if r.read_exact(&mut dlen).await.is_err() {
                                break;
                            }
                            dlen[0] as usize + 2
                        }
                        0x04 => 16 + 2,
                        _ => break,
                    };
                    let mut skip = vec![0u8; skip_len];
                    if r.read_exact(&mut skip).await.is_err() {
                        break;
                    }
                    let mut len_crlf = [0u8; 4];
                    if r.read_exact(&mut len_crlf).await.is_err() {
                        break;
                    }
                    if len_crlf[2] != b'\r' || len_crlf[3] != b'\n' {
                        break;
                    }
                    let plen = u16::from_be_bytes([len_crlf[0], len_crlf[1]]) as usize;
                    let mut pkt = vec![0u8; plen];
                    if r.read_exact(&mut pkt).await.is_err() {
                        break;
                    }
                    if rx_tx.send(pkt).await.is_err() {
                        break;
                    }
                }
            };
            tokio::join!(uplink, downlink);
        });

        let target = dest
            .as_socket_addr()
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), dest.port));
        Ok((
            TunnelUdpSocket {
                tx,
                rx: tokio::sync::Mutex::new(rx),
            },
            target,
        ))
    }
}

// ---------- Shadowsocks 2022 Outbound (Single-User & Multi-User EIH) ----------

#[derive(Debug, Clone)]
pub struct ShadowsocksOutbound {
    pub tag: String,
    pub server_addr: String,
    pub server_port: u16,
    pub cipher: Ss2022Cipher,
    pub server_psk: Option<Vec<u8>>,
    pub user_psk: Vec<u8>,
    pub sockopt: Option<SockoptConfig>,
}

impl ShadowsocksOutbound {
    pub fn from_config(tag: String, settings: ShadowsocksOutboundSettings) -> Result<Self> {
        let srv =
            settings.servers.into_iter().next().ok_or_else(|| {
                anyhow!("{tag}: shadowsocks outbound requires at least one server")
            })?;
        let cipher = Ss2022Cipher::parse(&srv.method)?;
        let parts: Vec<&str> = srv.password.split(':').collect();
        let (server_psk, user_psk) = match parts.as_slice() {
            [single] => {
                let psk = STANDARD.decode(single.trim())?;
                if psk.len() != cipher.key_len() {
                    bail!("{tag}: invalid Shadowsocks 2022 PSK length");
                }
                (None, psk)
            }
            [s_b64, u_b64] => {
                let spsk = STANDARD.decode(s_b64.trim())?;
                let upsk = STANDARD.decode(u_b64.trim())?;
                if spsk.len() != cipher.key_len() || upsk.len() != cipher.key_len() {
                    bail!("{tag}: invalid Shadowsocks 2022 EIH PSK length");
                }
                (Some(spsk), upsk)
            }
            _ => bail!("{tag}: expected 'psk' or 'server_psk:user_psk' in shadowsocks password"),
        };
        Ok(Self {
            sockopt: None,
            tag,
            server_addr: srv.address,
            server_port: srv.port,
            cipher,
            server_psk,
            user_psk,
        })
    }

    pub async fn dial_tcp(&self, dest: &Destination) -> Result<OutboundStream> {
        let tcp = crate::net::sockopt::connect_host(
            &self.server_addr,
            self.server_port,
            self.sockopt.as_ref(),
        )
        .await
        .with_context(|| {
            format!(
                "{}: failed to connect to upstream Shadowsocks {}:{}",
                self.tag, self.server_addr, self.server_port
            )
        })?;
        let _ = tcp.set_nodelay(true);
        let duplex = spawn_ss2022_client_bridge(
            tcp,
            self.cipher,
            self.server_psk.clone(),
            self.user_psk.clone(),
            dest,
        )
        .await?;
        Ok(OutboundStream::Duplex(duplex))
    }
}

// ---------- VMess AEAD Outbound (TCP/TLS/WS) ----------

#[derive(Clone)]
pub struct VmessOutbound {
    pub tag: String,
    pub server_addr: String,
    pub server_port: u16,
    pub uuid: Uuid,
    pub security: Option<String>,
    pub tls: Option<(TlsConnector, String)>,
    pub ws: Option<WsClientConfig>,
    pub sockopt: Option<SockoptConfig>,
}

impl std::fmt::Debug for VmessOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessOutbound")
            .field("tag", &self.tag)
            .field("server_addr", &self.server_addr)
            .field("server_port", &self.server_port)
            .field("security", &self.security)
            .field("tls", &self.tls.as_ref().map(|(_, sni)| sni))
            .field("ws", &self.ws.as_ref().map(|w| &w.path))
            .finish()
    }
}

impl VmessOutbound {
    pub fn from_config(
        tag: String,
        settings: VmessOutboundSettings,
        stream_settings: Option<&StreamSettings>,
    ) -> Result<Self> {
        let vnext = settings
            .vnext
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("{tag}: vmess outbound requires vnext"))?;
        let user = vnext
            .users
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("{tag}: vmess outbound requires a user"))?;
        let uuid = Uuid::parse_str(&user.id)?;
        let tls = build_optional_outbound_tls(&vnext.address, stream_settings)?;
        let ws = WsClientConfig::from_stream_settings(&vnext.address, stream_settings);
        Ok(Self {
            sockopt: None,
            tag,
            server_addr: vnext.address,
            server_port: vnext.port,
            uuid,
            security: user.security,
            tls,
            ws,
        })
    }

    pub async fn dial_tcp(&self, dest: &Destination) -> Result<OutboundStream> {
        let tcp = crate::net::sockopt::connect_host(
            &self.server_addr,
            self.server_port,
            self.sockopt.as_ref(),
        )
        .await
        .with_context(|| {
            format!(
                "{}: failed to connect to upstream VMess {}:{}",
                self.tag, self.server_addr, self.server_port
            )
        })?;
        let _ = tcp.set_nodelay(true);

        let duplex = if let Some((ref connector, ref sni_str)) = self.tls {
            let sni = ServerName::try_from(sni_str.clone())
                .map_err(|_| anyhow!("{}: invalid TLS serverName '{sni_str}'", self.tag))?;
            let tls_stream = connector.connect(sni, tcp).await?;
            if let Some(ref ws_cfg) = self.ws {
                let ws_stream = ws_cfg.upgrade(tls_stream).await?;
                spawn_vmess_client_bridge(ws_stream, &self.uuid, dest, self.security.as_deref())
                    .await?
            } else {
                spawn_vmess_client_bridge(tls_stream, &self.uuid, dest, self.security.as_deref())
                    .await?
            }
        } else if let Some(ref ws_cfg) = self.ws {
            let ws_stream = ws_cfg.upgrade(tcp).await?;
            spawn_vmess_client_bridge(ws_stream, &self.uuid, dest, self.security.as_deref()).await?
        } else {
            spawn_vmess_client_bridge(tcp, &self.uuid, dest, self.security.as_deref()).await?
        };
        Ok(OutboundStream::Duplex(duplex))
    }
}
