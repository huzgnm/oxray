//! Outbound proxy chaining: SOCKS5 (RFC 1928 / RFC 1929) and VLESS (TCP + optional TLS)
//! so an `oxray` node can act as a transit / relay server forwarding traffic to upstream nodes.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::{anyhow, bail, Context as _, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

use crate::config::{
    HttpOutboundSettings, ShadowsocksOutboundSettings, SocksOutboundSettings, StreamSettings,
    TrojanOutboundSettings, VlessOutboundSettings, VmessOutboundSettings,
};
use crate::net::addr::Destination;
use crate::outbound::wireguard::WgTcpStream;
use crate::protocol::shadowsocks::{spawn_ss2022_client_bridge, Ss2022Cipher};
use crate::protocol::trojan::{encode_socks5_addr, encode_trojan_request, TrojanCommand};
use crate::protocol::vless::{encode_request_header, VlessCommand};
use crate::protocol::vmess::spawn_vmess_client_bridge;
use crate::transport::tls::ensure_crypto_provider;

/// Unified outbound TCP stream supporting direct TCP, TLS-wrapped relays, SOCKS5/HTTP,
/// Trojan, Shadowsocks 2022, VMess AEAD, and WireGuard.
pub enum OutboundStream {
    Direct(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
    VlessPlain(VlessClientStream<TcpStream>),
    VlessTls(Box<VlessClientStream<TlsStream<TcpStream>>>),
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
            OutboundStream::VlessPlain(s) => Pin::new(s).poll_read(cx, buf),
            OutboundStream::VlessTls(s) => Pin::new(s).poll_read(cx, buf),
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
            OutboundStream::VlessPlain(s) => Pin::new(s).poll_write(cx, buf),
            OutboundStream::VlessTls(s) => Pin::new(s).poll_write(cx, buf),
            OutboundStream::WireGuard(s) => Pin::new(s).poll_write(cx, buf),
            OutboundStream::Duplex(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            OutboundStream::Direct(s) => Pin::new(s).poll_flush(cx),
            OutboundStream::Tls(s) => Pin::new(s).poll_flush(cx),
            OutboundStream::VlessPlain(s) => Pin::new(s).poll_flush(cx),
            OutboundStream::VlessTls(s) => Pin::new(s).poll_flush(cx),
            OutboundStream::WireGuard(s) => Pin::new(s).poll_flush(cx),
            OutboundStream::Duplex(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            OutboundStream::Direct(s) => Pin::new(s).poll_shutdown(cx),
            OutboundStream::Tls(s) => Pin::new(s).poll_shutdown(cx),
            OutboundStream::VlessPlain(s) => Pin::new(s).poll_shutdown(cx),
            OutboundStream::VlessTls(s) => Pin::new(s).poll_shutdown(cx),
            OutboundStream::WireGuard(s) => Pin::new(s).poll_shutdown(cx),
            OutboundStream::Duplex(s) => Pin::new(s).poll_shutdown(cx),
        }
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
            tag,
            server_addr: srv.address,
            server_port: srv.port,
            username,
            password,
        })
    }

    pub async fn dial_tcp(&self, dest: &Destination) -> Result<OutboundStream> {
        let mut stream = TcpStream::connect((self.server_addr.as_str(), self.server_port))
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

// ---------- VLESS Outbound (Relay / Transit Node Chaining) ----------

#[derive(Clone)]
pub struct VlessOutbound {
    pub tag: String,
    pub server_addr: String,
    pub server_port: u16,
    pub uuid: Uuid,
    pub tls: Option<(TlsConnector, String)>,
}

impl std::fmt::Debug for VlessOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessOutbound")
            .field("tag", &self.tag)
            .field("server_addr", &self.server_addr)
            .field("server_port", &self.server_port)
            .field("tls", &self.tls.as_ref().map(|(_, sni)| sni))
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

        let tls = if let Some(ss) = stream_settings {
            let sec = ss
                .security
                .as_deref()
                .unwrap_or("none")
                .to_ascii_lowercase();
            if sec == "tls" {
                ensure_crypto_provider();
                let tls_cfg = ss.tls_settings.as_ref();
                let sni = tls_cfg
                    .and_then(|t| t.server_name.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| vnext.address.clone());
                let allow_insecure = tls_cfg.is_some_and(|t| t.allow_insecure);

                let mut client_cfg = if allow_insecure {
                    ClientConfig::builder()
                        .dangerous()
                        .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
                        .with_no_client_auth()
                } else {
                    let roots =
                        RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                    ClientConfig::builder()
                        .with_root_certificates(roots)
                        .with_no_client_auth()
                };

                if let Some(t) = tls_cfg {
                    if !t.alpn.is_empty() {
                        client_cfg.alpn_protocols =
                            t.alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
                    }
                }
                Some((TlsConnector::from(Arc::new(client_cfg)), sni))
            } else {
                None
            }
        } else {
            None
        };

        Ok(Self {
            tag,
            server_addr: vnext.address,
            server_port: vnext.port,
            uuid,
            tls,
        })
    }

    pub async fn dial_tcp(&self, dest: &Destination) -> Result<OutboundStream> {
        let tcp = TcpStream::connect((self.server_addr.as_str(), self.server_port))
            .await
            .with_context(|| {
                format!(
                    "{}: failed to connect to upstream VLESS {}:{}",
                    self.tag, self.server_addr, self.server_port
                )
            })?;
        let _ = tcp.set_nodelay(true);

        let hdr = encode_request_header(&self.uuid, "", &VlessCommand::Tcp(dest.clone()))?;

        if let Some((ref connector, ref sni_str)) = self.tls {
            let sni = ServerName::try_from(sni_str.clone())
                .map_err(|_| anyhow!("{}: invalid TLS serverName '{sni_str}'", self.tag))?;
            let mut tls_stream = connector.connect(sni, tcp).await?;
            tls_stream.write_all(&hdr).await?;
            tls_stream.flush().await?;
            Ok(OutboundStream::VlessTls(Box::new(VlessClientStream::new(
                tls_stream,
            ))))
        } else {
            let mut tcp = tcp;
            tcp.write_all(&hdr).await?;
            tcp.flush().await?;
            Ok(OutboundStream::VlessPlain(VlessClientStream::new(tcp)))
        }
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
            tag,
            server_addr: srv.address,
            server_port: srv.port,
            auth_header,
            tls,
        })
    }

    pub async fn dial_tcp(&self, dest: &Destination) -> Result<OutboundStream> {
        let tcp = TcpStream::connect((self.server_addr.as_str(), self.server_port))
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

// ---------- Trojan Outbound ----------

#[derive(Clone)]
pub struct TrojanOutbound {
    pub tag: String,
    pub server_addr: String,
    pub server_port: u16,
    pub password: String,
    pub tls: Option<(TlsConnector, String)>,
}

impl std::fmt::Debug for TrojanOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrojanOutbound")
            .field("tag", &self.tag)
            .field("server_addr", &self.server_addr)
            .field("server_port", &self.server_port)
            .field("tls", &self.tls.as_ref().map(|(_, sni)| sni))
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
        Ok(Self {
            tag,
            server_addr: srv.address,
            server_port: srv.port,
            password: srv.password,
            tls,
        })
    }

    pub async fn dial_tcp(&self, dest: &Destination) -> Result<OutboundStream> {
        let tcp = TcpStream::connect((self.server_addr.as_str(), self.server_port))
            .await
            .with_context(|| {
                format!(
                    "{}: failed to connect to upstream Trojan {}:{}",
                    self.tag, self.server_addr, self.server_port
                )
            })?;
        let _ = tcp.set_nodelay(true);

        let hdr = encode_trojan_request(&self.password, &TrojanCommand::Tcp(dest.clone()));
        if let Some((ref connector, ref sni_str)) = self.tls {
            let sni = ServerName::try_from(sni_str.clone())
                .map_err(|_| anyhow!("{}: invalid TLS serverName '{sni_str}'", self.tag))?;
            let mut tls_stream = connector.connect(sni, tcp).await?;
            tls_stream.write_all(&hdr).await?;
            tls_stream.flush().await?;
            Ok(OutboundStream::Tls(Box::new(tls_stream)))
        } else {
            let mut tcp = tcp;
            tcp.write_all(&hdr).await?;
            tcp.flush().await?;
            Ok(OutboundStream::Direct(tcp))
        }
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
            tag,
            server_addr: srv.address,
            server_port: srv.port,
            cipher,
            server_psk,
            user_psk,
        })
    }

    pub async fn dial_tcp(&self, dest: &Destination) -> Result<OutboundStream> {
        let tcp = TcpStream::connect((self.server_addr.as_str(), self.server_port))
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

// ---------- VMess AEAD Outbound ----------

#[derive(Clone)]
pub struct VmessOutbound {
    pub tag: String,
    pub server_addr: String,
    pub server_port: u16,
    pub uuid: Uuid,
    pub security: Option<String>,
    pub tls: Option<(TlsConnector, String)>,
}

impl std::fmt::Debug for VmessOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessOutbound")
            .field("tag", &self.tag)
            .field("server_addr", &self.server_addr)
            .field("server_port", &self.server_port)
            .field("security", &self.security)
            .field("tls", &self.tls.as_ref().map(|(_, sni)| sni))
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
        Ok(Self {
            tag,
            server_addr: vnext.address,
            server_port: vnext.port,
            uuid,
            security: user.security,
            tls,
        })
    }

    pub async fn dial_tcp(&self, dest: &Destination) -> Result<OutboundStream> {
        let tcp = TcpStream::connect((self.server_addr.as_str(), self.server_port))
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
            spawn_vmess_client_bridge(tls_stream, &self.uuid, dest, self.security.as_deref())
                .await?
        } else {
            spawn_vmess_client_bridge(tcp, &self.uuid, dest, self.security.as_deref()).await?
        };
        Ok(OutboundStream::Duplex(duplex))
    }
}
