use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use crate::api::{ApiContext, BoundApiServer};
use crate::config::{
    InboundConfig, ShadowsocksInboundSettings, TrojanInboundSettings, VlessInboundSettings,
    XrayConfig,
};
use crate::net::idle::HANDSHAKE_TIMEOUT;
use crate::protocol::shadowsocks::ShadowsocksHandler;
use crate::protocol::trojan::TrojanHandler;
use crate::protocol::vless::VlessHandler;
use crate::protocol::InboundProtocol;
use crate::router::Router;
use crate::stats::StatsRegistry;
use crate::transport::reality::{RealityAcceptOutcome, RealityAcceptor};
use crate::transport::record::TlsRecordReader;
use crate::transport::tls::build_tls_acceptor;
use crate::transport::ws::WsAcceptor;
use crate::transport::{ConnectionMeta, InboundStream};

#[derive(Clone)]
enum SecurityLayer {
    None,
    Tls(TlsAcceptor),
    Reality(Arc<RealityAcceptor>),
}

#[derive(Clone)]
enum TransportLayer {
    Tcp,
    WebSocket(Arc<WsAcceptor>),
}

struct BoundInbound {
    tag: String,
    listener: TcpListener,
    local_addr: SocketAddr,
    security: SecurityLayer,
    transport: TransportLayer,
    handler: InboundProtocol,
    tcp_nodelay: bool,
}

pub struct Server {
    inbounds: Vec<BoundInbound>,
    router: Arc<Router>,
    stats: Option<Arc<StatsRegistry>>,
    api_server: Option<BoundApiServer>,
}

impl Server {
    pub async fn build(config: XrayConfig) -> Result<Self> {
        config.validate()?;

        let router = Arc::new(Router::build(&config.outbounds, config.routing.as_ref())?);
        let stats_enabled = config.stats.is_some() || config.api.is_some();
        let stats = if stats_enabled {
            Some(Arc::new(StatsRegistry::new()))
        } else {
            None
        };

        let api_tag = config.api.as_ref().map(|a| a.tag.as_str());
        let mut api_bind_addr: Option<SocketAddr> = None;

        if let Some(api_cfg) = &config.api {
            if let Some(listen_str) = &api_cfg.listen {
                api_bind_addr = Some(
                    listen_str
                        .parse::<SocketAddr>()
                        .with_context(|| format!("invalid api.listen address '{listen_str}'"))?,
                );
            }
        }

        let mut inbounds = Vec::with_capacity(config.inbounds.len());
        let mut inbound_registry = HashMap::new();

        for (idx, icfg) in config.inbounds.iter().enumerate() {
            let tag = icfg
                .tag
                .clone()
                .unwrap_or_else(|| format!("inbound[{idx}]"));
            if icfg.protocol.eq_ignore_ascii_case("dokodemo-door") && api_tag == Some(tag.as_str())
            {
                let ip: IpAddr = match &icfg.listen {
                    Some(s) => s.parse()?,
                    None => IpAddr::V4(Ipv4Addr::LOCALHOST),
                };
                api_bind_addr = Some(SocketAddr::new(ip, icfg.port.as_u16()?));
                continue;
            }

            let bound = bind_inbound(icfg, idx).await?;
            inbound_registry.insert(bound.tag.clone(), bound.handler.clone());
            inbounds.push(bound);
        }

        let api_server = if let Some(addr) = api_bind_addr {
            let ctx = Arc::new(ApiContext {
                stats: stats
                    .clone()
                    .unwrap_or_else(|| Arc::new(StatsRegistry::new())),
                inbounds: inbound_registry,
            });
            Some(BoundApiServer::bind(addr, ctx).await?)
        } else {
            None
        };

        Ok(Self {
            inbounds,
            router,
            stats,
            api_server,
        })
    }

    /// Returns the actual bound `(tag, SocketAddr)` for every proxy listener.
    pub fn bound_addrs(&self) -> Vec<(String, SocketAddr)> {
        self.inbounds
            .iter()
            .map(|i| (i.tag.clone(), i.local_addr))
            .collect()
    }

    /// Returns the bound management API address if enabled.
    pub fn api_addr(&self) -> Option<SocketAddr> {
        self.api_server.as_ref().map(|a| a.local_addr)
    }

    /// Returns a reference to the traffic stats registry if enabled.
    pub fn stats(&self) -> Option<Arc<StatsRegistry>> {
        self.stats.clone()
    }

    /// Runs the server until Ctrl+C / SIGTERM is received.
    pub async fn run(self) -> Result<()> {
        self.run_until(shutdown_signal()).await
    }

    /// Runs the server until the provided `shutdown` future resolves.
    pub async fn run_until<F>(self, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()>,
    {
        let (tx, rx) = watch::channel(false);
        let mut handles = Vec::with_capacity(self.inbounds.len() + 1);

        if let Some(api) = self.api_server {
            let api_rx = rx.clone();
            handles.push(tokio::spawn(async move {
                api.serve(api_rx).await;
            }));
        }

        for inbound in self.inbounds {
            let router = Arc::clone(&self.router);
            let stats = self.stats.clone();
            let mut shutdown_rx = rx.clone();

            let sec_label = match &inbound.security {
                SecurityLayer::None => "none",
                SecurityLayer::Tls(_) => "tls",
                SecurityLayer::Reality(_) => "reality",
            };
            let trans_label = match &inbound.transport {
                TransportLayer::Tcp => "tcp",
                TransportLayer::WebSocket(_) => "ws",
            };

            tracing::info!(
                inbound = %inbound.tag,
                protocol = inbound.handler.protocol_name(),
                addr = %inbound.local_addr,
                transport = trans_label,
                security = sec_label,
                "listening for connections"
            );

            let handle = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            tracing::info!(inbound = %inbound.tag, "stopping inbound listener");
                            break;
                        }
                        accepted = inbound.listener.accept() => {
                            let (tcp_stream, peer_addr) = match accepted {
                                Ok(pair) => pair,
                                Err(e) => {
                                    tracing::warn!(inbound = %inbound.tag, error = %e, "failed to accept TCP connection");
                                    continue;
                                }
                            };

                            if inbound.tcp_nodelay {
                                let _ = tcp_stream.set_nodelay(true);
                            }

                            let security = inbound.security.clone();
                            let transport = inbound.transport.clone();
                            let handler = inbound.handler.clone();
                            let router = Arc::clone(&router);
                            let stats = stats.clone();
                            let local_addr = inbound.local_addr;

                            tokio::spawn(async move {
                                let (stream, meta) = match security {
                                    SecurityLayer::None => (
                                        InboundStream::Plain(tcp_stream),
                                        ConnectionMeta {
                                            peer_addr,
                                            local_addr,
                                            sni: None,
                                            alpn: None,
                                            is_tls_or_reality: false,
                                        },
                                    ),
                                    SecurityLayer::Tls(acceptor) => {
                                        let handshake = tokio::time::timeout(
                                            HANDSHAKE_TIMEOUT,
                                            acceptor.accept(TlsRecordReader::new(tcp_stream)),
                                        )
                                        .await;
                                        let Ok(handshake) = handshake else {
                                            tracing::debug!(%peer_addr, "TLS handshake timed out");
                                            return;
                                        };
                                        match handshake {
                                            Ok(tls_stream) => {
                                                let (_, conn) = tls_stream.get_ref();
                                                let sni = conn.server_name().map(|s| s.to_string());
                                                let alpn = conn
                                                    .alpn_protocol()
                                                    .map(|b| String::from_utf8_lossy(b).into_owned());
                                                (
                                                    InboundStream::Tls(Box::new(tls_stream)),
                                                    ConnectionMeta {
                                                        peer_addr,
                                                        local_addr,
                                                        sni,
                                                        alpn,
                                                        is_tls_or_reality: true,
                                                    },
                                                )
                                            }
                                            Err(e) => {
                                                tracing::debug!(%peer_addr, error = %e, "TLS handshake failed");
                                                return;
                                            }
                                        }
                                    }
                                    SecurityLayer::Reality(acceptor) => {
                                        match acceptor.accept(tcp_stream, peer_addr, local_addr).await {
                                            Ok(RealityAcceptOutcome::Authenticated { stream, meta, client_version }) => {
                                                tracing::debug!(%peer_addr, ?client_version, "authenticated REALITY client");
                                                (InboundStream::Reality(stream), meta)
                                            }
                                            Ok(RealityAcceptOutcome::MirroredToDest) => {
                                                return;
                                            }
                                            Err(e) => {
                                                tracing::debug!(%peer_addr, error = %e, "REALITY accept failed");
                                                return;
                                            }
                                        }
                                    }
                                };

                                match transport {
                                    TransportLayer::Tcp => {
                                        if let Err(e) = handler.handle_connection(stream, meta, router, stats).await {
                                            tracing::debug!(%peer_addr, error = %e, "connection ended with error");
                                        }
                                    }
                                    TransportLayer::WebSocket(ws_acceptor) => {
                                        let ws_res = tokio::time::timeout(
                                            HANDSHAKE_TIMEOUT,
                                            ws_acceptor.accept(stream),
                                        )
                                        .await;
                                        match ws_res {
                                            Ok(Ok(ws_stream)) => {
                                                if let Err(e) = handler.handle_connection(ws_stream, meta, router, stats).await {
                                                    tracing::debug!(%peer_addr, error = %e, "WS connection ended with error");
                                                }
                                            }
                                            Ok(Err(e)) => {
                                                tracing::debug!(%peer_addr, error = %e, "WebSocket handshake failed");
                                            }
                                            Err(_) => {
                                                tracing::debug!(%peer_addr, "WebSocket handshake timed out");
                                            }
                                        }
                                    }
                                }
                            });
                        }
                    }
                }
            });
            handles.push(handle);
        }

        shutdown.await;
        tracing::info!("shutdown signal received, stopping oxray");
        let _ = tx.send(true);

        for h in handles {
            let _ = h.await;
        }
        Ok(())
    }
}

async fn bind_inbound(cfg: &InboundConfig, idx: usize) -> Result<BoundInbound> {
    let tag = cfg.tag.clone().unwrap_or_else(|| format!("inbound[{idx}]"));
    let listen_ip: IpAddr = match &cfg.listen {
        Some(s) => s
            .parse()
            .with_context(|| format!("{tag}: invalid listen IP '{s}'"))?,
        None => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    let port = cfg.port.as_u16()?;
    let bind_addr = SocketAddr::new(listen_ip, port);
    let sniffing = cfg.sniffing.clone().unwrap_or_default();

    let handler = match cfg.protocol.to_ascii_lowercase().as_str() {
        "vless" => {
            let vless_settings: VlessInboundSettings = serde_json::from_value(cfg.settings.clone())
                .with_context(|| format!("{tag}: invalid VLESS settings"))?;
            InboundProtocol::Vless(Arc::new(VlessHandler::from_settings(
                tag.clone(),
                vless_settings,
                sniffing,
            )?))
        }
        "trojan" => {
            let trojan_settings: TrojanInboundSettings =
                serde_json::from_value(cfg.settings.clone())
                    .with_context(|| format!("{tag}: invalid Trojan settings"))?;
            InboundProtocol::Trojan(Arc::new(TrojanHandler::from_settings(
                tag.clone(),
                trojan_settings,
                sniffing,
            )?))
        }
        "shadowsocks" => {
            let ss_settings: ShadowsocksInboundSettings =
                serde_json::from_value(cfg.settings.clone())
                    .with_context(|| format!("{tag}: invalid Shadowsocks settings"))?;
            InboundProtocol::Shadowsocks(Arc::new(ShadowsocksHandler::from_settings(
                tag.clone(),
                ss_settings,
                sniffing,
            )?))
        }
        other => bail!("{tag}: unsupported inbound protocol '{other}'"),
    };

    let mut security = SecurityLayer::None;
    let mut transport = TransportLayer::Tcp;
    let mut tcp_nodelay = true;

    if let Some(stream) = &cfg.stream_settings {
        if let Some(sockopt) = &stream.sockopt {
            if let Some(nd) = sockopt.tcp_no_delay {
                tcp_nodelay = nd;
            }
        }

        let net = stream
            .network
            .as_deref()
            .unwrap_or("tcp")
            .to_ascii_lowercase();
        match net.as_str() {
            "tcp" | "raw" => transport = TransportLayer::Tcp,
            "ws" | "websocket" => {
                transport = TransportLayer::WebSocket(Arc::new(WsAcceptor::from_settings(
                    stream.ws_settings.as_ref(),
                )));
            }
            other => bail!("{tag}: unsupported stream network '{other}'"),
        }

        let sec = stream
            .security
            .as_deref()
            .unwrap_or("none")
            .to_ascii_lowercase();
        match sec.as_str() {
            "none" | "" => security = SecurityLayer::None,
            "tls" => {
                let tls_cfg = stream
                    .tls_settings
                    .as_ref()
                    .with_context(|| format!("{tag}: missing tlsSettings"))?;
                security = SecurityLayer::Tls(build_tls_acceptor(tls_cfg)?);
            }
            "reality" => {
                let reality_cfg = stream
                    .reality_settings
                    .as_ref()
                    .with_context(|| format!("{tag}: missing realitySettings"))?;
                security =
                    SecurityLayer::Reality(Arc::new(RealityAcceptor::from_settings(reality_cfg)?));
            }
            other => bail!("{tag}: unsupported security '{other}'"),
        }
    }

    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("{tag}: failed to bind {bind_addr}"))?;
    let local_addr = listener.local_addr()?;

    Ok(BoundInbound {
        tag,
        listener,
        local_addr,
        security,
        transport,
        handler,
        tcp_nodelay,
    })
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
