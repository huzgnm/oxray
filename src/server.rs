use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use crate::config::{InboundConfig, VlessInboundSettings, XrayConfig};
use crate::net::idle::HANDSHAKE_TIMEOUT;
use crate::protocol::vless::VlessHandler;
use crate::router::Router;
use crate::transport::tls::build_tls_acceptor;
use crate::transport::{ConnectionMeta, InboundStream};

struct BoundInbound {
    tag: String,
    listener: TcpListener,
    local_addr: SocketAddr,
    tls: Option<TlsAcceptor>,
    handler: Arc<VlessHandler>,
    tcp_nodelay: bool,
}

pub struct Server {
    inbounds: Vec<BoundInbound>,
    router: Arc<Router>,
}

impl Server {
    pub async fn build(config: XrayConfig) -> Result<Self> {
        config.validate()?;

        let router = Arc::new(Router::build(&config.outbounds, config.routing.as_ref())?);
        let mut inbounds = Vec::with_capacity(config.inbounds.len());

        for (idx, icfg) in config.inbounds.iter().enumerate() {
            let bound = bind_inbound(icfg, idx).await?;
            inbounds.push(bound);
        }

        Ok(Self { inbounds, router })
    }

    /// Returns the actual bound `(tag, SocketAddr)` for every listener (useful when binding port 0 in tests).
    pub fn bound_addrs(&self) -> Vec<(String, SocketAddr)> {
        self.inbounds
            .iter()
            .map(|i| (i.tag.clone(), i.local_addr))
            .collect()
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
        let mut handles = Vec::with_capacity(self.inbounds.len());

        for inbound in self.inbounds {
            let router = Arc::clone(&self.router);
            let mut shutdown_rx = rx.clone();

            tracing::info!(
                inbound = %inbound.tag,
                addr = %inbound.local_addr,
                tls = inbound.tls.is_some(),
                "listening for VLESS connections"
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

                            let tls = inbound.tls.clone();
                            let handler = Arc::clone(&inbound.handler);
                            let router = Arc::clone(&router);
                            let local_addr = inbound.local_addr;

                            tokio::spawn(async move {
                                let (stream, meta) = if let Some(acceptor) = tls {
                                    let handshake =
                                        tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp_stream)).await;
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
                                                },
                                            )
                                        }
                                        Err(e) => {
                                            tracing::debug!(%peer_addr, error = %e, "TLS handshake failed");
                                            return;
                                        }
                                    }
                                } else {
                                    (
                                        InboundStream::Plain(tcp_stream),
                                        ConnectionMeta {
                                            peer_addr,
                                            local_addr,
                                            sni: None,
                                            alpn: None,
                                        },
                                    )
                                };

                                if let Err(e) = handler.handle_connection(stream, meta, router).await {
                                    tracing::debug!(%peer_addr, error = %e, "connection ended with error");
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

    let proto = cfg.protocol.to_ascii_lowercase();
    if proto != "vless" {
        bail!("{tag}: unsupported inbound protocol '{proto}'");
    }

    let vless_settings: VlessInboundSettings = serde_json::from_value(cfg.settings.clone())
        .with_context(|| format!("{tag}: invalid VLESS settings"))?;
    let handler = Arc::new(VlessHandler::from_settings(tag.clone(), vless_settings)?);

    let mut tls = None;
    let mut tcp_nodelay = true;
    if let Some(stream) = &cfg.stream_settings {
        if let Some(sockopt) = &stream.sockopt {
            if let Some(nd) = sockopt.tcp_no_delay {
                tcp_nodelay = nd;
            }
        }
        let sec = stream
            .security
            .as_deref()
            .unwrap_or("none")
            .to_ascii_lowercase();
        if sec == "tls" {
            let tls_cfg = stream
                .tls_settings
                .as_ref()
                .with_context(|| format!("{tag}: missing tlsSettings"))?;
            tls = Some(build_tls_acceptor(tls_cfg)?);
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
        tls,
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
