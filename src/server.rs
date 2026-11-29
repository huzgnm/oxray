use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;

use crate::api::{ApiContext, BoundApiServer};
use crate::config::{
    InboundConfig, ShadowsocksInboundSettings, SockoptConfig, TrojanInboundSettings,
    VlessInboundSettings, VmessInboundSettings, XrayConfig,
};
use crate::net::access_log::AccessLogger;
use crate::net::dns::DnsResolver;
use crate::outbound::apply_tcp_sockopt;
use crate::outbound::observatory::{ObservatoryRunner, ObservatoryState, ProbeSpec};
use crate::protocol::shadowsocks::ShadowsocksHandler;
use crate::protocol::trojan::TrojanHandler;
use crate::protocol::vless::VlessHandler;
use crate::protocol::vmess::VmessHandler;
use crate::protocol::{InboundProtocol, SessionServices};
use crate::router::{HotRouter, Router};
use crate::stats::StatsRegistry;
use crate::transport::grpc::GrpcAcceptor;
use crate::transport::httpupgrade::HttpUpgradeAcceptor;
use crate::transport::proxy_proto::read_proxy_protocol;
use crate::transport::reality::{RealityAcceptOutcome, RealityAcceptor};
use crate::transport::record::TlsRecordReader;
use crate::transport::tls::ReloadableTlsAcceptor;
use crate::transport::ws::WsAcceptor;
use crate::transport::xhttp::XhttpAcceptor;
use crate::transport::{ConnectionMeta, InboundStream};

#[derive(Clone)]
enum SecurityLayer {
    None,
    Tls(ReloadableTlsAcceptor),
    Reality(Arc<RealityAcceptor>),
}

#[derive(Clone)]
enum TransportLayer {
    Tcp,
    WebSocket(Arc<WsAcceptor>),
    HttpUpgrade(Arc<HttpUpgradeAcceptor>),
    Grpc(Arc<GrpcAcceptor>),
    Xhttp(Arc<XhttpAcceptor>),
}

/// Handle allowing zero-downtime hot reload of all TLS certificates (triggered on `SIGHUP` or tests).
#[derive(Clone)]
pub struct TlsReloadHandle {
    acceptors: Vec<(String, ReloadableTlsAcceptor)>,
}

impl TlsReloadHandle {
    pub fn reload_all(&self) -> Result<()> {
        for (tag, acc) in &self.acceptors {
            acc.reload().with_context(|| {
                format!("failed to reload TLS certificates for inbound '{tag}'")
            })?;
            tracing::info!(inbound = %tag, "reloaded TLS certificates");
        }
        Ok(())
    }
}

/// Handle allowing zero-downtime hot reload of TLS certificates, routing rules, outbounds, DNS
/// and inbounds (triggered on Unix `SIGHUP`, `POST /api/v1/reload`, or tests).
#[derive(Clone)]
pub struct ReloadHandle {
    inbound_manager: Arc<InboundManager>,
    /// Config of the inbounds started from the config file (not those added over the API),
    /// as currently running. The lock also serializes reloads.
    inbound_configs: Arc<Mutex<Vec<InboundConfig>>>,
    /// Tag of the `dokodemo-door` inbound that carries the API, if any.
    api_tag: Option<String>,
    router: HotRouter,
    dns: Arc<RwLock<Option<Arc<DnsResolver>>>>,
    observatory: Arc<ObservatoryState>,
    config_path: Option<PathBuf>,
}

impl ReloadHandle {
    /// Reloads TLS certificates of every running inbound without interrupting connections.
    pub async fn reload_tls(&self) -> Result<()> {
        self.inbound_manager.reload_all_tls().await
    }

    fn file_inbounds(&self, inbounds: &[InboundConfig]) -> Vec<InboundConfig> {
        inbounds
            .iter()
            .filter(|ib| !is_api_inbound(ib, self.api_tag.as_deref()))
            .cloned()
            .collect()
    }

    /// Swaps in validated outbounds, routing rules/balancers and DNS config, reloads TLS
    /// certificates, and applies inbound changes: users are synced in place, added inbounds
    /// are started, removed ones stopped, and changed ones restarted.
    pub async fn reload_config(&self, cfg: &XrayConfig) -> Result<crate::reload::ReloadReport> {
        cfg.validate()?;
        let new_router = Arc::new(Router::build_with_observatory(
            &cfg.outbounds,
            cfg.routing.as_ref(),
            Arc::clone(&self.observatory),
        )?);
        let new_dns = match &cfg.dns {
            Some(dcfg) => Some(Arc::new(DnsResolver::from_config(dcfg)?)),
            None => None,
        };

        let mut current = self.inbound_configs.lock().await;
        self.inbound_manager.reload_all_tls().await?;
        self.router.swap(new_router);
        if let Ok(mut guard) = self.dns.write() {
            *guard = new_dns;
        }

        let mut report = crate::reload::ReloadReport::default();
        let wanted = self.file_inbounds(&cfg.inbounds);
        let plan = crate::reload::plan_inbounds(&current, &wanted);
        let mut running: Vec<InboundConfig> = Vec::with_capacity(wanted.len());

        for tag in &plan.removed {
            if self.inbound_manager.remove_inbound(tag).await {
                report.inbounds_removed.push(tag.clone());
            }
        }
        for (old_ib, new_ib) in plan.reshaped {
            let tag = new_ib.tag.clone().unwrap_or_default();
            self.inbound_manager.remove_inbound(&tag).await;
            match self.inbound_manager.add_inbound(new_ib.clone()).await {
                Ok(_) => {
                    report.inbounds_restarted.push(tag);
                    running.push(new_ib);
                }
                Err(e) => {
                    let restored = self.inbound_manager.add_inbound(old_ib.clone()).await;
                    report.restart_required.push(match &restored {
                        Ok(_) => format!(
                            "inbound '{tag}': new settings could not be started ({e:#}); kept the old ones"
                        ),
                        Err(e2) => format!(
                            "inbound '{tag}': new settings could not be started ({e:#}) and the old ones could not be restored ({e2:#})"
                        ),
                    });
                    if restored.is_ok() {
                        running.push(old_ib);
                    }
                }
            }
        }
        for new_ib in plan.added {
            let tag = new_ib.tag.clone().unwrap_or_default();
            match self.inbound_manager.add_inbound(new_ib.clone()).await {
                Ok(_) => {
                    report.inbounds_added.push(tag);
                    running.push(new_ib);
                }
                Err(e) => report
                    .restart_required
                    .push(format!("inbound '{tag}' could not be started: {e:#}")),
            }
        }
        for (old_ib, new_ib) in plan.unchanged {
            let tag = new_ib.tag.clone().unwrap_or_default();
            if let Some(handler) = self.inbound_manager.get_protocol(&tag).await {
                crate::reload::sync_users(&tag, &old_ib, &new_ib, &handler, &mut report);
            }
            running.push(new_ib);
        }
        *current = running;

        for item in &report.restart_required {
            tracing::warn!("reload: {item}");
        }
        tracing::info!(
            users_added = report.users_added.len(),
            users_removed = report.users_removed.len(),
            inbounds_added = report.inbounds_added.len(),
            inbounds_removed = report.inbounds_removed.len(),
            inbounds_restarted = report.inbounds_restarted.len(),
            "hot-reloaded routing, outbounds, DNS, TLS certificates and inbounds"
        );
        Ok(report)
    }

    /// Re-reads the config file from disk (if started from a file) and applies it; otherwise
    /// reloads TLS certificates.
    pub async fn reload_from_disk(&self) -> Result<crate::reload::ReloadReport> {
        if let Some(ref path) = self.config_path {
            let cfg = XrayConfig::from_file(path)
                .with_context(|| format!("failed to re-read config from {}", path.display()))?;
            self.reload_config(&cfg).await
        } else {
            self.reload_tls().await?;
            Ok(crate::reload::ReloadReport::default())
        }
    }
}

fn is_api_inbound(ib: &InboundConfig, api_tag: Option<&str>) -> bool {
    ib.protocol.eq_ignore_ascii_case("dokodemo-door")
        && api_tag.is_some()
        && ib.tag.as_deref() == api_tag
}

struct BoundInbound {
    tag: String,
    listener: TcpListener,
    udp_listener: Option<Arc<UdpSocket>>,
    local_addr: SocketAddr,
    security: SecurityLayer,
    transport: TransportLayer,
    handler: InboundProtocol,
    sockopt: Option<SockoptConfig>,
    accept_proxy_protocol: bool,
}

/// Metadata summary for a live running inbound.
#[derive(Clone)]
pub struct LiveInboundInfo {
    pub tag: String,
    pub protocol: InboundProtocol,
    pub addrs: Vec<SocketAddr>,
}

struct LiveInboundEntry {
    protocol: InboundProtocol,
    addrs: Vec<SocketAddr>,
    shutdown_tx: watch::Sender<bool>,
    handles: Vec<JoinHandle<()>>,
    tls_acceptor: Option<ReloadableTlsAcceptor>,
}

/// Manages the lifecycle of all live inbound listeners, supporting dynamic `AddInbound` and
/// `RemoveInbound` at runtime (for 3x-ui / Marzban / XrayR panels) without restarting the node.
pub struct InboundManager {
    services: SessionServices,
    handshake_timeout: Duration,
    entries: Mutex<HashMap<String, LiveInboundEntry>>,
}

impl InboundManager {
    fn new(services: SessionServices, handshake_timeout: Duration) -> Self {
        Self {
            services,
            handshake_timeout,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Dynamically validates, binds, and starts a new inbound listener at runtime.
    pub async fn add_inbound(&self, cfg: InboundConfig) -> Result<Vec<SocketAddr>> {
        let tag = cfg
            .tag
            .clone()
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("dynamic inbound requires a non-empty 'tag'"))?;
        crate::config::validate_inbound(&cfg, 0, None)?;

        {
            let guard = self.entries.lock().await;
            if guard.contains_key(&tag) {
                bail!("inbound '{tag}' already exists");
            }
        }

        let bound_list = bind_inbound_ports(&cfg, 0).await?;
        let addrs: Vec<SocketAddr> = bound_list.iter().map(|b| b.local_addr).collect();
        self.register_and_spawn(tag, bound_list).await?;
        Ok(addrs)
    }

    /// Starts the bound listeners and records them under `tag`. The duplicate check and the
    /// insert happen under one lock, so two concurrent adds of the same tag cannot both win;
    /// the loser's listeners are dropped (closed) without being started.
    async fn register_and_spawn(&self, tag: String, bound_list: Vec<BoundInbound>) -> Result<()> {
        let Some(first) = bound_list.first() else {
            bail!("inbound '{tag}' has no ports to listen on");
        };
        let protocol = first.handler.clone();
        let tls_acceptor = match &first.security {
            SecurityLayer::Tls(acc) => Some(acc.clone()),
            _ => None,
        };
        let addrs: Vec<SocketAddr> = bound_list.iter().map(|b| b.local_addr).collect();

        let mut guard = self.entries.lock().await;
        if guard.contains_key(&tag) {
            bail!("inbound '{tag}' already exists");
        }
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut handles = Vec::with_capacity(bound_list.len() * 2);
        for inbound in bound_list {
            handles.extend(spawn_bound_inbound(
                inbound,
                self.services.clone(),
                self.handshake_timeout,
                shutdown_rx.clone(),
            ));
        }
        guard.insert(
            tag,
            LiveInboundEntry {
                protocol,
                addrs,
                shutdown_tx,
                handles,
                tls_acceptor,
            },
        );
        Ok(())
    }

    /// Stops and removes a running inbound by tag, releasing its bound listening port(s).
    pub async fn remove_inbound(&self, tag: &str) -> bool {
        let entry = {
            let mut guard = self.entries.lock().await;
            guard.remove(tag)
        };
        let Some(entry) = entry else {
            return false;
        };
        let _ = entry.shutdown_tx.send(true);
        for h in entry.handles {
            let _ = h.await;
        }
        tracing::info!(inbound = %tag, "dynamically removed inbound listener");
        true
    }

    pub async fn get_protocol(&self, tag: &str) -> Option<InboundProtocol> {
        let guard = self.entries.lock().await;
        guard.get(tag).map(|e| e.protocol.clone())
    }

    pub async fn list_inbounds(&self) -> Vec<LiveInboundInfo> {
        let guard = self.entries.lock().await;
        let mut out: Vec<LiveInboundInfo> = guard
            .iter()
            .map(|(tag, e)| LiveInboundInfo {
                tag: tag.clone(),
                protocol: e.protocol.clone(),
                addrs: e.addrs.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.tag.cmp(&b.tag));
        out
    }

    pub async fn reload_all_tls(&self) -> Result<()> {
        let acceptors: Vec<(String, ReloadableTlsAcceptor)> = {
            let guard = self.entries.lock().await;
            guard
                .iter()
                .filter_map(|(t, e)| e.tls_acceptor.as_ref().map(|a| (t.clone(), a.clone())))
                .collect()
        };
        for (tag, acc) in acceptors {
            acc.reload().with_context(|| {
                format!("failed to reload TLS certificates for inbound '{tag}'")
            })?;
        }
        Ok(())
    }

    pub async fn shutdown_all(&self) {
        let drained: Vec<LiveInboundEntry> = {
            let mut guard = self.entries.lock().await;
            guard.drain().map(|(_, v)| v).collect()
        };
        for entry in &drained {
            let _ = entry.shutdown_tx.send(true);
        }
        for entry in drained {
            for h in entry.handles {
                let _ = h.await;
            }
        }
    }
}

pub struct Server {
    initial_inbounds: Vec<(String, Vec<BoundInbound>)>,
    bound_summary: Vec<(String, SocketAddr)>,
    services: SessionServices,
    inbound_manager: Arc<InboundManager>,
    api_server: Option<BoundApiServer>,
    tls_reload: TlsReloadHandle,
    reload_handle: ReloadHandle,
    observatory: Arc<ObservatoryState>,
    observatory_runner: Option<ObservatoryRunner>,
}

impl Server {
    pub async fn build(config: XrayConfig) -> Result<Self> {
        Self::build_with_path(config, None).await
    }

    pub async fn build_with_path(config: XrayConfig, config_path: Option<PathBuf>) -> Result<Self> {
        config.validate()?;

        let handshake_timeout = config.handshake_timeout();
        let observatory = Arc::new(ObservatoryState::new());
        let initial_router = Arc::new(Router::build_with_observatory(
            &config.outbounds,
            config.routing.as_ref(),
            Arc::clone(&observatory),
        )?);
        let observatory_runner = config
            .observatory
            .as_ref()
            .map(ProbeSpec::from_observatory)
            .or_else(|| config.burst_observatory.as_ref().map(ProbeSpec::from_burst))
            .map(|spec| {
                ObservatoryRunner::new(
                    spec,
                    initial_router.outbounds_list(),
                    Arc::clone(&observatory),
                )
            });

        let hot_router = HotRouter::new(initial_router);
        let policy_has_limits = config.policy.as_ref().is_some_and(|p| {
            p.levels.values().any(|l| {
                l.max_connections.is_some_and(|n| n > 0)
                    || l.max_ips.is_some_and(|n| n > 0)
                    || l.uplink_rate_limit.is_some_and(|n| n > 0)
                    || l.downlink_rate_limit.is_some_and(|n| n > 0)
                    || l.traffic_quota.is_some_and(|n| n > 0)
            })
        });
        let stats_enabled = config.stats.is_some() || config.api.is_some() || policy_has_limits;
        let stats = if stats_enabled {
            Some(Arc::new(StatsRegistry::with_policy(config.policy.as_ref())))
        } else {
            None
        };
        let dns_inner = match &config.dns {
            Some(dcfg) => Some(Arc::new(DnsResolver::from_config(dcfg)?)),
            None => None,
        };
        let dns = Arc::new(RwLock::new(dns_inner));
        let access_log = match config.log.as_ref().and_then(|l| l.access.as_deref()) {
            Some(path) if !path.is_empty() && !path.eq_ignore_ascii_case("none") => {
                Some(AccessLogger::open(path).await?)
            }
            _ => None,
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

        let mut initial_inbounds = Vec::with_capacity(config.inbounds.len());
        let mut bound_summary = Vec::with_capacity(config.inbounds.len());
        let mut tls_acceptors = Vec::new();

        for (idx, icfg) in config.inbounds.iter().enumerate() {
            let tag = icfg
                .tag
                .clone()
                .unwrap_or_else(|| format!("inbound[{idx}]"));
            if is_api_inbound(icfg, api_tag) {
                let ip: IpAddr = match &icfg.listen {
                    Some(s) => s.parse()?,
                    None => IpAddr::V4(Ipv4Addr::LOCALHOST),
                };
                api_bind_addr = Some(SocketAddr::new(ip, icfg.port.as_u16()?));
                continue;
            }

            let bound_list = bind_inbound_ports(icfg, idx).await?;
            for b in &bound_list {
                bound_summary.push((tag.clone(), b.local_addr));
            }
            if let Some(first) = bound_list.first() {
                if let SecurityLayer::Tls(ref acc) = first.security {
                    tls_acceptors.push((tag.clone(), acc.clone()));
                }
            }
            initial_inbounds.push((tag, bound_list));
        }

        let services = SessionServices {
            router: hot_router.clone(),
            stats: stats.clone(),
            dns: Arc::clone(&dns),
            access_log,
        };
        let inbound_manager = Arc::new(InboundManager::new(services.clone(), handshake_timeout));

        let tls_reload = TlsReloadHandle {
            acceptors: tls_acceptors,
        };
        let reload_handle = ReloadHandle {
            inbound_manager: Arc::clone(&inbound_manager),
            inbound_configs: Arc::new(Mutex::new(
                config
                    .inbounds
                    .iter()
                    .filter(|ib| !is_api_inbound(ib, api_tag))
                    .cloned()
                    .collect(),
            )),
            api_tag: api_tag.map(str::to_string),
            router: hot_router,
            dns,
            observatory: Arc::clone(&observatory),
            config_path,
        };

        let api_server = if let Some(addr) = api_bind_addr {
            let ctx = Arc::new(ApiContext {
                stats: stats.unwrap_or_else(|| Arc::new(StatsRegistry::new())),
                inbound_manager: Arc::clone(&inbound_manager),
                observatory: Arc::clone(&observatory),
                reload_handle: Some(reload_handle.clone()),
            });
            Some(BoundApiServer::bind(addr, ctx).await?)
        } else {
            None
        };

        Ok(Self {
            initial_inbounds,
            bound_summary,
            services,
            inbound_manager,
            api_server,
            tls_reload,
            reload_handle,
            observatory,
            observatory_runner,
        })
    }

    pub fn bound_addrs(&self) -> Vec<(String, SocketAddr)> {
        self.bound_summary.clone()
    }

    pub fn inbound_manager(&self) -> Arc<InboundManager> {
        Arc::clone(&self.inbound_manager)
    }

    pub fn api_addr(&self) -> Option<SocketAddr> {
        self.api_server.as_ref().map(|a| a.local_addr)
    }

    pub fn stats(&self) -> Option<Arc<StatsRegistry>> {
        self.services.stats.clone()
    }

    pub fn tls_reload_handle(&self) -> TlsReloadHandle {
        self.tls_reload.clone()
    }

    pub fn reload_handle(&self) -> ReloadHandle {
        self.reload_handle.clone()
    }

    pub fn observatory(&self) -> Arc<ObservatoryState> {
        Arc::clone(&self.observatory)
    }

    pub async fn run(self) -> Result<()> {
        self.run_until(shutdown_signal()).await
    }

    pub async fn run_until<F>(self, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()>,
    {
        let (tx, rx) = watch::channel(false);
        let mut handles = Vec::with_capacity(4);

        // Register & spawn all initial inbounds via InboundManager
        for (tag, bound_list) in self.initial_inbounds {
            if let Err(e) = self
                .inbound_manager
                .register_and_spawn(tag, bound_list)
                .await
            {
                tracing::error!(error = %e, "failed to start inbound");
            }
        }

        // Spawn Observatory active health-checker if configured
        if let Some(obs_runner) = self.observatory_runner {
            let obs_rx = rx.clone();
            handles.push(tokio::spawn(async move {
                obs_runner.run(obs_rx).await;
            }));
        }

        // Spawn Unix SIGHUP listener for zero-downtime config/TLS hot reload
        #[cfg(unix)]
        {
            let reload_handle = self.reload_handle.clone();
            let mut hup_rx = rx.clone();
            handles.push(tokio::spawn(async move {
                if let Ok(mut sighup) =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                {
                    loop {
                        tokio::select! {
                            _ = hup_rx.changed() => break,
                            _ = sighup.recv() => {
                                if let Err(e) = reload_handle.reload_from_disk().await {
                                    tracing::error!(error = %e, "SIGHUP hot reload failed; keeping active config");
                                }
                            }
                        }
                    }
                }
            }));
        }

        if let Some(api) = self.api_server {
            let api_rx = rx.clone();
            handles.push(tokio::spawn(async move {
                api.serve(api_rx).await;
            }));
        }

        shutdown.await;
        tracing::info!("shutdown signal received, stopping oxray");
        let _ = tx.send(true);
        self.inbound_manager.shutdown_all().await;

        for h in handles {
            let _ = h.await;
        }
        Ok(())
    }
}

fn spawn_bound_inbound(
    inbound: BoundInbound,
    services: SessionServices,
    handshake_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Vec<JoinHandle<()>> {
    let mut handles = Vec::with_capacity(2);

    if let (Some(udp_sock), InboundProtocol::Shadowsocks(ss)) =
        (inbound.udp_listener, &inbound.handler)
    {
        let ss_c = Arc::clone(ss);
        let router_u = services.router.clone();
        let stats_u = services.stats.clone();
        let rx_u = shutdown_rx.clone();
        handles.push(tokio::spawn(async move {
            ss_c.serve_udp(udp_sock, router_u, stats_u, rx_u).await;
        }));
    }

    let sec_label = match &inbound.security {
        SecurityLayer::None => "none",
        SecurityLayer::Tls(_) => "tls",
        SecurityLayer::Reality(_) => "reality",
    };
    let trans_label = match &inbound.transport {
        TransportLayer::Tcp => "tcp",
        TransportLayer::WebSocket(_) => "ws",
        TransportLayer::HttpUpgrade(_) => "httpupgrade",
        TransportLayer::Grpc(_) => "grpc",
        TransportLayer::Xhttp(_) => "xhttp",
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
                    let (mut tcp_stream, mut peer_addr) = match accepted {
                        Ok(pair) => pair,
                        Err(e) => {
                            tracing::warn!(inbound = %inbound.tag, error = %e, "failed to accept TCP connection");
                            continue;
                        }
                    };

                    apply_tcp_sockopt(&tcp_stream, inbound.sockopt.as_ref());

                    let security = inbound.security.clone();
                    let transport = inbound.transport.clone();
                    let handler = inbound.handler.clone();
                    let services = services.clone();
                    let mut local_addr = inbound.local_addr;
                    let accept_pp = inbound.accept_proxy_protocol;

                    tokio::spawn(async move {
                        if accept_pp {
                            match tokio::time::timeout(
                                handshake_timeout,
                                read_proxy_protocol(&mut tcp_stream),
                            )
                            .await
                            {
                                Ok(Ok(Some(info))) => {
                                    peer_addr = info.src;
                                    local_addr = info.dst;
                                }
                                Ok(Ok(None)) => {}
                                Ok(Err(e)) => {
                                    tracing::debug!(%peer_addr, error = %e, "PROXY protocol header invalid");
                                    return;
                                }
                                Err(_) => {
                                    tracing::debug!(%peer_addr, "PROXY protocol header timed out");
                                    return;
                                }
                            }
                        }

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
                            SecurityLayer::Tls(reloadable) => {
                                let acceptor = reloadable.current();
                                let handshake = tokio::time::timeout(
                                    handshake_timeout,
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
                                if let Err(e) = handler.handle_connection(stream, meta, services).await {
                                    tracing::debug!(%peer_addr, error = %e, "connection ended with error");
                                }
                            }
                            TransportLayer::WebSocket(ws_acceptor) => {
                                let ws_res = tokio::time::timeout(
                                    handshake_timeout,
                                    ws_acceptor.accept(stream),
                                )
                                .await;
                                match ws_res {
                                    Ok(Ok(ws_stream)) => {
                                        if let Err(e) = handler.handle_connection(ws_stream, meta, services).await {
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
                            TransportLayer::HttpUpgrade(hu_acceptor) => {
                                let hu_res = tokio::time::timeout(
                                    handshake_timeout,
                                    hu_acceptor.accept(stream),
                                )
                                .await;
                                match hu_res {
                                    Ok(Ok(upgraded)) => {
                                        if let Err(e) = handler.handle_connection(upgraded, meta, services).await {
                                            tracing::debug!(%peer_addr, error = %e, "HTTPUpgrade connection ended with error");
                                        }
                                    }
                                    Ok(Err(e)) => {
                                        tracing::debug!(%peer_addr, error = %e, "HTTPUpgrade handshake failed");
                                    }
                                    Err(_) => {
                                        tracing::debug!(%peer_addr, "HTTPUpgrade handshake timed out");
                                    }
                                }
                            }
                            TransportLayer::Grpc(grpc_acceptor) => {
                                grpc_acceptor
                                    .serve_connection(stream, meta, handler, services)
                                    .await;
                            }
                            TransportLayer::Xhttp(xhttp_acceptor) => {
                                xhttp_acceptor
                                    .serve_connection(stream, meta, handler, services)
                                    .await;
                            }
                        }
                    });
                }
            }
        }
    });
    handles.push(handle);
    handles
}

async fn bind_inbound_ports(cfg: &InboundConfig, idx: usize) -> Result<Vec<BoundInbound>> {
    let tag = cfg.tag.clone().unwrap_or_else(|| format!("inbound[{idx}]"));
    let listen_ip: IpAddr = match &cfg.listen {
        Some(s) => s
            .parse()
            .with_context(|| format!("{tag}: invalid listen IP '{s}'"))?,
        None => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    let ports = cfg.port.to_ports()?;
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
        "vmess" => {
            let vmess_settings: VmessInboundSettings = serde_json::from_value(cfg.settings.clone())
                .with_context(|| format!("{tag}: invalid VMess settings"))?;
            InboundProtocol::Vmess(Arc::new(VmessHandler::from_settings(
                tag.clone(),
                vmess_settings,
                sniffing,
            )?))
        }
        other => bail!("{tag}: unsupported inbound protocol '{other}'"),
    };

    let mut security = SecurityLayer::None;
    let mut transport = TransportLayer::Tcp;
    let mut sockopt_cfg: Option<SockoptConfig> = None;
    let mut accept_proxy_protocol = false;

    if let Some(stream) = &cfg.stream_settings {
        if let Some(sockopt) = &stream.sockopt {
            if sockopt.accept_proxy_protocol {
                accept_proxy_protocol = true;
            }
            sockopt_cfg = Some(sockopt.clone());
        }
        if stream
            .tcp_settings
            .as_ref()
            .is_some_and(|t| t.accept_proxy_protocol)
            || stream
                .ws_settings
                .as_ref()
                .is_some_and(|w| w.accept_proxy_protocol)
            || stream
                .httpupgrade_settings
                .as_ref()
                .is_some_and(|h| h.accept_proxy_protocol)
        {
            accept_proxy_protocol = true;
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
            "httpupgrade" => {
                transport = TransportLayer::HttpUpgrade(Arc::new(
                    HttpUpgradeAcceptor::from_settings(stream.httpupgrade_settings.as_ref()),
                ));
            }
            "grpc" => {
                transport = TransportLayer::Grpc(Arc::new(GrpcAcceptor::from_settings(
                    stream.grpc_settings.as_ref(),
                )));
            }
            "xhttp" | "splithttp" => {
                transport = TransportLayer::Xhttp(Arc::new(XhttpAcceptor::from_settings(
                    stream.xhttp_settings.as_ref(),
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
                security = SecurityLayer::Tls(ReloadableTlsAcceptor::new(tls_cfg.clone())?);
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

    let mut out = Vec::with_capacity(ports.len());
    for port in ports {
        let bind_addr = SocketAddr::new(listen_ip, port);
        let listener = bind_tcp_listener(bind_addr, sockopt_cfg.as_ref())
            .await
            .with_context(|| format!("{tag}: failed to bind {bind_addr}"))?;
        let local_addr = listener.local_addr()?;

        let udp_listener = if let InboundProtocol::Shadowsocks(ss) = &handler {
            if ss.udp_enabled() {
                let udp_sock = UdpSocket::bind(local_addr)
                    .await
                    .with_context(|| format!("{tag}: failed to bind UDP {local_addr}"))?;
                Some(Arc::new(udp_sock))
            } else {
                None
            }
        } else {
            None
        };

        out.push(BoundInbound {
            tag: tag.clone(),
            listener,
            udp_listener,
            local_addr,
            security: security.clone(),
            transport: transport.clone(),
            handler: handler.clone(),
            sockopt: sockopt_cfg.clone(),
            accept_proxy_protocol,
        });
    }

    Ok(out)
}

async fn bind_tcp_listener(
    bind_addr: SocketAddr,
    sockopt: Option<&SockoptConfig>,
) -> Result<TcpListener> {
    let reuse_port = sockopt.is_some_and(|s| s.reuse_port);
    let special = sockopt.is_some_and(|s| {
        s.reuse_port
            || s.mark.is_some_and(|m| m > 0)
            || s.interface.as_deref().is_some_and(|i| !i.is_empty())
            || s.tcp_fast_open.unwrap_or(false)
    });
    if !special {
        return Ok(TcpListener::bind(bind_addr).await?);
    }
    let domain = if bind_addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    if reuse_port {
        sock.set_reuse_port(true)?;
    }
    crate::net::sockopt::apply_pre_connect(socket2::SockRef::from(&sock), sockopt)?;
    crate::net::sockopt::apply_listener_fast_open(socket2::SockRef::from(&sock), sockopt);
    sock.set_nonblocking(true)?;
    sock.bind(&bind_addr.into())?;
    sock.listen(1024)?;
    let std_listener: std::net::TcpListener = sock.into();
    Ok(TcpListener::from_std(std_listener)?)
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
