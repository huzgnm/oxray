pub mod mux;
pub mod shadowsocks;
pub mod trojan;
pub mod vision;
pub mod vless;
pub mod vmess;

use std::sync::{Arc, RwLock};

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::net::access_log::AccessLogger;
use crate::net::dns::DnsResolver;
use crate::protocol::shadowsocks::ShadowsocksHandler;
use crate::protocol::trojan::TrojanHandler;
use crate::protocol::vless::VlessHandler;
use crate::protocol::vmess::VmessHandler;
use crate::router::HotRouter;
use crate::stats::StatsRegistry;
use crate::transport::{ConnectionMeta, IntoXtls};

#[derive(Clone)]
pub struct SessionServices {
    pub router: HotRouter,
    pub stats: Option<Arc<StatsRegistry>>,
    pub dns: Arc<RwLock<Option<Arc<DnsResolver>>>>,
    pub access_log: Option<AccessLogger>,
}

impl SessionServices {
    pub fn current_dns(&self) -> Option<Arc<DnsResolver>> {
        self.dns.read().ok().and_then(|g| g.clone())
    }
}

#[derive(Clone)]
pub enum InboundProtocol {
    Vless(Arc<VlessHandler>),
    Trojan(Arc<TrojanHandler>),
    Shadowsocks(Arc<ShadowsocksHandler>),
    Vmess(Arc<VmessHandler>),
}

impl InboundProtocol {
    pub fn protocol_name(&self) -> &'static str {
        match self {
            InboundProtocol::Vless(_) => "vless",
            InboundProtocol::Trojan(_) => "trojan",
            InboundProtocol::Shadowsocks(_) => "shadowsocks",
            InboundProtocol::Vmess(_) => "vmess",
        }
    }

    pub async fn handle_connection<S>(
        &self,
        stream: S,
        meta: ConnectionMeta,
        services: SessionServices,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + IntoXtls + Unpin + Send + 'static,
    {
        let router = services.router.current();
        let dns = services.current_dns();
        match self {
            InboundProtocol::Vless(h) => {
                h.handle_connection(
                    stream,
                    meta,
                    router,
                    services.stats,
                    dns,
                    services.access_log,
                )
                .await
            }
            InboundProtocol::Trojan(h) => {
                h.handle_connection(
                    stream,
                    meta,
                    router,
                    services.stats,
                    dns,
                    services.access_log,
                )
                .await
            }
            InboundProtocol::Shadowsocks(h) => {
                h.handle_connection(
                    stream,
                    meta,
                    router,
                    services.stats,
                    dns,
                    services.access_log,
                )
                .await
            }
            InboundProtocol::Vmess(h) => {
                h.handle_connection(
                    stream,
                    meta,
                    router,
                    services.stats,
                    dns,
                    services.access_log,
                )
                .await
            }
        }
    }
}
