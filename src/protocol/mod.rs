pub mod mux;
pub mod shadowsocks;
pub mod trojan;
pub mod vision;
pub mod vless;
pub mod vmess;

use std::sync::Arc;

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::net::access_log::AccessLogger;
use crate::net::dns::DnsResolver;
use crate::protocol::shadowsocks::ShadowsocksHandler;
use crate::protocol::trojan::TrojanHandler;
use crate::protocol::vless::VlessHandler;
use crate::protocol::vmess::VmessHandler;
use crate::router::Router;
use crate::stats::StatsRegistry;
use crate::transport::{ConnectionMeta, IntoXtls};

#[derive(Clone)]
pub struct SessionServices {
    pub router: Arc<Router>,
    pub stats: Option<Arc<StatsRegistry>>,
    pub dns: Option<Arc<DnsResolver>>,
    pub access_log: Option<AccessLogger>,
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
        match self {
            InboundProtocol::Vless(h) => {
                h.handle_connection(
                    stream,
                    meta,
                    services.router,
                    services.stats,
                    services.dns,
                    services.access_log,
                )
                .await
            }
            InboundProtocol::Trojan(h) => {
                h.handle_connection(
                    stream,
                    meta,
                    services.router,
                    services.stats,
                    services.dns,
                    services.access_log,
                )
                .await
            }
            InboundProtocol::Shadowsocks(h) => {
                h.handle_connection(
                    stream,
                    meta,
                    services.router,
                    services.stats,
                    services.dns,
                    services.access_log,
                )
                .await
            }
            InboundProtocol::Vmess(h) => {
                h.handle_connection(
                    stream,
                    meta,
                    services.router,
                    services.stats,
                    services.dns,
                    services.access_log,
                )
                .await
            }
        }
    }
}
