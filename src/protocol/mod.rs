pub mod mux;
pub mod shadowsocks;
pub mod trojan;
pub mod vision;
pub mod vless;

use std::sync::Arc;

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::protocol::shadowsocks::ShadowsocksHandler;
use crate::protocol::trojan::TrojanHandler;
use crate::protocol::vless::VlessHandler;
use crate::router::Router;
use crate::stats::StatsRegistry;
use crate::transport::{ConnectionMeta, IntoXtls};

#[derive(Clone)]
pub enum InboundProtocol {
    Vless(Arc<VlessHandler>),
    Trojan(Arc<TrojanHandler>),
    Shadowsocks(Arc<ShadowsocksHandler>),
}

impl InboundProtocol {
    pub fn protocol_name(&self) -> &'static str {
        match self {
            InboundProtocol::Vless(_) => "vless",
            InboundProtocol::Trojan(_) => "trojan",
            InboundProtocol::Shadowsocks(_) => "shadowsocks",
        }
    }

    pub async fn handle_connection<S>(
        &self,
        stream: S,
        meta: ConnectionMeta,
        router: Arc<Router>,
        stats: Option<Arc<StatsRegistry>>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + IntoXtls + Unpin + Send + 'static,
    {
        match self {
            InboundProtocol::Vless(h) => h.handle_connection(stream, meta, router, stats).await,
            InboundProtocol::Trojan(h) => h.handle_connection(stream, meta, router, stats).await,
            InboundProtocol::Shadowsocks(h) => {
                h.handle_connection(stream, meta, router, stats).await
            }
        }
    }
}
