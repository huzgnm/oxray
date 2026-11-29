mod add_inbound_pb;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::{Context as _, Result};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::watch;
use uuid::Uuid;

use crate::config::InboundConfig;
use crate::outbound::observatory::ObservatoryState;
use crate::protocol::InboundProtocol;
use crate::server::{InboundManager, ReloadHandle};
use crate::stats::StatsRegistry;

/// Shared handle allowing the management API to query traffic stats, Prometheus metrics,
/// observatory health, hot-reload config, and dynamically manage inbounds and users.
pub struct ApiContext {
    pub stats: Arc<StatsRegistry>,
    pub inbound_manager: Arc<InboundManager>,
    pub observatory: Arc<ObservatoryState>,
    pub reload_handle: Option<ReloadHandle>,
}

/// Custom HTTP body supporting both regular JSON responses and HTTP/2 gRPC responses with trailers.
pub struct ApiBody {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl ApiBody {
    fn json(bytes: Vec<u8>) -> Self {
        Self {
            data: Some(Bytes::from(bytes)),
            trailers: None,
        }
    }

    fn grpc(proto_payload: &[u8], grpc_status: u32) -> Self {
        Self::grpc_with_message(proto_payload, grpc_status, "")
    }

    fn grpc_with_message(proto_payload: &[u8], grpc_status: u32, message: &str) -> Self {
        let mut framed = Vec::with_capacity(5 + proto_payload.len());
        framed.push(0x00);
        framed.extend_from_slice(&(proto_payload.len() as u32).to_be_bytes());
        framed.extend_from_slice(proto_payload);

        let mut trailers = HeaderMap::new();
        trailers.insert(
            "grpc-status",
            HeaderValue::from_str(&grpc_status.to_string()).unwrap(),
        );
        if !message.is_empty() {
            // grpc-message is percent-encoded UTF-8.
            let mut enc = String::with_capacity(message.len());
            for b in message.bytes() {
                if (0x20..0x7f).contains(&b) && b != b'%' {
                    enc.push(b as char);
                } else {
                    enc.push_str(&format!("%{b:02X}"));
                }
            }
            if let Ok(v) = HeaderValue::from_str(&enc) {
                trailers.insert("grpc-message", v);
            }
        }
        Self {
            data: Some(Bytes::from(framed)),
            trailers: Some(trailers),
        }
    }
}

impl Body for ApiBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(d) = self.data.take() {
            return Poll::Ready(Some(Ok(Frame::data(d))));
        }
        if let Some(t) = self.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(t))));
        }
        Poll::Ready(None)
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        if self.trailers.is_none() {
            if let Some(ref d) = self.data {
                return hyper::body::SizeHint::with_exact(d.len() as u64);
            }
        }
        hyper::body::SizeHint::default()
    }
}

pub struct BoundApiServer {
    pub local_addr: SocketAddr,
    listener: TcpListener,
    ctx: Arc<ApiContext>,
}

impl BoundApiServer {
    pub async fn bind(addr: SocketAddr, ctx: Arc<ApiContext>) -> Result<Self> {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("failed to bind management API on {addr}"))?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            local_addr,
            listener,
            ctx,
        })
    }

    pub async fn serve(self, mut shutdown_rx: watch::Receiver<bool>) {
        tracing::info!(addr = %self.local_addr, "management gRPC/HTTP API listening");
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    tracing::info!("stopping management API listener");
                    break;
                }
                accepted = self.listener.accept() => {
                    let (stream, peer) = match accepted {
                        Ok(pair) => pair,
                        Err(e) => {
                            tracing::warn!(error = %e, "API accept failed");
                            continue;
                        }
                    };
                    let ctx = Arc::clone(&self.ctx);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let builder = AutoServerBuilder::new(TokioExecutor::new());
                        let svc = service_fn(move |req| {
                            let ctx = Arc::clone(&ctx);
                            async move { Ok::<_, Infallible>(handle_request(req, ctx).await) }
                        });
                        if let Err(e) = builder.serve_connection(io, svc).await {
                            tracing::debug!(%peer, error = %e, "API connection closed");
                        }
                    });
                }
            }
        }
    }
}

async fn handle_request(req: Request<Incoming>, ctx: Arc<ApiContext>) -> Response<ApiBody> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();

    // --- 1. Xray-compatible gRPC StatsService over HTTP/2 ---
    if method == Method::POST && path.starts_with("/xray.app.stats.command.StatsService/") {
        return handle_grpc_stats(req, &path, &ctx).await;
    }

    // --- 2. Xray-compatible gRPC HandlerService over HTTP/2 (3x-ui / Marzban / XrayR) ---
    if method == Method::POST && path.starts_with("/xray.app.proxyman.command.HandlerService/") {
        return handle_grpc_handler(req, &path, &ctx).await;
    }

    // --- 3. Observability & JSON REST Management API (/metrics, /healthz, /api/v1/...) ---
    match (method, path.as_str()) {
        (Method::GET, "/metrics") => {
            let body = ctx.stats.render_prometheus(Some(&ctx.observatory));
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/plain; version=0.0.4; charset=utf-8")
                .body(ApiBody::json(body.into_bytes()))
                .unwrap()
        }
        (Method::GET, "/healthz") => json_response(
            StatusCode::OK,
            &serde_json::json!({
                "status": "ok",
                "version": env!("CARGO_PKG_VERSION"),
                "uptime": ctx.stats.uptime_secs(),
            }),
        ),
        (Method::GET, "/api/v1/observatory") => {
            let snapshot = ctx.observatory.snapshot();
            json_response(
                StatusCode::OK,
                &serde_json::json!({ "outbounds": snapshot }),
            )
        }
        (Method::POST, "/api/v1/reload") => {
            let Some(ref handle) = ctx.reload_handle else {
                return json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &serde_json::json!({ "error": "reload handle unavailable" }),
                );
            };
            match handle.reload_from_disk().await {
                Ok(report) => json_response(
                    StatusCode::OK,
                    &serde_json::json!({
                        "status": if report.restart_required.is_empty() { "reloaded" } else { "partially_reloaded" },
                        "users_added": report.users_added,
                        "users_removed": report.users_removed,
                        "inbounds_added": report.inbounds_added,
                        "inbounds_removed": report.inbounds_removed,
                        "inbounds_restarted": report.inbounds_restarted,
                        "restart_required": report.restart_required,
                    }),
                ),
                Err(e) => json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &serde_json::json!({ "error": e.to_string() }),
                ),
            }
        }
        (Method::GET, "/api/v1/stats") => {
            let mut pattern = String::new();
            let mut reset = false;
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k == "pattern" {
                        pattern = v.to_string();
                    } else if k == "reset" {
                        reset = v == "true" || v == "1";
                    }
                }
            }
            let items: Vec<StatJson> = ctx
                .stats
                .query(&pattern, reset)
                .into_iter()
                .map(|(name, value)| StatJson { name, value })
                .collect();
            json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "uptime": ctx.stats.uptime_secs(),
                    "stats": items
                }),
            )
        }
        (Method::GET, p) if p.starts_with("/api/v1/users/") && p.ends_with("/quota") => {
            let email = &p["/api/v1/users/".len()..p.len() - "/quota".len()];
            let used = ctx.stats.user_total_traffic(email);
            let limit = ctx.stats.effective_quota(email, 0);
            json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "email": email,
                    "usedBytes": used,
                    "quotaBytes": limit,
                    "exceeded": limit.is_some_and(|q| used >= q),
                }),
            )
        }
        (Method::POST, p) if p.starts_with("/api/v1/users/") && p.ends_with("/quota") => {
            let email = &p["/api/v1/users/".len()..p.len() - "/quota".len()];
            handle_set_quota(req, email, &ctx).await
        }
        (Method::GET, p) if p.starts_with("/api/v1/stats/online-ips/") => {
            let email = &p["/api/v1/stats/online-ips/".len()..];
            let ips: serde_json::Map<String, serde_json::Value> = ctx
                .stats
                .get_online_ip_list(email)
                .into_iter()
                .map(|(ip, ts)| (ip, serde_json::Value::from(ts)))
                .collect();
            json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "email": email,
                    "ips": ips,
                }),
            )
        }
        (Method::GET, "/api/v1/inbounds") => {
            let live = ctx.inbound_manager.list_inbounds().await;
            let list: Vec<serde_json::Value> = live
                .into_iter()
                .map(|info| {
                    let users = match &info.protocol {
                        InboundProtocol::Vless(h) => h.list_user_emails(),
                        InboundProtocol::Trojan(h) => h.list_user_emails(),
                        InboundProtocol::Shadowsocks(h) => h.list_user_emails(),
                        InboundProtocol::Vmess(h) => h.list_user_emails(),
                    };
                    let addrs: Vec<String> = info.addrs.iter().map(|a| a.to_string()).collect();
                    serde_json::json!({
                        "tag": info.tag,
                        "protocol": info.protocol.protocol_name(),
                        "addrs": addrs,
                        "users": users,
                    })
                })
                .collect();
            json_response(StatusCode::OK, &serde_json::json!({ "inbounds": list }))
        }
        (Method::POST, "/api/v1/inbounds") => handle_add_inbound_rest(req, &ctx).await,
        (Method::DELETE, p) if p.starts_with("/api/v1/inbounds/") && !p.contains("/users/") => {
            let tag = &p["/api/v1/inbounds/".len()..];
            if ctx.inbound_manager.remove_inbound(tag).await {
                json_response(
                    StatusCode::OK,
                    &serde_json::json!({ "status": "removed", "tag": tag }),
                )
            } else {
                json_response(
                    StatusCode::NOT_FOUND,
                    &serde_json::json!({ "error": format!("inbound '{tag}' not found") }),
                )
            }
        }
        (Method::POST, p) if p.starts_with("/api/v1/inbounds/") && p.ends_with("/users") => {
            let tag = &p["/api/v1/inbounds/".len()..p.len() - "/users".len()];
            handle_add_user(req, tag, &ctx).await
        }
        (Method::DELETE, p) if p.starts_with("/api/v1/inbounds/") && p.contains("/users/") => {
            let rest = &p["/api/v1/inbounds/".len()..];
            if let Some((tag, email)) = rest.split_once("/users/") {
                handle_remove_user(tag, email, &ctx).await
            } else {
                json_response(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": "invalid user path" }),
                )
            }
        }
        _ => json_response(
            StatusCode::NOT_FOUND,
            &serde_json::json!({ "error": "endpoint not found" }),
        ),
    }
}

#[derive(Serialize)]
struct StatJson {
    name: String,
    value: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetQuotaRequest {
    quota_bytes: Option<u64>,
    /// Start usage over (e.g. a new billing period).
    #[serde(default)]
    reset_usage: bool,
}

async fn handle_set_quota(
    req: Request<Incoming>,
    email: &str,
    ctx: &ApiContext,
) -> Response<ApiBody> {
    let body_bytes = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({ "error": format!("failed to read body: {e}") }),
            );
        }
    };
    let payload: SetQuotaRequest = match serde_json::from_slice(&body_bytes) {
        Ok(p) => p,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({ "error": format!("invalid JSON: {e}") }),
            );
        }
    };
    ctx.stats.set_user_quota(email, payload.quota_bytes);
    if payload.reset_usage {
        ctx.stats.reset_user_usage(email);
    }
    json_response(
        StatusCode::OK,
        &serde_json::json!({
            "status": "updated",
            "email": email,
            "quotaBytes": ctx.stats.effective_quota(email, 0),
            "usedBytes": ctx.stats.user_total_traffic(email),
        }),
    )
}

#[derive(Deserialize)]
struct AddUserRequest {
    email: String,
    id: Option<String>,
    password: Option<String>,
    #[serde(default)]
    level: u32,
    #[serde(default)]
    flow: String,
}

async fn handle_add_inbound_rest(req: Request<Incoming>, ctx: &ApiContext) -> Response<ApiBody> {
    let body_bytes = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({ "error": format!("failed to read body: {e}") }),
            );
        }
    };
    let cfg: InboundConfig = match serde_json::from_slice(&body_bytes) {
        Ok(c) => c,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({ "error": format!("invalid inbound config JSON: {e}") }),
            );
        }
    };
    let tag = cfg.tag.clone().unwrap_or_default();
    match ctx.inbound_manager.add_inbound(cfg).await {
        Ok(addrs) => {
            let addr_strs: Vec<String> = addrs.iter().map(|a| a.to_string()).collect();
            json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "status": "added",
                    "tag": tag,
                    "addrs": addr_strs,
                }),
            )
        }
        Err(e) => json_response(
            StatusCode::BAD_REQUEST,
            &serde_json::json!({ "error": e.to_string() }),
        ),
    }
}

async fn handle_add_user(req: Request<Incoming>, tag: &str, ctx: &ApiContext) -> Response<ApiBody> {
    let Some(proto) = ctx.inbound_manager.get_protocol(tag).await else {
        return json_response(
            StatusCode::NOT_FOUND,
            &serde_json::json!({ "error": format!("inbound '{tag}' not found") }),
        );
    };

    let body_bytes = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({ "error": format!("failed to read body: {e}") }),
            );
        }
    };

    let payload: AddUserRequest = match serde_json::from_slice(&body_bytes) {
        Ok(p) => p,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({ "error": format!("invalid JSON: {e}") }),
            );
        }
    };

    match proto {
        InboundProtocol::Vless(h) => {
            let Some(id_str) = payload.id else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": "VLESS user requires 'id' (UUID)" }),
                );
            };
            let uuid = match Uuid::parse_str(&id_str) {
                Ok(u) => u,
                Err(e) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": format!("invalid UUID: {e}") }),
                    );
                }
            };
            if let Err(e) = h.add_user(uuid, payload.email.clone(), payload.level, payload.flow) {
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &serde_json::json!({ "error": e.to_string() }),
                );
            }
            json_response(
                StatusCode::OK,
                &serde_json::json!({ "status": "added", "inbound": tag, "email": payload.email }),
            )
        }
        InboundProtocol::Trojan(h) => {
            let Some(password) = payload.password else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": "Trojan user requires 'password'" }),
                );
            };
            if let Err(e) = h.add_user(&password, payload.email.clone(), payload.level) {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": e.to_string() }),
                );
            }
            json_response(
                StatusCode::OK,
                &serde_json::json!({ "status": "added", "inbound": tag, "email": payload.email }),
            )
        }
        InboundProtocol::Vmess(h) => {
            let Some(id_str) = payload.id else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": "VMess user requires 'id' (UUID)" }),
                );
            };
            let uuid = match Uuid::parse_str(&id_str) {
                Ok(u) => u,
                Err(e) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": format!("invalid UUID: {e}") }),
                    );
                }
            };
            if let Err(e) = h.add_user(uuid, payload.email.clone(), payload.level) {
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &serde_json::json!({ "error": e.to_string() }),
                );
            }
            json_response(
                StatusCode::OK,
                &serde_json::json!({ "status": "added", "inbound": tag, "email": payload.email }),
            )
        }
        InboundProtocol::Shadowsocks(h) => {
            let Some(password) = payload.password else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": "Shadowsocks 2022 user requires 'password' (base64 PSK)" }),
                );
            };
            if let Err(e) = h.add_user(&password, payload.email.clone(), payload.level) {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": e.to_string() }),
                );
            }
            json_response(
                StatusCode::OK,
                &serde_json::json!({ "status": "added", "inbound": tag, "email": payload.email }),
            )
        }
    }
}

async fn handle_remove_user(tag: &str, email: &str, ctx: &ApiContext) -> Response<ApiBody> {
    let Some(proto) = ctx.inbound_manager.get_protocol(tag).await else {
        return json_response(
            StatusCode::NOT_FOUND,
            &serde_json::json!({ "error": format!("inbound '{tag}' not found") }),
        );
    };

    let removed = match proto {
        InboundProtocol::Vless(h) => h.remove_user_by_email(email),
        InboundProtocol::Trojan(h) => h.remove_user_by_email(email),
        InboundProtocol::Shadowsocks(h) => h.remove_user_by_email(email),
        InboundProtocol::Vmess(h) => h.remove_user_by_email(email),
    };

    if removed {
        json_response(
            StatusCode::OK,
            &serde_json::json!({ "status": "removed", "inbound": tag, "email": email }),
        )
    } else {
        json_response(
            StatusCode::NOT_FOUND,
            &serde_json::json!({ "error": format!("user '{email}' not found in '{tag}'") }),
        )
    }
}

fn json_response(status: StatusCode, body: &serde_json::Value) -> Response<ApiBody> {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(ApiBody::json(bytes))
        .unwrap()
}

// ---------- Zero-protoc Xray gRPC StatsService ----------

async fn handle_grpc_stats(
    req: Request<Incoming>,
    path: &str,
    ctx: &ApiContext,
) -> Response<ApiBody> {
    let raw = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => return grpc_response(&[], 13),
    };
    let msg = unwrap_grpc_frame(&raw);

    match path {
        "/xray.app.stats.command.StatsService/GetStats" => {
            let (name, reset) = decode_name_reset_request(msg);
            match ctx.stats.get(&name, reset) {
                Some(val) => {
                    let stat_pb = encode_stat(&name, val);
                    let mut resp = Vec::new();
                    encode_pb_bytes(1, &stat_pb, &mut resp);
                    grpc_response(&resp, 0)
                }
                None => grpc_response(&[], 5),
            }
        }
        "/xray.app.stats.command.StatsService/GetStatsOnline" => {
            let (name, _reset) = decode_name_reset_request(msg);
            let val = ctx.stats.get_online(&name);
            let stat_pb = encode_stat(&name, val);
            let mut resp = Vec::new();
            encode_pb_bytes(1, &stat_pb, &mut resp);
            grpc_response(&resp, 0)
        }
        "/xray.app.stats.command.StatsService/GetStatsOnlineIpList" => {
            let (name, _reset) = decode_name_reset_request(msg);
            let ips = ctx.stats.get_online_ip_list(&name);
            let mut resp = Vec::new();
            encode_pb_bytes(1, name.as_bytes(), &mut resp);
            for (ip, ts) in ips {
                let mut entry = Vec::with_capacity(ip.len() + 16);
                encode_pb_bytes(1, ip.as_bytes(), &mut entry);
                encode_pb_varint_field(2, ts as u64, &mut entry);
                encode_pb_bytes(2, &entry, &mut resp);
            }
            grpc_response(&resp, 0)
        }
        "/xray.app.stats.command.StatsService/QueryStats" => {
            let (pattern, reset) = decode_name_reset_request(msg);
            let mut resp = Vec::new();
            for (name, val) in ctx.stats.query(&pattern, reset) {
                let stat_pb = encode_stat(&name, val);
                encode_pb_bytes(1, &stat_pb, &mut resp);
            }
            grpc_response(&resp, 0)
        }
        "/xray.app.stats.command.StatsService/GetSysStats" => {
            let mut resp = Vec::new();
            encode_pb_varint_field(10, ctx.stats.uptime_secs() as u64, &mut resp);
            grpc_response(&resp, 0)
        }
        _ => grpc_response(&[], 12),
    }
}

// ---------- Zero-protoc Xray gRPC HandlerService ----------

async fn handle_grpc_handler(
    req: Request<Incoming>,
    path: &str,
    ctx: &ApiContext,
) -> Response<ApiBody> {
    let raw = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => return grpc_response(&[], 13),
    };
    let msg = unwrap_grpc_frame(&raw);

    match path {
        "/xray.app.proxyman.command.HandlerService/AddInbound" => {
            let cfg = match add_inbound_pb::decode_add_inbound(msg) {
                Ok(c) => c,
                Err(e) => return grpc_error(3, &format!("{e:#}")), // INVALID_ARGUMENT
            };
            let tag = cfg.tag.clone().unwrap_or_default();
            match ctx.inbound_manager.add_inbound(cfg).await {
                Ok(addrs) => {
                    tracing::info!(inbound = %tag, ?addrs, "added inbound over gRPC");
                    grpc_response(&[], 0)
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    let code = if msg.contains("already exists") { 6 } else { 3 };
                    grpc_error(code, &msg)
                }
            }
        }
        "/xray.app.proxyman.command.HandlerService/RemoveInbound" => {
            let tag = decode_first_string(msg);
            if ctx.inbound_manager.remove_inbound(&tag).await {
                grpc_response(&[], 0)
            } else {
                grpc_response(&[], 5) // NOT_FOUND
            }
        }
        "/xray.app.proxyman.command.HandlerService/ListInbounds" => {
            let live = ctx.inbound_manager.list_inbounds().await;
            let mut resp = Vec::new();
            for info in live {
                let mut entry = Vec::new();
                encode_pb_bytes(1, info.tag.as_bytes(), &mut entry);
                encode_pb_bytes(1, &entry, &mut resp);
            }
            grpc_response(&resp, 0)
        }
        "/xray.app.proxyman.command.HandlerService/AlterInbound" => {
            let (tag, op_type, op_val) = decode_alter_inbound_request(msg);
            let Some(proto) = ctx.inbound_manager.get_protocol(&tag).await else {
                return grpc_response(&[], 5); // NOT_FOUND
            };

            if op_type.ends_with("AddUserOperation") {
                let Some((level, email, acc_type, acc_val)) = decode_add_user_operation(op_val)
                else {
                    return grpc_response(&[], 3); // INVALID_ARGUMENT
                };
                match proto {
                    InboundProtocol::Vless(h) => {
                        if !acc_type.contains("vless") {
                            return grpc_response(&[], 3);
                        }
                        let (id_str, flow) = decode_vless_account(acc_val);
                        let Ok(uuid) = Uuid::parse_str(&id_str) else {
                            return grpc_response(&[], 3);
                        };
                        if h.add_user(uuid, email, level, flow).is_err() {
                            return grpc_response(&[], 13);
                        }
                        grpc_response(&[], 0)
                    }
                    InboundProtocol::Trojan(h) => {
                        if !acc_type.contains("trojan") {
                            return grpc_response(&[], 3);
                        }
                        let password = decode_trojan_account(acc_val);
                        if h.add_user(&password, email, level).is_err() {
                            return grpc_response(&[], 3);
                        }
                        grpc_response(&[], 0)
                    }
                    InboundProtocol::Shadowsocks(h) => {
                        // xray.proxy.shadowsocks_2022.Account { string key = 1 } (also accept
                        // xray.proxy.shadowsocks.Account { string password = 1 }).
                        if !acc_type.contains("shadowsocks") {
                            return grpc_response(&[], 3);
                        }
                        let key = decode_first_string(acc_val);
                        if h.add_user(&key, email, level).is_err() {
                            return grpc_response(&[], 3);
                        }
                        grpc_response(&[], 0)
                    }
                    InboundProtocol::Vmess(h) => {
                        if !acc_type.contains("vmess") {
                            return grpc_response(&[], 3);
                        }
                        let id_str = decode_first_string(acc_val);
                        let Ok(uuid) = Uuid::parse_str(&id_str) else {
                            return grpc_response(&[], 3);
                        };
                        if h.add_user(uuid, email, level).is_err() {
                            return grpc_response(&[], 13);
                        }
                        grpc_response(&[], 0)
                    }
                }
            } else if op_type.ends_with("RemoveUserOperation") {
                let email = decode_first_string(op_val);
                let removed = match proto {
                    InboundProtocol::Vless(h) => h.remove_user_by_email(&email),
                    InboundProtocol::Trojan(h) => h.remove_user_by_email(&email),
                    InboundProtocol::Shadowsocks(h) => h.remove_user_by_email(&email),
                    InboundProtocol::Vmess(h) => h.remove_user_by_email(&email),
                };
                if removed {
                    grpc_response(&[], 0)
                } else {
                    grpc_response(&[], 5)
                }
            } else {
                grpc_response(&[], 12) // UNIMPLEMENTED
            }
        }
        "/xray.app.proxyman.command.HandlerService/GetInboundUsersCount" => {
            let tag = decode_first_string(msg);
            let Some(proto) = ctx.inbound_manager.get_protocol(&tag).await else {
                return grpc_response(&[], 5);
            };
            let count = match proto {
                InboundProtocol::Vless(h) => h.list_user_emails().len() as u64,
                InboundProtocol::Trojan(h) => h.list_user_emails().len() as u64,
                InboundProtocol::Shadowsocks(h) => h.list_user_emails().len() as u64,
                InboundProtocol::Vmess(h) => h.list_user_emails().len() as u64,
            };
            let mut resp = Vec::new();
            encode_pb_varint_field(1, count, &mut resp);
            grpc_response(&resp, 0)
        }
        "/xray.app.proxyman.command.HandlerService/GetInboundUsers" => {
            // GetInboundUserRequest { string tag = 1; string email = 2; }
            let tag = decode_string_field(msg, 1);
            let wanted = decode_string_field(msg, 2);
            let Some(proto) = ctx.inbound_manager.get_protocol(&tag).await else {
                return grpc_response(&[], 5);
            };
            let emails = match proto {
                InboundProtocol::Vless(h) => h.list_user_emails(),
                InboundProtocol::Trojan(h) => h.list_user_emails(),
                InboundProtocol::Shadowsocks(h) => h.list_user_emails(),
                InboundProtocol::Vmess(h) => h.list_user_emails(),
            };
            let mut resp = Vec::new();
            for email in emails
                .into_iter()
                .filter(|e| wanted.is_empty() || *e == wanted)
            {
                let mut user_pb = Vec::new();
                encode_pb_bytes(2, email.as_bytes(), &mut user_pb);
                encode_pb_bytes(1, &user_pb, &mut resp);
            }
            grpc_response(&resp, 0)
        }
        _ => grpc_response(&[], 12),
    }
}

fn unwrap_grpc_frame(raw: &[u8]) -> &[u8] {
    if raw.len() >= 5 {
        let len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
        if raw.len() >= 5 + len {
            return &raw[5..5 + len];
        }
    }
    &[]
}

fn grpc_error(grpc_status: u32, message: &str) -> Response<ApiBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(ApiBody::grpc_with_message(&[], grpc_status, message))
        .unwrap()
}

fn grpc_response(proto_payload: &[u8], grpc_status: u32) -> Response<ApiBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(ApiBody::grpc(proto_payload, grpc_status))
        .unwrap()
}

// ---------- Public Protobuf Helpers (used by CLI & integration tests) ----------

pub fn encode_query_stats_request(pattern: &str, reset: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if !pattern.is_empty() {
        encode_pb_bytes(1, pattern.as_bytes(), &mut out);
    }
    if reset {
        encode_pb_varint_field(2, 1, &mut out);
    }
    out
}

pub fn decode_query_stats_response(mut buf: &[u8]) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let Some((tag, n)) = decode_varint(buf) else {
            break;
        };
        buf = &buf[n..];
        let field = tag >> 3;
        let wire = tag & 0x07;
        match wire {
            2 => {
                let Some((len, ln)) = decode_varint(buf) else {
                    break;
                };
                buf = &buf[ln..];
                let len = len as usize;
                if buf.len() < len {
                    break;
                }
                let slice = &buf[..len];
                buf = &buf[len..];
                if field == 1 {
                    out.push(decode_stat(slice));
                }
            }
            0 => {
                let Some((_, vn)) = decode_varint(buf) else {
                    break;
                };
                buf = &buf[vn..];
            }
            _ => break,
        }
    }
    out
}

pub fn encode_alter_inbound_add_vless(
    inbound_tag: &str,
    email: &str,
    uuid: &str,
    flow: &str,
) -> Vec<u8> {
    // xray.proxy.vless.Account { string id = 1; string flow = 2; }
    let mut acct = Vec::new();
    encode_pb_bytes(1, uuid.as_bytes(), &mut acct);
    if !flow.is_empty() {
        encode_pb_bytes(2, flow.as_bytes(), &mut acct);
    }
    let typed_acct = encode_typed_message("xray.proxy.vless.Account", &acct);

    // xray.common.protocol.User { uint32 level = 1; string email = 2; TypedMessage account = 3; }
    let mut user = Vec::new();
    encode_pb_bytes(2, email.as_bytes(), &mut user);
    encode_pb_bytes(3, &typed_acct, &mut user);

    // AddUserOperation { User user = 1; }
    let mut op = Vec::new();
    encode_pb_bytes(1, &user, &mut op);
    let typed_op = encode_typed_message("xray.app.proxyman.command.AddUserOperation", &op);

    // AlterInboundRequest { string tag = 1; TypedMessage operation = 2; }
    let mut req = Vec::new();
    encode_pb_bytes(1, inbound_tag.as_bytes(), &mut req);
    encode_pb_bytes(2, &typed_op, &mut req);
    req
}

pub fn encode_alter_inbound_remove_user(inbound_tag: &str, email: &str) -> Vec<u8> {
    let mut op = Vec::new();
    encode_pb_bytes(1, email.as_bytes(), &mut op);
    let typed_op = encode_typed_message("xray.app.proxyman.command.RemoveUserOperation", &op);

    let mut req = Vec::new();
    encode_pb_bytes(1, inbound_tag.as_bytes(), &mut req);
    encode_pb_bytes(2, &typed_op, &mut req);
    req
}

pub fn encode_get_inbound_users_count_request(inbound_tag: &str) -> Vec<u8> {
    let mut req = Vec::new();
    encode_pb_bytes(1, inbound_tag.as_bytes(), &mut req);
    req
}

pub fn encode_remove_inbound_request(inbound_tag: &str) -> Vec<u8> {
    let mut req = Vec::new();
    encode_pb_bytes(1, inbound_tag.as_bytes(), &mut req);
    req
}

pub fn encode_alter_inbound_add_ss2022(
    inbound_tag: &str,
    email: &str,
    password_b64: &str,
) -> Vec<u8> {
    let mut acct = Vec::new();
    encode_pb_bytes(1, password_b64.as_bytes(), &mut acct);
    let typed_acct = encode_typed_message("xray.proxy.shadowsocks_2022.Account", &acct);

    let mut user = Vec::new();
    encode_pb_bytes(2, email.as_bytes(), &mut user);
    encode_pb_bytes(3, &typed_acct, &mut user);

    let mut op = Vec::new();
    encode_pb_bytes(1, &user, &mut op);
    let typed_op = encode_typed_message("xray.app.proxyman.command.AddUserOperation", &op);

    let mut req = Vec::new();
    encode_pb_bytes(1, inbound_tag.as_bytes(), &mut req);
    encode_pb_bytes(2, &typed_op, &mut req);
    req
}

pub fn decode_online_ip_list_response(mut buf: &[u8]) -> (String, Vec<(String, i64)>) {
    let mut name = String::new();
    let mut ips = Vec::new();
    while !buf.is_empty() {
        let Some((tag, n)) = decode_varint(buf) else {
            break;
        };
        buf = &buf[n..];
        let field = tag >> 3;
        let wire = tag & 0x07;
        if wire == 2 {
            let Some((len, ln)) = decode_varint(buf) else {
                break;
            };
            buf = &buf[ln..];
            let len = len as usize;
            if buf.len() < len {
                break;
            }
            let slice = &buf[..len];
            buf = &buf[len..];
            if field == 1 {
                name = String::from_utf8_lossy(slice).into_owned();
            } else if field == 2 {
                ips.push(decode_stat(slice));
            }
        } else if wire == 0 {
            let Some((_, vn)) = decode_varint(buf) else {
                break;
            };
            buf = &buf[vn..];
        } else {
            break;
        }
    }
    (name, ips)
}

pub fn decode_single_varint_field1(mut buf: &[u8]) -> Option<u64> {
    while !buf.is_empty() {
        let (tag, n) = decode_varint(buf)?;
        buf = &buf[n..];
        let field = tag >> 3;
        let wire = tag & 0x07;
        if wire == 0 {
            let (v, vn) = decode_varint(buf)?;
            buf = &buf[vn..];
            if field == 1 {
                return Some(v);
            }
        } else {
            break;
        }
    }
    None
}

// ---------- Internal Protobuf Decoders ----------

fn encode_typed_message(type_name: &str, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(type_name.len() + value.len() + 8);
    encode_pb_bytes(1, type_name.as_bytes(), &mut out);
    encode_pb_bytes(2, value, &mut out);
    out
}

fn decode_typed_message(mut buf: &[u8]) -> (String, &[u8]) {
    let mut type_name = String::new();
    let mut val: &[u8] = &[];
    while !buf.is_empty() {
        let Some((tag, n)) = decode_varint(buf) else {
            break;
        };
        buf = &buf[n..];
        let field = tag >> 3;
        let wire = tag & 0x07;
        if wire == 2 {
            let Some((len, ln)) = decode_varint(buf) else {
                break;
            };
            buf = &buf[ln..];
            let len = len as usize;
            if buf.len() < len {
                break;
            }
            if field == 1 {
                type_name = String::from_utf8_lossy(&buf[..len]).into_owned();
            } else if field == 2 {
                val = &buf[..len];
            }
            buf = &buf[len..];
        } else if wire == 0 {
            let Some((_, vn)) = decode_varint(buf) else {
                break;
            };
            buf = &buf[vn..];
        } else {
            break;
        }
    }
    (type_name, val)
}

fn decode_alter_inbound_request(mut buf: &[u8]) -> (String, String, &[u8]) {
    let mut inbound_tag = String::new();
    let mut op_raw: &[u8] = &[];
    while !buf.is_empty() {
        let Some((tag, n)) = decode_varint(buf) else {
            break;
        };
        buf = &buf[n..];
        let field = tag >> 3;
        let wire = tag & 0x07;
        if wire == 2 {
            let Some((len, ln)) = decode_varint(buf) else {
                break;
            };
            buf = &buf[ln..];
            let len = len as usize;
            if buf.len() < len {
                break;
            }
            if field == 1 {
                inbound_tag = String::from_utf8_lossy(&buf[..len]).into_owned();
            } else if field == 2 {
                op_raw = &buf[..len];
            }
            buf = &buf[len..];
        } else {
            break;
        }
    }
    let (op_type, op_val) = decode_typed_message(op_raw);
    (inbound_tag, op_type, op_val)
}

fn decode_add_user_operation(mut buf: &[u8]) -> Option<(u32, String, String, &[u8])> {
    let mut user_raw: &[u8] = &[];
    while !buf.is_empty() {
        let (tag, n) = decode_varint(buf)?;
        buf = &buf[n..];
        if (tag & 0x07) == 2 {
            let (len, ln) = decode_varint(buf)?;
            buf = &buf[ln..];
            let len = len as usize;
            if buf.len() < len {
                return None;
            }
            if (tag >> 3) == 1 {
                user_raw = &buf[..len];
            }
            buf = &buf[len..];
        } else {
            break;
        }
    }
    if user_raw.is_empty() {
        return None;
    }

    let mut level = 0u32;
    let mut email = String::new();
    let mut acct_raw: &[u8] = &[];
    let mut u = user_raw;
    while !u.is_empty() {
        let (tag, n) = decode_varint(u)?;
        u = &u[n..];
        let field = tag >> 3;
        let wire = tag & 0x07;
        match wire {
            0 => {
                let (v, vn) = decode_varint(u)?;
                u = &u[vn..];
                if field == 1 {
                    level = v as u32;
                }
            }
            2 => {
                let (len, ln) = decode_varint(u)?;
                u = &u[ln..];
                let len = len as usize;
                if u.len() < len {
                    return None;
                }
                if field == 2 {
                    email = String::from_utf8_lossy(&u[..len]).into_owned();
                } else if field == 3 {
                    acct_raw = &u[..len];
                }
                u = &u[len..];
            }
            _ => break,
        }
    }
    let (acc_type, acc_val) = decode_typed_message(acct_raw);
    Some((level, email, acc_type, acc_val))
}

fn decode_vless_account(mut buf: &[u8]) -> (String, String) {
    let mut id = String::new();
    let mut flow = String::new();
    while !buf.is_empty() {
        let Some((tag, n)) = decode_varint(buf) else {
            break;
        };
        buf = &buf[n..];
        let field = tag >> 3;
        let wire = tag & 0x07;
        if wire == 2 {
            let Some((len, ln)) = decode_varint(buf) else {
                break;
            };
            buf = &buf[ln..];
            let len = len as usize;
            if buf.len() < len {
                break;
            }
            if field == 1 {
                id = String::from_utf8_lossy(&buf[..len]).into_owned();
            } else if field == 2 {
                flow = String::from_utf8_lossy(&buf[..len]).into_owned();
            }
            buf = &buf[len..];
        } else {
            break;
        }
    }
    (id, flow)
}

/// Returns string field `field` of a protobuf message, or "" when absent.
fn decode_string_field(mut buf: &[u8], field: u64) -> String {
    while !buf.is_empty() {
        let Some((tag, n)) = decode_varint(buf) else {
            break;
        };
        buf = &buf[n..];
        match tag & 0x07 {
            2 => {
                let Some((len, ln)) = decode_varint(buf) else {
                    break;
                };
                buf = &buf[ln..];
                let len = len as usize;
                if buf.len() < len {
                    break;
                }
                if tag >> 3 == field {
                    return String::from_utf8_lossy(&buf[..len]).into_owned();
                }
                buf = &buf[len..];
            }
            0 => {
                let Some((_, vn)) = decode_varint(buf) else {
                    break;
                };
                buf = &buf[vn..];
            }
            _ => break,
        }
    }
    String::new()
}

fn decode_trojan_account(buf: &[u8]) -> String {
    decode_first_string(buf)
}

fn decode_first_string(mut buf: &[u8]) -> String {
    while !buf.is_empty() {
        let Some((tag, n)) = decode_varint(buf) else {
            break;
        };
        buf = &buf[n..];
        let field = tag >> 3;
        let wire = tag & 0x07;
        if wire == 2 {
            let Some((len, ln)) = decode_varint(buf) else {
                break;
            };
            buf = &buf[ln..];
            let len = len as usize;
            if buf.len() < len {
                break;
            }
            if field == 1 {
                return String::from_utf8_lossy(&buf[..len]).into_owned();
            }
            buf = &buf[len..];
        } else if wire == 0 {
            let Some((_, vn)) = decode_varint(buf) else {
                break;
            };
            buf = &buf[vn..];
        } else {
            break;
        }
    }
    String::new()
}

fn decode_name_reset_request(mut buf: &[u8]) -> (String, bool) {
    let mut name = String::new();
    let mut reset = false;
    while !buf.is_empty() {
        let Some((tag, n)) = decode_varint(buf) else {
            break;
        };
        buf = &buf[n..];
        let field = tag >> 3;
        let wire = tag & 0x07;
        match wire {
            2 => {
                let Some((len, ln)) = decode_varint(buf) else {
                    break;
                };
                buf = &buf[ln..];
                let len = len as usize;
                if buf.len() < len {
                    break;
                }
                if field == 1 {
                    name = String::from_utf8_lossy(&buf[..len]).into_owned();
                }
                buf = &buf[len..];
            }
            0 => {
                let Some((v, vn)) = decode_varint(buf) else {
                    break;
                };
                buf = &buf[vn..];
                if field == 2 {
                    reset = v != 0;
                }
            }
            _ => break,
        }
    }
    (name, reset)
}

fn encode_stat(name: &str, value: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 16);
    encode_pb_bytes(1, name.as_bytes(), &mut out);
    encode_pb_varint_field(2, value as u64, &mut out);
    out
}

fn decode_stat(mut buf: &[u8]) -> (String, i64) {
    let mut name = String::new();
    let mut value = 0i64;
    while !buf.is_empty() {
        let Some((tag, n)) = decode_varint(buf) else {
            break;
        };
        buf = &buf[n..];
        let field = tag >> 3;
        let wire = tag & 0x07;
        match wire {
            2 => {
                let Some((len, ln)) = decode_varint(buf) else {
                    break;
                };
                buf = &buf[ln..];
                let len = len as usize;
                if buf.len() < len {
                    break;
                }
                if field == 1 {
                    name = String::from_utf8_lossy(&buf[..len]).into_owned();
                }
                buf = &buf[len..];
            }
            0 => {
                let Some((v, vn)) = decode_varint(buf) else {
                    break;
                };
                buf = &buf[vn..];
                if field == 2 {
                    value = v as i64;
                }
            }
            _ => break,
        }
    }
    (name, value)
}

fn encode_pb_bytes(field: u32, data: &[u8], out: &mut Vec<u8>) {
    encode_varint(((field as u64) << 3) | 2, out);
    encode_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

fn encode_pb_varint_field(field: u32, val: u64, out: &mut Vec<u8>) {
    encode_varint((field as u64) << 3, out);
    encode_varint(val, out);
}

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for (idx, &b) in buf.iter().enumerate() {
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some((val, idx + 1));
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}
