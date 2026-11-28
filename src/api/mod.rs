use std::collections::HashMap;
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

use crate::protocol::InboundProtocol;
use crate::stats::StatsRegistry;

/// Shared handle allowing the management API to query traffic stats and dynamically add/remove users.
pub struct ApiContext {
    pub stats: Arc<StatsRegistry>,
    pub inbounds: HashMap<String, InboundProtocol>,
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
        let mut framed = Vec::with_capacity(5 + proto_payload.len());
        framed.push(0x00); // uncompressed
        framed.extend_from_slice(&(proto_payload.len() as u32).to_be_bytes());
        framed.extend_from_slice(proto_payload);

        let mut trailers = HeaderMap::new();
        trailers.insert(
            "grpc-status",
            HeaderValue::from_str(&grpc_status.to_string()).unwrap(),
        );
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

    // --- 2. JSON REST Management API (/api/v1/...) ---
    match (method, path.as_str()) {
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
        (Method::GET, "/api/v1/inbounds") => {
            let list: Vec<serde_json::Value> = ctx
                .inbounds
                .iter()
                .map(|(tag, proto)| {
                    let users = match proto {
                        InboundProtocol::Vless(h) => h.list_user_emails(),
                        InboundProtocol::Trojan(h) => h.list_user_emails(),
                        InboundProtocol::Shadowsocks(h) => h.list_user_emails(),
                    };
                    serde_json::json!({
                        "tag": tag,
                        "protocol": proto.protocol_name(),
                        "users": users,
                    })
                })
                .collect();
            json_response(StatusCode::OK, &serde_json::json!({ "inbounds": list }))
        }
        (Method::POST, p) if p.starts_with("/api/v1/inbounds/") && p.ends_with("/users") => {
            let tag = &p["/api/v1/inbounds/".len()..p.len() - "/users".len()];
            handle_add_user(req, tag, &ctx).await
        }
        (Method::DELETE, p) if p.starts_with("/api/v1/inbounds/") && p.contains("/users/") => {
            let rest = &p["/api/v1/inbounds/".len()..];
            if let Some((tag, email)) = rest.split_once("/users/") {
                handle_remove_user(tag, email, &ctx)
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
struct AddUserRequest {
    email: String,
    /// UUID for VLESS clients
    id: Option<String>,
    /// Password for Trojan clients
    password: Option<String>,
    #[serde(default)]
    level: u32,
    #[serde(default)]
    flow: String,
}

async fn handle_add_user(req: Request<Incoming>, tag: &str, ctx: &ApiContext) -> Response<ApiBody> {
    let Some(proto) = ctx.inbounds.get(tag) else {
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
        InboundProtocol::Shadowsocks(h) => {
            let Some(password) = payload.password else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": "Shadowsocks 2022 user requires 'password' (base64 key)" }),
                );
            };
            if let Err(e) = h.add_user(&password, payload.email.clone()) {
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

fn handle_remove_user(tag: &str, email: &str, ctx: &ApiContext) -> Response<ApiBody> {
    let Some(proto) = ctx.inbounds.get(tag) else {
        return json_response(
            StatusCode::NOT_FOUND,
            &serde_json::json!({ "error": format!("inbound '{tag}' not found") }),
        );
    };

    let removed = match proto {
        InboundProtocol::Vless(h) => h.remove_user_by_email(email),
        InboundProtocol::Trojan(h) => h.remove_user_by_email(email),
        InboundProtocol::Shadowsocks(h) => h.remove_user_by_email(email),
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

// ---------- Zero-protoc Xray gRPC StatsService codec ----------

async fn handle_grpc_stats(
    req: Request<Incoming>,
    path: &str,
    ctx: &ApiContext,
) -> Response<ApiBody> {
    let raw = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => return grpc_response(&[], 13),
    };

    // Unwrap 5-byte gRPC length-prefixed message frame
    let msg = if raw.len() >= 5 {
        let len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
        if raw.len() >= 5 + len {
            &raw[5..5 + len]
        } else {
            &[]
        }
    } else {
        &[]
    };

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
                None => grpc_response(&[], 5), // gRPC NOT_FOUND
            }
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
            // Field 10: uint32 Uptime
            encode_pb_varint_field(10, ctx.stats.uptime_secs() as u64, &mut resp);
            grpc_response(&resp, 0)
        }
        _ => grpc_response(&[], 12), // UNIMPLEMENTED
    }
}

fn grpc_response(proto_payload: &[u8], grpc_status: u32) -> Response<ApiBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(ApiBody::grpc(proto_payload, grpc_status))
        .unwrap()
}

/// Encodes `xray.app.stats.command.QueryStatsRequest` (field 1 string pattern, field 2 bool reset).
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

/// Decodes `xray.app.stats.command.QueryStatsResponse` into `(name, value)` pairs.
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
