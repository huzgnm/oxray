//! Xray gRPC transport (`network: "grpc"`, Gun / `Tun` and `TunMulti` over HTTP/2).
//! Multiplexes incoming HTTP/2 `POST /{serviceName}/Tun` streams onto any `InboundProtocol`
//! handler (VLESS, Trojan, Shadowsocks) with zero external `protoc` dependency.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http2::Builder as H2ServerBuilder;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf};
use tokio::sync::mpsc;

use crate::config::GrpcSettings;
use crate::protocol::InboundProtocol;
use crate::router::Router;
use crate::stats::StatsRegistry;
use crate::transport::ConnectionMeta;

#[derive(Debug, Clone)]
pub struct GrpcAcceptor {
    tun_path: String,
    tun_multi_path: String,
}

impl GrpcAcceptor {
    pub fn from_settings(settings: Option<&GrpcSettings>) -> Self {
        let raw_service = settings
            .and_then(|s| s.service_name.as_deref())
            .unwrap_or("GunService")
            .trim()
            .trim_matches('/');
        let service = if raw_service.is_empty() {
            "GunService"
        } else {
            raw_service
        };

        Self {
            tun_path: format!("/{service}/Tun"),
            tun_multi_path: format!("/{service}/TunMulti"),
        }
    }

    /// Serves an HTTP/2 connection carrying one or more multiplexed Xray gRPC `Tun` streams.
    pub async fn serve_connection<S>(
        self: Arc<Self>,
        stream: S,
        meta: ConnectionMeta,
        handler: InboundProtocol,
        router: Arc<Router>,
        stats: Option<Arc<StatsRegistry>>,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let io = TokioIo::new(stream);
        let builder = H2ServerBuilder::new(TokioExecutor::new());
        let svc = service_fn(move |req: Request<Incoming>| {
            let acceptor = Arc::clone(&self);
            let meta = meta.clone();
            let handler = handler.clone();
            let router = Arc::clone(&router);
            let stats = stats.clone();
            async move {
                Ok::<_, Infallible>(
                    acceptor
                        .handle_http2_stream(req, meta, handler, router, stats)
                        .await,
                )
            }
        });

        if let Err(e) = builder.serve_connection(io, svc).await {
            tracing::debug!(error = %e, "gRPC transport HTTP/2 connection closed");
        }
    }

    async fn handle_http2_stream(
        &self,
        req: Request<Incoming>,
        meta: ConnectionMeta,
        handler: InboundProtocol,
        router: Arc<Router>,
        stats: Option<Arc<StatsRegistry>>,
    ) -> Response<GrpcResponseBody> {
        let path = req.uri().path();
        if req.method() != Method::POST || (path != self.tun_path && path != self.tun_multi_path) {
            return Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(GrpcResponseBody::empty(12))
                .unwrap();
        }

        let (app_stream, bridge_stream) = tokio::io::duplex(65536);
        let (bridge_read, mut bridge_write) = tokio::io::split(bridge_stream);

        // Spawn the underlying proxy protocol handler on this logical gRPC stream
        tokio::spawn(async move {
            if let Err(e) = handler
                .handle_connection(app_stream, meta, router, stats)
                .await
            {
                tracing::debug!(error = %e, "gRPC tunnel stream ended with error");
            }
        });

        // Uplink pump: decode gRPC frames -> protobuf Hunk field 1 bytes -> bridge_write
        let mut req_body = req.into_body();
        tokio::spawn(async move {
            let mut buf = Vec::with_capacity(16384);
            while let Some(frame_res) = req_body.frame().await {
                let Ok(frame) = frame_res else {
                    break;
                };
                let Some(data) = frame.data_ref() else {
                    continue;
                };
                buf.extend_from_slice(data);

                while buf.len() >= 5 {
                    let msg_len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
                    if buf.len() < 5 + msg_len {
                        break;
                    }
                    let msg = &buf[5..5 + msg_len];
                    let payloads = decode_hunk_payloads(msg);
                    let mut write_failed = false;
                    for p in payloads {
                        if bridge_write.write_all(p).await.is_err() {
                            write_failed = true;
                            break;
                        }
                    }
                    buf.drain(..5 + msg_len);
                    if write_failed {
                        let _ = bridge_write.shutdown().await;
                        return;
                    }
                }
                let _ = bridge_write.flush().await;
            }
            let _ = bridge_write.shutdown().await;
        });

        // Downlink pump: bridge_read -> protobuf Hunk -> 5-byte gRPC frame -> HTTP/2 response stream
        let (tx, rx) = mpsc::channel::<Bytes>(32);
        tokio::spawn(pump_downlink(bridge_read, tx));

        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/grpc")
            .body(GrpcResponseBody::stream(rx))
            .unwrap()
    }
}

async fn pump_downlink(mut reader: ReadHalf<tokio::io::DuplexStream>, tx: mpsc::Sender<Bytes>) {
    let mut buf = [0u8; 16384];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let frame = encode_grpc_hunk_frame(&buf[..n]);
                if tx.send(Bytes::from(frame)).await.is_err() {
                    break;
                }
            }
        }
    }
}

/// Encodes raw tunnel bytes as a 5-byte gRPC frame carrying protobuf `Hunk { bytes data = 1; }`.
pub fn encode_grpc_hunk_frame(data: &[u8]) -> Vec<u8> {
    let mut proto = Vec::with_capacity(data.len() + 6);
    proto.push(0x0a); // field 1, wire type 2 (bytes)
    encode_varint(data.len() as u64, &mut proto);
    proto.extend_from_slice(data);

    let mut out = Vec::with_capacity(5 + proto.len());
    out.push(0x00); // uncompressed
    out.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    out.extend_from_slice(&proto);
    out
}

/// Decodes one (`Hunk`) or many (`MultiHunk`) field-1 `bytes` entries from a protobuf message.
pub fn decode_hunk_payloads(mut buf: &[u8]) -> Vec<&[u8]> {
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
                if field == 1 {
                    out.push(&buf[..len]);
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
    out
}

struct GrpcResponseBody {
    rx: Option<mpsc::Receiver<Bytes>>,
    trailers_sent: bool,
    grpc_status: u32,
}

impl GrpcResponseBody {
    fn stream(rx: mpsc::Receiver<Bytes>) -> Self {
        Self {
            rx: Some(rx),
            trailers_sent: false,
            grpc_status: 0,
        }
    }

    fn empty(grpc_status: u32) -> Self {
        Self {
            rx: None,
            trailers_sent: false,
            grpc_status,
        }
    }
}

impl Body for GrpcResponseBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(ref mut rx) = self.rx {
            match rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(chunk)) => return Poll::Ready(Some(Ok(Frame::data(chunk)))),
                Poll::Ready(None) => {
                    self.rx = None;
                }
            }
        }

        if !self.trailers_sent {
            self.trailers_sent = true;
            let mut trailers = HeaderMap::new();
            trailers.insert(
                "grpc-status",
                HeaderValue::from_str(&self.grpc_status.to_string()).unwrap(),
            );
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }

        Poll::Ready(None)
    }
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
