//! Xray XHTTP / SplitHTTP transport (`network: "xhttp"` / `"splithttp"`).
//!
//! - `stream-one`: one full-duplex `POST /{path}`
//! - `stream-up`: `GET /{path}/{session}` downlink + one streaming `POST /{path}/{session}` uplink
//! - `packet-up`: `GET /{path}/{session}` downlink + ordered `POST /{path}/{session}/{seq}` packets
//!
//! As in Xray, whichever request of a session arrives first creates it: over HTTP/2 the
//! uplink POSTs regularly overtake the downlink GET.

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf};
use tokio::sync::mpsc;

use crate::config::XhttpSettings;
use crate::protocol::InboundProtocol;
use crate::router::Router;
use crate::stats::StatsRegistry;
use crate::transport::ConnectionMeta;

const MAX_BUFFERED_OUT_OF_ORDER: usize = 64;
const SESSION_CLEANUP_TIMEOUT: Duration = Duration::from_secs(60);

struct PacketUpSession {
    uplink_tx: mpsc::Sender<Bytes>,
    next_seq: u64,
    pending: BTreeMap<u64, Bytes>,
    /// Downlink side of the session, handed to the first GET that asks for it.
    downlink: Option<ReadHalf<tokio::io::DuplexStream>>,
}

pub struct XhttpAcceptor {
    base_path: String,
    expected_host: Option<String>,
    sessions: Mutex<HashMap<String, Arc<tokio::sync::Mutex<PacketUpSession>>>>,
}

impl XhttpAcceptor {
    pub fn from_settings(settings: Option<&XhttpSettings>) -> Self {
        let raw_path = settings.and_then(|s| s.path.as_deref()).unwrap_or("/");
        let cleaned = raw_path.split('?').next().unwrap_or("/");
        let base_path = if cleaned.is_empty() || cleaned == "/" {
            "/".to_string()
        } else {
            let trimmed = cleaned.trim_end_matches('/');
            if trimmed.starts_with('/') {
                trimmed.to_string()
            } else {
                format!("/{trimmed}")
            }
        };

        let expected_host = settings.and_then(|s| {
            s.host.clone().filter(|h| !h.is_empty()).or_else(|| {
                s.headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                    .map(|(_, v)| v.clone())
            })
        });

        Self {
            base_path,
            expected_host,
            sessions: Mutex::new(HashMap::new()),
        }
    }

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
        let builder = AutoServerBuilder::new(TokioExecutor::new());
        let svc = service_fn(move |req: Request<Incoming>| {
            let acceptor = Arc::clone(&self);
            let meta = meta.clone();
            let handler = handler.clone();
            let router = Arc::clone(&router);
            let stats = stats.clone();
            async move {
                Ok::<_, Infallible>(
                    acceptor
                        .handle_request(req, meta, handler, router, stats)
                        .await,
                )
            }
        });

        if let Err(e) = builder.serve_connection(io, svc).await {
            tracing::debug!(error = %e, "XHTTP connection closed");
        }
    }

    async fn handle_request(
        self: Arc<Self>,
        req: Request<Incoming>,
        meta: ConnectionMeta,
        handler: InboundProtocol,
        router: Arc<Router>,
        stats: Option<Arc<StatsRegistry>>,
    ) -> Response<XhttpBody> {
        if let Some(ref want_host) = self.expected_host {
            let host_got = req
                .headers()
                .get("host")
                .and_then(|v| v.to_str().ok())
                .or_else(|| req.uri().host())
                .unwrap_or("");
            let host_only = host_got.split(':').next().unwrap_or(host_got);
            if !host_got.eq_ignore_ascii_case(want_host)
                && !host_only.eq_ignore_ascii_case(want_host)
            {
                return simple_status(StatusCode::FORBIDDEN);
            }
        }

        let req_path = req.uri().path().to_string();
        let method = req.method().clone();

        // Match exact base_path -> stream-one mode (POST /{base_path})
        if method == Method::POST
            && (req_path == self.base_path
                || (self.base_path != "/" && req_path == format!("{}/", self.base_path)))
        {
            return self
                .handle_stream_one(req, meta, handler, router, stats)
                .await;
        }

        // Extract subpath after base_path for packet-up mode:
        // GET  /{base_path}/{session_id}
        // POST /{base_path}/{session_id}/{seq}
        let subpath = if self.base_path == "/" {
            req_path.strip_prefix('/').unwrap_or("")
        } else {
            let prefix = format!("{}/", self.base_path);
            match req_path.strip_prefix(&prefix) {
                Some(rest) => rest,
                None => return simple_status(StatusCode::NOT_FOUND),
            }
        };

        let segments: Vec<&str> = subpath.split('/').filter(|s| !s.is_empty()).collect();
        match (method, segments.as_slice()) {
            (Method::GET, [session_id]) => {
                let session = self.upsert_session(session_id, meta, handler, router, stats);
                let downlink = session.lock().await.downlink.take();
                let Some(reader) = downlink else {
                    return simple_status(StatusCode::CONFLICT);
                };
                let (down_tx, down_rx) = mpsc::channel::<Bytes>(32);
                let sid = session_id.to_string();
                let acceptor = Arc::clone(&self);
                tokio::spawn(async move {
                    pump_downlink(reader, down_tx).await;
                    acceptor.remove_session(&sid);
                });
                streaming_response(down_rx)
            }
            (Method::POST, [session_id]) => {
                let session = self.upsert_session(session_id, meta, handler, router, stats);
                self.handle_stream_up_post(session, req).await
            }
            (Method::POST, [session_id, seq_str]) => {
                let Ok(seq) = seq_str.parse::<u64>() else {
                    return simple_status(StatusCode::BAD_REQUEST);
                };
                let session = self.upsert_session(session_id, meta, handler, router, stats);
                self.handle_packet_up_post(session, seq, req).await
            }
            _ => simple_status(StatusCode::NOT_FOUND),
        }
    }

    async fn handle_stream_one(
        &self,
        req: Request<Incoming>,
        meta: ConnectionMeta,
        handler: InboundProtocol,
        router: Arc<Router>,
        stats: Option<Arc<StatsRegistry>>,
    ) -> Response<XhttpBody> {
        let (app_stream, bridge_stream) = tokio::io::duplex(65536);
        let (bridge_read, mut bridge_write) = tokio::io::split(bridge_stream);

        tokio::spawn(async move {
            if let Err(e) = handler
                .handle_connection(app_stream, meta, router, stats)
                .await
            {
                tracing::debug!(error = %e, "XHTTP stream-one session ended");
            }
        });

        let mut req_body = req.into_body();
        tokio::spawn(async move {
            while let Some(Ok(frame)) = req_body.frame().await {
                if let Some(data) = frame.data_ref() {
                    if !data.is_empty() && bridge_write.write_all(data).await.is_err() {
                        break;
                    }
                    let _ = bridge_write.flush().await;
                }
            }
            let _ = bridge_write.shutdown().await;
        });

        let (tx, rx) = mpsc::channel::<Bytes>(32);
        tokio::spawn(pump_downlink(bridge_read, tx));
        streaming_response(rx)
    }

    fn remove_session(&self, session_id: &str) {
        if let Ok(mut map) = self.sessions.lock() {
            map.remove(session_id);
        }
    }

    /// Returns the session, creating it (and starting the inbound handler) on first use.
    fn upsert_session(
        self: &Arc<Self>,
        session_id: &str,
        meta: ConnectionMeta,
        handler: InboundProtocol,
        router: Arc<Router>,
        stats: Option<Arc<StatsRegistry>>,
    ) -> Arc<tokio::sync::Mutex<PacketUpSession>> {
        let mut map = self.sessions.lock().expect("xhttp session map poisoned");
        if let Some(existing) = map.get(session_id) {
            return Arc::clone(existing);
        }

        let (app_stream, bridge_stream) = tokio::io::duplex(65536);
        let (bridge_read, mut bridge_write) = tokio::io::split(bridge_stream);
        let (uplink_tx, mut uplink_rx) = mpsc::channel::<Bytes>(64);
        let session = Arc::new(tokio::sync::Mutex::new(PacketUpSession {
            uplink_tx,
            next_seq: 0,
            pending: BTreeMap::new(),
            downlink: Some(bridge_read),
        }));
        map.insert(session_id.to_string(), Arc::clone(&session));
        drop(map);

        // Feed ordered uplink data to the inbound; give up after a quiet period.
        let sid = session_id.to_string();
        let acceptor = Arc::clone(self);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) =
                tokio::time::timeout(SESSION_CLEANUP_TIMEOUT, uplink_rx.recv()).await
            {
                if bridge_write.write_all(&chunk).await.is_err() {
                    break;
                }
                let _ = bridge_write.flush().await;
            }
            let _ = bridge_write.shutdown().await;
            acceptor.remove_session(&sid);
        });

        tokio::spawn(async move {
            if let Err(e) = handler
                .handle_connection(app_stream, meta, router, stats)
                .await
            {
                tracing::debug!(error = %e, "XHTTP session ended");
            }
        });
        session
    }

    /// `stream-up`: the whole uplink arrives as one streaming POST body.
    async fn handle_stream_up_post(
        &self,
        session: Arc<tokio::sync::Mutex<PacketUpSession>>,
        req: Request<Incoming>,
    ) -> Response<XhttpBody> {
        let tx = session.lock().await.uplink_tx.clone();
        let mut body = req.into_body();
        while let Some(frame) = body.frame().await {
            let Ok(frame) = frame else { break };
            if let Some(data) = frame.data_ref() {
                if !data.is_empty() && tx.send(data.clone()).await.is_err() {
                    return simple_status(StatusCode::GONE);
                }
            }
        }
        simple_status(StatusCode::OK)
    }

    async fn handle_packet_up_post(
        &self,
        session: Arc<tokio::sync::Mutex<PacketUpSession>>,
        seq: u64,
        req: Request<Incoming>,
    ) -> Response<XhttpBody> {
        let body = match req.into_body().collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => return simple_status(StatusCode::BAD_REQUEST),
        };

        // Buffer & drain packets in strict `seq` order
        let (to_send, tx) = {
            let mut guard = session.lock().await;
            if seq < guard.next_seq {
                return simple_status(StatusCode::OK);
            }
            if guard.pending.len() >= MAX_BUFFERED_OUT_OF_ORDER && seq != guard.next_seq {
                return simple_status(StatusCode::TOO_MANY_REQUESTS);
            }
            guard.pending.insert(seq, body);
            let mut ready = Vec::new();
            loop {
                let next = guard.next_seq;
                let Some(chunk) = guard.pending.remove(&next) else {
                    break;
                };
                guard.next_seq += 1;
                if !chunk.is_empty() {
                    ready.push(chunk);
                }
            }
            (ready, guard.uplink_tx.clone())
        };

        for chunk in to_send {
            if tx.send(chunk).await.is_err() {
                return simple_status(StatusCode::GONE);
            }
        }

        simple_status(StatusCode::OK)
    }
}

async fn pump_downlink(mut reader: ReadHalf<tokio::io::DuplexStream>, tx: mpsc::Sender<Bytes>) {
    let mut buf = [0u8; 16384];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if tx.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                    break;
                }
            }
        }
    }
}

fn streaming_response(rx: mpsc::Receiver<Bytes>) -> Response<XhttpBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/octet-stream")
        .header("cache-control", "no-store")
        .header("x-accel-buffering", "no")
        .body(XhttpBody { rx: Some(rx) })
        .unwrap()
}

fn simple_status(status: StatusCode) -> Response<XhttpBody> {
    Response::builder()
        .status(status)
        .header("cache-control", "no-store")
        .body(XhttpBody { rx: None })
        .unwrap()
}

struct XhttpBody {
    rx: Option<mpsc::Receiver<Bytes>>,
}

impl Body for XhttpBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let Some(ref mut rx) = self.rx else {
            return Poll::Ready(None);
        };
        match rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Poll::Ready(None) => {
                self.rx = None;
                Poll::Ready(None)
            }
        }
    }
}
