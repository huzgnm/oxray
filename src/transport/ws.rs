use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use anyhow::{Context as _, Result};
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use bytes::Bytes;
use futures_util::{Sink, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::config::WsSettings;

#[derive(Debug, Clone)]
pub struct WsAcceptor {
    expected_path: String,
    expected_host: Option<String>,
}

impl WsAcceptor {
    pub fn from_settings(settings: Option<&WsSettings>) -> Self {
        let raw_path = settings.and_then(|s| s.path.as_deref()).unwrap_or("/");
        // Strip Xray early-data query parameter like `/?ed=2048`
        let base_path = raw_path.split('?').next().unwrap_or("/");
        let expected_path = if base_path.is_empty() {
            "/".to_string()
        } else if base_path.starts_with('/') {
            base_path.to_string()
        } else {
            format!("/{base_path}")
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
            expected_path,
            expected_host,
        }
    }

    #[allow(clippy::result_large_err)]
    pub async fn accept<S>(&self, stream: S) -> Result<WsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let expected_path = self.expected_path.clone();
        let expected_host = self.expected_host.clone();
        let early_data: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let early_data_cb = Arc::clone(&early_data);

        let ws = tokio_tungstenite::accept_hdr_async(
            stream,
            move |req: &Request, resp: Response| -> std::result::Result<Response, ErrorResponse> {
                let req_path = req.uri().path();
                if req_path != expected_path {
                    let mut err = ErrorResponse::new(Some("not found".to_string()));
                    *err.status_mut() = StatusCode::NOT_FOUND;
                    return Err(err);
                }

                if let Some(ref host_want) = expected_host {
                    let host_got = req
                        .headers()
                        .get("host")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let host_only = host_got.split(':').next().unwrap_or(host_got);
                    if !host_got.eq_ignore_ascii_case(host_want)
                        && !host_only.eq_ignore_ascii_case(host_want)
                    {
                        let mut err = ErrorResponse::new(Some("bad host".to_string()));
                        *err.status_mut() = StatusCode::FORBIDDEN;
                        return Err(err);
                    }
                }

                // Xray WebSocket early data support (`Sec-WebSocket-Protocol` carrying base64url payload)
                let mut resp = resp;
                if let Some(proto_hdr) = req.headers().get("sec-websocket-protocol").cloned() {
                    if let Ok(proto_val) = proto_hdr.to_str() {
                        if let Some(decoded) = decode_early_data(proto_val) {
                            if let Ok(mut guard) = early_data_cb.lock() {
                                guard.extend_from_slice(&decoded);
                            }
                            resp.headers_mut()
                                .insert("sec-websocket-protocol", proto_hdr);
                        }
                    }
                }

                Ok(resp)
            },
        )
        .await
        .context("WebSocket upgrade handshake failed")?;

        let initial = early_data
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();

        Ok(WsStream::new(ws, initial))
    }
}

fn decode_early_data(header_val: &str) -> Option<Vec<u8>> {
    let trimmed = header_val.trim();
    if trimmed.is_empty() {
        return None;
    }
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .ok()
}

/// Adapts a `WebSocketStream<S>` into a continuous `AsyncRead + AsyncWrite` byte stream.
pub struct WsStream<S> {
    inner: WebSocketStream<S>,
    read_buf: VecDeque<u8>,
    eof: bool,
}

impl<S> WsStream<S> {
    pub fn new(inner: WebSocketStream<S>, early_data: Vec<u8>) -> Self {
        let mut read_buf = VecDeque::with_capacity(early_data.len());
        read_buf.extend(early_data);
        Self {
            inner,
            read_buf,
            eof: false,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let n = buf.remaining().min(self.read_buf.len());
            let mut tmp = vec![0u8; n];
            for slot in &mut tmp {
                *slot = self.read_buf.pop_front().unwrap();
            }
            buf.put_slice(&tmp);
            return Poll::Ready(Ok(()));
        }

        if self.eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(msg))) => match msg {
                    Message::Binary(data) => {
                        if data.is_empty() {
                            continue;
                        }
                        let to_copy = data.len().min(buf.remaining());
                        buf.put_slice(&data[..to_copy]);
                        if to_copy < data.len() {
                            self.read_buf.extend(&data[to_copy..]);
                        }
                        return Poll::Ready(Ok(()));
                    }
                    Message::Text(txt) => {
                        let data = txt.as_bytes();
                        if data.is_empty() {
                            continue;
                        }
                        let to_copy = data.len().min(buf.remaining());
                        buf.put_slice(&data[..to_copy]);
                        if to_copy < data.len() {
                            self.read_buf.extend(&data[to_copy..]);
                        }
                        return Poll::Ready(Ok(()));
                    }
                    Message::Close(_) => {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => continue,
                },
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(e)));
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match Pin::new(&mut self.inner).poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
            Poll::Ready(Ok(())) => {}
        }
        let chunk = Bytes::copy_from_slice(buf);
        if let Err(e) = Pin::new(&mut self.inner).start_send(Message::Binary(chunk)) {
            return Poll::Ready(Err(io::Error::other(e)));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}

impl<S> crate::transport::IntoXtls for WsStream<S> {
    /// Vision only works when TLS/REALITY sits directly on TCP, never under WebSocket.
    fn into_xtls(self) -> Result<crate::transport::XtlsParts, Self> {
        Err(self)
    }
}
