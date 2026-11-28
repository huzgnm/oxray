//! Xray HTTPUpgrade transport (`network: "httpupgrade"`).
//! Performs a standard HTTP/1.1 `Upgrade: websocket` handshake and then turns the
//! underlying connection directly into a raw byte stream with zero WebSocket framing overhead.

use anyhow::{bail, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::config::HttpUpgradeSettings;
use crate::transport::prefixed::PrefixedStream;

const MAX_HTTP_UPGRADE_HEADER: usize = 8192;

#[derive(Debug, Clone)]
pub struct HttpUpgradeAcceptor {
    expected_path: String,
    expected_host: Option<String>,
}

impl HttpUpgradeAcceptor {
    pub fn from_settings(settings: Option<&HttpUpgradeSettings>) -> Self {
        let raw_path = settings.and_then(|s| s.path.as_deref()).unwrap_or("/");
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

    pub async fn accept<S>(&self, mut stream: S) -> Result<PrefixedStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut buf = Vec::with_capacity(512);
        let mut tmp = [0u8; 512];
        let header_end = loop {
            if let Some(pos) = find_header_end(&buf) {
                break pos;
            }
            if buf.len() >= MAX_HTTP_UPGRADE_HEADER {
                bail!("HTTPUpgrade request header exceeds {MAX_HTTP_UPGRADE_HEADER} bytes");
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                bail!("EOF before HTTPUpgrade header completed");
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let header_bytes = &buf[..header_end];
        let leftover = buf[header_end + 4..].to_vec();

        let header_str = std::str::from_utf8(header_bytes)?;
        let mut lines = header_str.split("\r\n");
        let req_line = lines.next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let _method = parts.next().unwrap_or("");
        let uri = parts.next().unwrap_or("");
        let req_path = uri.split('?').next().unwrap_or("");

        if req_path != self.expected_path {
            let _ = stream
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                .await;
            bail!(
                "HTTPUpgrade path mismatch: got '{req_path}', expected '{}'",
                self.expected_path
            );
        }

        let mut has_upgrade = false;
        let mut host_val = "";
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                let v = v.trim();
                if k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket") {
                    has_upgrade = true;
                } else if k.eq_ignore_ascii_case("host") {
                    host_val = v;
                }
            }
        }

        if !has_upgrade {
            let _ = stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await;
            bail!("HTTPUpgrade missing 'Upgrade: websocket' header");
        }

        if let Some(ref want_host) = self.expected_host {
            let host_only = host_val.split(':').next().unwrap_or(host_val);
            if !host_val.eq_ignore_ascii_case(want_host)
                && !host_only.eq_ignore_ascii_case(want_host)
            {
                let _ = stream
                    .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                    .await;
                bail!("HTTPUpgrade host mismatch: got '{host_val}', expected '{want_host}'");
            }
        }

        stream
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
            .await?;
        stream.flush().await?;

        Ok(PrefixedStream::new(leftover, stream))
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}
