use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::config::SniffingConfig;
use crate::transport::prefixed::PrefixedStream;

const SNIFF_PEEK_TIMEOUT: Duration = Duration::from_millis(200);
const SNIFF_MAX_PEEK: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffedProtocol {
    Http,
    Tls,
    BitTorrent,
}

impl SniffedProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            SniffedProtocol::Http => "http",
            SniffedProtocol::Tls => "tls",
            SniffedProtocol::BitTorrent => "bittorrent",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffOutcome {
    pub protocol: SniffedProtocol,
    /// Extracted domain (for HTTP/TLS), or empty string for non-domain protocols like BitTorrent.
    pub domain: String,
}

/// Peeks initial bytes from `stream` (without consuming them from the downstream relay)
/// and attempts to extract TLS SNI, HTTP `Host`, or BitTorrent peer/tracker signatures.
pub async fn sniff_stream<S: AsyncRead + Unpin>(
    mut stream: S,
    cfg: &SniffingConfig,
) -> (PrefixedStream<S>, Option<SniffOutcome>) {
    if !cfg.enabled {
        return (PrefixedStream::new(Vec::new(), stream), None);
    }

    let mut peek_buf = vec![0u8; SNIFF_MAX_PEEK];
    let n = match tokio::time::timeout(SNIFF_PEEK_TIMEOUT, stream.read(&mut peek_buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => 0,
    };
    peek_buf.truncate(n);

    let outcome = if n > 0 {
        sniff_bytes(&peek_buf, &cfg.dest_override)
    } else {
        None
    };

    (PrefixedStream::new(peek_buf, stream), outcome)
}

/// Pure sniffer over an already-peeked initial payload slice.
pub fn sniff_bytes(data: &[u8], allowed_overrides: &[String]) -> Option<SniffOutcome> {
    let allow_bt = allowed_overrides.is_empty()
        || allowed_overrides
            .iter()
            .any(|p| p.eq_ignore_ascii_case("bittorrent") || p.eq_ignore_ascii_case("bt"));
    let allow_tls = allowed_overrides.is_empty()
        || allowed_overrides
            .iter()
            .any(|p| p.eq_ignore_ascii_case("tls"));
    let allow_http = allowed_overrides.is_empty()
        || allowed_overrides
            .iter()
            .any(|p| p.eq_ignore_ascii_case("http"));

    if allow_bt && sniff_bittorrent(data) {
        return Some(SniffOutcome {
            protocol: SniffedProtocol::BitTorrent,
            domain: String::new(),
        });
    }

    if allow_tls {
        if let Some(sni) = sniff_tls_sni(data) {
            return Some(SniffOutcome {
                protocol: SniffedProtocol::Tls,
                domain: sni,
            });
        }
    }

    if allow_http {
        if let Some(host) = sniff_http_host(data) {
            return Some(SniffOutcome {
                protocol: SniffedProtocol::Http,
                domain: host,
            });
        }
    }

    None
}

/// Detects BitTorrent peer wire handshake (`\x13BitTorrent protocol`) and HTTP tracker announce requests.
pub fn sniff_bittorrent(buf: &[u8]) -> bool {
    if buf.len() >= 20 && buf[0] == 19 && &buf[1..20] == b"BitTorrent protocol" {
        return true;
    }
    if buf.starts_with(b"GET ") {
        if let Ok(text) = std::str::from_utf8(buf) {
            if let Some(first_line) = text.split("\r\n").next() {
                if first_line.contains("info_hash=") && first_line.contains("peer_id=") {
                    return true;
                }
            }
        }
    }
    false
}

/// Extracts SNI from a TLS ClientHello record (`0x16 0x03 0x01..0x03 ...`).
pub fn sniff_tls_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 43 || buf[0] != 0x16 || buf[1] != 0x03 || buf[2] > 0x04 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let payload = &buf[5..buf.len().min(5 + rec_len)];
    if payload.len() < 42 || payload[0] != 0x01 {
        return None;
    }

    let mut pos = 4 + 2 + 32;
    if pos >= payload.len() {
        return None;
    }
    let sid_len = payload[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > payload.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos >= payload.len() {
        return None;
    }
    let cm_len = payload[pos] as usize;
    pos += 1 + cm_len;
    if pos + 2 > payload.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(payload.len());

    while pos + 4 <= ext_end {
        let et = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let el = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + el > ext_end {
            break;
        }
        if et == 0x0000 && el >= 5 {
            let ext = &payload[pos..pos + el];
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            let mut ep = 2;
            let list_end = (2 + list_len).min(ext.len());
            while ep + 3 <= list_end {
                let name_type = ext[ep];
                let name_len = u16::from_be_bytes([ext[ep + 1], ext[ep + 2]]) as usize;
                ep += 3;
                if ep + name_len > list_end {
                    break;
                }
                if name_type == 0 {
                    let sni = std::str::from_utf8(&ext[ep..ep + name_len]).ok()?;
                    if !sni.is_empty() {
                        return Some(sni.to_string());
                    }
                }
                ep += name_len;
            }
        }
        pos += el;
    }
    None
}

/// Extracts `Host` header (stripped of port) from an HTTP/1.x request.
pub fn sniff_http_host(buf: &[u8]) -> Option<String> {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    if !METHODS.iter().any(|m| buf.starts_with(m)) {
        return None;
    }

    let text = std::str::from_utf8(buf).ok()?;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let raw = v.trim();
                if raw.is_empty() {
                    return None;
                }
                let host = if raw.starts_with('[') {
                    raw.split(']').next().unwrap_or(raw).trim_start_matches('[')
                } else {
                    raw.split(':').next().unwrap_or(raw)
                };
                if !host.is_empty() {
                    return Some(host.to_string());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_bittorrent_peer_handshake_and_tracker() {
        let mut bt = vec![19u8];
        bt.extend_from_slice(b"BitTorrent protocol");
        bt.extend_from_slice(&[0u8; 48]);
        let out = sniff_bytes(&bt, &["http".into(), "tls".into(), "bittorrent".into()]).unwrap();
        assert_eq!(out.protocol, SniffedProtocol::BitTorrent);

        let tracker =
            b"GET /announce?info_hash=1234&peer_id=5678 HTTP/1.1\r\nHost: tracker.test\r\n\r\n";
        let out2 = sniff_bytes(tracker, &["http".into(), "bittorrent".into()]).unwrap();
        assert_eq!(out2.protocol, SniffedProtocol::BitTorrent);
    }

    #[test]
    fn sniffs_http_host_header() {
        let req =
            b"GET /index.html HTTP/1.1\r\nHost: api.example.com:8080\r\nUser-Agent: curl\r\n\r\n";
        let out = sniff_bytes(req, &["http".into(), "tls".into()]).unwrap();
        assert_eq!(out.protocol, SniffedProtocol::Http);
        assert_eq!(out.domain, "api.example.com");
    }

    #[test]
    fn sniffs_tls_client_hello_sni() {
        let sni = b"secret.example.org";
        let sni_list_len = (3 + sni.len()) as u16;
        let mut ext = Vec::new();
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&(2 + sni_list_len).to_be_bytes());
        ext.extend_from_slice(&sni_list_len.to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(sni);

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]);
        ch_body.extend_from_slice(&[0xaa; 32]);
        ch_body.push(0);
        ch_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        ch_body.extend_from_slice(&[0x01, 0x00]);
        ch_body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&ext);

        let mut hs = vec![
            0x01,
            0,
            (ch_body.len() >> 8) as u8,
            (ch_body.len() & 0xff) as u8,
        ];
        hs.extend_from_slice(&ch_body);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        let out = sniff_bytes(&rec, &["tls".into()]).unwrap();
        assert_eq!(out.protocol, SniffedProtocol::Tls);
        assert_eq!(out.domain, "secret.example.org");
    }
}
