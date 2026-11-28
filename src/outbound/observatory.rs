//! Active outbound health-checking (`observatory` & `burstObservatory`) for automatic
//! failover and latency-based (`leastPing` / `leastLoad`) routing balancers.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Result};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;

use crate::config::{BurstObservatoryConfig, ObservatoryConfig};
use crate::net::addr::{Address, Destination};
use crate::outbound::Outbound;
use crate::transport::tls::ensure_crypto_provider;

const DEFAULT_PROBE_URL: &str = "http://www.gstatic.com/generate_204";
const DEFAULT_PROBE_INTERVAL: Duration = Duration::from_secs(60);
const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboundHealth {
    pub tag: String,
    pub alive: bool,
    pub rtt_ms: u64,
    pub last_checked_unix: i64,
    pub last_error: Option<String>,
}

/// Thread-safe live health & latency registry shared between the Observatory probe runner,
/// `Router` balancers, and the management / Prometheus metrics API.
#[derive(Debug, Default)]
pub struct ObservatoryState {
    entries: RwLock<HashMap<String, OutboundHealth>>,
}

impl ObservatoryState {
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
        }
    }

    pub fn record_success(&self, tag: &str, rtt_ms: u64) {
        let now = unix_now();
        if let Ok(mut guard) = self.entries.write() {
            guard.insert(
                tag.to_string(),
                OutboundHealth {
                    tag: tag.to_string(),
                    alive: true,
                    rtt_ms,
                    last_checked_unix: now,
                    last_error: None,
                },
            );
        }
    }

    pub fn record_failure(&self, tag: &str, err: String) {
        let now = unix_now();
        if let Ok(mut guard) = self.entries.write() {
            guard.insert(
                tag.to_string(),
                OutboundHealth {
                    tag: tag.to_string(),
                    alive: false,
                    rtt_ms: 0,
                    last_checked_unix: now,
                    last_error: Some(err),
                },
            );
        }
    }

    pub fn get(&self, tag: &str) -> Option<OutboundHealth> {
        self.entries.read().ok()?.get(tag).cloned()
    }

    pub fn snapshot(&self) -> Vec<OutboundHealth> {
        let Ok(guard) = self.entries.read() else {
            return Vec::new();
        };
        let mut list: Vec<OutboundHealth> = guard.values().cloned().collect();
        list.sort_by(|a, b| a.tag.cmp(&b.tag));
        list
    }
}

#[derive(Debug, Clone)]
pub struct ProbeSpec {
    pub subject_selector: Vec<String>,
    pub probe_url: String,
    pub interval: Duration,
    pub timeout: Duration,
    pub concurrent: bool,
}

impl ProbeSpec {
    pub fn from_observatory(cfg: &ObservatoryConfig) -> Self {
        Self {
            subject_selector: cfg.subject_selector.clone(),
            probe_url: cfg
                .probe_url
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_PROBE_URL.to_string()),
            interval: cfg
                .probe_interval
                .as_deref()
                .and_then(parse_duration_str)
                .unwrap_or(DEFAULT_PROBE_INTERVAL),
            timeout: DEFAULT_PROBE_TIMEOUT,
            concurrent: cfg.enable_concurrency,
        }
    }

    pub fn from_burst(cfg: &BurstObservatoryConfig) -> Self {
        let ping = cfg.ping_config.as_ref();
        Self {
            subject_selector: cfg.subject_selector.clone(),
            probe_url: ping
                .and_then(|p| p.destination.clone())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_PROBE_URL.to_string()),
            interval: ping
                .and_then(|p| p.interval.as_deref())
                .and_then(parse_duration_str)
                .unwrap_or(DEFAULT_PROBE_INTERVAL),
            timeout: ping
                .and_then(|p| p.timeout.as_deref())
                .and_then(parse_duration_str)
                .unwrap_or(DEFAULT_PROBE_TIMEOUT),
            concurrent: true,
        }
    }
}

/// Parses Xray-style duration strings (`"500ms"`, `"10s"`, `"1m"`, `"1m30s"`, or plain seconds `"30"`).
pub fn parse_duration_str(raw: &str) -> Option<Duration> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    if let Ok(secs) = s.parse::<u64>() {
        return Some(Duration::from_secs(secs.max(1)));
    }
    let mut total_ms: u64 = 0;
    let mut num_buf = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() {
            num_buf.push(c);
            continue;
        }
        let val: u64 = num_buf.parse().ok()?;
        num_buf.clear();
        if c == 'm' && chars.peek() == Some(&'s') {
            chars.next();
            total_ms = total_ms.saturating_add(val);
        } else {
            let mult = match c {
                's' => 1000,
                'm' => 60_000,
                'h' => 3_600_000,
                _ => return None,
            };
            total_ms = total_ms.saturating_add(val.saturating_mul(mult));
        }
    }
    if !num_buf.is_empty() {
        let val: u64 = num_buf.parse().ok()?;
        total_ms = total_ms.saturating_add(val.saturating_mul(1000));
    }
    if total_ms == 0 {
        None
    } else {
        Some(Duration::from_millis(total_ms))
    }
}

#[derive(Debug, Clone)]
struct ParsedProbeUrl {
    use_tls: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_probe_url(url: &str) -> Result<ParsedProbeUrl> {
    let trimmed = url.trim();
    let (use_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        (false, trimmed)
    };

    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };

    let default_port = if use_tls { 443 } else { 80 };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        if let Some((h, tail)) = stripped.split_once(']') {
            let p = tail
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(default_port);
            (h.to_string(), p)
        } else {
            bail!("invalid IPv6 host in probeUrl '{url}'");
        }
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| anyhow!("invalid port in probeUrl '{url}'"))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };

    if host.is_empty() {
        bail!("empty host in probeUrl '{url}'");
    }

    Ok(ParsedProbeUrl {
        use_tls,
        host,
        port,
        path,
    })
}

pub struct ObservatoryRunner {
    spec: ProbeSpec,
    targets: Vec<Arc<Outbound>>,
    state: Arc<ObservatoryState>,
}

impl ObservatoryRunner {
    pub fn new(spec: ProbeSpec, outbounds: &[Arc<Outbound>], state: Arc<ObservatoryState>) -> Self {
        let targets = outbounds
            .iter()
            .filter(|ob| !matches!(***ob, Outbound::Blackhole { .. }))
            .filter(|ob| {
                spec.subject_selector.is_empty()
                    || spec
                        .subject_selector
                        .iter()
                        .any(|pfx| ob.tag().starts_with(pfx))
            })
            .cloned()
            .collect();
        Self {
            spec,
            targets,
            state,
        }
    }

    pub async fn probe_once(&self) {
        let Ok(parsed) = parse_probe_url(&self.spec.probe_url) else {
            tracing::warn!(url = %self.spec.probe_url, "invalid observatory probeUrl");
            return;
        };
        let timeout = self.spec.timeout;

        if self.spec.concurrent {
            let mut handles = Vec::with_capacity(self.targets.len());
            for ob in &self.targets {
                let ob = Arc::clone(ob);
                let st = Arc::clone(&self.state);
                let url = parsed.clone();
                handles.push(tokio::spawn(async move {
                    probe_single(&ob, &url, timeout, &st).await;
                }));
            }
            for h in handles {
                let _ = h.await;
            }
        } else {
            for ob in &self.targets {
                probe_single(ob, &parsed, timeout, &self.state).await;
            }
        }
    }

    pub async fn run(self, mut shutdown_rx: watch::Receiver<bool>) {
        if self.targets.is_empty() {
            return;
        }
        tracing::info!(
            targets = self.targets.len(),
            interval_ms = self.spec.interval.as_millis() as u64,
            url = %self.spec.probe_url,
            "observatory health-checker started"
        );
        self.probe_once().await;

        let mut ticker = tokio::time::interval(self.spec.interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await; // consume initial tick

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = ticker.tick() => {
                    self.probe_once().await;
                }
            }
        }
    }
}

async fn probe_single(
    outbound: &Outbound,
    url: &ParsedProbeUrl,
    timeout: Duration,
    state: &ObservatoryState,
) {
    let addr = match url.host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => Address::Ipv4(v4),
        Ok(IpAddr::V6(v6)) => Address::Ipv6(v6),
        Err(_) => Address::Domain(url.host.clone()),
    };
    let dest = Destination::tcp(addr, url.port);
    let started = Instant::now();

    let res = tokio::time::timeout(timeout, async {
        let mut stream = outbound.dial_tcp(&dest).await?;
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: oxray-probe\r\nConnection: close\r\n\r\n",
            url.path, url.host
        );

        let mut buf = [0u8; 256];
        let n = if url.use_tls {
            ensure_crypto_provider();
            let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let cfg = ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(cfg));
            let sni = ServerName::try_from(url.host.clone())
                .map_err(|_| anyhow!("invalid TLS SNI '{}'", url.host))?;
            let mut tls = connector.connect(sni, stream).await?;
            tls.write_all(req.as_bytes()).await?;
            tls.flush().await?;
            tls.read(&mut buf).await?
        } else {
            stream.write_all(req.as_bytes()).await?;
            stream.flush().await?;
            stream.read(&mut buf).await?
        };

        if n == 0 {
            bail!("probe received empty EOF");
        }
        let head = String::from_utf8_lossy(&buf[..n]);
        if !head.starts_with("HTTP/") {
            bail!("probe received non-HTTP response");
        }
        Ok::<(), anyhow::Error>(())
    })
    .await;

    let rtt_ms = started.elapsed().as_millis().max(1) as u64;
    match res {
        Ok(Ok(())) => {
            state.record_success(outbound.tag(), rtt_ms);
            tracing::debug!(outbound = outbound.tag(), rtt_ms, "observatory probe ok");
        }
        Ok(Err(e)) => {
            state.record_failure(outbound.tag(), e.to_string());
            tracing::debug!(outbound = outbound.tag(), error = %e, "observatory probe failed");
        }
        Err(_) => {
            state.record_failure(outbound.tag(), "probe timeout".to_string());
            tracing::debug!(outbound = outbound.tag(), "observatory probe timed out");
        }
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_xray_duration_strings() {
        assert_eq!(
            parse_duration_str("500ms"),
            Some(Duration::from_millis(500))
        );
        assert_eq!(parse_duration_str("10s"), Some(Duration::from_secs(10)));
        assert_eq!(parse_duration_str("2m"), Some(Duration::from_secs(120)));
        assert_eq!(parse_duration_str("1m30s"), Some(Duration::from_secs(90)));
        assert_eq!(parse_duration_str("1h"), Some(Duration::from_secs(3600)));
    }
}
