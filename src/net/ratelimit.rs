//! Async token-bucket bandwidth rate limiter and quota-enforced bidirectional stream relay.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::net::idle::{copy_bidirectional_idle, ActivityTimer};
use crate::stats::StatsRegistry;

const MIN_BURST_BYTES: f64 = 16.0 * 1024.0;
const RELAY_BUF_SIZE: usize = 16 * 1024;

#[derive(Debug)]
struct BucketState {
    tokens: f64,
    last_refill: Instant,
}

/// Thread-safe async token bucket shared across all active connections of a user.
#[derive(Debug)]
pub struct TokenBucket {
    rate_bps: f64,
    capacity: f64,
    state: Mutex<BucketState>,
}

impl TokenBucket {
    pub fn new(rate_bytes_per_sec: u64) -> Self {
        let rate_bps = (rate_bytes_per_sec.max(1)) as f64;
        // Allow a short burst (250ms of rate or 16 KiB floor, capped at 1s of rate)
        let capacity = (rate_bps * 0.25).max(MIN_BURST_BYTES).min(rate_bps);
        Self {
            rate_bps,
            capacity,
            state: Mutex::new(BucketState {
                tokens: capacity,
                last_refill: Instant::now(),
            }),
        }
    }

    pub fn rate_bps(&self) -> u64 {
        self.rate_bps as u64
    }

    /// Consumes `bytes` tokens, sleeping asynchronously if the bucket is temporarily depleted.
    pub async fn acquire(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let need = bytes as f64;
        let wait = {
            let Ok(mut st) = self.state.lock() else {
                return;
            };
            let now = Instant::now();
            let elapsed = now.duration_since(st.last_refill).as_secs_f64();
            st.tokens = (st.tokens + elapsed * self.rate_bps).min(self.capacity);
            st.last_refill = now;

            if st.tokens >= need {
                st.tokens -= need;
                None
            } else if need > self.capacity && st.tokens >= self.capacity * 0.99 {
                // Single chunk larger than bucket capacity: consume and pay debt smoothly
                st.tokens -= need;
                None
            } else {
                let deficit = need - st.tokens;
                st.tokens = 0.0;
                Some(Duration::from_secs_f64(deficit / self.rate_bps))
            }
        };

        if let Some(dur) = wait {
            tokio::time::sleep(dur.max(Duration::from_millis(1))).await;
        }
    }
}

/// Runtime bandwidth and traffic-quota controls attached to a single proxied session.
#[derive(Clone, Default)]
pub struct SessionControls {
    pub uplink_limiter: Option<Arc<TokenBucket>>,
    pub downlink_limiter: Option<Arc<TokenBucket>>,
    pub traffic_quota: Option<u64>,
}

impl SessionControls {
    pub fn is_active(&self) -> bool {
        self.uplink_limiter.is_some()
            || self.downlink_limiter.is_some()
            || self.traffic_quota.is_some()
    }
}

/// Relays bidirectional traffic between `client` and `remote` with idle timeout, optional
/// per-user uplink/downlink rate limiting, and live traffic quota enforcement.
///
/// When `controls.is_active()` is `true`, bytes are streamed directly into `stats` in real time
/// and the returned `(up, down)` counts represent the total bytes transferred (with `recorded_live = true`
/// so callers do not double-count).
#[allow(clippy::too_many_arguments)]
pub async fn copy_bidirectional_controlled<A, B>(
    client: &mut A,
    remote: &mut B,
    idle: Duration,
    controls: &SessionControls,
    stats: Option<&Arc<StatsRegistry>>,
    inbound_tag: &str,
    user_email: &str,
    outbound_tag: &str,
) -> io::Result<(u64, u64, bool)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    if !controls.is_active() {
        let (up, down) = copy_bidirectional_idle(client, remote, idle).await?;
        return Ok((up, down, false));
    }

    let (mut client_r, mut client_w) = tokio::io::split(client);
    let (mut remote_r, mut remote_w) = tokio::io::split(remote);
    let activity = ActivityTimer::new();

    let up_lim = controls.uplink_limiter.clone();
    let down_lim = controls.downlink_limiter.clone();
    let quota = controls.traffic_quota;

    let uplink = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        let mut total = 0u64;
        loop {
            let n = client_r.read(&mut buf).await?;
            if n == 0 {
                let _ = remote_w.shutdown().await;
                return Ok::<u64, io::Error>(total);
            }
            activity.touch();
            if let Some(ref lim) = up_lim {
                lim.acquire(n).await;
            }
            if let Some(s) = stats {
                s.record_traffic(inbound_tag, Some(user_email), outbound_tag, n as u64, 0);
                if let Some(limit) = quota {
                    if s.user_total_traffic(user_email) > limit {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("user '{user_email}' exceeded traffic quota ({limit} bytes)"),
                        ));
                    }
                }
            }
            remote_w.write_all(&buf[..n]).await?;
            total += n as u64;
        }
    };

    let downlink = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        let mut total = 0u64;
        loop {
            let n = remote_r.read(&mut buf).await?;
            if n == 0 {
                let _ = client_w.shutdown().await;
                return Ok::<u64, io::Error>(total);
            }
            activity.touch();
            if let Some(ref lim) = down_lim {
                lim.acquire(n).await;
            }
            if let Some(s) = stats {
                s.record_traffic(inbound_tag, Some(user_email), outbound_tag, 0, n as u64);
                if let Some(limit) = quota {
                    if s.user_total_traffic(user_email) > limit {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("user '{user_email}' exceeded traffic quota ({limit} bytes)"),
                        ));
                    }
                }
            }
            client_w.write_all(&buf[..n]).await?;
            total += n as u64;
        }
    };

    let (up, down) = tokio::select! {
        res = async { tokio::try_join!(uplink, downlink) } => res?,
        _ = activity.wait_idle(idle) => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("connection idle for {}s", idle.as_secs()),
            ));
        }
    };

    Ok((up, down, stats.is_some()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn token_bucket_throttles_sustained_rate() {
        let bucket = TokenBucket::new(64 * 1024); // 64 KiB/s, burst 16 KiB
        let start = Instant::now();
        // Consume 32 KiB total -> burst covers 16 KiB, remaining 16 KiB takes ~250ms
        bucket.acquire(16 * 1024).await;
        bucket.acquire(16 * 1024).await;
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(180),
            "expected >= 180ms throttle delay, got {elapsed:?}"
        );
    }
}
