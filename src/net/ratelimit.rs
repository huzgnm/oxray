//! Per-user token buckets for `uplinkRateLimit` / `downlinkRateLimit`.
//!
//! The buckets are applied where traffic is counted (`stats::TrafficCounter` and
//! `stats::CountingStream`), so every relay path is limited and counted exactly once.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MIN_BURST_BYTES: f64 = 16.0 * 1024.0;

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

    /// Takes `bytes` tokens right away (the bucket may go into debt) and returns how long the
    /// caller should pause before moving more data. Used by poll-based streams.
    pub fn consume(&self, bytes: usize) -> Duration {
        if bytes == 0 {
            return Duration::ZERO;
        }
        let Ok(mut st) = self.state.lock() else {
            return Duration::ZERO;
        };
        let now = Instant::now();
        let elapsed = now.duration_since(st.last_refill).as_secs_f64();
        st.tokens = (st.tokens + elapsed * self.rate_bps).min(self.capacity);
        st.last_refill = now;
        st.tokens -= bytes as f64;
        if st.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-st.tokens / self.rate_bps)
        }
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
