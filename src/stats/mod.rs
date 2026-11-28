use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

/// Thread-safe, lock-free-increment traffic statistics & live online connection registry
/// following Xray-core naming conventions:
/// - `user>>>{email}>>>traffic>>>uplink`
/// - `user>>>{email}>>>traffic>>>downlink`
/// - `user>>>{email}>>>online`
/// - `inbound>>>{tag}>>>traffic>>>uplink` / `downlink`
/// - `outbound>>>{tag}>>>traffic>>>uplink` / `downlink`
#[derive(Debug)]
pub struct StatsRegistry {
    counters: RwLock<HashMap<String, Arc<AtomicU64>>>,
    online: RwLock<HashMap<String, Arc<AtomicI64>>>,
    started_at: Instant,
}

/// RAII guard that decrements a user's active connection count when dropped.
pub struct OnlineGuard {
    counter: Arc<AtomicI64>,
}

impl Drop for OnlineGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Default for StatsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl StatsRegistry {
    pub fn new() -> Self {
        Self {
            counters: RwLock::new(HashMap::new()),
            online: RwLock::new(HashMap::new()),
            started_at: Instant::now(),
        }
    }

    pub fn uptime_secs(&self) -> u32 {
        self.started_at.elapsed().as_secs().min(u32::MAX as u64) as u32
    }

    /// Marks one active connection for `email` and returns an RAII guard that decrements on drop.
    pub fn track_online(&self, email: &str) -> Option<OnlineGuard> {
        if email.is_empty() {
            return None;
        }
        let key = format!("user>>>{email}>>>online");
        if let Ok(guard) = self.online.read() {
            if let Some(c) = guard.get(&key) {
                c.fetch_add(1, Ordering::Relaxed);
                return Some(OnlineGuard {
                    counter: Arc::clone(c),
                });
            }
        }
        if let Ok(mut guard) = self.online.write() {
            let c = guard
                .entry(key)
                .or_insert_with(|| Arc::new(AtomicI64::new(0)));
            c.fetch_add(1, Ordering::Relaxed);
            return Some(OnlineGuard {
                counter: Arc::clone(c),
            });
        }
        None
    }

    /// Returns the live online count for a metric name (`user>>>{email}>>>online`).
    pub fn get_online(&self, name: &str) -> i64 {
        self.online
            .read()
            .ok()
            .and_then(|g| g.get(name).map(|c| c.load(Ordering::Relaxed).max(0)))
            .unwrap_or(0)
    }

    pub fn add(&self, name: &str, delta: u64) {
        if delta == 0 {
            return;
        }
        if let Ok(guard) = self.counters.read() {
            if let Some(counter) = guard.get(name) {
                counter.fetch_add(delta, Ordering::Relaxed);
                return;
            }
        }
        if let Ok(mut guard) = self.counters.write() {
            let counter = guard
                .entry(name.to_string())
                .or_insert_with(|| Arc::new(AtomicU64::new(0)));
            counter.fetch_add(delta, Ordering::Relaxed);
        }
    }

    fn handle(&self, name: String) -> Arc<AtomicU64> {
        if let Ok(guard) = self.counters.read() {
            if let Some(c) = guard.get(&name) {
                return Arc::clone(c);
            }
        }
        let mut guard = self.counters.write().expect("stats lock poisoned");
        Arc::clone(
            guard
                .entry(name)
                .or_insert_with(|| Arc::new(AtomicU64::new(0))),
        )
    }

    /// Live counters for one connection. Bytes are added as they flow, so panels polling
    /// `QueryStats` see traffic in real time and nothing is lost when a connection errors out.
    pub fn traffic(
        &self,
        inbound_tag: &str,
        user_email: Option<&str>,
        outbound_tag: &str,
    ) -> TrafficCounter {
        let mut up = vec![
            self.handle(format!("inbound>>>{inbound_tag}>>>traffic>>>uplink")),
            self.handle(format!("outbound>>>{outbound_tag}>>>traffic>>>uplink")),
        ];
        let mut down = vec![
            self.handle(format!("inbound>>>{inbound_tag}>>>traffic>>>downlink")),
            self.handle(format!("outbound>>>{outbound_tag}>>>traffic>>>downlink")),
        ];
        if let Some(email) = user_email.filter(|e| !e.is_empty()) {
            up.push(self.handle(format!("user>>>{email}>>>traffic>>>uplink")));
            down.push(self.handle(format!("user>>>{email}>>>traffic>>>downlink")));
        }
        TrafficCounter {
            inner: Some(Arc::new(CounterSet { up, down })),
        }
    }

    pub fn record_traffic(
        &self,
        inbound_tag: &str,
        user_email: Option<&str>,
        outbound_tag: &str,
        uplink: u64,
        downlink: u64,
    ) {
        if uplink > 0 {
            self.add(
                &format!("inbound>>>{inbound_tag}>>>traffic>>>uplink"),
                uplink,
            );
            self.add(
                &format!("outbound>>>{outbound_tag}>>>traffic>>>uplink"),
                uplink,
            );
            if let Some(email) = user_email.filter(|e| !e.is_empty()) {
                self.add(&format!("user>>>{email}>>>traffic>>>uplink"), uplink);
            }
        }
        if downlink > 0 {
            self.add(
                &format!("inbound>>>{inbound_tag}>>>traffic>>>downlink"),
                downlink,
            );
            self.add(
                &format!("outbound>>>{outbound_tag}>>>traffic>>>downlink"),
                downlink,
            );
            if let Some(email) = user_email.filter(|e| !e.is_empty()) {
                self.add(&format!("user>>>{email}>>>traffic>>>downlink"), downlink);
            }
        }
    }

    pub fn get(&self, name: &str, reset: bool) -> Option<i64> {
        let guard = self.counters.read().ok()?;
        let counter = guard.get(name)?;
        let val = if reset {
            counter.swap(0, Ordering::Relaxed)
        } else {
            counter.load(Ordering::Relaxed)
        };
        Some(val as i64)
    }

    pub fn query(&self, pattern: &str, reset: bool) -> Vec<(String, i64)> {
        let Ok(guard) = self.counters.read() else {
            return Vec::new();
        };
        let mut results: Vec<(String, i64)> = guard
            .iter()
            .filter(|(k, _)| pattern.is_empty() || k.contains(pattern))
            .map(|(k, v)| {
                let val = if reset {
                    v.swap(0, Ordering::Relaxed)
                } else {
                    v.load(Ordering::Relaxed)
                };
                (k.clone(), val as i64)
            })
            .collect();
        results.sort_by(|a, b| a.0.cmp(&b.0));
        results
    }
}

#[derive(Debug)]
struct CounterSet {
    up: Vec<Arc<AtomicU64>>,
    down: Vec<Arc<AtomicU64>>,
}

/// Cheap handle to the counters of one connection; the default value counts nothing.
#[derive(Debug, Clone, Default)]
pub struct TrafficCounter {
    inner: Option<Arc<CounterSet>>,
}

impl TrafficCounter {
    /// Builds the counter for a connection, or a no-op one when stats are disabled.
    pub fn for_connection(
        stats: Option<&Arc<StatsRegistry>>,
        inbound_tag: &str,
        user_email: Option<&str>,
        outbound_tag: &str,
    ) -> Self {
        stats
            .map(|s| s.traffic(inbound_tag, user_email, outbound_tag))
            .unwrap_or_default()
    }

    pub fn add_up(&self, n: u64) {
        if let Some(set) = &self.inner {
            for c in &set.up {
                c.fetch_add(n, Ordering::Relaxed);
            }
        }
    }

    pub fn add_down(&self, n: u64) {
        if let Some(set) = &self.inner {
            for c in &set.down {
                c.fetch_add(n, Ordering::Relaxed);
            }
        }
    }
}

/// Wraps the outbound side of a relay: bytes written are uplink, bytes read are downlink.
pub struct CountingStream<S> {
    inner: S,
    counter: TrafficCounter,
}

impl<S> CountingStream<S> {
    pub fn new(inner: S, counter: TrafficCounter) -> Self {
        Self { inner, counter }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for CountingStream<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let res = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        if res.is_ready() {
            this.counter.add_down((buf.filled().len() - before) as u64);
        }
        res
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for CountingStream<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let res = std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = res {
            this.counter.add_up(n as u64);
        }
        res
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_record_query_reset_and_online_guard() {
        let stats = StatsRegistry::new();
        stats.record_traffic("vless-in", Some("alice@oxray.dev"), "direct", 1200, 4800);

        assert_eq!(
            stats.get("user>>>alice@oxray.dev>>>traffic>>>uplink", false),
            Some(1200)
        );
        assert_eq!(
            stats.get("user>>>alice@oxray.dev>>>traffic>>>downlink", true),
            Some(4800)
        );
        assert_eq!(
            stats.get("user>>>alice@oxray.dev>>>traffic>>>downlink", false),
            Some(0)
        );

        {
            let _g1 = stats.track_online("alice@oxray.dev");
            let _g2 = stats.track_online("alice@oxray.dev");
            assert_eq!(stats.get_online("user>>>alice@oxray.dev>>>online"), 2);
        }
        assert_eq!(stats.get_online("user>>>alice@oxray.dev>>>online"), 0);
    }
}
