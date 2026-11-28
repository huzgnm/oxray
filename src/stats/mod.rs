use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};

use crate::config::PolicyConfig;
use crate::net::ratelimit::{SessionControls, TokenBucket};

/// Per-level connection, unique-IP, bandwidth, and traffic-quota limits under `policy.levels.<level>`.
#[derive(Debug, Clone, Copy, Default)]
pub struct LevelLimit {
    pub max_connections: Option<usize>,
    pub max_ips: Option<usize>,
    pub uplink_rate_limit: Option<u64>,
    pub downlink_rate_limit: Option<u64>,
    pub traffic_quota: Option<u64>,
}

#[derive(Debug, Clone)]
struct IpEntry {
    active_conns: usize,
    last_seen_unix: i64,
}

type OnlineIpMap = Arc<RwLock<HashMap<String, HashMap<IpAddr, IpEntry>>>>;

/// Thread-safe traffic statistics, live online connection & IP registry, and connection/IP limiter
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
    online_ips: OnlineIpMap,
    level_limits: HashMap<u32, LevelLimit>,
    user_quotas: RwLock<HashMap<String, u64>>,
    rate_limiters: RwLock<HashMap<(String, bool, u64), Arc<TokenBucket>>>,
    /// Bytes per user since start, for quotas. Unlike the `user>>>` counters, panels never
    /// reset these through `QueryStats(reset=true)`.
    lifetime: RwLock<HashMap<String, Arc<AtomicU64>>>,
    /// Quota per user, readable by live connections (0 = none).
    live_quotas: RwLock<HashMap<String, Arc<AtomicU64>>>,
    /// Level last seen for each user, so traffic counters can apply that level's limits.
    user_levels: RwLock<HashMap<String, u32>>,
    started_at: Instant,
}

/// RAII guard that decrements a user's active connection count and peer-IP entry when dropped.
pub struct OnlineGuard {
    counter: Arc<AtomicI64>,
    ip_tracking: Option<(OnlineIpMap, String, IpAddr)>,
}

impl Drop for OnlineGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
        if let Some((ref map_lock, ref email, ip)) = self.ip_tracking {
            if let Ok(mut guard) = map_lock.write() {
                if let Some(ip_map) = guard.get_mut(email) {
                    if let Some(entry) = ip_map.get_mut(&ip) {
                        if entry.active_conns <= 1 {
                            ip_map.remove(&ip);
                        } else {
                            entry.active_conns -= 1;
                        }
                    }
                    if ip_map.is_empty() {
                        guard.remove(email);
                    }
                }
            }
        }
    }
}

impl Default for StatsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl StatsRegistry {
    pub fn new() -> Self {
        Self::with_policy(None)
    }

    pub fn with_policy(policy: Option<&PolicyConfig>) -> Self {
        let mut level_limits = HashMap::new();
        if let Some(p) = policy {
            for (k, v) in &p.levels {
                if let Ok(lvl) = k.parse::<u32>() {
                    let max_connections = v.max_connections.filter(|&n| n > 0);
                    let max_ips = v.max_ips.filter(|&n| n > 0);
                    let uplink_rate_limit = v.uplink_rate_limit.filter(|&n| n > 0);
                    let downlink_rate_limit = v.downlink_rate_limit.filter(|&n| n > 0);
                    let traffic_quota = v.traffic_quota.filter(|&n| n > 0);
                    if max_connections.is_some()
                        || max_ips.is_some()
                        || uplink_rate_limit.is_some()
                        || downlink_rate_limit.is_some()
                        || traffic_quota.is_some()
                    {
                        level_limits.insert(
                            lvl,
                            LevelLimit {
                                max_connections,
                                max_ips,
                                uplink_rate_limit,
                                downlink_rate_limit,
                                traffic_quota,
                            },
                        );
                    }
                }
            }
        }
        Self {
            counters: RwLock::new(HashMap::new()),
            online: RwLock::new(HashMap::new()),
            online_ips: Arc::new(RwLock::new(HashMap::new())),
            level_limits,
            user_quotas: RwLock::new(HashMap::new()),
            rate_limiters: RwLock::new(HashMap::new()),
            lifetime: RwLock::new(HashMap::new()),
            live_quotas: RwLock::new(HashMap::new()),
            user_levels: RwLock::new(HashMap::new()),
            started_at: Instant::now(),
        }
    }

    pub fn set_user_quota(&self, email: &str, quota_bytes: Option<u64>) {
        Self::shared_atomic(&self.live_quotas, email)
            .store(quota_bytes.unwrap_or(0), Ordering::Relaxed);
        if let Ok(mut guard) = self.user_quotas.write() {
            match quota_bytes.filter(|&q| q > 0) {
                Some(q) => {
                    guard.insert(email.to_string(), q);
                }
                None => {
                    guard.remove(email);
                }
            }
        }
    }

    pub fn effective_quota(&self, email: &str, level: u32) -> Option<u64> {
        if let Ok(guard) = self.user_quotas.read() {
            if let Some(&q) = guard.get(email) {
                return Some(q);
            }
        }
        self.level_limits
            .get(&level)
            .or_else(|| self.level_limits.get(&0))
            .and_then(|l| l.traffic_quota)
    }

    /// Bytes moved by `email` since start (never reset by `QueryStats`).
    pub fn user_total_traffic(&self, email: &str) -> u64 {
        self.lifetime
            .read()
            .ok()
            .and_then(|m| m.get(email).map(|c| c.load(Ordering::Relaxed)))
            .unwrap_or(0)
    }

    /// Starts a user's quota usage over (e.g. at the start of a billing period).
    pub fn reset_user_usage(&self, email: &str) {
        if let Ok(m) = self.lifetime.read() {
            if let Some(c) = m.get(email) {
                c.store(0, Ordering::Relaxed);
            }
        }
    }

    fn shared_atomic(map: &RwLock<HashMap<String, Arc<AtomicU64>>>, key: &str) -> Arc<AtomicU64> {
        if let Ok(m) = map.read() {
            if let Some(c) = m.get(key) {
                return Arc::clone(c);
            }
        }
        let mut m = map.write().expect("stats lock poisoned");
        Arc::clone(
            m.entry(key.to_string())
                .or_insert_with(|| Arc::new(AtomicU64::new(0))),
        )
    }

    fn user_level(&self, email: &str) -> u32 {
        self.user_levels
            .read()
            .ok()
            .and_then(|m| m.get(email).copied())
            .unwrap_or(0)
    }

    fn get_or_create_bucket(
        &self,
        email: &str,
        is_downlink: bool,
        rate_bps: u64,
    ) -> Arc<TokenBucket> {
        let key = (email.to_string(), is_downlink, rate_bps);
        if let Ok(guard) = self.rate_limiters.read() {
            if let Some(b) = guard.get(&key) {
                return Arc::clone(b);
            }
        }
        if let Ok(mut guard) = self.rate_limiters.write() {
            return Arc::clone(
                guard
                    .entry(key)
                    .or_insert_with(|| Arc::new(TokenBucket::new(rate_bps))),
            );
        }
        Arc::new(TokenBucket::new(rate_bps))
    }

    /// Returns shared per-user uplink/downlink rate limiters and traffic quota for a session.
    pub fn session_controls(&self, email: &str, level: u32) -> SessionControls {
        if email.is_empty() {
            return SessionControls::default();
        }
        let limit = self
            .level_limits
            .get(&level)
            .or_else(|| self.level_limits.get(&0))
            .copied()
            .unwrap_or_default();
        let uplink_limiter = limit
            .uplink_rate_limit
            .map(|r| self.get_or_create_bucket(email, false, r));
        let downlink_limiter = limit
            .downlink_rate_limit
            .map(|r| self.get_or_create_bucket(email, true, r));
        let traffic_quota = self.effective_quota(email, level);
        SessionControls {
            uplink_limiter,
            downlink_limiter,
            traffic_quota,
        }
    }

    pub fn uptime_secs(&self) -> u32 {
        self.started_at.elapsed().as_secs().min(u32::MAX as u64) as u32
    }

    pub fn has_limits(&self) -> bool {
        !self.level_limits.is_empty()
    }

    fn get_or_create_online_counter(&self, email: &str) -> Option<Arc<AtomicI64>> {
        let key = format!("user>>>{email}>>>online");
        if let Ok(guard) = self.online.read() {
            if let Some(c) = guard.get(&key) {
                return Some(Arc::clone(c));
            }
        }
        if let Ok(mut guard) = self.online.write() {
            let c = guard
                .entry(key)
                .or_insert_with(|| Arc::new(AtomicI64::new(0)));
            return Some(Arc::clone(c));
        }
        None
    }

    /// Marks one active connection for `email` and returns an RAII guard that decrements on drop.
    pub fn track_online(&self, email: &str) -> Option<OnlineGuard> {
        if email.is_empty() {
            return None;
        }
        let counter = self.get_or_create_online_counter(email)?;
        counter.fetch_add(1, Ordering::Relaxed);
        Some(OnlineGuard {
            counter,
            ip_tracking: None,
        })
    }

    /// Tracks an active connection for `email` from `peer_ip`, enforcing any configured
    /// `maxConnections` and `maxIps` limits for `level`.
    pub fn try_track_online_with_ip(
        &self,
        email: &str,
        level: u32,
        peer_ip: IpAddr,
    ) -> Result<Option<OnlineGuard>> {
        if email.is_empty() {
            return Ok(None);
        }
        if let Ok(mut m) = self.user_levels.write() {
            m.insert(email.to_string(), level);
        }

        if let Some(quota) = self.effective_quota(email, level) {
            if self.user_total_traffic(email) >= quota {
                bail!("user '{email}' has exhausted traffic quota ({quota} bytes)");
            }
        }

        let limit = self
            .level_limits
            .get(&level)
            .or_else(|| self.level_limits.get(&0))
            .copied()
            .unwrap_or_default();

        let Some(counter) = self.get_or_create_online_counter(email) else {
            return Ok(None);
        };

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        let mut ip_guard = self
            .online_ips
            .write()
            .map_err(|_| anyhow::anyhow!("online IP map lock poisoned"))?;
        let user_ips = ip_guard.entry(email.to_string()).or_default();

        if let Some(max_conns) = limit.max_connections {
            let current_conns: usize = user_ips.values().map(|e| e.active_conns).sum();
            if current_conns >= max_conns {
                bail!("user '{email}' exceeded maxConnections limit ({max_conns})");
            }
        }

        if let Some(max_ips) = limit.max_ips {
            if !user_ips.contains_key(&peer_ip) && user_ips.len() >= max_ips {
                bail!("user '{email}' exceeded maxIps limit ({max_ips})");
            }
        }

        let entry = user_ips.entry(peer_ip).or_insert(IpEntry {
            active_conns: 0,
            last_seen_unix: now_unix,
        });
        entry.active_conns += 1;
        entry.last_seen_unix = now_unix;
        counter.fetch_add(1, Ordering::Relaxed);

        Ok(Some(OnlineGuard {
            counter,
            ip_tracking: Some((Arc::clone(&self.online_ips), email.to_string(), peer_ip)),
        }))
    }

    /// Returns the live online count for a metric name (`user>>>{email}>>>online`).
    pub fn get_online(&self, name: &str) -> i64 {
        self.online
            .read()
            .ok()
            .and_then(|g| g.get(name).map(|c| c.load(Ordering::Relaxed).max(0)))
            .unwrap_or(0)
    }

    /// Returns active peer IPs and their last-seen Unix timestamps for `name`
    /// (accepts either `user>>>{email}>>>online` or bare `{email}`).
    pub fn get_online_ip_list(&self, name: &str) -> Vec<(String, i64)> {
        let email = name
            .strip_prefix("user>>>")
            .and_then(|s| s.strip_suffix(">>>online"))
            .unwrap_or(name);
        let Ok(guard) = self.online_ips.read() else {
            return Vec::new();
        };
        let Some(ip_map) = guard.get(email) else {
            return Vec::new();
        };
        let mut out: Vec<(String, i64)> = ip_map
            .iter()
            .map(|(ip, entry)| (ip.to_string(), entry.last_seen_unix))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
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
        let mut limits = None;
        if let Some(email) = user_email.filter(|e| !e.is_empty()) {
            up.push(self.handle(format!("user>>>{email}>>>traffic>>>uplink")));
            down.push(self.handle(format!("user>>>{email}>>>traffic>>>downlink")));
            let level = self.user_level(email);
            let controls = self.session_controls(email, level);
            let quota = Self::shared_atomic(&self.live_quotas, email);
            if quota.load(Ordering::Relaxed) == 0 {
                if let Some(q) = controls.traffic_quota {
                    quota.store(q, Ordering::Relaxed);
                }
            }
            limits = Some(UserLimits {
                lifetime: Self::shared_atomic(&self.lifetime, email),
                quota,
                up_bucket: controls.uplink_limiter,
                down_bucket: controls.downlink_limiter,
            });
        }
        TrafficCounter {
            inner: Some(Arc::new(CounterSet { up, down, limits })),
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

    /// Exports live metrics in Prometheus text exposition format (0.0.4).
    pub fn render_prometheus(
        &self,
        observatory: Option<&crate::outbound::observatory::ObservatoryState>,
    ) -> String {
        let mut out = String::with_capacity(2048);
        out.push_str("# HELP oxray_uptime_seconds Node uptime in seconds.\n");
        out.push_str("# TYPE oxray_uptime_seconds gauge\n");
        out.push_str(&format!("oxray_uptime_seconds {}\n", self.uptime_secs()));

        let counters = self.query("", false);
        if !counters.is_empty() {
            out.push_str("# HELP oxray_traffic_bytes_total Total proxied bytes by scope, tag, and direction.\n");
            out.push_str("# TYPE oxray_traffic_bytes_total counter\n");
            for (name, val) in counters {
                let parts: Vec<&str> = name.split(">>>").collect();
                if parts.len() == 4 && parts[2] == "traffic" {
                    let scope = prom_escape(parts[0]);
                    let tag = prom_escape(parts[1]);
                    let dir = prom_escape(parts[3]);
                    out.push_str(&format!(
                        "oxray_traffic_bytes_total{{scope=\"{scope}\",tag=\"{tag}\",direction=\"{dir}\"}} {val}\n"
                    ));
                }
            }
        }

        if let Ok(guard) = self.online.read() {
            if !guard.is_empty() {
                out.push_str("# HELP oxray_user_online_connections Active concurrent connections per user.\n");
                out.push_str("# TYPE oxray_user_online_connections gauge\n");
                let mut rows: Vec<(String, i64)> = guard
                    .iter()
                    .map(|(k, v)| (k.clone(), v.load(Ordering::Relaxed).max(0)))
                    .collect();
                rows.sort_by(|a, b| a.0.cmp(&b.0));
                for (k, val) in rows {
                    let user = k
                        .strip_prefix("user>>>")
                        .and_then(|s| s.strip_suffix(">>>online"))
                        .unwrap_or(&k);
                    out.push_str(&format!(
                        "oxray_user_online_connections{{user=\"{}\"}} {val}\n",
                        prom_escape(user)
                    ));
                }
            }
        }

        if let Ok(guard) = self.online_ips.read() {
            if !guard.is_empty() {
                out.push_str(
                    "# HELP oxray_user_online_ips Distinct active client IP addresses per user.\n",
                );
                out.push_str("# TYPE oxray_user_online_ips gauge\n");
                let mut rows: Vec<(String, usize)> =
                    guard.iter().map(|(u, m)| (u.clone(), m.len())).collect();
                rows.sort_by(|a, b| a.0.cmp(&b.0));
                for (u, cnt) in rows {
                    out.push_str(&format!(
                        "oxray_user_online_ips{{user=\"{}\"}} {cnt}\n",
                        prom_escape(&u)
                    ));
                }
            }
        }

        if let Some(obs) = observatory {
            let snap = obs.snapshot();
            if !snap.is_empty() {
                out.push_str("# HELP oxray_outbound_alive Whether an observed outbound passed its latest health probe (1=up, 0=down).\n");
                out.push_str("# TYPE oxray_outbound_alive gauge\n");
                for h in &snap {
                    out.push_str(&format!(
                        "oxray_outbound_alive{{tag=\"{}\"}} {}\n",
                        prom_escape(&h.tag),
                        if h.alive { 1 } else { 0 }
                    ));
                }
                out.push_str(
                    "# HELP oxray_outbound_rtt_ms Latest observatory probe RTT in milliseconds.\n",
                );
                out.push_str("# TYPE oxray_outbound_rtt_ms gauge\n");
                for h in &snap {
                    out.push_str(&format!(
                        "oxray_outbound_rtt_ms{{tag=\"{}\"}} {}\n",
                        prom_escape(&h.tag),
                        h.rtt_ms
                    ));
                }
            }
        }

        out
    }
}

fn prom_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[derive(Debug)]
struct UserLimits {
    lifetime: Arc<AtomicU64>,
    quota: Arc<AtomicU64>,
    up_bucket: Option<Arc<TokenBucket>>,
    down_bucket: Option<Arc<TokenBucket>>,
}

#[derive(Debug)]
struct CounterSet {
    up: Vec<Arc<AtomicU64>>,
    down: Vec<Arc<AtomicU64>>,
    limits: Option<UserLimits>,
}

/// Cheap handle to the counters of one connection; the default value counts nothing.
///
/// It also carries the user's bandwidth limits and quota, so every relay path that counts
/// bytes (TCP, Vision, Mux, UDP) is limited the same way.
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

    fn limits(&self) -> Option<&UserLimits> {
        self.inner.as_ref().and_then(|s| s.limits.as_ref())
    }

    pub fn add_up(&self, n: u64) {
        if let Some(set) = &self.inner {
            for c in &set.up {
                c.fetch_add(n, Ordering::Relaxed);
            }
            if let Some(l) = &set.limits {
                l.lifetime.fetch_add(n, Ordering::Relaxed);
            }
        }
    }

    pub fn add_down(&self, n: u64) {
        if let Some(set) = &self.inner {
            for c in &set.down {
                c.fetch_add(n, Ordering::Relaxed);
            }
            if let Some(l) = &set.limits {
                l.lifetime.fetch_add(n, Ordering::Relaxed);
            }
        }
    }

    /// True once the user's traffic quota is used up.
    pub fn quota_exhausted(&self) -> bool {
        self.limits().is_some_and(|l| {
            let q = l.quota.load(Ordering::Relaxed);
            q > 0 && l.lifetime.load(Ordering::Relaxed) >= q
        })
    }

    /// Pause owed after moving `n` bytes up (`Duration::ZERO` without a limit).
    pub fn up_delay(&self, n: usize) -> std::time::Duration {
        self.limits()
            .and_then(|l| l.up_bucket.as_ref())
            .map(|b| b.consume(n))
            .unwrap_or_default()
    }

    /// Pause owed after moving `n` bytes down.
    pub fn down_delay(&self, n: usize) -> std::time::Duration {
        self.limits()
            .and_then(|l| l.down_bucket.as_ref())
            .map(|b| b.consume(n))
            .unwrap_or_default()
    }

    /// Counts `n` uplink bytes of a datagram and waits out the rate limit.
    /// Returns false when the quota is used up and the datagram must be dropped.
    pub async fn pace_up(&self, n: usize) -> bool {
        if self.quota_exhausted() {
            return false;
        }
        self.add_up(n as u64);
        let wait = self.up_delay(n);
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
        true
    }

    /// Downlink counterpart of [`pace_up`](Self::pace_up).
    pub async fn pace_down(&self, n: usize) -> bool {
        if self.quota_exhausted() {
            return false;
        }
        self.add_down(n as u64);
        let wait = self.down_delay(n);
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
        true
    }
}

fn quota_error() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "user traffic quota exhausted",
    )
}

/// Wraps the outbound side of a relay: bytes written are uplink, bytes read are downlink.
/// Applies the user's bandwidth limits and closes the connection when the quota runs out.
pub struct CountingStream<S> {
    inner: S,
    counter: TrafficCounter,
    read_pause: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    write_pause: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl<S> CountingStream<S> {
    pub fn new(inner: S, counter: TrafficCounter) -> Self {
        Self {
            inner,
            counter,
            read_pause: None,
            write_pause: None,
        }
    }
}

fn poll_pause(
    pause: &mut Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    cx: &mut std::task::Context<'_>,
) -> std::task::Poll<()> {
    if let Some(p) = pause {
        if p.as_mut().poll(cx).is_pending() {
            return std::task::Poll::Pending;
        }
        *pause = None;
    }
    std::task::Poll::Ready(())
}

fn set_pause(
    pause: &mut Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    wait: std::time::Duration,
) {
    if !wait.is_zero() {
        *pause = Some(Box::pin(tokio::time::sleep(wait)));
    }
}

use std::future::Future as _;

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for CountingStream<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if poll_pause(&mut this.read_pause, cx).is_pending() {
            return std::task::Poll::Pending;
        }
        if this.counter.quota_exhausted() {
            return std::task::Poll::Ready(Err(quota_error()));
        }
        let before = buf.filled().len();
        let res = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        if res.is_ready() {
            let n = buf.filled().len() - before;
            this.counter.add_down(n as u64);
            let wait = this.counter.down_delay(n);
            set_pause(&mut this.read_pause, wait);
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
        if poll_pause(&mut this.write_pause, cx).is_pending() {
            return std::task::Poll::Pending;
        }
        if this.counter.quota_exhausted() {
            return std::task::Poll::Ready(Err(quota_error()));
        }
        let res = std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = res {
            this.counter.add_up(n as u64);
            let wait = this.counter.up_delay(n);
            set_pause(&mut this.write_pause, wait);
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
    use crate::config::PolicyLevel;
    use std::net::Ipv4Addr;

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

    #[test]
    fn online_ip_tracking_and_limits() {
        let mut policy = PolicyConfig::default();
        policy.levels.insert(
            "0".into(),
            PolicyLevel {
                max_connections: Some(2),
                max_ips: Some(1),
                ..Default::default()
            },
        );
        let stats = StatsRegistry::with_policy(Some(&policy));
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        let g1 = stats
            .try_track_online_with_ip("bob@oxray.dev", 0, ip1)
            .unwrap()
            .unwrap();
        // Second IP rejected by max_ips=1
        assert!(stats
            .try_track_online_with_ip("bob@oxray.dev", 0, ip2)
            .is_err());
        // Same IP allowed up to max_connections=2
        let g2 = stats
            .try_track_online_with_ip("bob@oxray.dev", 0, ip1)
            .unwrap()
            .unwrap();
        // Third connection rejected by max_connections=2
        assert!(stats
            .try_track_online_with_ip("bob@oxray.dev", 0, ip1)
            .is_err());

        let ips = stats.get_online_ip_list("user>>>bob@oxray.dev>>>online");
        assert_eq!(ips.len(), 1);
        assert_eq!(ips[0].0, "10.0.0.1");

        drop(g1);
        drop(g2);
        assert!(stats
            .get_online_ip_list("user>>>bob@oxray.dev>>>online")
            .is_empty());
        // Now ip2 is accepted
        assert!(stats
            .try_track_online_with_ip("bob@oxray.dev", 0, ip2)
            .is_ok());
    }
    #[tokio::test]
    async fn shared_counter_layer_applies_rate_limit_and_quota() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut levels = HashMap::new();
        levels.insert(
            "0".to_string(),
            PolicyLevel {
                downlink_rate_limit: Some(64 * 1024),
                traffic_quota: Some(200 * 1024),
                ..Default::default()
            },
        );
        let policy = crate::config::PolicyConfig { levels };
        let stats = Arc::new(StatsRegistry::with_policy(Some(&policy)));
        // Every relay path (TCP, Vision, Mux, UDP) builds its counter through `traffic`.
        let counter = stats.traffic("in", Some("u@t"), "out");

        let (mut remote, remote_side) = tokio::io::duplex(1 << 20);
        let mut wrapped = CountingStream::new(remote_side, counter.clone());
        remote.write_all(&vec![7u8; 160 * 1024]).await.unwrap();
        let start = std::time::Instant::now();
        // Relays read in chunks; the pause owed by one chunk delays the next.
        let mut chunk = vec![0u8; 16 * 1024];
        for _ in 0..10 {
            wrapped.read_exact(&mut chunk).await.unwrap();
        }
        // 160 KiB at 64 KiB/s with a 16 KiB burst: about 2 s.
        assert!(
            start.elapsed() >= std::time::Duration::from_millis(1800),
            "{:?}",
            start.elapsed()
        );

        // Panels reset `user>>>` counters; quota usage must survive that.
        stats.query("user>>>", true);
        assert_eq!(stats.user_total_traffic("u@t"), 160 * 1024);
        remote.write_all(&vec![7u8; 64 * 1024]).await.unwrap();
        let mut rest = vec![0u8; 64 * 1024];
        let mut read = 0;
        let err = loop {
            match wrapped.read(&mut rest[read..]).await {
                Ok(n) => read += n,
                Err(e) => break e,
            }
        };
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(counter.quota_exhausted());
    }
}
