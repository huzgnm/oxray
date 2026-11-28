use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

/// Thread-safe, lock-free-increment traffic statistics registry following Xray-core naming conventions:
/// - `user>>>{email}>>>traffic>>>uplink`
/// - `user>>>{email}>>>traffic>>>downlink`
/// - `inbound>>>{tag}>>>traffic>>>uplink`
/// - `inbound>>>{tag}>>>traffic>>>downlink`
/// - `outbound>>>{tag}>>>traffic>>>uplink`
/// - `outbound>>>{tag}>>>traffic>>>downlink`
#[derive(Debug)]
pub struct StatsRegistry {
    counters: RwLock<HashMap<String, Arc<AtomicU64>>>,
    started_at: Instant,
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
            started_at: Instant::now(),
        }
    }

    pub fn uptime_secs(&self) -> u32 {
        self.started_at.elapsed().as_secs().min(u32::MAX as u64) as u32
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_record_query_and_reset() {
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

        let all = stats.query("inbound>>>vless-in", false);
        assert_eq!(all.len(), 2);
    }
}
