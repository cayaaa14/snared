use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// In-memory cooldown cache that suppresses repeated ban signals for the same
/// IP within a configurable window so request bursts do not flood the worker.
#[derive(Debug)]
pub struct DedupeCache {
    cooldown: Duration,
    max_entries: usize,
    entries: Mutex<HashMap<IpAddr, Instant>>,
}

impl DedupeCache {
    pub fn new(cooldown: Duration, max_entries: usize) -> Self {
        Self {
            cooldown,
            max_entries: max_entries.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` if `ip` is currently suppressed within the cooldown window.
    pub fn is_in_cooldown(&self, ip: IpAddr) -> bool {
        self.is_in_cooldown_at(ip, Instant::now())
    }

    pub fn is_in_cooldown_at(&self, ip: IpAddr, now: Instant) -> bool {
        if self.cooldown.is_zero() {
            return false;
        }
        let map = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.get(&ip)
            .is_some_and(|&last_seen| now.saturating_duration_since(last_seen) < self.cooldown)
    }

    /// Records `ip` as freshly banned in the cooldown cache.
    pub fn record(&self, ip: IpAddr) {
        self.record_at(ip, Instant::now());
    }

    pub fn record_at(&self, ip: IpAddr, now: Instant) {
        if self.cooldown.is_zero() {
            return;
        }
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if map.len() >= self.max_entries && !map.contains_key(&ip) {
            map.retain(|_, &mut ts| now.saturating_duration_since(ts) < self.cooldown);

            if map.len() >= self.max_entries {
                if let Some((&oldest_ip, _)) = map.iter().min_by_key(|(_, ts)| *ts) {
                    map.remove(&oldest_ip);
                }
            }
        }

        map.insert(ip, now);
    }

    /// Returns `true` if `ip` should be enqueued for banning, recording `now`.
    /// Returns `false` if `ip` was already enqueued within the cooldown window.
    pub fn should_enqueue(&self, ip: IpAddr) -> bool {
        self.should_enqueue_at(ip, Instant::now())
    }

    /// Removes `ip` from the cooldown cache so subsequent ban signals are not
    /// suppressed (used when an operator unbans an IP).
    pub fn remove(&self, ip: IpAddr) -> bool {
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.remove(&ip).is_some()
    }

    pub fn should_enqueue_at(&self, ip: IpAddr, now: Instant) -> bool {
        if self.cooldown.is_zero() {
            return true;
        }

        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(&last_seen) = map.get(&ip) {
            if now.saturating_duration_since(last_seen) < self.cooldown {
                return false;
            }
        }

        if map.len() >= self.max_entries && !map.contains_key(&ip) {
            map.retain(|_, &mut ts| now.saturating_duration_since(ts) < self.cooldown);

            // If still at capacity after pruning expired entries, evict the oldest entry
            // so memory usage stays strictly bounded under random-IP floods.
            if map.len() >= self.max_entries {
                if let Some((&oldest_ip, _)) = map.iter().min_by_key(|(_, ts)| *ts) {
                    map.remove(&oldest_ip);
                }
            }
        }

        map.insert(ip, now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppresses_burst_within_cooldown_and_allows_after_expiry() {
        let cache = DedupeCache::new(Duration::from_secs(30), 100);
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        let t0 = Instant::now();

        assert!(cache.should_enqueue_at(ip, t0));
        assert!(!cache.should_enqueue_at(ip, t0 + Duration::from_secs(1)));
        assert!(!cache.should_enqueue_at(ip, t0 + Duration::from_secs(29)));
        assert!(cache.should_enqueue_at(ip, t0 + Duration::from_secs(30)));
        assert!(!cache.should_enqueue_at(ip, t0 + Duration::from_secs(45)));
    }

    #[test]
    fn remove_clears_cooldown_immediately() {
        let cache = DedupeCache::new(Duration::from_secs(60), 100);
        let ip: IpAddr = "203.0.113.8".parse().unwrap();
        let t0 = Instant::now();

        assert!(cache.should_enqueue_at(ip, t0));
        assert!(!cache.should_enqueue_at(ip, t0 + Duration::from_secs(1)));
        assert!(cache.remove(ip));
        assert!(!cache.remove(ip));
        assert!(cache.should_enqueue_at(ip, t0 + Duration::from_secs(2)));
    }

    #[test]
    fn enforces_max_entries_bound() {
        let cache = DedupeCache::new(Duration::from_secs(60), 2);
        let t0 = Instant::now();

        let ip1: IpAddr = "203.0.113.1".parse().unwrap();
        let ip2: IpAddr = "203.0.113.2".parse().unwrap();
        let ip3: IpAddr = "203.0.113.3".parse().unwrap();

        assert!(cache.should_enqueue_at(ip1, t0));
        assert!(cache.should_enqueue_at(ip2, t0 + Duration::from_secs(1)));
        assert!(cache.should_enqueue_at(ip3, t0 + Duration::from_secs(2)));

        let map = cache.entries.lock().unwrap();
        assert_eq!(map.len(), 2);
        assert!(!map.contains_key(&ip1));
        assert!(map.contains_key(&ip2));
        assert!(map.contains_key(&ip3));
    }
}
