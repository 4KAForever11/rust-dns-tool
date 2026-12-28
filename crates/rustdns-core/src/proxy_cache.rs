//! High-performance Optimistic DNS Cache with:
//! - Network/routing namespace isolation (`namespace: u64`)
//! - Generation epoch guard (`epoch: u64`) preventing stale pre-switch responses from polluting
//!   the new cache after network/upstream changes
//! - Hot-domain proactive background prefetch (at >=80% TTL when `hit_count >= 3`)
//! - Network-quality-adaptive stale-while-revalidate grace window
//! - Bounded memory footprint (`MAX_CACHE_ENTRIES = 4096`)

use std::collections::{HashMap, HashSet};
use std::time::Instant;

pub const MAX_CACHE_ENTRIES: usize = 4096;
const HOT_DOMAIN_HIT_THRESHOLD: u32 = 3;

#[derive(Debug, Clone)]
pub struct CachedEntry {
    pub raw_wire: Vec<u8>,
    pub rcode_name: String,
    pub answers: Vec<String>,
    pub upstream_label: String,
    pub stored_at: Instant,
    pub original_ttl: u32,
    pub hit_count: u32,
}

#[derive(Debug, Clone)]
pub enum CacheLookup {
    Fresh {
        raw_wire: Vec<u8>,
        elapsed_secs: u32,
        rcode_name: String,
        answers: Vec<String>,
        upstream_label: String,
        /// `true` when this is a hot domain nearing expiry (>=80% TTL) that should be
        /// proactively refreshed in the background before expiring.
        should_prefetch_bg: bool,
    },
    StaleGrace {
        raw_wire: Vec<u8>,
        rcode_name: String,
        answers: Vec<String>,
        upstream_label: String,
        should_refresh_bg: bool,
    },
    Miss,
}

type CacheKey = (u64, String, u16);

pub struct OptimisticDnsCache {
    entries: HashMap<CacheKey, CachedEntry>,
    refreshing: HashSet<CacheKey>,
    epoch: u64,
    namespace: u64,
}

impl OptimisticDnsCache {
    pub fn new() -> Self {
        Self {
            entries: HashMap::with_capacity(512),
            refreshing: HashSet::new(),
            epoch: 1,
            namespace: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn current_epoch(&self) -> u64 {
        self.epoch
    }

    pub fn current_namespace(&self) -> u64 {
        self.namespace
    }

    /// Bumps generation epoch and updates active network/routing namespace so in-flight
    /// responses from the previous network/config cannot write back into the new cache.
    pub fn switch_namespace(&mut self, new_namespace: u64) -> u64 {
        if self.namespace != new_namespace {
            self.namespace = new_namespace;
            self.epoch = self.epoch.wrapping_add(1).max(1);
            self.refreshing.clear();
            // Evict entries from other namespaces if total capacity is getting full
            if self.entries.len() > MAX_CACHE_ENTRIES / 2 {
                let ns = self.namespace;
                self.entries.retain(|(k_ns, _, _), _| *k_ns == ns);
            }
        }
        self.epoch
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.refreshing.clear();
        self.epoch = self.epoch.wrapping_add(1).max(1);
    }

    /// Computes network-quality-adaptive stale grace window:
    /// when upstream is degraded/unhealthy, extends grace window up to 4x (max 4h)
    /// so browsing continues smoothly while upstream recovers.
    pub fn adaptive_stale_grace(base_grace_secs: u64, upstream_degraded: bool) -> u64 {
        if base_grace_secs == 0 {
            return 0;
        }
        if upstream_degraded {
            base_grace_secs.saturating_mul(4).min(14_400)
        } else {
            base_grace_secs
        }
    }

    pub fn peek(&self, domain:&str,qtype:u16)->Option<(Vec<String>,u64)>{
        let e=self.entries.get(&(self.namespace,domain.to_ascii_lowercase(),qtype))?;
        let left=(e.original_ttl as u64).saturating_sub(e.stored_at.elapsed().as_secs());
        (left>0).then(||(e.answers.clone(),left))
    }

    pub fn lookup(&mut self, domain: &str, qtype: u16, stale_grace_secs: u64) -> CacheLookup {
        let key: CacheKey = (self.namespace, domain.to_ascii_lowercase(), qtype);
        let Some(entry) = self.entries.get_mut(&key) else {
            return CacheLookup::Miss;
        };

        let elapsed = entry.stored_at.elapsed().as_secs();
        let ttl_u64 = entry.original_ttl as u64;

        if elapsed < ttl_u64 {
            entry.hit_count = entry.hit_count.saturating_add(1);
            // Hot-domain proactive prefetch: when hit_count >= 3 and >=80% of TTL elapsed
            let prefetch_threshold = (ttl_u64.saturating_mul(4)) / 5;
            let should_prefetch_bg = entry.hit_count >= HOT_DOMAIN_HIT_THRESHOLD
                && ttl_u64 >= 15
                && elapsed >= prefetch_threshold
                && self.refreshing.insert(key);
            return CacheLookup::Fresh {
                raw_wire: entry.raw_wire.clone(),
                elapsed_secs: elapsed as u32,
                rcode_name: entry.rcode_name.clone(),
                answers: entry.answers.clone(),
                upstream_label: entry.upstream_label.clone(),
                should_prefetch_bg,
            };
        }

        if stale_grace_secs > 0 && elapsed <= ttl_u64.saturating_add(stale_grace_secs) {
            let should_refresh_bg = self.refreshing.insert(key);
            return CacheLookup::StaleGrace {
                raw_wire: entry.raw_wire.clone(),
                rcode_name: entry.rcode_name.clone(),
                answers: entry.answers.clone(),
                upstream_label: entry.upstream_label.clone(),
                should_refresh_bg,
            };
        }

        self.entries.remove(&key);
        self.refreshing.remove(&key);
        CacheLookup::Miss
    }

    pub fn finish_bg_refresh(&mut self, domain: &str, qtype: u16) {
        let key: CacheKey = (self.namespace, domain.to_ascii_lowercase(), qtype);
        self.refreshing.remove(&key);
    }

    /// Inserts a DNS response only if `expected_epoch` still matches `self.epoch`.
    /// Returns `true` if inserted, `false` if discarded due to a network/config epoch change.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_checked(
        &mut self,
        expected_epoch: u64,
        domain: &str,
        qtype: u16,
        raw_wire: Vec<u8>,
        rcode_name: String,
        answers: Vec<String>,
        upstream_label: String,
        original_ttl: u32,
    ) -> bool {
        if expected_epoch != self.epoch {
            return false;
        }
        self.insert(
            domain,
            qtype,
            raw_wire,
            rcode_name,
            answers,
            upstream_label,
            original_ttl,
        );
        true
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert(
        &mut self,
        domain: &str,
        qtype: u16,
        raw_wire: Vec<u8>,
        rcode_name: String,
        answers: Vec<String>,
        upstream_label: String,
        original_ttl: u32,
    ) {
        let key: CacheKey = (self.namespace, domain.to_ascii_lowercase(), qtype);
        self.refreshing.remove(&key);

        let prev_hits = self.entries.get(&key).map(|e| e.hit_count).unwrap_or(0);

        if self.entries.len() >= MAX_CACHE_ENTRIES && !self.entries.contains_key(&key) {
            // Evict oldest ~10% entries when full
            let mut ages: Vec<(CacheKey, Instant)> = self
                .entries
                .iter()
                .map(|(k, v)| (k.clone(), v.stored_at))
                .collect();
            ages.sort_by_key(|(_, ts)| *ts);
            for (old_key, _) in ages.into_iter().take(MAX_CACHE_ENTRIES / 10) {
                self.entries.remove(&old_key);
            }
        }

        let clamped_ttl = original_ttl.clamp(5, 86_400);
        self.entries.insert(
            key,
            CachedEntry {
                raw_wire,
                rcode_name,
                answers,
                upstream_label,
                stored_at: Instant::now(),
                original_ttl: clamped_ttl,
                hit_count: prev_hits.min(100),
            },
        );
    }
}

impl Default for OptimisticDnsCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn serves_fresh_and_stale_grace_with_single_bg_refresh_dedup() {
        let mut cache = OptimisticDnsCache::new();
        cache.insert(
            "example.com",
            1,
            vec![1, 2, 3, 4],
            "NOERROR".to_string(),
            vec!["93.184.216.34".to_string()],
            "阿里 DoH".to_string(),
            60,
        );

        match cache.lookup("EXAMPLE.COM", 1, 3600) {
            CacheLookup::Fresh { answers, .. } => assert_eq!(answers, vec!["93.184.216.34"]),
            other => panic!("expected Fresh, got {:?}", other),
        }

        // Simulate expired entry within 1h grace window
        if let Some(e) = cache.entries.get_mut(&(0, "example.com".to_string(), 1)) {
            e.stored_at = Instant::now() - Duration::from_secs(90);
        }

        match cache.lookup("example.com", 1, 3600) {
            CacheLookup::StaleGrace {
                should_refresh_bg, ..
            } => assert!(should_refresh_bg, "first stale hit triggers bg refresh"),
            other => panic!("expected StaleGrace, got {:?}", other),
        }

        match cache.lookup("example.com", 1, 3600) {
            CacheLookup::StaleGrace {
                should_refresh_bg, ..
            } => assert!(!should_refresh_bg, "duplicate bg refresh suppressed"),
            other => panic!("expected StaleGrace, got {:?}", other),
        }
    }

    #[test]
    fn isolates_namespaces_rejects_stale_epoch_writes_and_prefetches_hot_domains() {
        let mut cache = OptimisticDnsCache::new();
        let ep1 = cache.switch_namespace(1001);
        cache.insert_checked(
            ep1,
            "hot.example.com",
            1,
            vec![1, 2],
            "NOERROR".to_string(),
            vec!["1.2.3.4".to_string()],
            "Primary".to_string(),
            60,
        );

        // Hit 2 times early, then simulate 85% TTL elapsed -> 3rd hit triggers proactive prefetch
        let _ = cache.lookup("hot.example.com", 1, 3600);
        let _ = cache.lookup("hot.example.com", 1, 3600);
        if let Some(e) = cache.entries.get_mut(&(1001, "hot.example.com".to_string(), 1)) {
            e.stored_at = Instant::now() - Duration::from_secs(52);
        }
        match cache.lookup("hot.example.com", 1, 3600) {
            CacheLookup::Fresh {
                should_prefetch_bg, ..
            } => assert!(should_prefetch_bg, "hot domain at >=80% TTL triggers proactive prefetch"),
            other => panic!("expected Fresh with prefetch, got {:?}", other),
        }

        // Switch network namespace -> old entry is isolated and stale epoch write is rejected!
        let ep2 = cache.switch_namespace(2002);
        assert_ne!(ep1, ep2);
        assert!(matches!(cache.lookup("hot.example.com", 1, 3600), CacheLookup::Miss));
        let wrote = cache.insert_checked(
            ep1, // stale epoch from before network switch!
            "late.example.com",
            1,
            vec![9, 9],
            "NOERROR".to_string(),
            vec!["9.9.9.9".to_string()],
            "Old".to_string(),
            60,
        );
        assert!(!wrote, "stale pre-switch response must not pollute new namespace cache");
        assert!(matches!(cache.lookup("late.example.com", 1, 3600), CacheLookup::Miss));

        // Adaptive stale grace extends up to 4x when upstream is degraded
        assert_eq!(OptimisticDnsCache::adaptive_stale_grace(1800, false), 1800);
        assert_eq!(OptimisticDnsCache::adaptive_stale_grace(1800, true), 7200);
    }
}
