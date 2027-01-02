//! High-performance Optimistic DNS Cache (v4.5.0) with:
//! - Network/routing namespace isolation (`namespace: u64`)
//! - Generation epoch guard (`epoch: u64`) preventing stale pre-switch responses from polluting
//!   the new cache after network/upstream changes
//! - Hot-domain proactive background prefetch (at >=80% TTL when `hit_count >= 3`)
//! - Network-quality-adaptive stale-while-revalidate grace window
//! - Configurable entry-count and memory-byte budget with deterministic eviction
//! - Granular inspection, negative-cache filtering, single/suffix/qtype purge & selective invalidation

use crate::models::{CacheEntryView, HotDomainEntry};
use std::collections::{HashMap, HashSet};
use std::time::Instant;

pub const MAX_CACHE_ENTRIES: usize = 4096;
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 8 * 1024 * 1024;
const HOT_DOMAIN_HIT_THRESHOLD: u32 = 3;

pub fn qtype_code_name(qtype: u16) -> String {
    match qtype {
        1 => "A".to_string(),
        2 => "NS".to_string(),
        5 => "CNAME".to_string(),
        6 => "SOA".to_string(),
        12 => "PTR".to_string(),
        15 => "MX".to_string(),
        16 => "TXT".to_string(),
        28 => "AAAA".to_string(),
        33 => "SRV".to_string(),
        64 => "SVCB".to_string(),
        65 => "HTTPS".to_string(),
        257 => "CAA".to_string(),
        other => format!("TYPE{other}"),
    }
}

pub fn parse_qtype_filter(raw: &str) -> Option<u16> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "" | "ALL" => None,
        "A" => Some(1),
        "NS" => Some(2),
        "CNAME" => Some(5),
        "SOA" => Some(6),
        "PTR" => Some(12),
        "MX" => Some(15),
        "TXT" => Some(16),
        "AAAA" => Some(28),
        "SRV" => Some(33),
        "SVCB" => Some(64),
        "HTTPS" => Some(65),
        "CAA" => Some(257),
        other => other.parse::<u16>().ok(),
    }
}

#[derive(Debug, Clone)]
pub struct CachedEntry {
    pub raw_wire: Vec<u8>,
    pub rcode_name: String,
    pub answers: Vec<String>,
    pub upstream_label: String,
    pub stored_at: Instant,
    pub original_ttl: u32,
    pub hit_count: u32,
    pub is_negative: bool,
    pub approx_bytes: usize,
}

impl CachedEntry {
    fn estimate_bytes(
        domain: &str,
        raw_wire: &[u8],
        rcode_name: &str,
        answers: &[String],
        upstream_label: &str,
    ) -> usize {
        160 + domain.len()
            + raw_wire.len()
            + rcode_name.len()
            + upstream_label.len()
            + answers.iter().map(|a| a.len() + 24).sum::<usize>()
    }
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

#[derive(Debug, Clone)]
pub struct CacheViewSummary {
    pub total_entries: usize,
    pub negative_entries: usize,
    pub stale_entries: usize,
    pub estimated_bytes: usize,
    pub max_entries: usize,
    pub max_memory_bytes: usize,
    pub hot_domains: Vec<HotDomainEntry>,
    pub entries: Vec<CacheEntryView>,
}

type CacheKey = (u64, String, u16);

pub struct OptimisticDnsCache {
    entries: HashMap<CacheKey, CachedEntry>,
    refreshing: HashSet<CacheKey>,
    epoch: u64,
    namespace: u64,
    max_entries: usize,
    max_memory_bytes: usize,
    estimated_bytes: usize,
}

impl OptimisticDnsCache {
    pub fn new() -> Self {
        Self {
            entries: HashMap::with_capacity(512),
            refreshing: HashSet::new(),
            epoch: 1,
            namespace: 0,
            max_entries: MAX_CACHE_ENTRIES,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            estimated_bytes: 0,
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

    pub fn estimated_bytes(&self) -> usize {
        self.estimated_bytes
    }

    pub fn budget(&self) -> (usize, usize) {
        (self.max_entries, self.max_memory_bytes)
    }

    /// Updates max entry count and memory byte budget, immediately evicting excess entries if shrunk.
    pub fn set_budget(&mut self, max_entries: usize, max_memory_bytes: usize) {
        self.max_entries = max_entries.clamp(64, 32_768);
        self.max_memory_bytes = max_memory_bytes.clamp(64 * 1024, 64 * 1024 * 1024);
        self.enforce_budget();
    }

    fn enforce_budget(&mut self) {
        if self.entries.len() <= self.max_entries && self.estimated_bytes <= self.max_memory_bytes {
            return;
        }
        // Evict coldest / oldest entries until safely within both entry and memory limits
        let mut ranked: Vec<(CacheKey, u32, Instant, usize)> = self
            .entries
            .iter()
            .map(|(k, v)| (k.clone(), v.hit_count, v.stored_at, v.approx_bytes))
            .collect();
        // Sort oldest first, preferring to keep frequently hit hot domains
        ranked.sort_by(|a, b| a.1.min(3).cmp(&b.1.min(3)).then_with(|| a.2.cmp(&b.2)));
        let target_entries = self.max_entries.saturating_mul(9) / 10;
        let target_bytes = self.max_memory_bytes.saturating_mul(9) / 10;
        for (k, _, _, _) in ranked {
            if self.entries.len() <= target_entries && self.estimated_bytes <= target_bytes {
                break;
            }
            if let Some(removed) = self.entries.remove(&k) {
                self.estimated_bytes = self.estimated_bytes.saturating_sub(removed.approx_bytes);
                self.refreshing.remove(&k);
            }
        }
    }

    pub fn bump_epoch(&mut self) -> u64 {
        self.epoch = self.epoch.wrapping_add(1).max(1);
        self.refreshing.clear();
        self.epoch
    }

    /// Bumps generation epoch and updates active network/routing namespace so in-flight
    /// responses from the previous network/config cannot write back into the new cache.
    pub fn switch_namespace(&mut self, new_namespace: u64) -> u64 {
        if self.namespace != new_namespace {
            self.namespace = new_namespace;
            self.epoch = self.epoch.wrapping_add(1).max(1);
            self.refreshing.clear();
            // Evict entries from other namespaces if total capacity is getting full
            if self.entries.len() > self.max_entries / 2 {
                let ns = self.namespace;
                self.entries.retain(|(k_ns, _, _), _| *k_ns == ns);
                self.recompute_bytes();
            }
        }
        self.epoch
    }

    fn recompute_bytes(&mut self) {
        self.estimated_bytes = self.entries.values().map(|e| e.approx_bytes).sum();
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.refreshing.clear();
        self.estimated_bytes = 0;
        self.epoch = self.epoch.wrapping_add(1).max(1);
    }

    /// Deletes a single cached entry in the active namespace.
    pub fn remove_entry(&mut self, domain: &str, qtype: u16) -> bool {
        let key: CacheKey = (
            self.namespace,
            domain.trim().trim_end_matches('.').to_ascii_lowercase(),
            qtype,
        );
        self.refreshing.remove(&key);
        if let Some(removed) = self.entries.remove(&key) {
            self.estimated_bytes = self.estimated_bytes.saturating_sub(removed.approx_bytes);
            true
        } else {
            false
        }
    }

    /// Removes entries in the active namespace matching optional domain suffix, qtype, and/or negative-only flag.
    pub fn remove_filtered(
        &mut self,
        suffix: Option<&str>,
        qtype: Option<u16>,
        only_negative: bool,
    ) -> usize {
        let norm_suffix = suffix
            .map(|s| s.trim().trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let ns = self.namespace;
        let before = self.entries.len();
        let dot_suffix = norm_suffix.as_ref().map(|s| format!(".{s}"));

        self.entries.retain(|(k_ns, dom, qt), entry| {
            if *k_ns != ns {
                return true;
            }
            let match_suffix = match (&norm_suffix, &dot_suffix) {
                (Some(s), Some(ds)) => dom == s || dom.ends_with(ds),
                _ => true,
            };
            let match_qt = qtype.is_none_or(|t| *qt == t);
            let match_neg = !only_negative || entry.is_negative;
            !(match_suffix && match_qt && match_neg)
        });
        let removed = before.saturating_sub(self.entries.len());
        if removed > 0 {
            self.recompute_bytes();
            self.refreshing.retain(|k| self.entries.contains_key(k));
        }
        removed
    }

    /// Selectively invalidates matching entries across the active namespace AND bumps `epoch`
    /// so in-flight responses computed under old rules cannot write back.
    pub fn invalidate_where<F>(&mut self, predicate: F) -> usize
    where
        F: Fn(&str, u16) -> bool,
    {
        let ns = self.namespace;
        let before = self.entries.len();
        self.entries
            .retain(|(k_ns, dom, qt), _| *k_ns != ns || !predicate(dom, *qt));
        let removed = before.saturating_sub(self.entries.len());
        self.recompute_bytes();
        self.bump_epoch();
        removed
    }

    /// Builds a structured inspection snapshot for the Cache Manager UI.
    pub fn snapshot_view(
        &self,
        stale_grace_secs: u64,
        query_filter: Option<&str>,
        qtype_filter: Option<u16>,
        only_negative: bool,
        limit: usize,
    ) -> CacheViewSummary {
        let q = query_filter
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let ns = self.namespace;

        let mut total_entries = 0usize;
        let mut negative_entries = 0usize;
        let mut stale_entries = 0usize;
        let mut all_ns_views: Vec<CacheEntryView> = Vec::new();

        for ((k_ns, dom, qt), entry) in &self.entries {
            if *k_ns != ns {
                continue;
            }
            let elapsed = entry.stored_at.elapsed().as_secs();
            let ttl_u64 = entry.original_ttl as u64;
            if elapsed > ttl_u64.saturating_add(stale_grace_secs) {
                continue;
            }
            total_entries += 1;
            let is_stale = elapsed >= ttl_u64;
            if entry.is_negative {
                negative_entries += 1;
            }
            if is_stale {
                stale_entries += 1;
            }
            let remaining_ttl = ttl_u64.saturating_sub(elapsed) as u32;
            all_ns_views.push(CacheEntryView {
                domain: dom.clone(),
                qtype: *qt,
                qtype_name: qtype_code_name(*qt),
                rcode_name: entry.rcode_name.clone(),
                answers: entry.answers.clone(),
                upstream_label: entry.upstream_label.clone(),
                original_ttl: entry.original_ttl,
                remaining_ttl,
                hit_count: entry.hit_count,
                is_negative: entry.is_negative,
                is_stale,
                approx_bytes: entry.approx_bytes,
            });
        }

        // Top hot domains sorted by hit_count desc
        let mut hot_sorted = all_ns_views.clone();
        hot_sorted.sort_by(|a, b| {
            b.hit_count
                .cmp(&a.hit_count)
                .then_with(|| b.remaining_ttl.cmp(&a.remaining_ttl))
        });
        let hot_domains: Vec<HotDomainEntry> = hot_sorted
            .iter()
            .filter(|e| e.hit_count > 0 || !e.is_stale)
            .take(12)
            .map(|e| HotDomainEntry {
                domain: e.domain.clone(),
                qtype_name: e.qtype_name.clone(),
                hit_count: e.hit_count,
                remaining_ttl: e.remaining_ttl,
                is_negative: e.is_negative,
            })
            .collect();

        // Filtered table rows
        let mut filtered: Vec<CacheEntryView> = all_ns_views
            .into_iter()
            .filter(|e| {
                if only_negative && !e.is_negative {
                    return false;
                }
                if let Some(qt) = qtype_filter {
                    if e.qtype != qt {
                        return false;
                    }
                }
                if let Some(ref pat) = q {
                    let hit_dom = e.domain.contains(pat);
                    let hit_ans = e.answers.iter().any(|a| a.to_ascii_lowercase().contains(pat));
                    let hit_up = e.upstream_label.to_ascii_lowercase().contains(pat);
                    if !hit_dom && !hit_ans && !hit_up {
                        return false;
                    }
                }
                true
            })
            .collect();

        filtered.sort_by(|a, b| {
            b.hit_count
                .cmp(&a.hit_count)
                .then_with(|| b.remaining_ttl.cmp(&a.remaining_ttl))
                .then_with(|| a.domain.cmp(&b.domain))
        });
        filtered.truncate(limit.clamp(10, 500));

        CacheViewSummary {
            total_entries,
            negative_entries,
            stale_entries,
            estimated_bytes: self.estimated_bytes,
            max_entries: self.max_entries,
            max_memory_bytes: self.max_memory_bytes,
            hot_domains,
            entries: filtered,
        }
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

    pub fn peek(&self, domain: &str, qtype: u16) -> Option<(Vec<String>, u64)> {
        let e = self
            .entries
            .get(&(self.namespace, domain.to_ascii_lowercase(), qtype))?;
        let left = (e.original_ttl as u64).saturating_sub(e.stored_at.elapsed().as_secs());
        (left > 0).then(|| (e.answers.clone(), left))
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
            entry.hit_count = entry.hit_count.saturating_add(1);
            let should_refresh_bg = self.refreshing.insert(key);
            return CacheLookup::StaleGrace {
                raw_wire: entry.raw_wire.clone(),
                rcode_name: entry.rcode_name.clone(),
                answers: entry.answers.clone(),
                upstream_label: entry.upstream_label.clone(),
                should_refresh_bg,
            };
        }

        if let Some(removed) = self.entries.remove(&key) {
            self.estimated_bytes = self.estimated_bytes.saturating_sub(removed.approx_bytes);
        }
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
        let dom_low = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let key: CacheKey = (self.namespace, dom_low.clone(), qtype);
        self.refreshing.remove(&key);

        let prev_hits = self.entries.get(&key).map(|e| e.hit_count).unwrap_or(0);
        let prev_bytes = self.entries.get(&key).map(|e| e.approx_bytes).unwrap_or(0);
        let is_negative =
            rcode_name.eq_ignore_ascii_case("NXDOMAIN") || answers.is_empty();
        let approx_bytes = CachedEntry::estimate_bytes(
            &dom_low,
            &raw_wire,
            &rcode_name,
            &answers,
            &upstream_label,
        );

        let clamped_ttl = if is_negative {
            original_ttl.clamp(5, 300)
        } else {
            original_ttl.clamp(5, 86_400)
        };
        self.entries.insert(
            key,
            CachedEntry {
                raw_wire,
                rcode_name,
                answers,
                upstream_label,
                stored_at: Instant::now(),
                original_ttl: clamped_ttl,
                hit_count: prev_hits.min(100_000),
                is_negative,
                approx_bytes,
            },
        );
        self.estimated_bytes = self
            .estimated_bytes
            .saturating_sub(prev_bytes)
            .saturating_add(approx_bytes);
        self.enforce_budget();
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
            } => assert!(
                should_prefetch_bg,
                "hot domain at >=80% TTL triggers proactive prefetch"
            ),
            other => panic!("expected Fresh with prefetch, got {:?}", other),
        }

        // Switch network namespace -> old entry is isolated and stale epoch write is rejected!
        let ep2 = cache.switch_namespace(2002);
        assert_ne!(ep1, ep2);
        assert!(matches!(
            cache.lookup("hot.example.com", 1, 3600),
            CacheLookup::Miss
        ));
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
        assert!(
            !wrote,
            "stale pre-switch response must not pollute new namespace cache"
        );
        assert!(matches!(
            cache.lookup("late.example.com", 1, 3600),
            CacheLookup::Miss
        ));

        // Adaptive stale grace extends up to 4x when upstream is degraded
        assert_eq!(OptimisticDnsCache::adaptive_stale_grace(1800, false), 1800);
        assert_eq!(OptimisticDnsCache::adaptive_stale_grace(1800, true), 7200);
    }

    #[test]
    fn granular_inspection_negative_cache_suffix_purge_and_selective_invalidation() {
        let mut cache = OptimisticDnsCache::new();
        cache.insert(
            "api.github.com",
            1,
            vec![1; 64],
            "NOERROR".into(),
            vec!["140.82.113.6".into()],
            "AliDNS".into(),
            120,
        );
        cache.insert(
            "github.com",
            28,
            vec![2; 64],
            "NOERROR".into(),
            vec!["2606:50c0::1".into()],
            "AliDNS".into(),
            120,
        );
        cache.insert(
            "nx.bad.test",
            1,
            vec![3; 64],
            "NXDOMAIN".into(),
            vec![],
            "AliDNS".into(),
            600,
        );
        let _ = cache.lookup("api.github.com", 1, 3600);
        let _ = cache.lookup("api.github.com", 1, 3600);

        let snap = cache.snapshot_view(3600, None, None, false, 100);
        assert_eq!(snap.total_entries, 3);
        assert_eq!(snap.negative_entries, 1);
        assert_eq!(snap.hot_domains[0].domain, "api.github.com");
        assert!(snap.estimated_bytes > 0);

        // Negative-only view
        let neg = cache.snapshot_view(3600, None, None, true, 100);
        assert_eq!(neg.entries.len(), 1);
        assert_eq!(neg.entries[0].domain, "nx.bad.test");
        assert!(neg.entries[0].is_negative);
        assert!(neg.entries[0].original_ttl <= 300);

        // Selective invalidation of AAAA only preserves A entries and bumps epoch
        let ep_before = cache.current_epoch();
        let removed_aaaa = cache.invalidate_where(|_, qt| qt == 28);
        assert_eq!(removed_aaaa, 1);
        assert_ne!(cache.current_epoch(), ep_before);
        assert!(cache.peek("api.github.com", 1).is_some());
        assert!(cache.peek("github.com", 28).is_none());

        // Suffix bulk purge removes github.com subdomains
        let purged = cache.remove_filtered(Some("github.com"), None, false);
        assert_eq!(purged, 1);
        assert!(cache.peek("api.github.com", 1).is_none());

        // Single-entry removal
        assert!(cache.remove_entry("nx.bad.test", 1));
        assert!(cache.is_empty());

        // Budget enforcement evicts excess entries cleanly
        cache.set_budget(64, 64 * 1024);
        for i in 0..80 {
            cache.insert(
                &format!("host-{i}.example.com"),
                1,
                vec![0; 128],
                "NOERROR".into(),
                vec!["1.2.3.4".into()],
                "Primary".into(),
                120,
            );
        }
        assert!(cache.len() <= 64);
    }
}
