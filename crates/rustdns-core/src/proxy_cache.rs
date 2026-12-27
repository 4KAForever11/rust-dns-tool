use std::collections::{HashMap, HashSet};
use std::time::Instant;

const MAX_CACHE_ENTRIES: usize = 4096;

#[derive(Debug, Clone)]
pub struct CachedEntry {
    pub raw_wire: Vec<u8>,
    pub rcode_name: String,
    pub answers: Vec<String>,
    pub upstream_label: String,
    pub stored_at: Instant,
    pub original_ttl: u32,
}

#[derive(Debug, Clone)]
pub enum CacheLookup {
    Fresh {
        raw_wire: Vec<u8>,
        elapsed_secs: u32,
        rcode_name: String,
        answers: Vec<String>,
        upstream_label: String,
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

pub struct OptimisticDnsCache {
    entries: HashMap<(String, u16), CachedEntry>,
    refreshing: HashSet<(String, u16)>,
}

impl OptimisticDnsCache {
    pub fn new() -> Self {
        Self {
            entries: HashMap::with_capacity(512),
            refreshing: HashSet::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.refreshing.clear();
    }

    pub fn lookup(&mut self, domain: &str, qtype: u16, stale_grace_secs: u64) -> CacheLookup {
        let key = (domain.to_ascii_lowercase(), qtype);
        let Some(entry) = self.entries.get(&key) else {
            return CacheLookup::Miss;
        };

        let elapsed = entry.stored_at.elapsed().as_secs();
        let ttl_u64 = entry.original_ttl as u64;

        if elapsed < ttl_u64 {
            return CacheLookup::Fresh {
                raw_wire: entry.raw_wire.clone(),
                elapsed_secs: elapsed as u32,
                rcode_name: entry.rcode_name.clone(),
                answers: entry.answers.clone(),
                upstream_label: entry.upstream_label.clone(),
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
        let key = (domain.to_ascii_lowercase(), qtype);
        self.refreshing.remove(&key);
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
        let key = (domain.to_ascii_lowercase(), qtype);
        self.refreshing.remove(&key);

        if self.entries.len() >= MAX_CACHE_ENTRIES && !self.entries.contains_key(&key) {
            // Evict oldest ~10% entries when full
            let mut ages: Vec<((String, u16), Instant)> = self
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
        if let Some(e) = cache.entries.get_mut(&("example.com".to_string(), 1)) {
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
            } => assert!(!should_refresh_bg, "concurrent stale hit deduplicates bg refresh"),
            other => panic!("expected StaleGrace, got {:?}", other),
        }
    }
}
