//! Adaptive Upstream Health Scoring & Exponential Backoff Circuit Breaker.
//!
//! Tracks EWMA latency + success rate per upstream resolver. When an upstream hits
//! 3 consecutive failures, its circuit opens with exponential backoff (`15s -> 60s -> 300s`),
//! routing traffic away automatically and probing cleanly in `half_open` after cooldown.

use dashmap::DashMap;
use rustdns_core::models::UpstreamHealthSummary;
use std::time::{Duration, Instant};

const FAILURE_TRIP_THRESHOLD: u32 = 3;
const BACKOFF_TIERS_SECS: [u64; 3] = [15, 60, 300];
const EWMA_ALPHA: f64 = 0.25;

#[derive(Debug, Clone)]
struct UpstreamRecord {
    ewma_ms: f64,
    success_count: u64,
    failure_count: u64,
    consecutive_failures: u32,
    backoff_tier: usize,
    open_until: Option<Instant>,
    half_open_probe_in_flight: bool,
}

impl Default for UpstreamRecord {
    fn default() -> Self {
        Self {
            ewma_ms: 0.0,
            success_count: 0,
            failure_count: 0,
            consecutive_failures: 0,
            backoff_tier: 0,
            open_until: None,
            half_open_probe_in_flight: false,
        }
    }
}

pub struct UpstreamHealthTracker {
    records: DashMap<String, UpstreamRecord>,
}

impl Default for UpstreamHealthTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl UpstreamHealthTracker {
    pub fn new() -> Self {
        Self {
            records: DashMap::new(),
        }
    }

    pub fn reset_all(&self) {
        self.records.clear();
    }

    /// Returns `true` if the upstream is healthy (`closed`) or ready for a single `half_open` probe.
    /// Returns `false` if the circuit is currently `open` within its exponential backoff window.
    pub fn allow_request(&self, label: &str) -> bool {
        let Some(mut rec) = self.records.get_mut(label) else {
            return true;
        };
        let Some(until) = rec.open_until else {
            return true;
        };
        if Instant::now() < until {
            return false;
        }
        // Cooldown expired -> allow a single half-open probe
        if !rec.half_open_probe_in_flight {
            rec.half_open_probe_in_flight = true;
            return true;
        }
        false
    }

    pub fn record_success(&self, label: &str, latency_ms: f64) {
        let mut rec = self.records.entry(label.to_string()).or_default();
        rec.success_count += 1;
        rec.consecutive_failures = 0;
        rec.backoff_tier = 0;
        rec.open_until = None;
        rec.half_open_probe_in_flight = false;
        if rec.ewma_ms <= 0.0 {
            rec.ewma_ms = latency_ms;
        } else {
            rec.ewma_ms = EWMA_ALPHA * latency_ms + (1.0 - EWMA_ALPHA) * rec.ewma_ms;
        }
    }

    pub fn record_failure(&self, label: &str) {
        let mut rec = self.records.entry(label.to_string()).or_default();
        rec.failure_count += 1;
        rec.consecutive_failures += 1;
        rec.half_open_probe_in_flight = false;

        if rec.consecutive_failures >= FAILURE_TRIP_THRESHOLD {
            let tier = rec.backoff_tier.min(BACKOFF_TIERS_SECS.len() - 1);
            let secs = BACKOFF_TIERS_SECS[tier];
            rec.open_until = Some(Instant::now() + Duration::from_secs(secs));
            rec.backoff_tier = (rec.backoff_tier + 1).min(BACKOFF_TIERS_SECS.len() - 1);
        }
    }

    pub fn summaries(&self) -> Vec<UpstreamHealthSummary> {
        let now = Instant::now();
        let mut list: Vec<UpstreamHealthSummary> = self
            .records
            .iter()
            .map(|entry| {
                let label = entry.key().clone();
                let r = entry.value();
                let total = r.success_count + r.failure_count;
                let success_rate = if total > 0 {
                    ((r.success_count as f64 / total as f64) * 1000.0).round() / 10.0
                } else {
                    100.0
                };
                let (circuit_state, backoff_remaining_secs) = match r.open_until {
                    Some(until) if now < until => (
                        "open".to_string(),
                        until.saturating_duration_since(now).as_secs().max(1),
                    ),
                    Some(_) => ("half_open".to_string(), 0),
                    None => ("closed".to_string(), 0),
                };

                // Composite health score 0..100 (weighted by success rate and EWMA latency)
                let lat_penalty = (r.ewma_ms / 15.0).min(30.0);
                let circuit_penalty = if circuit_state == "open" {
                    55.0
                } else if circuit_state == "half_open" {
                    25.0
                } else {
                    0.0
                };
                let health_score = (success_rate - lat_penalty - circuit_penalty).clamp(0.0, 100.0);

                UpstreamHealthSummary {
                    label,
                    ewma_ms: (r.ewma_ms * 10.0).round() / 10.0,
                    success_count: r.success_count,
                    failure_count: r.failure_count,
                    consecutive_failures: r.consecutive_failures,
                    success_rate,
                    health_score: (health_score * 10.0).round() / 10.0,
                    circuit_state,
                    backoff_remaining_secs,
                }
            })
            .collect();

        list.sort_by(|a, b| {
            b.health_score
                .partial_cmp(&a.health_score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.label.cmp(&b.label))
        });
        list
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_ewma_trips_exponential_backoff_and_recovers_on_success() {
        let tracker = UpstreamHealthTracker::new();
        let name = "Cloudflare DoH";

        assert!(tracker.allow_request(name));
        tracker.record_success(name, 20.0);
        tracker.record_success(name, 40.0);
        let s1 = tracker.summaries();
        assert_eq!(s1[0].ewma_ms, 25.0);
        assert_eq!(s1[0].circuit_state, "closed");

        // 2 failures do not trip circuit yet
        tracker.record_failure(name);
        tracker.record_failure(name);
        assert!(tracker.allow_request(name));

        // 3rd consecutive failure opens circuit for 15s
        tracker.record_failure(name);
        assert!(!tracker.allow_request(name));
        let s2 = tracker.summaries();
        assert_eq!(s2[0].circuit_state, "open");
        assert!(s2[0].backoff_remaining_secs >= 1 && s2[0].backoff_remaining_secs <= 15);

        // Next failure advances backoff to 60s tier
        tracker.record_failure(name);
        let s3 = tracker.summaries();
        assert!(s3[0].backoff_remaining_secs > 15 && s3[0].backoff_remaining_secs <= 60);

        // Success closes circuit cleanly
        tracker.record_success(name, 18.0);
        assert!(tracker.allow_request(name));
        let s4 = tracker.summaries();
        assert_eq!(s4[0].circuit_state, "closed");
        assert_eq!(s4[0].consecutive_failures, 0);
    }
}
