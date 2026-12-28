//! SmartDNS-grade Fastest IP Selection ("最速 IP 优选") & Dynamic Dual-Stack RTT Tracker.
//!
//! - **Subnet Deduplication**: Picks at most 1 representative IP per IPv4 `/24` or IPv6 `/48`
//!   (capped at `max_candidates`) to minimize probe sockets.
//! - **TCP Handshake Probing**: Concurrently connects on `probe_ports` (default `[443, 80]`)
//!   and immediately drops the socket upon SYN-ACK — zero application bytes sent.
//! - **Win32 ICMP Fallback**: When TCP ports fail/refuse and `icmp_fallback` is enabled,
//!   falls back to `iphlpapi.dll` `IcmpCreateFile` + `IcmpSendEcho` (works without raw sockets).
//! - **FastFirst vs StrictRace**:
//!   - `FastFirst`: Returns upstream answer immediately, probes asynchronously in background,
//!     and writes the sorted fastest IP order into cache for all subsequent queries.
//!   - `StrictRace`: Races candidate IPs within `strict_budget_ms` (default 150ms) and returns
//!     only the verified fastest Top 1–2 IPs immediately.

use dashmap::{DashMap, DashSet};
use rustdns_core::models::SpeedPickConfig;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

/// Global cap on simultaneous TCP/ICMP IP-speed probes across all concurrent DNS queries.
const MAX_CONCURRENT_IP_PROBES: usize = 24;

#[derive(Debug, Clone)]
pub struct PickedResult {
    pub ordered_ips: Vec<IpAddr>,
    pub fastest_rtt_ms: f64,
    pub saved_ms: f64,
    pub stored_at: Instant,
}

#[derive(Debug, Clone, Default)]
struct DualStackRtt {
    v4_ms: Option<(f64, Instant)>,
    v6_ms: Option<(f64, Instant)>,
    v6_failed: Option<Instant>,
}

pub struct SpeedPickEngine {
    /// Cached sorted IP results keyed by `(lowercase_domain, is_ipv6)`.
    cache: DashMap<(String, bool), PickedResult>,
    /// Deduplicates background FastFirst probes per `(lowercase_domain, is_ipv6)`.
    in_flight: DashSet<(String, bool)>,
    /// Tracks best observed IPv4 vs IPv6 handshake RTT per domain for dynamic dual-stack steering.
    dual_stack: DashMap<String, DualStackRtt>,
    /// Global concurrency limiter preventing bursty browser tabs from flooding probe sockets.
    probe_semaphore: Arc<Semaphore>,
    hits: AtomicU64,
    probes_completed: AtomicU64,
    saved_ms_sum_x10: AtomicU64,
    saved_samples: AtomicU64,
}

impl Default for SpeedPickEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// Deduplicates candidate IPs by IPv4 `/24` or IPv6 `/48` prefix, preserving original order
/// and capping at `max_candidates`.
pub fn dedup_candidates_by_subnet(ips: &[IpAddr], max_candidates: usize) -> Vec<IpAddr> {
    let limit = max_candidates.clamp(1, 16);
    let mut seen_v4: HashSet<[u8; 3]> = HashSet::new();
    let mut seen_v6: HashSet<[u8; 6]> = HashSet::new();
    let mut out = Vec::with_capacity(limit.min(ips.len()));

    for &ip in ips {
        if out.len() >= limit {
            break;
        }
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                // Skip unspecified, loopback, and Clash/Mihomo/Sing-box Fake-IP (198.18.0.0/15)
                if v4.is_unspecified()
                    || v4.is_loopback()
                    || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                {
                    continue;
                }
                if seen_v4.insert([o[0], o[1], o[2]]) {
                    out.push(ip);
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_unspecified() || v6.is_loopback() {
                    continue;
                }
                let o = v6.octets();
                if seen_v6.insert([o[0], o[1], o[2], o[3], o[4], o[5]]) {
                    out.push(ip);
                }
            }
        }
    }

    // If all candidates were in the same /24 or /48, still include up to 2 distinct IPs to race
    if out.len() <= 1 && ips.len() > 1 {
        for &ip in ips {
            if out.len() >= limit.min(2) {
                break;
            }
            let is_fake = matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 198 && (v4.octets()[1] == 18 || v4.octets()[1] == 19));
            if !out.contains(&ip) && !ip.is_unspecified() && !ip.is_loopback() && !is_fake {
                out.push(ip);
            }
        }
    }

    out
}

impl SpeedPickEngine {
    pub fn new() -> Self {
        Self {
            cache: DashMap::new(),
            in_flight: DashSet::new(),
            dual_stack: DashMap::new(),
            probe_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_IP_PROBES)),
            hits: AtomicU64::new(0),
            probes_completed: AtomicU64::new(0),
            saved_ms_sum_x10: AtomicU64::new(0),
            saved_samples: AtomicU64::new(0),
        }
    }

    pub fn clear(&self) {
        self.cache.clear();
        self.dual_stack.clear();
    }

    pub fn stats(&self) -> (u64, f64) {
        let hits = self.hits.load(Ordering::Relaxed);
        let samples = self.saved_samples.load(Ordering::Relaxed);
        let avg_saved = if samples > 0 {
            let sum = self.saved_ms_sum_x10.load(Ordering::Relaxed) as f64 / 10.0;
            ((sum / samples as f64) * 10.0).round() / 10.0
        } else {
            0.0
        };
        (hits, avg_saved)
    }

    pub fn lookup_cached(
        &self,
        domain: &str,
        is_ipv6: bool,
        ttl_secs: u64,
    ) -> Option<PickedResult> {
        let key = (domain.trim().trim_end_matches('.').to_ascii_lowercase(), is_ipv6);
        let hit = self.cache.get(&key)?;
        if hit.stored_at.elapsed() <= Duration::from_secs(ttl_secs.max(30)) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Some(hit.clone());
        }
        drop(hit);
        self.cache.remove(&key);
        None
    }

    /// Returns `true` when dynamic dual-stack telemetry observed IPv4 significantly outperforming
    /// IPv6 (by at least `ipv4_advantage_ms`) or IPv6 probes failing while IPv4 is healthy.
    pub fn should_prefer_ipv4_over_ipv6(&self, domain: &str, ipv4_advantage_ms: u64) -> bool {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let Some(entry) = self.dual_stack.get(&key) else {
            return false;
        };
        let fresh_window = Duration::from_secs(600);
        let Some((v4_rtt, v4_ts)) = entry.v4_ms else {
            return false;
        };
        if v4_ts.elapsed() > fresh_window {
            return false;
        }
        if let Some(v6_fail_ts) = entry.v6_failed {
            if v6_fail_ts.elapsed() <= fresh_window && entry.v6_ms.is_none() {
                return true;
            }
        }
        if let Some((v6_rtt, v6_ts)) = entry.v6_ms {
            if v6_ts.elapsed() <= fresh_window && v6_rtt >= v4_rtt + (ipv4_advantage_ms as f64) {
                return true;
            }
        }
        false
    }

    /// Records observed RTT for dynamic dual-stack steering (also unit-testable directly).
    pub fn record_dual_stack_observation(
        &self,
        domain: &str,
        is_ipv6: bool,
        best_rtt_ms: Option<f64>,
    ) {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if self.dual_stack.len() > 4096 {
            self.dual_stack.clear();
        }
        let now = Instant::now();
        let mut entry = self.dual_stack.entry(key).or_default();
        if is_ipv6 {
            if let Some(ms) = best_rtt_ms {
                entry.v6_ms = Some((ms, now));
                entry.v6_failed = None;
            } else {
                entry.v6_ms = None;
                entry.v6_failed = Some(now);
            }
        } else if let Some(ms) = best_rtt_ms {
            entry.v4_ms = Some((ms, now));
        }
    }

    /// Probes candidate IPs concurrently within `budget` and stores the fastest ordering into cache.
    pub async fn probe_and_cache(
        &self,
        domain: &str,
        is_ipv6: bool,
        all_ips: &[IpAddr],
        cfg: &SpeedPickConfig,
        budget: Duration,
    ) -> Option<PickedResult> {
        let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let candidates = dedup_candidates_by_subnet(all_ips, cfg.max_candidates);
        if candidates.is_empty() {
            return None;
        }

        let ports = if cfg.probe_ports.is_empty() {
            vec![443u16, 80u16]
        } else {
            cfg.probe_ports.clone()
        };
        let icmp_fallback = cfg.icmp_fallback;

        let mut tasks = tokio::task::JoinSet::new();
        for (idx, ip) in candidates.iter().copied().enumerate() {
            let ports_c = ports.clone();
            let sem = Arc::clone(&self.probe_semaphore);
            tasks.spawn(async move {
                let _permit = match tokio::time::timeout(budget, sem.acquire_owned()).await {
                    Ok(Ok(p)) => p,
                    _ => return (idx, ip, None),
                };
                let rtt = probe_single_ip(ip, &ports_c, icmp_fallback, budget).await;
                (idx, ip, rtt)
            });
        }

        let mut measured: Vec<(usize, IpAddr, f64)> = Vec::new();
        let deadline = tokio::time::sleep(budget + Duration::from_millis(40));
        tokio::pin!(deadline);

        loop {
            tokio::select! {
                _ = &mut deadline => {
                    tasks.abort_all();
                    break;
                }
                joined = tasks.join_next() => {
                    match joined {
                        Some(Ok((idx, ip, Some(ms)))) => {
                            measured.push((idx, ip, ms));
                        }
                        Some(_) => {}
                        None => break,
                    }
                }
            }
        }

        if measured.is_empty() {
            self.record_dual_stack_observation(&dom, is_ipv6, None);
            return None;
        }

        // Baseline: RTT of the original first candidate (if reachable), else worst measured RTT
        let baseline_ms = measured
            .iter()
            .find(|(idx, _, _)| *idx == 0)
            .map(|(_, _, ms)| *ms)
            .unwrap_or_else(|| {
                measured
                    .iter()
                    .map(|(_, _, ms)| *ms)
                    .fold(0.0f64, f64::max)
            });

        measured.sort_by(|a, b| a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal));
        let fastest_rtt_ms = measured[0].2;
        let saved_ms = (baseline_ms - fastest_rtt_ms).max(0.0);

        let mut ordered_ips: Vec<IpAddr> = measured.iter().map(|(_, ip, _)| *ip).collect();
        // Append any unprobed remaining IPs behind the verified fast winners
        for &ip in all_ips {
            if !ordered_ips.contains(&ip) {
                ordered_ips.push(ip);
            }
        }

        self.record_dual_stack_observation(&dom, is_ipv6, Some(fastest_rtt_ms));
        self.probes_completed.fetch_add(1, Ordering::Relaxed);
        if saved_ms > 0.5 {
            self.saved_ms_sum_x10
                .fetch_add((saved_ms * 10.0).round() as u64, Ordering::Relaxed);
            self.saved_samples.fetch_add(1, Ordering::Relaxed);
        }

        let result = PickedResult {
            ordered_ips,
            fastest_rtt_ms,
            saved_ms,
            stored_at: Instant::now(),
        };

        if self.cache.len() > 4096 {
            self.cache.clear();
        }
        self.cache.insert((dom, is_ipv6), result.clone());
        Some(result)
    }

    /// Spawns a deduplicated background `FastFirst` probe (zero waiting on the caller path).
    pub fn spawn_background_probe(
        self: &Arc<Self>,
        domain: String,
        is_ipv6: bool,
        all_ips: Vec<IpAddr>,
        cfg: SpeedPickConfig,
    ) {
        let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let key = (dom.clone(), is_ipv6);
        if !self.in_flight.insert(key.clone()) {
            return;
        }
        let engine = Arc::clone(self);
        tokio::spawn(async move {
            let _ = engine
                .probe_and_cache(&dom, is_ipv6, &all_ips, &cfg, Duration::from_millis(650))
                .await;
            engine.in_flight.remove(&key);
        });
    }
}

async fn probe_single_ip(
    ip: IpAddr,
    ports: &[u16],
    icmp_fallback: bool,
    budget: Duration,
) -> Option<f64> {
    let per_port = budget.min(Duration::from_millis(450));
    for &port in ports {
        let addr = SocketAddr::new(ip, port);
        let started = Instant::now();
        if let Ok(Ok(stream)) = tokio::time::timeout(per_port, TcpStream::connect(addr)).await {
            let rtt = started.elapsed().as_secs_f64() * 1000.0;
            drop(stream);
            return Some((rtt * 10.0).round() / 10.0);
        }
    }

    if icmp_fallback {
        if let IpAddr::V4(v4) = ip {
            let timeout_ms = budget.as_millis().clamp(80, 500) as u32;
            return tokio::task::spawn_blocking(move || probe_icmp_v4(v4, timeout_ms))
                .await
                .ok()
                .flatten();
        }
    }
    None
}

#[cfg(not(windows))]
fn probe_icmp_v4(_ip: Ipv4Addr, _timeout_ms: u32) -> Option<f64> {
    None
}

#[cfg(windows)]
fn probe_icmp_v4(ip: Ipv4Addr, timeout_ms: u32) -> Option<f64> {
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};

    #[repr(C)]
    struct IcmpEchoReply {
        address: u32,
        status: u32,
        round_trip_time: u32,
        data_size: u16,
        reserved: u16,
        data: *mut std::ffi::c_void,
        options_ttl: u8,
        options_tos: u8,
        options_flags: u8,
        options_size: u8,
        options_data: *mut u8,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn IcmpCreateFile() -> HANDLE;
        fn IcmpCloseHandle(icmp_handle: HANDLE) -> i32;
        fn IcmpSendEcho(
            icmp_handle: HANDLE,
            destination_address: u32,
            request_data: *const u8,
            request_size: u16,
            request_options: *const std::ffi::c_void,
            reply_buffer: *mut u8,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
    }

    unsafe {
        let handle = IcmpCreateFile();
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let payload = b"rustdns-ping";
        let mut reply_buf = vec![0u8; std::mem::size_of::<IcmpEchoReply>() + payload.len() + 32];
        let dest_addr = u32::from_ne_bytes(ip.octets());
        let count = IcmpSendEcho(
            handle,
            dest_addr,
            payload.as_ptr(),
            payload.len() as u16,
            std::ptr::null(),
            reply_buf.as_mut_ptr(),
            reply_buf.len() as u32,
            timeout_ms,
        );
        IcmpCloseHandle(handle);
        if count == 0 {
            return None;
        }
        let reply = &*(reply_buf.as_ptr() as *const IcmpEchoReply);
        if reply.status == 0 {
            Some((reply.round_trip_time as f64).max(0.5))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;
    use tokio::net::TcpListener;

    #[test]
    fn deduplicates_ipv4_24_and_ipv6_48_subnets() {
        let ips = vec![
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 10)),
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 20)), // same /24 -> deduped
            IpAddr::V4(Ipv4Addr::new(1, 2, 4, 10)), // different /24 -> kept
            IpAddr::V4(Ipv4Addr::new(5, 6, 7, 1)),  // different /24 -> kept
        ];
        let picked = dedup_candidates_by_subnet(&ips, 6);
        assert_eq!(picked.len(), 3);
        assert_eq!(picked[0], IpAddr::V4(Ipv4Addr::new(1, 2, 3, 10)));
        assert_eq!(picked[1], IpAddr::V4(Ipv4Addr::new(1, 2, 4, 10)));

        let v6s = vec![
            IpAddr::V6("2001:db8:1::1".parse::<Ipv6Addr>().unwrap()),
            IpAddr::V6("2001:db8:1::2".parse::<Ipv6Addr>().unwrap()), // same /48 -> deduped
            IpAddr::V6("2001:db8:2::1".parse::<Ipv6Addr>().unwrap()), // different /48 -> kept
        ];
        let picked6 = dedup_candidates_by_subnet(&v6s, 6);
        assert_eq!(picked6.len(), 2);

        // Clash / Mihomo / Sing-box Fake-IP (198.18.0.0/15) must be skipped by Speed-Pick
        let fake_ips = vec![
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 12)),
            IpAddr::V4(Ipv4Addr::new(198, 19, 1, 5)),
        ];
        assert!(dedup_candidates_by_subnet(&fake_ips, 6).is_empty());
    }

    #[test]
    fn dynamic_dual_stack_prefers_ipv4_when_significantly_faster_or_v6_fails() {
        let engine = SpeedPickEngine::new();
        engine.record_dual_stack_observation("cdn.example.com", false, Some(18.0));
        engine.record_dual_stack_observation("cdn.example.com", true, Some(95.0));
        assert!(engine.should_prefer_ipv4_over_ipv6("cdn.example.com", 30));

        engine.record_dual_stack_observation("fastv6.example.com", false, Some(22.0));
        engine.record_dual_stack_observation("fastv6.example.com", true, Some(25.0));
        assert!(!engine.should_prefer_ipv4_over_ipv6("fastv6.example.com", 30));

        engine.record_dual_stack_observation("brokenv6.example.com", false, Some(15.0));
        engine.record_dual_stack_observation("brokenv6.example.com", true, None);
        assert!(engine.should_prefer_ipv4_over_ipv6("brokenv6.example.com", 30));
    }

    #[tokio::test]
    async fn tcp_probe_measures_reachable_local_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let rtt = probe_single_ip(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &[port],
            false,
            Duration::from_millis(400),
        )
        .await;
        assert!(rtt.is_some());
        assert!(rtt.unwrap() < 200.0);
    }
}
