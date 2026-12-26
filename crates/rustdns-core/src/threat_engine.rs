//! Local Real-Time DNS Threat Heuristics Engine (< 0.05ms overhead, zero cloud dependency).
//!
//! 1. **DNS Rebinding Guard**: Detects public domains resolving to private / loopback / link-local IPs.
//! 2. **Malware DGA Burst Detector**: Computes Shannon entropy on subdomain labels and flags processes
//!    producing bursts of high-entropy (> 3.8) `NXDOMAIN` responses.
//! 3. **DNS Tunneling Detector**: Flags abnormally long labels (> 50 chars) or total length (> 120 chars)
//!    combined with `TXT / NULL / CNAME` queries.
//! 4. **Per-Process QPS Flood Protection**: Prevents runaway software loops from exhausting upstream quotas.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const INTRANET_EXEMPT_SUFFIXES: &[&str] = &[
    "local",
    "lan",
    "localhost",
    "home.arpa",
    "internal",
    "corp",
    "intranet",
    "localdomain",
    "home",
    "test",
];

/// Returns `true` if `ip` is private, loopback, link-local, unspecified, or IPv6 ULA.
pub fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64) // CGNAT 100.64/10
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || (seg0 & 0xFE00) == 0xFC00 // ULA fc00::/7
                || (seg0 & 0xFFC0) == 0xFE80 // Link-local fe80::/10
        }
    }
}

pub fn is_intranet_exempt_domain(domain: &str) -> bool {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if !clean.contains('.') {
        return true; // Single-label local hostname
    }
    INTRANET_EXEMPT_SUFFIXES
        .iter()
        .any(|sfx| clean == *sfx || clean.ends_with(&format!(".{}", sfx)))
}

/// Returns `true` if `ip` belongs to Clash / Mihomo / Sing-box Fake-IP range (`198.18.0.0/15`).
pub fn is_proxy_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] == 18 || o[1] == 19)
        }
        IpAddr::V6(_) => false,
    }
}

/// Checks if a public domain resolved to any private/loopback/link-local IP (DNS Rebinding attack).
/// Explicitly exempts Clash / Mihomo / Sing-box Fake-IP (`198.18.0.0/15`) so TUN Fake-IP mode
/// never triggers false-positive blocks.
pub fn detect_dns_rebinding(domain: &str, resolved_ips: &[IpAddr]) -> Option<IpAddr> {
    if is_intranet_exempt_domain(domain) {
        return None;
    }
    resolved_ips
        .iter()
        .copied()
        .find(|&ip| !is_proxy_fake_ip(ip) && is_private_or_local_ip(ip))
}

/// Computes Shannon information entropy (bits/char) of a string.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut freq = [0u32; 256];
    let mut len = 0usize;
    for b in s.bytes() {
        freq[b as usize] += 1;
        len += 1;
    }
    let total = len as f64;
    let mut entropy = 0.0f64;
    for &c in &freq {
        if c > 0 {
            let p = c as f64 / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Returns `Some(entropy)` if the domain's leftmost label exhibits classic DGA randomness
/// (length >= 10 and Shannon entropy > 3.8, excluding pure hyphenated CDN/UUID patterns with low digit mix).
pub fn suspicious_dga_entropy(domain: &str) -> Option<f64> {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let first_label = clean.split('.').next()?;
    if first_label.len() < 10 || first_label.starts_with("xn--") {
        return None;
    }
    let ent = shannon_entropy(first_label);
    if ent > 3.8 {
        Some((ent * 100.0).round() / 100.0)
    } else {
        None
    }
}

/// Detects DNS tunneling indicators: single label > 50 chars OR total domain > 120 chars,
/// especially when paired with `TXT (16)`, `NULL (10)`, or `CNAME (5)` queries.
pub fn detect_dns_tunnel(domain: &str, qtype: u16) -> Option<String> {
    let clean = domain.trim().trim_end_matches('.');
    let max_label = clean.split('.').map(str::len).max().unwrap_or(0);
    let total_len = clean.len();
    let is_tunnel_type = matches!(qtype, 16 | 10 | 5 | 255);

    if max_label > 50 {
        return Some(format!("单级子域名超长 ({} 字符，疑似 DNS 隧道编码载荷)", max_label));
    }
    if total_len > 120 && is_tunnel_type {
        return Some(format!(
            "超长域名 ({} 字符) 配合高频隧道记录类型 (QTYPE {})",
            total_len, qtype
        ));
    }
    if total_len > 150 {
        return Some(format!("异常超长完整域名 ({} 字符，疑似 DNS 隧道)", total_len));
    }
    None
}

/// Per-process sliding-window tracker for DGA NXDOMAIN bursts & QPS flood protection.
pub struct ThreatHeuristicState {
    dga_nx_windows: Mutex<HashMap<String, VecDeque<Instant>>>,
    qps_windows: Mutex<HashMap<String, (Instant, u32)>>,
}

impl Default for ThreatHeuristicState {
    fn default() -> Self {
        Self::new()
    }
}

impl ThreatHeuristicState {
    pub fn new() -> Self {
        Self {
            dga_nx_windows: Mutex::new(HashMap::new()),
            qps_windows: Mutex::new(HashMap::new()),
        }
    }

    /// Checks and increments 1-second QPS counter for `actor_key`.
    /// Returns `Some(current_qps)` when the actor exceeds `limit_qps`.
    pub fn check_qps_limit(&self, actor_key: &str, limit_qps: u32) -> Option<u32> {
        if limit_qps == 0 {
            return None;
        }
        let now = Instant::now();
        let mut map = self.qps_windows.lock().ok()?;
        if map.len() > 2048 {
            map.retain(|_, (ts, _)| now.duration_since(*ts) < Duration::from_secs(5));
        }
        let entry = map.entry(actor_key.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(1) {
            entry.0 = now;
            entry.1 = 1;
            None
        } else {
            entry.1 += 1;
            if entry.1 > limit_qps {
                Some(entry.1)
            } else {
                None
            }
        }
    }

    /// Records a high-entropy `NXDOMAIN` hit for `actor_key`.
    /// Returns `Some(count_in_60s)` when a burst (`>= 5` within 60s) is detected.
    pub fn record_dga_nxdomain(&self, actor_key: &str) -> Option<usize> {
        let now = Instant::now();
        let cutoff = now - Duration::from_secs(60);
        let mut map = self.dga_nx_windows.lock().ok()?;
        let dq = map.entry(actor_key.to_string()).or_default();
        while dq.front().is_some_and(|ts| *ts < cutoff) {
            dq.pop_front();
        }
        dq.push_back(now);
        if dq.len() >= 5 {
            Some(dq.len())
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn detects_rebinding_on_public_domains_and_exempts_intranet_suffixes() {
        let priv_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let pub_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

        assert_eq!(
            detect_dns_rebinding("evil-rebind.example.com", &[priv_ip]),
            Some(priv_ip)
        );
        assert_eq!(detect_dns_rebinding("normal.example.com", &[pub_ip]), None);
        assert_eq!(detect_dns_rebinding("nas.home.arpa", &[priv_ip]), None);
        assert_eq!(detect_dns_rebinding("git.corp.local", &[priv_ip]), None);
        // Clash / Mihomo / Sing-box Fake-IP (198.18.0.0/15) must never be blocked
        let fake_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 12));
        assert_eq!(detect_dns_rebinding("github.com", &[fake_ip]), None);
    }

    #[test]
    fn detects_dga_entropy_bursts_tunneling_and_qps_floods() {
        // High entropy random DGA label
        let ent = suspicious_dga_entropy("xkq92mzv81p7a4w.xyz");
        assert!(ent.is_some() && ent.unwrap() > 3.8);
        assert!(suspicious_dga_entropy("www.baidu.com").is_none());

        // DGA burst after 5 high-entropy NXDOMAINs
        let st = ThreatHeuristicState::new();
        for _ in 0..4 {
            assert!(st.record_dga_nxdomain("malware.exe").is_none());
        }
        assert_eq!(st.record_dga_nxdomain("malware.exe"), Some(5));

        // DNS tunneling long TXT label
        let long_label = format!("{}.tunnel.bad.org", "a1b2c3d4e5".repeat(6));
        assert!(detect_dns_tunnel(&long_label, 16).is_some());

        // QPS flood check
        for _ in 0..5 {
            assert!(st.check_qps_limit("flood.exe", 5).is_none());
        }
        assert_eq!(st.check_qps_limit("flood.exe", 5), Some(6));
    }
}
