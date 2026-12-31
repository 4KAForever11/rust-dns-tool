//! Pure Rust driverless Win32 ICMP traceroute (MTR) and PMTU probing via `IcmpSendEcho2`.
//! Requires zero kernel drivers and zero Npcap installation.

use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, Ipv4Addr, ToSocketAddrs},
    time::Instant,
};

pub const MAX_HOPS: u8 = 30;
pub const DEFAULT_TIMEOUT_MS: u32 = 900;
pub const ICMP_SUCCESS: u32 = 0;
pub const ICMP_PACKET_TOO_BIG: u32 = 11009;
pub const ICMP_REQ_TIMED_OUT: u32 = 11010;
pub const ICMP_TTL_EXPIRED_TRANSIT: u32 = 11013;

/// Metadata returned by a caller-supplied lazy GeoIP/ASN resolver.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AsnInfo {
    pub asn: Option<u32>,
    pub org: String,
    pub country: Option<String>,
}

impl AsnInfo {
    pub fn format_label(&self) -> String {
        match (self.asn, self.org.trim().is_empty()) {
            (Some(num), false) => format!("AS{num} {}", self.org.trim()),
            (Some(num), true) => format!("AS{num}"),
            (None, false) => self.org.trim().to_string(),
            (None, true) => String::new(),
        }
    }
}

/// Single TTL probe result returned for each hop in a batch.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EchoReply {
    pub ttl: u8,
    pub ip: Option<Ipv4Addr>,
    pub ms: Option<f64>,
    pub status: u32,
    pub org: String,
    pub asn: Option<u32>,
    pub country: Option<String>,
}

/// Aggregated statistics for a single hop across multiple MTR rounds.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HopStats {
    pub ttl: u8,
    pub ip: Option<Ipv4Addr>,
    pub org: String,
    pub asn: Option<u32>,
    pub country: Option<String>,
    pub sent: u32,
    pub received: u32,
    pub loss_percent: f64,
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub last_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    #[serde(skip)]
    sum_ms: f64,
    #[serde(skip)]
    diff_sum_ms: f64,
}

impl HopStats {
    pub fn new(ttl: u8) -> Self {
        Self {
            ttl,
            ip: None,
            org: String::new(),
            asn: None,
            country: None,
            sent: 0,
            received: 0,
            loss_percent: 0.0,
            min_ms: None,
            avg_ms: None,
            max_ms: None,
            last_ms: None,
            jitter_ms: None,
            sum_ms: 0.0,
            diff_sum_ms: 0.0,
        }
    }

    /// Incorporates one echo reply. If an intermediate hop changes IP address,
    /// statistics reset cleanly to avoid mixing two distinct routers.
    pub fn record(&mut self, reply: &EchoReply) {
        if let (Some(prev), Some(curr)) = (self.ip, reply.ip) {
            if prev != curr {
                *self = Self::new(self.ttl);
            }
        }
        self.sent += 1;
        if let (Some(ip), Some(ms)) = (reply.ip, reply.ms) {
            self.ip = Some(ip);
            if !reply.org.is_empty() {
                self.org = reply.org.clone();
            }
            if reply.asn.is_some() {
                self.asn = reply.asn;
            }
            if reply.country.is_some() {
                self.country = reply.country.clone();
            }
            if let Some(prev_last) = self.last_ms {
                self.diff_sum_ms += (ms - prev_last).abs();
            }
            self.received += 1;
            self.sum_ms += ms;
            self.last_ms = Some(ms);
            self.min_ms = Some(self.min_ms.map_or(ms, |m| m.min(ms)));
            self.max_ms = Some(self.max_ms.map_or(ms, |m| m.max(ms)));
            self.avg_ms = Some(self.sum_ms / self.received as f64);
            self.jitter_ms = if self.received > 1 {
                Some(self.diff_sum_ms / (self.received - 1) as f64)
            } else {
                None
            };
        }
        self.loss_percent = if self.sent == 0 {
            0.0
        } else {
            ((self.sent - self.received) as f64 / self.sent as f64) * 100.0
        };
    }
}

/// Path MTU & blackhole detection report.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PmtuReport {
    pub ip: Ipv4Addr,
    pub verdict: String,
    pub small: u32,
    pub large: Option<u32>,
    pub safe: Option<u32>,
    pub estimated_mtu: Option<u16>,
}

/// Resolves a hostname or IPv4 literal into a unicast IPv4 destination.
pub fn resolve_ipv4(host: &str) -> Result<Ipv4Addr, String> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err("请输入目标域名或 IPv4 地址".into());
    }
    let ip = if let Ok(v4) = trimmed.parse::<Ipv4Addr>() {
        v4
    } else {
        (trimmed, 0)
            .to_socket_addrs()
            .map_err(|e| format!("解析目标失败: {e}"))?
            .find_map(|a| match a.ip() {
                IpAddr::V4(v) => Some(v),
                IpAddr::V6(_) => None,
            })
            .ok_or_else(|| "未找到该目标的 IPv4 地址".to_string())?
    };

    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return Err("请使用合法的单播 IPv4 目标".into());
    }
    Ok(ip)
}

/// Executes a single synchronous Win32 `IcmpSendEcho2` probe with explicit TTL and DF flag.
#[cfg(windows)]
pub fn echo_ipv4(
    dst: Ipv4Addr,
    ttl: u8,
    payload_size: u16,
    dont_fragment: bool,
    timeout_ms: u32,
) -> Result<EchoReply, String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Foundation::{GetLastError, INVALID_HANDLE_VALUE},
        NetworkManagement::IpHelper::*,
    };

    if ttl == 0 {
        return Err("TTL 必须大于 0".into());
    }
    // Synchronous call: request/reply buffers stay valid until IcmpSendEcho2 returns.
    unsafe {
        let handle = IcmpCreateFile();
        if handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let options = IP_OPTION_INFORMATION {
            Ttl: ttl,
            Tos: 0,
            Flags: if dont_fragment { 2 } else { 0 },
            OptionsSize: 0,
            OptionsData: null_mut(),
        };
        let data = vec![b'R'; payload_size as usize];
        let mut buf = vec![0u64; (payload_size as usize / 8) + 32];
        let now = Instant::now();
        let count = IcmpSendEcho2(
            handle,
            null_mut(),
            None,
            null(),
            u32::from_ne_bytes(dst.octets()),
            data.as_ptr().cast(),
            payload_size,
            &options,
            buf.as_mut_ptr().cast(),
            (buf.len() * 8) as u32,
            timeout_ms.clamp(200, 4000),
        );
        let err = GetLastError();
        let elapsed = now.elapsed().as_secs_f64() * 1000.0;
        IcmpCloseHandle(handle);

        let reply = &*buf.as_ptr().cast::<ICMP_ECHO_REPLY>();
        let status = if count == 0 { err } else { reply.Status };
        let valid = count > 0 && matches!(status, ICMP_SUCCESS | ICMP_TTL_EXPIRED_TRANSIT);
        Ok(EchoReply {
            ttl,
            status,
            ip: valid.then(|| Ipv4Addr::from(reply.Address.to_ne_bytes())),
            ms: valid.then_some(elapsed),
            org: String::new(),
            asn: None,
            country: None,
        })
    }
}

#[cfg(not(windows))]
pub fn echo_ipv4(
    _dst: Ipv4Addr,
    _ttl: u8,
    _payload_size: u16,
    _dont_fragment: bool,
    _timeout_ms: u32,
) -> Result<EchoReply, String> {
    Err("Win32 ICMP 路由追踪仅支持 Windows 平台".into())
}

/// Probes a batch of `count` consecutive TTLs starting at `start_ttl` in parallel,
/// attaching ASN / carrier metadata via the caller's lazy resolver.
pub fn probe_hop_batch<F>(
    dst: Ipv4Addr,
    start_ttl: u8,
    count: u8,
    resolve_asn: F,
) -> Result<Vec<EchoReply>, String>
where
    F: Fn(Ipv4Addr) -> Option<AsnInfo> + Sync,
{
    if !(1..=MAX_HOPS).contains(&start_ttl) {
        return Err("TTL 范围必须在 1..=30 之间".into());
    }
    let end_ttl = start_ttl.saturating_add(count.saturating_sub(1)).min(MAX_HOPS);
    let mut out = Vec::new();
    std::thread::scope(|scope| -> Result<(), String> {
        let tasks: Vec<_> = (start_ttl..=end_ttl)
            .map(|ttl| scope.spawn(move || echo_ipv4(dst, ttl, 32, false, DEFAULT_TIMEOUT_MS)))
            .collect();
        for job in tasks {
            let mut reply = job.join().map_err(|_| "ICMP 探测线程异常")??;
            if let Some(ip) = reply.ip {
                if let Some(info) = resolve_asn(ip) {
                    reply.org = info.format_label();
                    reply.asn = info.asn;
                    reply.country = info.country;
                }
            }
            let reached = reply.status == ICMP_SUCCESS;
            out.push(reply);
            if reached {
                break;
            }
        }
        Ok(())
    })?;
    Ok(out)
}

/// Performs DF-bit Path MTU & PMTU blackhole discovery without changing NIC settings.
pub fn probe_pmtu(host: &str) -> Result<PmtuReport, String> {
    let dst = resolve_ipv4(host)?;
    let probe = |size: u16| -> Result<u32, String> {
        let first = echo_ipv4(dst, 128, size, true, DEFAULT_TIMEOUT_MS)?;
        if first.status == ICMP_REQ_TIMED_OUT {
            Ok(echo_ipv4(dst, 128, size, true, DEFAULT_TIMEOUT_MS)?.status)
        } else {
            Ok(first.status)
        }
    };

    let small = probe(32)?;
    let mut large = None;
    let mut safe = None;
    let mut estimated_mtu = None;

    let verdict = if small != ICMP_SUCCESS {
        "小包无回显，目标可能禁 Ping，无法判定".to_string()
    } else {
        let code = probe(1472)?;
        large = Some(code);
        match code {
            ICMP_SUCCESS => {
                estimated_mtu = Some(1500);
                "1500 字节 DF 回显正常（无 PMTU 黑洞）".to_string()
            }
            ICMP_PACKET_TOO_BIG => {
                // Binary search payload between 548 (MTU 576) and 1471 (MTU 1499)
                let mut lo: u16 = 548;
                let mut hi: u16 = 1471;
                let mut best: u16 = 548;
                while lo <= hi {
                    let mid = lo + (hi - lo) / 2;
                    if probe(mid).unwrap_or(ICMP_REQ_TIMED_OUT) == ICMP_SUCCESS {
                        best = mid;
                        lo = mid + 1;
                    } else {
                        if mid == 0 {
                            break;
                        }
                        hi = mid - 1;
                    }
                }
                estimated_mtu = Some(best + 28);
                format!(
                    "路径要求分片，实测最大有效 MTU 约 {} 字节（低于 1500）",
                    best + 28
                )
            }
            ICMP_REQ_TIMED_OUT => {
                let mid = probe(1252)?;
                safe = Some(mid);
                if mid == ICMP_SUCCESS {
                    estimated_mtu = Some(1280);
                    "疑似 PMTU 黑洞：1280 字节可达，1500 字节大包持续超时".to_string()
                } else {
                    "大包无回显，可能被中间策略过滤，无法确认黑洞".to_string()
                }
            }
            _ => format!("目标返回 ICMP 状态码 {code}，无法判定"),
        }
    };

    Ok(PmtuReport {
        ip: dst,
        verdict,
        small,
        large,
        safe,
        estimated_mtu,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_and_non_unicast_targets() {
        assert!(resolve_ipv4("").is_err());
        assert!(resolve_ipv4("0.0.0.0").is_err());
        assert!(resolve_ipv4("224.0.0.1").is_err());
        assert!(resolve_ipv4("255.255.255.255").is_err());
        assert_eq!(resolve_ipv4("127.0.0.1").unwrap(), Ipv4Addr::LOCALHOST);
    }

    #[test]
    fn hop_stats_computes_loss_jitter_and_resets_on_route_change() {
        let mut hop = HopStats::new(3);
        let mk = |ip: Option<Ipv4Addr>, ms: Option<f64>| EchoReply {
            ttl: 3,
            ip,
            ms,
            status: if ip.is_some() { ICMP_TTL_EXPIRED_TRANSIT } else { ICMP_REQ_TIMED_OUT },
            org: "AS4134 ChinaNet".into(),
            asn: Some(4134),
            country: Some("CN".into()),
        };

        hop.record(&mk(Some(Ipv4Addr::new(10, 0, 0, 1)), Some(10.0)));
        hop.record(&mk(Some(Ipv4Addr::new(10, 0, 0, 1)), Some(20.0)));
        hop.record(&mk(None, None));
        assert_eq!(hop.sent, 3);
        assert_eq!(hop.received, 2);
        assert!((hop.loss_percent - 33.333).abs() < 0.1);
        assert_eq!(hop.min_ms, Some(10.0));
        assert_eq!(hop.max_ms, Some(20.0));
        assert_eq!(hop.avg_ms, Some(15.0));
        assert_eq!(hop.jitter_ms, Some(10.0));

        // Route change to another router IP resets stats cleanly
        hop.record(&mk(Some(Ipv4Addr::new(10, 0, 0, 2)), Some(8.0)));
        assert_eq!(hop.sent, 1);
        assert_eq!(hop.received, 1);
        assert_eq!(hop.ip, Some(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(hop.min_ms, Some(8.0));
        assert_eq!(hop.jitter_ms, None);
    }

    #[cfg(windows)]
    #[test]
    fn loopback_echo_and_pmtu_work_without_drivers() {
        let batch = probe_hop_batch(Ipv4Addr::LOCALHOST, 1, 4, |_| {
            Some(AsnInfo {
                asn: Some(64512),
                org: "Localhost".into(),
                country: Some("ZZ".into()),
            })
        })
        .unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].status, ICMP_SUCCESS);
        assert!(batch[0].ms.is_some());
        assert_eq!(batch[0].org, "AS64512 Localhost");

        let pmtu = probe_pmtu("127.0.0.1").unwrap();
        assert_eq!(pmtu.small, ICMP_SUCCESS);
        assert_eq!(pmtu.large, Some(ICMP_SUCCESS));
        assert_eq!(pmtu.estimated_mtu, Some(1500));
    }
}
