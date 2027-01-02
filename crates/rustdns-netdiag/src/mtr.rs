//! Pure Rust driverless Win32 ICMP traceroute (MTR) and PMTU probing via `IcmpSendEcho2`.
//! Requires zero kernel drivers and zero Npcap installation.

use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs},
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

/// Single TTL probe result returned for each hop in a batch (IPv4 legacy shape).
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

/// Unified IPv4/IPv6 single TTL probe result for WinMTR Pro dual-stack tracing.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DualEchoReply {
    pub ttl: u8,
    pub ip: Option<String>,
    /// `"ipv4"` or `"ipv6"`
    pub family: String,
    pub ms: Option<f64>,
    pub status: u32,
    pub org: String,
    pub asn: Option<u32>,
    pub country: Option<String>,
}

/// Compact per-hop statistics payload passed to `analyze_mtr_hops` and stored in route history.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MtrHopSnapshot {
    pub ttl: u8,
    pub ip: Option<String>,
    #[serde(default)]
    pub org: String,
    pub sent: u32,
    pub received: u32,
    pub loss_percent: f64,
    pub avg_ms: Option<f64>,
    pub min_ms: Option<f64>,
    pub max_ms: Option<f64>,
    #[serde(default)]
    pub jitter_ms: Option<f64>,
    #[serde(default)]
    pub reached_destination: bool,
    #[serde(default)]
    pub route_changes: u32,
}

/// Automated route quality & intermediate ICMP rate-limit diagnosis.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MtrAnalysis {
    /// `"healthy" | "rate_limit_only" | "latency_jump" | "real_loss" | "incomplete"`
    pub verdict: String,
    pub summary: String,
    pub has_icmp_rate_limit_hint: bool,
    pub icmp_rate_limited_hops: Vec<u8>,
    pub real_dest_loss: bool,
    pub dest_loss_percent: Option<f64>,
    pub onset_loss_hop: Option<u8>,
    pub biggest_jump_hop: Option<u8>,
    pub biggest_jump_ms: Option<f64>,
    pub route_changed_hops: Vec<u8>,
    pub hints: Vec<String>,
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

/// Resolves a hostname or IPv6 literal into a unicast IPv6 destination.
pub fn resolve_ipv6(host: &str) -> Result<Ipv6Addr, String> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.is_empty() {
        return Err("请输入目标域名或 IPv6 地址".into());
    }
    let ip = if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
        v6
    } else {
        (trimmed, 0)
            .to_socket_addrs()
            .map_err(|e| format!("解析 IPv6 目标失败: {e}"))?
            .find_map(|a| match a.ip() {
                IpAddr::V6(v) => Some(v),
                IpAddr::V4(_) => None,
            })
            .ok_or_else(|| "未找到该目标的 AAAA / IPv6 地址".to_string())?
    };

    if ip.is_unspecified() || ip.is_multicast() {
        return Err("请使用合法的单播 IPv6 目标".into());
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

/// Executes a single synchronous Win32 `Icmp6SendEcho2` IPv6 probe with explicit Hop Limit (TTL).
#[cfg(windows)]
pub fn echo_ipv6(
    dst: Ipv6Addr,
    ttl: u8,
    payload_size: u16,
    timeout_ms: u32,
) -> Result<DualEchoReply, String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Foundation::{GetLastError, INVALID_HANDLE_VALUE},
        NetworkManagement::IpHelper::*,
        Networking::WinSock::{AF_INET6, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN6, SOCKADDR_IN6_0},
    };

    if ttl == 0 {
        return Err("TTL 必须大于 0".into());
    }
    unsafe {
        let handle = Icmp6CreateFile();
        if handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let src_addr = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: IN6_ADDR {
                u: IN6_ADDR_0 { Byte: [0u8; 16] },
            },
            Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
        };
        let dst_addr = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: IN6_ADDR {
                u: IN6_ADDR_0 {
                    Byte: dst.octets(),
                },
            },
            Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
        };
        let mut options = IP_OPTION_INFORMATION {
            Ttl: ttl,
            Tos: 0,
            Flags: 0,
            OptionsSize: 0,
            OptionsData: null_mut(),
        };
        let data = vec![b'6'; payload_size as usize];
        // Reply buffer must fit ICMPV6_ECHO_REPLY_LH + payload + 8-byte ICMP error + IO_STATUS_BLOCK
        let mut buf = vec![0u64; (payload_size as usize / 8) + 48];
        let now = Instant::now();
        let count = Icmp6SendEcho2(
            handle,
            null_mut(),
            None,
            null(),
            &src_addr,
            &dst_addr,
            data.as_ptr().cast(),
            payload_size,
            &mut options,
            buf.as_mut_ptr().cast(),
            (buf.len() * 8) as u32,
            timeout_ms.clamp(200, 4000),
        );
        let err = GetLastError();
        let elapsed = now.elapsed().as_secs_f64() * 1000.0;
        IcmpCloseHandle(handle);

        let reply = &*buf.as_ptr().cast::<ICMPV6_ECHO_REPLY_LH>();
        let status = if count == 0 { err } else { reply.Status };
        let valid = count > 0 && matches!(status, ICMP_SUCCESS | ICMP_TTL_EXPIRED_TRANSIT);
        let ip_str = if valid {
            let addr_words: [u16; 8] = reply.Address.sin6_addr;
            let mut octets = [0u8; 16];
            std::ptr::copy_nonoverlapping(
                addr_words.as_ptr().cast::<u8>(),
                octets.as_mut_ptr(),
                16,
            );
            Some(Ipv6Addr::from(octets).to_string())
        } else {
            None
        };
        Ok(DualEchoReply {
            ttl,
            ip: ip_str,
            family: "ipv6".into(),
            ms: valid.then_some(elapsed),
            status,
            org: String::new(),
            asn: None,
            country: None,
        })
    }
}

#[cfg(not(windows))]
pub fn echo_ipv6(
    _dst: Ipv6Addr,
    _ttl: u8,
    _payload_size: u16,
    _timeout_ms: u32,
) -> Result<DualEchoReply, String> {
    Err("Win32 ICMPv6 路由追踪仅支持 Windows 平台".into())
}

/// Probes a batch of `count` consecutive IPv6 Hop Limits starting at `start_ttl` in parallel,
/// attaching ASN / carrier metadata via the caller's lazy resolver.
pub fn probe_hop_batch_v6<F>(
    dst: Ipv6Addr,
    start_ttl: u8,
    count: u8,
    resolve_asn: F,
) -> Result<Vec<DualEchoReply>, String>
where
    F: Fn(IpAddr) -> Option<AsnInfo> + Sync,
{
    if !(1..=MAX_HOPS).contains(&start_ttl) {
        return Err("TTL 范围必须在 1..=30 之间".into());
    }
    let end_ttl = start_ttl.saturating_add(count.saturating_sub(1)).min(MAX_HOPS);
    let mut out = Vec::new();
    std::thread::scope(|scope| -> Result<(), String> {
        let tasks: Vec<_> = (start_ttl..=end_ttl)
            .map(|ttl| scope.spawn(move || echo_ipv6(dst, ttl, 32, DEFAULT_TIMEOUT_MS)))
            .collect();
        for job in tasks {
            let mut reply = job.join().map_err(|_| "ICMPv6 探测线程异常")??;
            if let Some(ip_str) = reply.ip.as_deref() {
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    if let Some(info) = resolve_asn(ip) {
                        reply.org = info.format_label();
                        reply.asn = info.asn;
                        reply.country = info.country;
                    }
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

/// Analyzes an ordered list of MTR hop statistics, intelligently separating genuine end-to-end
/// packet loss from intermediate router ICMP control-plane rate-limiting.
pub fn analyze_mtr_hops(hops: &[MtrHopSnapshot]) -> MtrAnalysis {
    let mut sorted: Vec<&MtrHopSnapshot> = hops.iter().collect();
    sorted.sort_by_key(|h| h.ttl);

    if sorted.is_empty() {
        return MtrAnalysis {
            verdict: "incomplete".into(),
            summary: "尚未采集到有效路由跳数".into(),
            has_icmp_rate_limit_hint: false,
            icmp_rate_limited_hops: vec![],
            real_dest_loss: false,
            dest_loss_percent: None,
            onset_loss_hop: None,
            biggest_jump_hop: None,
            biggest_jump_ms: None,
            route_changed_hops: vec![],
            hints: vec![],
        };
    }

    let last_responsive_idx = sorted
        .iter()
        .rposition(|h| h.received > 0 || h.reached_destination);
    let dest_hop = sorted
        .iter()
        .rev()
        .find(|h| h.reached_destination)
        .copied()
        .or_else(|| last_responsive_idx.map(|idx| sorted[idx]));

    let dest_loss = dest_hop.map(|h| (h.loss_percent * 10.0).round() / 10.0);
    let dest_healthy = dest_hop.is_some_and(|h| h.received > 0 && h.loss_percent <= 5.0);
    let real_dest_loss = dest_hop.is_some_and(|h| h.sent >= 2 && h.loss_percent > 5.0);

    let mut icmp_rate_limited_hops = Vec::new();
    let mut route_changed_hops = Vec::new();
    let mut biggest_jump_hop = None;
    let mut biggest_jump_ms: Option<f64> = None;
    let mut prev_avg: Option<f64> = None;

    for (idx, hop) in sorted.iter().enumerate() {
        if hop.route_changes > 0 {
            route_changed_hops.push(hop.ttl);
        }
        if let Some(avg) = hop.avg_ms {
            if let Some(prev) = prev_avg {
                let delta = avg - prev;
                if delta >= 25.0 && biggest_jump_ms.is_none_or(|best| delta > best) {
                    biggest_jump_ms = Some((delta * 10.0).round() / 10.0);
                    biggest_jump_hop = Some(hop.ttl);
                }
            }
            prev_avg = Some(avg);
        }

        // Intermediate hop ICMP rate-limiting check:
        // If this hop is before the final responsive/destination hop and exhibits high loss (>=20%)
        // or zero reply while a downstream hop (and destination if reached) stays <= 5% loss.
        let is_intermediate = last_responsive_idx.is_some_and(|last| idx < last);
        if is_intermediate && (hop.loss_percent >= 20.0 || (hop.sent >= 2 && hop.received == 0)) {
            let downstream_healthy = sorted[idx + 1..]
                .iter()
                .any(|down| down.received > 0 && down.loss_percent <= 5.0);
            if downstream_healthy && dest_healthy {
                icmp_rate_limited_hops.push(hop.ttl);
            }
        }
    }

    // Find onset hop for sustained loss propagating to destination
    let onset_loss_hop = if real_dest_loss {
        let end_idx = last_responsive_idx.unwrap_or(sorted.len() - 1);
        let mut onset = sorted[end_idx].ttl;
        for hop in sorted[..end_idx].iter().rev() {
            if hop.sent >= 2 && hop.loss_percent > 5.0 {
                onset = hop.ttl;
            } else if hop.received > 0 && hop.loss_percent <= 2.0 {
                break;
            }
        }
        Some(onset)
    } else {
        None
    };

    let mut hints = Vec::new();
    let has_rate_limit = !icmp_rate_limited_hops.is_empty();
    if has_rate_limit {
        let hop_list = icmp_rate_limited_hops
            .iter()
            .map(|t| format!("#{t}"))
            .collect::<Vec<_>>()
            .join("、");
        hints.push(format!(
            "中间节点 {hop_list} 出现探测丢包或无应答，但后续节点与终点保持低丢包（≤5%）。这通常是中间路由器控制平面限制 ICMP 应答，而非真实业务流量丢包。"
        ));
    }
    if real_dest_loss {
        let d_loss = dest_loss.unwrap_or(0.0);
        if let Some(onset) = onset_loss_hop {
            hints.push(format!(
                "终点实测存在持续丢包（{d_loss:.1}%），丢包趋势大致从第 #{onset} 跳起向下游延续，建议关注该区段或联系运营商排查。"
            ));
        } else {
            hints.push(format!(
                "终点存在 {d_loss:.1}% 丢包，建议结合多轮观测或切换 DNS / 线路验证。"
            ));
        }
    }
    if let (Some(jhop), Some(jms)) = (biggest_jump_hop, biggest_jump_ms) {
        hints.push(format!(
            "第 #{jhop} 跳延迟跃升 +{jms:.1} ms，可能是跨境/跨省出口或核心拥塞段。"
        ));
    }
    if !route_changed_hops.is_empty() {
        let changed = route_changed_hops
            .iter()
            .map(|t| format!("#{t}"))
            .collect::<Vec<_>>()
            .join("、");
        hints.push(format!(
            "第 {changed} 跳在追踪期间发生过路由节点 IP 变化（ECMP 负载均衡或动态绕路）。"
        ));
    }

    let (verdict, summary) = if dest_hop.is_none() {
        (
            "incomplete",
            "全部探测跳数均无回显，目标可能禁 Ping 或本地防火墙拦截 ICMP。".to_string(),
        )
    } else if real_dest_loss {
        (
            "real_loss",
            format!(
                "检测到真实终点丢包（{:.1}%）{}",
                dest_loss.unwrap_or(0.0),
                onset_loss_hop
                    .map(|h| format!("，起始约在第 #{h} 跳"))
                    .unwrap_or_default()
            ),
        )
    } else if has_rate_limit {
        (
            "rate_limit_only",
            "链路终点稳定，中间节点丢包属于 ICMP 应答限速（非真实业务丢包）".to_string(),
        )
    } else if let (Some(jhop), Some(jms)) = (biggest_jump_hop, biggest_jump_ms) {
        (
            "latency_jump",
            format!("链路无明显终点丢包，但第 #{jhop} 跳出现 +{jms:.1} ms 延迟阶跃"),
        )
    } else {
        (
            "healthy",
            format!(
                "链路稳定，终点无明显丢包{}",
                dest_hop
                    .and_then(|h| h.avg_ms)
                    .map(|ms| format!("（终点均值 {:.1} ms）", ms))
                    .unwrap_or_default()
            ),
        )
    };

    MtrAnalysis {
        verdict: verdict.into(),
        summary,
        has_icmp_rate_limit_hint: has_rate_limit,
        icmp_rate_limited_hops,
        real_dest_loss,
        dest_loss_percent: dest_loss,
        onset_loss_hop,
        biggest_jump_hop,
        biggest_jump_ms,
        route_changed_hops,
        hints,
    }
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

    #[test]
    fn resolve_ipv6_validates_literals() {
        assert!(resolve_ipv6("").is_err());
        assert!(resolve_ipv6("::").is_err());
        assert!(resolve_ipv6("ff02::1").is_err());
        assert_eq!(resolve_ipv6("::1").unwrap(), Ipv6Addr::LOCALHOST);
        assert_eq!(
            resolve_ipv6("[2001:4860:4860::8888]").unwrap(),
            "2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap()
        );
    }

    #[test]
    fn analyze_mtr_detects_icmp_rate_limiting_without_false_loss() {
        let hops = vec![
            MtrHopSnapshot {
                ttl: 1,
                ip: Some("192.168.1.1".into()),
                org: "LAN".into(),
                sent: 10,
                received: 10,
                loss_percent: 0.0,
                avg_ms: Some(1.2),
                min_ms: Some(1.0),
                max_ms: Some(2.0),
                jitter_ms: Some(0.2),
                reached_destination: false,
                route_changes: 0,
            },
            MtrHopSnapshot {
                ttl: 2,
                ip: Some("10.10.0.1".into()),
                org: "Core Router".into(),
                sent: 10,
                received: 3,
                loss_percent: 70.0,
                avg_ms: Some(12.0),
                min_ms: Some(10.0),
                max_ms: Some(15.0),
                jitter_ms: Some(1.0),
                reached_destination: false,
                route_changes: 0,
            },
            MtrHopSnapshot {
                ttl: 3,
                ip: None,
                org: String::new(),
                sent: 10,
                received: 0,
                loss_percent: 100.0,
                avg_ms: None,
                min_ms: None,
                max_ms: None,
                jitter_ms: None,
                reached_destination: false,
                route_changes: 0,
            },
            MtrHopSnapshot {
                ttl: 4,
                ip: Some("223.5.5.5".into()),
                org: "AS37963 Alibaba".into(),
                sent: 10,
                received: 10,
                loss_percent: 0.0,
                avg_ms: Some(18.5),
                min_ms: Some(16.0),
                max_ms: Some(21.0),
                jitter_ms: Some(0.8),
                reached_destination: true,
                route_changes: 0,
            },
        ];

        let analysis = analyze_mtr_hops(&hops);
        assert_eq!(analysis.verdict, "rate_limit_only");
        assert!(analysis.has_icmp_rate_limit_hint);
        assert_eq!(analysis.icmp_rate_limited_hops, vec![2, 3]);
        assert!(!analysis.real_dest_loss);
        assert!(analysis.hints.iter().any(|h| h.contains("限制 ICMP")));
    }

    #[test]
    fn analyze_mtr_detects_real_end_to_end_loss_and_latency_jump() {
        let hops = vec![
            MtrHopSnapshot {
                ttl: 1,
                ip: Some("192.168.1.1".into()),
                org: "LAN".into(),
                sent: 10,
                received: 10,
                loss_percent: 0.0,
                avg_ms: Some(2.0),
                min_ms: Some(1.5),
                max_ms: Some(3.0),
                jitter_ms: Some(0.3),
                reached_destination: false,
                route_changes: 0,
            },
            MtrHopSnapshot {
                ttl: 2,
                ip: Some("202.97.50.1".into()),
                org: "AS4134".into(),
                sent: 10,
                received: 7,
                loss_percent: 30.0,
                avg_ms: Some(145.0),
                min_ms: Some(130.0),
                max_ms: Some(170.0),
                jitter_ms: Some(12.0),
                reached_destination: false,
                route_changes: 2,
            },
            MtrHopSnapshot {
                ttl: 3,
                ip: Some("1.1.1.1".into()),
                org: "AS13335".into(),
                sent: 10,
                received: 7,
                loss_percent: 30.0,
                avg_ms: Some(152.0),
                min_ms: Some(140.0),
                max_ms: Some(175.0),
                jitter_ms: Some(10.0),
                reached_destination: true,
                route_changes: 0,
            },
        ];

        let analysis = analyze_mtr_hops(&hops);
        assert_eq!(analysis.verdict, "real_loss");
        assert!(analysis.real_dest_loss);
        assert!(!analysis.has_icmp_rate_limit_hint);
        assert_eq!(analysis.onset_loss_hop, Some(2));
        assert_eq!(analysis.biggest_jump_hop, Some(2));
        assert_eq!(analysis.route_changed_hops, vec![2]);
    }

    #[cfg(windows)]
    #[test]
    fn ipv6_loopback_echo_works_without_drivers() {
        let batch = probe_hop_batch_v6(Ipv6Addr::LOCALHOST, 1, 4, |_| {
            Some(AsnInfo {
                asn: Some(64512),
                org: "LocalhostV6".into(),
                country: Some("ZZ".into()),
            })
        })
        .unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].family, "ipv6");
        assert_eq!(batch[0].status, ICMP_SUCCESS);
        assert_eq!(batch[0].ip.as_deref(), Some("::1"));
        assert!(batch[0].ms.is_some());
        assert_eq!(batch[0].org, "AS64512 LocalhostV6");
    }
}
