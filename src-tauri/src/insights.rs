use super::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{fs, net::Ipv4Addr, time::Duration};
#[tauri::command]
pub async fn trace_path(
    state: State<'_, AppState>,
    domain: String,
    v6: bool,
    process: String,
    draft: String,
    live: bool,
) -> Result<Value, String> {
    let lp = state.local_proxy.clone();
    let qt = if v6 { RecordType::Aaaa } else { RecordType::A };
    let d = dns_protocol::normalize_query_domain(&domain, qt)
        .map_err(|e| e.to_string())?
        .to_ascii_lowercase();
    if draft.len() > 16384 {
        return Err("模拟规则过长".into());
    }
    let copy = lp.clone();
    let name = d.clone();
    let steps = tokio::task::spawn_blocking(move || {
        copy.explain(&name, v6, &process, if live { "" } else { &draft })
    })
    .await
    .map_err(|e| e.to_string())?;
    let route = NetworkRoute::detect();
    let mut result = json!({"steps":steps,"actual":null});
    if live {
        if lp.is_running() {
            let mut local = lp.live_trace(&d, qt).await?;
            local["steps"] = result["steps"].take();
            result = local;
        } else {
            let adapters = windows_net::list_adapters()?;
            let selected = state.selected_adapter.lock().ok().and_then(|x| x.clone());
            let a = adapters
                .iter()
                .find(|a| a.connected && Some(&a.name) == selected.as_ref())
                .or_else(|| {
                    adapters
                        .iter()
                        .find(|a| a.connected && a.gateway_ip.is_some())
                });
            let private = rustdns_core::proxy_router::is_intranet_domain(&d);
            let actual = if !private && (route.active() || a.is_some_and(|a| a.doh_enabled)) {
                encrypted(&route, &d, qt).await
            } else {
                let a = a.ok_or("未找到活动网卡")?;
                if a.doh_enabled {
                    return Err("已启用加密 DNS，内网域名请使用本地代理".into());
                }
                let ip = a.ipv4_dns.first().ok_or("网卡未配置 IPv4 DNS")?;
                match direct(ip, &d, qt).await {
                    Ok((r, ms, kind)) => Ok(format_answer(&format!("{ip} · {kind}"), r, ms)),
                    Err(err) if !private => encrypted(&route, &d, qt)
                        .await
                        .map(|x| format!("{ip} · {err}。改用 {x}"))
                        .map_err(|e| format!("{err} · {e}")),
                    Err(err) => Err(err),
                }
            };
            result["actual"] = json!(actual.unwrap_or_else(|e| e));
        }
    }
    result["route"] = json!(route.label());
    Ok(result)
}

struct NetworkRoute {
    proxy: Option<String>,
    tun: Vec<String>,
    locked: bool,
}
impl NetworkRoute {
    fn detect() -> Self {
        Self {
            locked: rustdns_win::anti_leak::get_anti_leak_status(vec![]).locked,
            proxy: windows_net::read_system_proxy(),
            tun: windows_net::detect_active_vpn_or_tun_adapters(),
        }
    }
    fn active(&self) -> bool {
        self.locked || self.proxy.is_some() || !self.tun.is_empty()
    }
    fn label(&self) -> String {
        let mut parts = Vec::new();
        if let Some(proxy) = &self.proxy {
            let addr = reqwest::Url::parse(proxy)
                .ok()
                .map(|u| {
                    format!(
                        "{}:{}",
                        u.host_str().unwrap_or(""),
                        u.port_or_known_default().unwrap_or(0)
                    )
                })
                .unwrap_or_default();
            parts.push(format!("系统代理 {addr}"));
        }
        if !self.tun.is_empty() {
            parts.push(format!("TUN / VPN 活跃 · {}", self.tun.join("、")))
        }
        if self.locked {
            parts.push("防泄漏严格锁已启用 · 外部 53 端口受限".into())
        }
        if parts.is_empty() {
            "未检测到系统代理或 TUN".into()
        } else {
            parts.join(" · ")
        }
    }
}
type Answer = dns_protocol::ParsedDnsResponse;
fn format_answer(label: &str, r: Answer, ms: f64) -> String {
    format!(
        "{label} · {ms:.1} ms · {} · {}",
        r.rcode_name,
        r.records
            .into_iter()
            .map(|x| x.value)
            .collect::<Vec<_>>()
            .join(" / ")
    )
}
async fn doh(
    route: &NetworkRoute,
    host: &str,
    address: &str,
    d: &str,
    qt: RecordType,
) -> Result<(Answer, f64), String> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(4));
    if let Some(proxy) = &route.proxy {
        builder = builder.proxy(reqwest::Proxy::all(proxy).map_err(|_| "代理地址无效")?);
    } else {
        builder = builder.resolve(host, address.parse().map_err(|_| "DoH 地址无效")?);
    }
    let client = builder.build().map_err(|e| e.to_string())?;
    dns_protocol::query_doh(
        &client,
        &format!("https://{host}/dns-query"),
        d,
        qt,
        Duration::from_secs(4),
    )
    .await
    .map_err(|e| e.to_string())
}
async fn encrypted(route: &NetworkRoute, d: &str, qt: RecordType) -> Result<String, String> {
    let mut errors = vec![];
    for (host, address) in [
        ("dns.alidns.com", "223.5.5.5:443"),
        ("dns.google", "8.8.8.8:443"),
    ] {
        match doh(route, host, address, d, qt).await {
            Ok((r, ms)) => {
                return Ok(format_answer(
                    &format!(
                        "{} · {host} DoH",
                        if route.proxy.is_some() {
                            "经系统代理"
                        } else {
                            "系统路由"
                        }
                    ),
                    r,
                    ms,
                ))
            }
            Err(e) => errors.push(format!("{host} · {e}")),
        }
    }
    Err(errors.join(" / "))
}
async fn direct(ip: &str, d: &str, qt: RecordType) -> Result<(Answer, f64, &'static str), String> {
    let addr = ip.parse().map_err(|_| "DNS 地址无效")?;
    let timeout = Duration::from_millis(1800);
    match dns_protocol::query_udp(addr, 53, d, qt, timeout).await {
        Ok((r, t)) if !r.truncated => Ok((r, t, "UDP")),
        udp => dns_protocol::query_tcp(addr, 53, d, qt, timeout)
            .await
            .map(|(r, t)| (r, t, "TCP"))
            .map_err(|e| {
                format!(
                    "UDP {} · TCP {e}",
                    udp.err().map(|e| e.to_string()).unwrap_or("截断".into())
                )
            }),
    }
}
fn default_min_success_rate() -> u32 {
    90
}
fn default_max_latency_ms() -> u32 {
    120
}
fn default_max_switches_per_day() -> u32 {
    6
}
fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Plan {
    pub mode: String,
    #[serde(default)]
    pub primary: String,
    #[serde(default)]
    pub backup: String,
    /// Multi-candidate DNS list (2..=10 unique external IPv4 servers).
    /// Auto-migrates legacy `primary` + `backup` when omitted.
    #[serde(default)]
    pub candidates: Vec<String>,
    pub minutes: i64,
    pub count: usize,
    pub cooldown: i64,
    pub gain: u32,
    #[serde(default = "default_min_success_rate")]
    pub min_success_rate: u32,
    #[serde(default = "default_max_latency_ms")]
    pub max_latency_ms: u32,
    #[serde(default = "default_max_switches_per_day")]
    pub max_switches_per_day: u32,
    #[serde(default = "default_true")]
    pub auto_recover_primary: bool,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            mode: "manual".into(),
            primary: "223.5.5.5".into(),
            backup: "119.29.29.29".into(),
            candidates: vec![
                "223.5.5.5".into(),
                "119.29.29.29".into(),
                "180.76.76.76".into(),
            ],
            minutes: 15,
            count: 3,
            cooldown: 60,
            gain: 30,
            min_success_rate: default_min_success_rate(),
            max_latency_ms: default_max_latency_ms(),
            max_switches_per_day: default_max_switches_per_day(),
            auto_recover_primary: true,
        }
    }
}

impl Plan {
    /// Normalizes `candidates` <-> legacy `primary`/`backup` seamlessly for both v4.3 and v4.4 JSON.
    pub fn normalize(&mut self) {
        let mut list: Vec<String> = Vec::new();
        for ip in self.candidates.drain(..) {
            let trimmed = ip.trim().to_string();
            if !trimmed.is_empty() && !list.contains(&trimmed) {
                list.push(trimmed);
            }
        }
        if list.is_empty() {
            let p = self.primary.trim().to_string();
            let b = self.backup.trim().to_string();
            if !p.is_empty() {
                list.push(p);
            }
            if !b.is_empty() && !list.contains(&b) {
                list.push(b);
            }
        }
        if let Some(first) = list.first() {
            self.primary = first.clone();
        }
        if let Some(second) = list.get(1) {
            self.backup = second.clone();
        }
        self.candidates = list;
    }

    pub fn effective_candidates(&self) -> Vec<String> {
        let mut clone = self.clone();
        clone.normalize();
        clone.candidates
    }

    pub fn validate(&self) -> Result<(), String> {
        let candidates = self.effective_candidates();
        if !matches!(self.mode.as_str(), "manual" | "recommend" | "auto")
            || !(2..=10).contains(&candidates.len())
            || !(1..=1440).contains(&self.minutes)
            || !(2..=10).contains(&self.count)
            || !(1..=1440).contains(&self.cooldown)
            || !(1..=1000).contains(&self.gain)
            || !(50..=100).contains(&self.min_success_rate)
            || !(20..=2000).contains(&self.max_latency_ms)
            || !(1..=50).contains(&self.max_switches_per_day)
        {
            return Err("请检查 2–10 个候选 DNS 地址和阈值范围".into());
        }
        let mut seen = std::collections::HashSet::new();
        for ip in &candidates {
            if !seen.insert(ip.as_str()) {
                return Err(format!("候选 DNS 地址重复: {ip}"));
            }
            let x = ip
                .parse::<Ipv4Addr>()
                .map_err(|_| format!("请输入有效的 IPv4 地址: {ip}"))?;
            if x.is_loopback() || x.is_multicast() || x.is_unspecified() || x.is_broadcast() {
                return Err(format!("请选择有效的外部 DNS: {ip}"));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sample {
    #[serde(default)]
    pub details: String,
    #[serde(default)]
    pub skipped: bool,
    #[serde(default)]
    pub eligible: bool,
    pub time: i64,
    #[serde(default)]
    pub primary: Option<u32>,
    #[serde(default)]
    pub backup: Option<u32>,
    #[serde(default)]
    pub latencies: std::collections::HashMap<String, Option<u32>>,
}

impl Sample {
    pub fn latency_of(&self, ip: &str, plan: &Plan) -> Option<u32> {
        if let Some(val) = self.latencies.get(ip) {
            return *val;
        }
        if ip == plan.primary {
            return self.primary;
        }
        if ip == plan.backup {
            return self.backup;
        }
        None
    }

    pub fn has_record_for(&self, ip: &str, plan: &Plan) -> bool {
        self.latencies.contains_key(ip) || ip == plan.primary || ip == plan.backup
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SwitchRecord {
    pub time: i64,
    pub from_ip: String,
    pub to_ip: String,
    pub from_ms: Option<u32>,
    pub to_ms: Option<u32>,
    pub reason: String,
    pub automatic: bool,
    pub recovered_primary: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Profile {
    pub plan: Plan,
    pub rows: Vec<Sample>,
    pub last: i64,
    pub message: String,
    pub notified: String,
    #[serde(default)]
    pub switches: Vec<SwitchRecord>,
    #[serde(default)]
    pub preferred_primary: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimeSlotQuality {
    /// "dawn" (00-06) | "morning" (06-12) | "daytime" (12-18) | "peak" (18-24)
    pub id: String,
    pub label: String,
    pub hours_range: String,
    pub samples: usize,
    pub ok_samples: usize,
    pub success_rate: f64,
    pub avg_ms: Option<f64>,
    pub p95_ms: Option<f64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CandidateQualityStats {
    pub ip: String,
    pub rank: usize,
    pub samples: usize,
    pub ok_samples: usize,
    pub fail_samples: usize,
    pub success_rate: f64,
    pub avg_ms: Option<f64>,
    pub p50_ms: Option<f64>,
    /// Only computed when `ok_samples >= 5` to avoid misleading tail percentiles.
    pub p95_ms: Option<f64>,
    pub outage_minutes: u64,
    pub health_score: f64,
    pub peak_degraded: bool,
    pub slots: Vec<TimeSlotQuality>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LongTermAnalytics {
    pub window_hours: i64,
    pub total_samples: usize,
    pub switches_last_24h: u32,
    pub max_switches_per_day: u32,
    pub candidates: Vec<CandidateQualityStats>,
    pub congestion_alerts: Vec<String>,
    pub summary: String,
    pub recommended_ip: Option<String>,
}

fn slot_for_timestamp(ts: i64) -> (&'static str, &'static str, &'static str) {
    use chrono::{TimeZone, Timelike};
    let hour = chrono::Local
        .timestamp_opt(ts, 0)
        .single()
        .map(|dt| dt.hour())
        .unwrap_or(12);
    match hour {
        0..=5 => ("dawn", "凌晨", "00:00–06:00"),
        6..=11 => ("morning", "早晨", "06:00–12:00"),
        12..=17 => ("daytime", "白天", "12:00–18:00"),
        _ => ("peak", "晚高峰", "18:00–24:00"),
    }
}

fn percentile_u32(sorted: &[u32], pct: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let idx = (((sorted.len() - 1) as f64) * pct).ceil() as usize;
    Some(sorted[idx.min(sorted.len() - 1)] as f64)
}

pub fn switches_in_last_24h(p: &Profile, now: i64) -> u32 {
    p.switches
        .iter()
        .filter(|s| s.automatic && now.saturating_sub(s.time) <= 24 * 3600)
        .count() as u32
}

pub fn compute_long_term_analytics(
    p: &Profile,
    window_hours: i64,
    now: i64,
) -> LongTermAnalytics {
    let hours = match window_hours {
        24 => 24,
        720 => 720,
        _ => 168,
    };
    let cutoff = now.saturating_sub(hours * 3600);
    let candidates = p.plan.effective_candidates();
    let in_window: Vec<&Sample> = p
        .rows
        .iter()
        .filter(|s| !s.skipped && s.time >= cutoff)
        .collect();

    let slot_defs = [
        ("dawn", "凌晨", "00:00–06:00"),
        ("morning", "早晨", "06:00–12:00"),
        ("daytime", "白天", "12:00–18:00"),
        ("peak", "晚高峰", "18:00–24:00"),
    ];

    let mut stats: Vec<CandidateQualityStats> = Vec::with_capacity(candidates.len());
    for ip in &candidates {
        let mut all_ok: Vec<u32> = Vec::new();
        let mut total = 0usize;
        let mut fails = 0usize;
        let mut slot_vals: std::collections::HashMap<&'static str, (usize, Vec<u32>)> =
            slot_defs.iter().map(|(id, _, _)| (*id, (0, Vec::new()))).collect();

        for s in &in_window {
            if !s.has_record_for(ip, &p.plan) {
                continue;
            }
            total += 1;
            let (slot_id, _, _) = slot_for_timestamp(s.time);
            let entry = slot_vals.entry(slot_id).or_insert((0, Vec::new()));
            entry.0 += 1;
            if let Some(ms) = s.latency_of(ip, &p.plan) {
                all_ok.push(ms);
                entry.1.push(ms);
            } else {
                fails += 1;
            }
        }

        all_ok.sort_unstable();
        let ok_count = all_ok.len();
        let success_rate = if total > 0 {
            ((ok_count as f64 / total as f64) * 1000.0).round() / 10.0
        } else {
            0.0
        };
        let avg_ms = if ok_count > 0 {
            Some(
                ((all_ok.iter().map(|&v| v as f64).sum::<f64>() / ok_count as f64) * 10.0).round()
                    / 10.0,
            )
        } else {
            None
        };
        let p50_ms = percentile_u32(&all_ok, 0.50);
        let p95_ms = if ok_count >= 5 {
            percentile_u32(&all_ok, 0.95)
        } else {
            None
        };
        let outage_minutes = (fails as u64).saturating_mul(p.plan.minutes.max(1) as u64);

        let mut slots = Vec::with_capacity(4);
        for (id, label, range) in slot_defs {
            let (st_total, mut vals) = slot_vals.remove(id).unwrap_or((0, Vec::new()));
            vals.sort_unstable();
            let st_ok = vals.len();
            let st_rate = if st_total > 0 {
                ((st_ok as f64 / st_total as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
            let st_avg = if st_ok > 0 {
                Some(
                    ((vals.iter().map(|&v| v as f64).sum::<f64>() / st_ok as f64) * 10.0).round()
                        / 10.0,
                )
            } else {
                None
            };
            let st_p95 = if st_ok >= 5 {
                percentile_u32(&vals, 0.95)
            } else {
                None
            };
            slots.push(TimeSlotQuality {
                id: id.to_string(),
                label: label.to_string(),
                hours_range: range.to_string(),
                samples: st_total,
                ok_samples: st_ok,
                success_rate: st_rate,
                avg_ms: st_avg,
                p95_ms: st_p95,
            });
        }

        // Detect periodic evening-peak congestion (18-24 vs 12-18 or 06-12 baseline)
        let day_slot = slots
            .iter()
            .find(|s| s.id == "daytime" && s.ok_samples >= 2)
            .or_else(|| slots.iter().find(|s| s.id == "morning" && s.ok_samples >= 2));
        let peak_slot = slots.iter().find(|s| s.id == "peak" && s.samples >= 2);
        let peak_degraded = match (day_slot, peak_slot) {
            (Some(day), Some(peak)) => {
                let lat_jump = match (day.avg_ms, peak.avg_ms) {
                    (Some(d), Some(pk)) => pk >= d * 1.6 && (pk - d) >= 15.0,
                    _ => false,
                };
                let rate_drop = day.success_rate - peak.success_rate >= 10.0;
                lat_jump || rate_drop
            }
            _ => false,
        };

        let lat_score = avg_ms
            .map(|ms| (100.0 * (-ms / 95.0).exp()).clamp(0.0, 100.0))
            .unwrap_or(0.0);
        let peak_penalty = if peak_degraded { 8.0 } else { 0.0 };
        let health_score = if total == 0 {
            0.0
        } else {
            ((success_rate * 0.60 + lat_score * 0.40 - peak_penalty).clamp(0.0, 100.0) * 10.0)
                .round()
                / 10.0
        };

        stats.push(CandidateQualityStats {
            ip: ip.clone(),
            rank: 0,
            samples: total,
            ok_samples: ok_count,
            fail_samples: fails,
            success_rate,
            avg_ms,
            p50_ms,
            p95_ms,
            outage_minutes,
            health_score,
            peak_degraded,
            slots,
        });
    }

    stats.sort_by(|a, b| {
        b.health_score
            .total_cmp(&a.health_score)
            .then_with(|| {
                a.avg_ms
                    .unwrap_or(f64::INFINITY)
                    .total_cmp(&b.avg_ms.unwrap_or(f64::INFINITY))
            })
    });
    for (idx, item) in stats.iter_mut().enumerate() {
        item.rank = idx + 1;
    }

    let window_label = match hours {
        24 => "最近 24 小时",
        720 => "最近 30 天",
        _ => "最近 7 天",
    };

    let mut congestion_alerts = Vec::new();
    let best_peak = stats
        .iter()
        .filter_map(|c| {
            let pk = c.slots.iter().find(|s| s.id == "peak")?;
            if pk.ok_samples >= 2 && pk.success_rate >= p.plan.min_success_rate as f64 {
                Some((c.ip.as_str(), pk.avg_ms?))
            } else {
                None
            }
        })
        .min_by(|a, b| a.1.total_cmp(&b.1));

    for c in &stats {
        if c.peak_degraded {
            let day_ms = c
                .slots
                .iter()
                .find(|s| s.id == "daytime")
                .and_then(|s| s.avg_ms)
                .or_else(|| {
                    c.slots
                        .iter()
                        .find(|s| s.id == "morning")
                        .and_then(|s| s.avg_ms)
                });
            let peak_ms = c
                .slots
                .iter()
                .find(|s| s.id == "peak")
                .and_then(|s| s.avg_ms);
            let mut alert = match (day_ms, peak_ms) {
                (Some(d), Some(pk)) => format!(
                    "{window_label}，{} 白天平均延迟 {:.1} ms，晚高峰升至 {:.1} ms（疑似周期性拥堵）",
                    c.ip, d, pk
                ),
                _ => format!("{window_label}，{} 在晚高峰时段出现明显成功率下降", c.ip),
            };
            if let Some((alt_ip, alt_ms)) = best_peak {
                if alt_ip != c.ip {
                    alert.push_str(&format!(
                        "；{} 晚高峰稳定在 {:.1} ms，建议晚高峰优先使用 {}。",
                        alt_ip, alt_ms, alt_ip
                    ));
                }
            }
            congestion_alerts.push(alert);
        }
    }

    let recommended_ip = stats
        .iter()
        .find(|c| {
            c.samples > 0
                && c.success_rate >= p.plan.min_success_rate as f64
                && c.avg_ms.is_some_and(|ms| ms <= p.plan.max_latency_ms as f64)
        })
        .or_else(|| stats.iter().find(|c| c.ok_samples > 0))
        .map(|c| c.ip.clone());

    let summary = if in_window.is_empty() {
        format!("{window_label}暂无有效采样记录，点击「立即测一次」或开启周期监测即可累积长期质量曲线。")
    } else if !congestion_alerts.is_empty() {
        congestion_alerts[0].clone()
    } else if let Some(top) = stats.first().filter(|c| c.ok_samples > 0) {
        format!(
            "{window_label}共采集 {} 次样本，综合最稳为 {}（健康分 {:.0} · 成功率 {:.1}% · 均值 {:.1} ms · 故障 {} 分钟）。",
            in_window.len(),
            top.ip,
            top.health_score,
            top.success_rate,
            top.avg_ms.unwrap_or(0.0),
            top.outage_minutes
        )
    } else {
        format!("{window_label}共采集 {} 次样本，但全部候选均未返回有效应答。", in_window.len())
    };

    LongTermAnalytics {
        window_hours: hours,
        total_samples: in_window.len(),
        switches_last_24h: switches_in_last_24h(p, now),
        max_switches_per_day: p.plan.max_switches_per_day,
        candidates: stats,
        congestion_alerts,
        summary,
        recommended_ip,
    }
}

/// Evaluates whether a switch (failover, faster candidate, or gradual primary recovery)
/// should be recommended or applied across 2–10 candidates.
/// Returns `(target_ip, reason, is_primary_recovery, current_avg_ms, target_avg_ms)`.
pub fn pick_candidate(
    p: &Profile,
    now: i64,
    current_ip: &str,
) -> Option<(String, String, bool, Option<u32>, Option<u32>)> {
    let c = &p.plan;
    let candidates = c.effective_candidates();
    if candidates.len() < 2 || p.rows.len() < c.count || now - p.last < c.cooldown * 60 {
        return None;
    }
    let recent = &p.rows[..c.count];
    if now - recent.last()?.time > c.minutes * 60 * (c.count as i64 + 1) {
        return None;
    }
    if !recent.iter().all(|s| s.eligible) {
        return None;
    }

    let avg_of = |ip: &str| -> (usize, Option<u32>) {
        let vals: Vec<u32> = recent
            .iter()
            .filter_map(|s| s.latency_of(ip, c))
            .collect();
        let ok = vals.len();
        let avg = if ok > 0 {
            Some((vals.iter().map(|&v| v as u64).sum::<u64>() / ok as u64) as u32)
        } else {
            None
        };
        (ok, avg)
    };

    let (cur_ok, cur_avg) = avg_of(current_ip);
    let cur_success_pct = ((cur_ok as f64 / c.count as f64) * 100.0).round() as u32;
    let cur_unhealthy = cur_ok == 0
        || cur_success_pct < c.min_success_rate
        || cur_avg.is_none_or(|ms| ms > c.max_latency_ms);

    // 1. Gradual primary recovery: if we previously failed over away from the preferred primary,
    // and primary has recovered with 100% recent success and latency within budget & close to current.
    let preferred_primary = p
        .preferred_primary
        .as_deref()
        .or_else(|| candidates.first().map(String::as_str))
        .unwrap_or("");
    if c.auto_recover_primary
        && !preferred_primary.is_empty()
        && current_ip != preferred_primary
        && candidates.iter().any(|ip| ip == preferred_primary)
    {
        let (pri_ok, pri_avg) = avg_of(preferred_primary);
        if pri_ok == c.count {
            if let Some(p_ms) = pri_avg {
                let close_enough = cur_avg.is_none_or(|c_ms| p_ms <= c_ms.saturating_add(15));
                if p_ms <= c.max_latency_ms && close_enough {
                    return Some((
                        preferred_primary.to_string(),
                        format!(
                            "原主 DNS {preferred_primary} 已连续 {} 次恢复稳定（均值 {p_ms} ms），逐步切回",
                            c.count
                        ),
                        true,
                        cur_avg,
                        pri_avg,
                    ));
                }
            }
        }
    }

    // 2. Evaluate all other candidates for failover or sustained latency gain
    let mut best: Option<(String, String, u32)> = None;
    for cand in &candidates {
        if cand == current_ip {
            continue;
        }
        let (cand_ok, cand_avg) = avg_of(cand);
        let cand_success_pct = ((cand_ok as f64 / c.count as f64) * 100.0).round() as u32;
        let Some(cand_ms) = cand_avg else {
            continue;
        };
        if cand_success_pct < c.min_success_rate || cand_ms > c.max_latency_ms {
            continue;
        }

        // Either current DNS violated health threshold, OR candidate beat current by >= gain on EVERY recent sample
        let beats_every_sample = recent.iter().all(|s| {
            let cur_s = s.latency_of(current_ip, c);
            let cand_s = s.latency_of(cand, c);
            cand_s.is_some_and(|ms| cur_s.is_none_or(|old| old >= ms + c.gain))
        });

        if !cur_unhealthy && !beats_every_sample {
            continue;
        }

        let reason = if cur_ok == 0 {
            format!("当前 DNS {current_ip} 连续 {} 次超时，{cand} 可用（均值 {cand_ms} ms）", c.count)
        } else if cur_unhealthy {
            format!(
                "当前 DNS {current_ip} 触发阈值（成功率 {cur_success_pct}% / 均值 {} ms），{cand} 更稳（均值 {cand_ms} ms）",
                cur_avg.map(|v| v.to_string()).unwrap_or_else(|| "超时".into())
            )
        } else {
            format!(
                "{cand} 连续 {} 次领先当前 DNS ≥ {} ms（{cand_ms} ms vs {} ms）",
                c.count,
                c.gain,
                cur_avg.unwrap_or(0)
            )
        };

        if best.as_ref().is_none_or(|b| cand_ms < b.2) {
            best = Some((cand.clone(), reason, cand_ms));
        }
    }

    best.map(|(ip, reason, ms)| (ip, reason, false, cur_avg, Some(ms)))
}

async fn measure(ip: &str) -> (Option<u32>, String) {
    let mut errors = vec![];
    for domain in ["example.com", "www.baidu.com"] {
        match direct(ip, domain, RecordType::A).await {
            Ok((r, ms, proto))
                if r.rcode == 0
                    && r.records
                        .iter()
                        .any(|x| x.record_type.eq_ignore_ascii_case("A")) =>
            {
                return (Some(ms.round() as u32), format!("{proto} · {domain}"))
            }
            Ok((r, _, _)) => errors.push(format!("{domain} · {} / 无 A 记录", r.rcode_name)),
            Err(e) => errors.push(format!("{domain} · {e}")),
        }
    }
    (None, errors.join(" / "))
}
async fn reference(route: &NetworkRoute) -> String {
    let test = |host, address| async move {
        match doh(route, host, address, "example.com", RecordType::A).await {
            Ok((r, t)) if r.rcode == 0 && !r.records.is_empty() => format!("{host} {t:.0} ms"),
            Ok((r, _)) => format!("{host} {}", r.rcode_name),
            Err(e) => format!("{host} {e}"),
        }
    };
    let (a, b) = tokio::join!(
        test("dns.alidns.com", "223.5.5.5:443"),
        test("dns.google", "8.8.8.8:443")
    );
    format!("独立 DoH 对照（不参与切换） · {a} / {b}")
}
fn identity(a: &AdapterInfo) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(format!(
        "{:?}",
        (
            &a.guid,
            &a.wifi_ssid,
            &a.gateway_ip,
            &a.gateway_mac,
            &a.dns_suffix
        )
    ))
    .iter()
    .map(|x| format!("{x:02x}"))
    .collect()
}
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
#[tauri::command]
pub async fn quality(
    app: AppHandle,
    adapter: String,
    key: String,
    plan: Option<Plan>,
    probe: bool,
    window_hours: Option<i64>,
) -> Result<Value, String> {
    run(&app, &adapter, &key, plan, probe, false, window_hours.unwrap_or(168)).await
}
async fn run(
    app: &AppHandle,
    adapter: &str,
    key: &str,
    plan: Option<Plan>,
    probe: bool,
    bg: bool,
    window_hours: i64,
) -> Result<Value, String> {
    let _guard = SERIAL.lock().await;
    let state = app.state::<AppState>();
    let store = &state.store;
    let a = windows_net::list_adapters()?
        .into_iter()
        .find(|a| a.connected && a.name == adapter)
        .ok_or("请先在首页选择已连接网卡")?;
    let id = identity(&a);
    if (plan.is_some() || probe) && id != key {
        return Err("网络已变化，请刷新后重试".into());
    }
    let path = store.base_dir.join(format!("quality-{id}.json"));
    if bg && !path.exists() {
        return Ok(Value::Null);
    }
    let mut p: Profile = if path.exists() {
        let mut loaded: Profile =
            serde_json::from_slice(&fs::read(&path).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        loaded.plan.normalize();
        if loaded.preferred_primary.is_none() {
            loaded.preferred_primary = loaded.plan.candidates.first().cloned();
        }
        loaded
    } else {
        let mut profile = Profile::default();
        let mut cands: Vec<String> = Vec::new();
        for ip in &a.ipv4_dns {
            if let Ok(v4) = ip.parse::<Ipv4Addr>() {
                if !v4.is_loopback()
                    && !v4.is_multicast()
                    && !v4.is_unspecified()
                    && !v4.is_broadcast()
                    && !cands.contains(ip)
                {
                    cands.push(ip.clone());
                }
            }
        }
        for fallback in ["223.5.5.5", "119.29.29.29", "180.76.76.76"] {
            if cands.len() >= 3 {
                break;
            }
            if !cands.iter().any(|x| x == fallback) {
                cands.push(fallback.to_string());
            }
        }
        profile.plan.candidates = cands;
        profile.plan.normalize();
        if profile.plan.validate().is_err() {
            profile.plan = Plan::default();
        }
        profile.preferred_primary = profile.plan.candidates.first().cloned();
        profile
    };
    let save = plan.is_some();
    if let Some(mut next) = plan {
        next.normalize();
        next.validate()?;
        let old_set: std::collections::HashSet<&str> =
            p.plan.candidates.iter().map(String::as_str).collect();
        let new_set: std::collections::HashSet<&str> =
            next.candidates.iter().map(String::as_str).collect();
        if old_set.is_disjoint(&new_set) {
            p.rows.clear();
        }
        p.preferred_primary = next.candidates.first().cloned();
        p.plan = next;
        p.message = "长期质量分析策略已保存".into();
        p.notified.clear();
    }
    let now = Utc::now().timestamp();
    p.plan.normalize();
    p.plan.validate()?;
    let candidates = p.plan.effective_candidates();
    if bg
        && (p.plan.mode == "manual"
            || p.rows
                .first()
                .is_some_and(|r| now - r.time < p.plan.minutes * 60))
    {
        return Ok(Value::Null);
    }
    let current = a.ipv4_dns.first().cloned().unwrap_or_default();
    let route = NetworkRoute::detect();
    if bg || probe {
        let mut latencies: std::collections::HashMap<String, Option<u32>> =
            std::collections::HashMap::with_capacity(candidates.len());
        let mut detail_parts: Vec<String> = Vec::with_capacity(candidates.len());

        if route.locked || a.doh_enabled {
            for ip in &candidates {
                latencies.insert(ip.clone(), None);
            }
            detail_parts.push("跳过明文探测".into());
        } else {
            let mut set = tokio::task::JoinSet::new();
            for ip in candidates.clone() {
                set.spawn(async move {
                    let (ms, note) = measure(&ip).await;
                    (ip, ms, note)
                });
            }
            let mut measured: std::collections::HashMap<String, (Option<u32>, String)> =
                std::collections::HashMap::new();
            while let Some(res) = set.join_next().await {
                if let Ok((ip, ms, note)) = res {
                    measured.insert(ip, (ms, note));
                }
            }
            for ip in &candidates {
                let (ms, note) = measured
                    .remove(ip)
                    .unwrap_or((None, "探测中断".to_string()));
                latencies.insert(ip.clone(), ms);
                detail_parts.push(format!("{ip} {note}"));
            }
        }

        let primary_val = latencies.get(&p.plan.primary).copied().flatten();
        let backup_val = latencies.get(&p.plan.backup).copied().flatten();
        let all_failed = latencies.values().all(|v| v.is_none());
        let after = NetworkRoute::detect();
        let eligible = !all_failed
            && !route.active()
            && !after.active()
            && !state.local_proxy.is_running()
            && !a.doh_enabled;
        let extra = if all_failed || route.active() {
            reference(&route).await
        } else {
            String::new()
        };
        let details = format!("{} · {}  {extra}", route.label(), detail_parts.join(" · "));
        let fresh = windows_net::list_adapters()?
            .into_iter()
            .find(|x| x.connected && identity(x) == id && x.ipv4_dns == a.ipv4_dns)
            .ok_or("网络或 DNS 已变化，已丢弃本次结果")?;
        p.rows.insert(
            0,
            Sample {
                skipped: route.locked || a.doh_enabled,
                details,
                eligible,
                time: now,
                primary: primary_val,
                backup: backup_val,
                latencies,
            },
        );
        // Retain up to 4320 samples (~30 days at 10-15 min intervals)
        p.rows.truncate(4320);

        p.message = if now - p.last < p.plan.cooldown * 60 {
            "切换冷却中"
        } else {
            "已采样，继续观察"
        }
        .into();

        let mut notify = false;
        let in_candidates = candidates.iter().any(|ip| ip == &current);
        if route.locked || a.doh_enabled {
            p.message = if route.locked {
                "防泄漏严格锁限制了候选 DNS 直查，已改测独立 DoH。需要直查时，可在安全页以管理员权限关闭严格锁。"
            } else {
                "网卡已启用 DoH，跳过明文测速。"
            }
            .into();
        } else if all_failed {
            p.message =
                "全部候选 DNS 的 53 端口均未取得有效应答，已暂停判断。请查看下方 DoH 对照。"
                    .into();
        } else if !route.tun.is_empty() {
            p.message = "TUN 可能接管端口 53，显示的是隧道应答时间，不参与自动切换。".into();
        } else if !eligible {
            p.message = "代理、隧道或加密 DNS 活跃，仅展示本次测量，不参与切换".into();
        } else if !in_candidates {
            p.message = "当前网卡 DNS 不在候选列表中，仅持续记录各候选质量".into();
        } else if let Some((target, reason, is_recovery, from_ms, to_ms)) =
            pick_candidate(&p, now, &current)
        {
            p.message = format!("建议切换到 {target}（{reason}）");
            if bg && p.plan.mode == "auto" {
                let daily_used = switches_in_last_24h(&p, now);
                if daily_used >= p.plan.max_switches_per_day {
                    p.message.push_str(&format!(
                        " · 已达今日自动切换上限（{daily_used}/{} 次），仅提醒不切换",
                        p.plan.max_switches_per_day
                    ));
                } else {
                    let ctx = net_watcher::inspect_network_context(store, false);
                    if !windows_net::is_admin()
                        || ctx.vpn_active
                        || ctx.system_proxy.is_some()
                        || fresh.doh_enabled
                        || state.local_proxy.is_running()
                        || state.safe_apply.current_state().is_some()
                        || ctx.matched_rule_id.is_some()
                            && store.load_settings().automation_enabled
                        || !ctx.interfaces.iter().any(|i| i.adapter_guid == a.guid)
                        || fresh
                            .ipv4_dns
                            .iter()
                            .any(|ip| !candidates.iter().any(|c| c == ip))
                        || fresh.ipv4_dns_mode != DnsMode::Static
                    {
                        p.message.push_str(
                            " · 未自动切换，请检查管理员权限、静态 DNS、代理或场景规则",
                        );
                    } else {
                        let req = ApplyDnsRequest {
                            adapter_name: a.name.clone(),
                            ipv4_primary: Some(target.clone()),
                            ipv4_secondary: Some(current.clone()),
                            ipv6_primary: None,
                            ipv6_secondary: None,
                            ipv4_reset_dhcp: false,
                            ipv6_reset_dhcp: false,
                            doh_url: None,
                            doh_allow_fallback: None,
                            clear_doh_ips: vec![],
                            label: if is_recovery {
                                "智能优选 · 原主恢复"
                            } else {
                                "智能优选 · 自动切换"
                            }
                            .into(),
                        };
                        let out = dns_switch::execute_dns_switch(store, &req, true, true, true)
                            .unwrap_or_else(|err| OperationOutcome {
                                ok: false,
                                message: err,
                                detail: None,
                                snapshot_id: None,
                            });
                        p.message = out.message;
                        if out.ok {
                            p.last = now;
                            p.switches.insert(
                                0,
                                SwitchRecord {
                                    time: now,
                                    from_ip: current.clone(),
                                    to_ip: target.clone(),
                                    from_ms,
                                    to_ms,
                                    reason: reason.clone(),
                                    automatic: true,
                                    recovered_primary: is_recovery,
                                },
                            );
                            p.switches.truncate(100);
                            let _ = app.emit("adapter-updated", outcome_json(&p.message));
                            refresh_tray_menu_async(app.clone());
                        }
                    }
                }
            }
            notify = bg && p.notified != p.message;
            if bg {
                p.notified = p.message.clone();
            }
        } else {
            p.notified.clear();
        }
        if notify {
            #[cfg(windows)]
            if let Some(w) = app.get_webview_window("main") {
                if let Ok(h) = w.hwnd() {
                    windows_net::notify_automation(h.0 as usize, &p.message)
                }
            }
            let _ = app.emit("quality-notice", &p.message);
        }
    }
    if save || probe || bg {
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, serde_json::to_vec(&p).map_err(|e| e.to_string())?)
            .and_then(|_| fs::rename(tmp, &path))
            .map_err(|e| e.to_string())?;
    }
    let analytics = compute_long_term_analytics(&p, window_hours, now);
    Ok(json!({
        "route": route.label(),
        "key": id,
        "network": a.wifi_ssid.unwrap_or(a.name),
        "current": current,
        "profile": p,
        "analytics": analytics,
    }))
}
fn outcome_json(msg: &str) -> Value {
    json!({"ok":true,"message":msg})
}
pub fn start(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            if let Ok(list) = windows_net::list_adapters() {
                for a in list.into_iter().filter(|a| a.connected) {
                    let _ = run(&app, &a.name, "", None, false, true, 168).await;
                }
            }
        }
    });
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn failover_and_recovery_across_multi_candidates_and_daily_cap() {
        let mut p = Profile::default();
        p.plan.candidates = vec![
            "223.5.5.5".into(),
            "119.29.29.29".into(),
            "180.76.76.76".into(),
        ];
        p.plan.normalize();
        p.preferred_primary = Some("223.5.5.5".into());

        // Primary fails 3 times; 180.76.76.76 is fastest among backups
        for t in 1..=3 {
            let mut lat = HashMap::new();
            lat.insert("223.5.5.5".into(), None);
            lat.insert("119.29.29.29".into(), Some(28));
            lat.insert("180.76.76.76".into(), Some(14));
            p.rows.insert(
                0,
                Sample {
                    skipped: false,
                    details: String::new(),
                    eligible: true,
                    time: 10000 + t,
                    primary: None,
                    backup: Some(28),
                    latencies: lat,
                },
            );
        }
        let picked = pick_candidate(&p, 10004, "223.5.5.5").expect("should pick fastest backup");
        assert_eq!(picked.0, "180.76.76.76");
        assert!(!picked.2);

        // Cooldown suppresses immediate switch
        p.last = 10000;
        assert!(pick_candidate(&p, 10004, "223.5.5.5").is_none());
        p.last = 0;

        // Primary recovers cleanly -> gradual switchback to primary
        for r in &mut p.rows {
            r.latencies.insert("223.5.5.5".into(), Some(12));
            r.latencies.insert("180.76.76.76".into(), Some(14));
        }
        let rec = pick_candidate(&p, 10004, "180.76.76.76").expect("should recover primary");
        assert_eq!(rec.0, "223.5.5.5");
        assert!(rec.2, "should flag recovery");

        // Stale samples produce no recommendation
        assert!(pick_candidate(&p, 20000, "180.76.76.76").is_none());

        // Daily automatic switch frequency cap tracking
        p.switches = (0..6)
            .map(|i| SwitchRecord {
                time: 10000 - i * 600,
                from_ip: "223.5.5.5".into(),
                to_ip: "119.29.29.29".into(),
                from_ms: Some(150),
                to_ms: Some(20),
                reason: "test".into(),
                automatic: true,
                recovered_primary: false,
            })
            .collect();
        assert_eq!(switches_in_last_24h(&p, 10004), 6);
    }

    #[test]
    fn migrates_legacy_two_dns_plan_and_samples() {
        let legacy_json = r#"{
            "plan": {
                "mode": "recommend",
                "primary": "223.5.5.5",
                "backup": "119.29.29.29",
                "minutes": 15,
                "count": 3,
                "cooldown": 60,
                "gain": 30
            },
            "rows": [
                { "time": 1000, "eligible": true, "primary": 12, "backup": 48 }
            ],
            "last": 0,
            "message": "",
            "notified": ""
        }"#;
        let mut p: Profile = serde_json::from_str(legacy_json).expect("legacy profile deserializes");
        p.plan.normalize();
        assert_eq!(p.plan.candidates, vec!["223.5.5.5", "119.29.29.29"]);
        assert_eq!(p.plan.min_success_rate, 90);
        assert_eq!(p.plan.max_latency_ms, 120);
        assert_eq!(p.plan.max_switches_per_day, 6);
        assert_eq!(p.rows[0].latency_of("223.5.5.5", &p.plan), Some(12));
        assert_eq!(p.rows[0].latency_of("119.29.29.29", &p.plan), Some(48));
    }

    #[test]
    fn computes_time_of_day_analytics_outage_and_peak_congestion() {
        use chrono::TimeZone;
        let mut p = Profile::default();
        p.plan.minutes = 15;
        p.plan.candidates = vec!["119.29.29.29".into(), "223.5.5.5".into(), "180.76.76.76".into()];
        p.plan.normalize();

        let base_date = chrono::Local.with_ymd_and_hms(2027, 1, 2, 0, 0, 0).unwrap();
        let now = (base_date + chrono::Duration::hours(23)).timestamp();

        // Daytime (14:00): 119.29.29.29 is 8ms, 223.5.5.5 is 14ms
        for i in 0..4 {
            let ts = (base_date + chrono::Duration::hours(14) + chrono::Duration::minutes(i * 15))
                .timestamp();
            let mut lat = HashMap::new();
            lat.insert("119.29.29.29".into(), Some(8));
            lat.insert("223.5.5.5".into(), Some(14));
            lat.insert("180.76.76.76".into(), Some(22));
            p.rows.push(Sample {
                details: String::new(),
                skipped: false,
                eligible: true,
                time: ts,
                primary: None,
                backup: None,
                latencies: lat,
            });
        }
        // Evening peak (20:00): 119.29.29.29 spikes to 48ms + 1 outage; 223.5.5.5 stays 15ms!
        for i in 0..4 {
            let ts = (base_date + chrono::Duration::hours(20) + chrono::Duration::minutes(i * 15))
                .timestamp();
            let mut lat = HashMap::new();
            lat.insert("119.29.29.29".into(), if i == 0 { None } else { Some(48) });
            lat.insert("223.5.5.5".into(), Some(15));
            lat.insert("180.76.76.76".into(), Some(24));
            p.rows.push(Sample {
                details: String::new(),
                skipped: false,
                eligible: true,
                time: ts,
                primary: None,
                backup: None,
                latencies: lat,
            });
        }

        let analytics = compute_long_term_analytics(&p, 168, now);
        assert_eq!(analytics.total_samples, 8);
        let tencent = analytics
            .candidates
            .iter()
            .find(|c| c.ip == "119.29.29.29")
            .unwrap();
        let ali = analytics
            .candidates
            .iter()
            .find(|c| c.ip == "223.5.5.5")
            .unwrap();
        assert!(tencent.peak_degraded, "should detect evening peak congestion");
        assert!(!ali.peak_degraded);
        assert_eq!(tencent.outage_minutes, 15);
        assert_eq!(ali.outage_minutes, 0);
        assert!(ali.p95_ms.is_some(), "8 samples should compute p95");
        assert!(!analytics.congestion_alerts.is_empty());
        assert!(analytics.summary.contains("晚高峰"));
    }

    #[test]
    fn mixed_routes_are_visible() {
        let route = NetworkRoute {
            proxy: Some("http://user:pass@127.0.0.1:7897".into()),
            locked: false,
            tun: vec!["Mihomo".into()],
        };
        assert!(
            route.label().contains("7897")
                && route.label().contains("Mihomo")
                && !route.label().contains("pass")
        );
    }
}
#[tokio::test]
#[ignore = "network"]
async fn live_probe() {
    let r = NetworkRoute::detect();
    println!(
        "{} {:?}",
        r.label(),
        encrypted(&r, "github.com", RecordType::A).await
    );
    println!("{}", reference(&r).await);
    if !r.tun.is_empty() {
        let only = NetworkRoute {
            proxy: None,
            tun: r.tun.clone(),
            locked: r.locked,
        };
        let reply = encrypted(&only, "github.com", RecordType::A).await.unwrap();
        println!("TUN only: {reply}");
        assert!(reply.contains("NOERROR"));
    }
    if r.locked {
        return;
    }
    let (a, b) = tokio::join!(measure("202.96.134.133"), measure("202.96.128.68"));
    println!("{a:?} {b:?}");
    println!(
        "{}",
        reference(&NetworkRoute {
            proxy: None,
            locked: false,
            tun: vec![]
        })
        .await
    );
}
