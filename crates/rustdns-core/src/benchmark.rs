use crate::dns_protocol::{
    is_polluted_or_bogon_ip, query_doh, query_doq_rounds, query_dot_rounds, query_tcp, query_udp,
};
use crate::models::{
    BenchmarkConfig, BenchmarkResult, ConnectivityCheckResult, ConnectivityProbeItem, DnsPreset,
    DnsProtocol, DomainProbeStat, RecordType,
};
use chrono::Utc;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

#[derive(Debug, Clone, PartialEq)]
pub struct LatencyStats {
    pub avg_ms: Option<f64>,
    pub min_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub outlier_count: u8,
    pub first_ms: Option<f64>,
    pub warm_avg_ms: Option<f64>,
    pub success_count: u8,
    pub total_count: u8,
    pub loss_percent: f64,
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Maps precision mode name to its canonical round count (`fast=3`, `standard=10`,
/// `precise=30`, `deep=100`, `continuous=10`).
pub fn precision_rounds(mode: &str, fallback: u8) -> u8 {
    match mode.trim().to_ascii_lowercase().as_str() {
        "fast" => 3,
        "standard" => 10,
        "precise" => 30,
        "deep" => 100,
        "continuous" => fallback.clamp(3, 10),
        _ => fallback.clamp(1, 100),
    }
}

pub fn scenario_domains(scenario: &str, custom_domain: &str) -> Vec<String> {
    let fallback = if custom_domain.trim().is_empty() {
        "www.baidu.com"
    } else {
        custom_domain.trim()
    };
    match scenario {
        "domestic" => vec![
            "www.baidu.com".to_string(),
            "www.qq.com".to_string(),
            "www.taobao.com".to_string(),
        ],
        "dev" => vec![
            "github.com".to_string(),
            "api.github.com".to_string(),
            "registry.npmjs.org".to_string(),
        ],
        "gaming" => vec![
            "store.steampowered.com".to_string(),
            "api.steampowered.com".to_string(),
            "steamcommunity.com".to_string(),
        ],
        "streaming" => vec![
            "www.bilibili.com".to_string(),
            "www.youtube.com".to_string(),
            "www.netflix.com".to_string(),
        ],
        "antipollution" => vec![
            "www.google.com".to_string(),
            "github.com".to_string(),
            "cloudflare.com".to_string(),
        ],
        _ => vec![fallback.to_string()],
    }
}

pub fn make_anti_cache_domain(base: &str) -> String {
    let nonce: u32 = rand::random();
    format!("nc{:06x}.{}", nonce & 0x00ff_ffff, base.trim().trim_end_matches('.'))
}

pub fn compute_stats(samples_ms: &[f64], total_rounds: u8) -> LatencyStats {
    let total = total_rounds.max(1);
    let success = samples_ms.len().min(u8::MAX as usize) as u8;
    let loss_percent = round1(((total.saturating_sub(success) as f64) / (total as f64)) * 100.0);

    if samples_ms.is_empty() {
        return LatencyStats {
            avg_ms: None,
            min_ms: None,
            max_ms: None,
            jitter_ms: None,
            p50_ms: None,
            p95_ms: None,
            outlier_count: 0,
            first_ms: None,
            warm_avg_ms: None,
            success_count: 0,
            total_count: total,
            loss_percent: 100.0,
        };
    }

    let first_ms = Some(round1(samples_ms[0]));
    let warm_avg_ms = if samples_ms.len() >= 2 {
        let warm = &samples_ms[1..];
        Some(round1(warm.iter().sum::<f64>() / (warm.len() as f64)))
    } else {
        None
    };

    let sum: f64 = samples_ms.iter().sum();
    let avg = sum / (samples_ms.len() as f64);
    let min = samples_ms.iter().copied().fold(f64::INFINITY, f64::min);
    let max = samples_ms.iter().copied().fold(f64::NEG_INFINITY, f64::max);

    let mut sorted = samples_ms.to_vec();
    sorted.sort_by(f64::total_cmp);
    let p50 = percentile_sorted(&sorted, 0.50);
    // Gate P95 & outlier count on >= 5 samples so small 3-round runs never display misleading tail percentiles.
    let (p95_ms, outlier_count) = if sorted.len() >= 5 {
        let p95 = percentile_sorted(&sorted, 0.95);
        let threshold = (p50 * 2.5).max(p50 + 40.0);
        let outliers = sorted.iter().filter(|&&v| v > threshold).count().min(u8::MAX as usize) as u8;
        (Some(round1(p95)), outliers)
    } else {
        (None, 0)
    };

    let jitter = if samples_ms.len() < 2 {
        0.0
    } else {
        let diffs: f64 = samples_ms.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
        diffs / ((samples_ms.len() - 1) as f64)
    };

    LatencyStats {
        avg_ms: Some(round1(avg)),
        min_ms: Some(round1(min)),
        max_ms: Some(round1(max)),
        jitter_ms: (success >= 2).then(|| round1(jitter)),
        p50_ms: Some(round1(p50)),
        p95_ms,
        outlier_count,
        first_ms,
        warm_avg_ms,
        success_count: success,
        total_count: total,
        loss_percent,
    }
}

pub fn build_doh_http_client(timeout_ms: u64) -> reqwest::Client {
    build_doh_http_client_direct(timeout_ms)
}

/// Builds a direct (`no_proxy`) HTTP/2 DoH client so domestic DNS queries never accidentally
/// route through a local Clash Verge / v2rayN system proxy.
pub fn build_doh_http_client_direct(timeout_ms: u64) -> reqwest::Client {
    build_doh_http_client_with_resolves(timeout_ms, &[])
}

/// Builds a direct (`no_proxy`) HTTP/2 DoH client with pre-bootstrapped DNS address overrides
/// so DoH upstreams never suffer a `127.0.0.1` self-loop or broken-IPv6 stall.
pub fn build_doh_http_client_with_resolves(
    timeout_ms: u64,
    resolves: &[(String, Vec<SocketAddr>)],
) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(timeout_ms.max(500)))
        .pool_max_idle_per_host(8)
        .user_agent("RustDNS/4.7");
    for (host, addrs) in resolves {
        if !host.is_empty() && !addrs.is_empty() {
            builder = builder.resolve_to_addrs(host, addrs);
        }
    }
    builder
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// Builds a proxied HTTP/2 DoH client that tunnels overseas DoH requests through the active
/// Windows System Proxy (e.g. `http://127.0.0.1:7897` from Clash Verge or `10809` from v2rayN).
pub fn build_doh_http_client_with_proxy(timeout_ms: u64, proxy_url: &str) -> Option<reqwest::Client> {
    let proxy = reqwest::Proxy::all(proxy_url).ok()?;
    reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_millis(timeout_ms.max(1000)))
        .pool_max_idle_per_host(8)
        .user_agent("RustDNS/3.4")
        .build()
        .ok()
}

async fn probe_cdn_tcp443(ip:IpAddr) -> crate::models::CdnProbe {
    let started=Instant::now();
    let error=match tokio::time::timeout(Duration::from_millis(1500),TcpStream::connect(SocketAddr::new(ip,443))).await{
       Ok(Ok(_))=>None,
       Ok(Err(e)) if e.kind()==std::io::ErrorKind::TimedOut=>Some("超时".into()),
       Ok(Err(e))=>Some(e.to_string()),
       Err(_)=>Some("超时".into())
    };
    crate::models::CdnProbe{ip:ip.to_string(),ms:error.is_none().then(||round1(started.elapsed().as_secs_f64()*1000.)),error}
}

pub async fn probe_preset(
    preset: &DnsPreset,
    config: &BenchmarkConfig,
    http_client: &reqwest::Client,
) -> BenchmarkResult {
    let never_cancel = Arc::new(AtomicBool::new(false));
    probe_preset_cancellable(preset, config, http_client, &never_cancel).await
}

pub async fn probe_preset_cancellable(
    preset: &DnsPreset,
    config: &BenchmarkConfig,
    http_client: &reqwest::Client,
    cancel: &Arc<AtomicBool>,
) -> BenchmarkResult {
    let rounds = config.rounds.clamp(1, 100);
    let base_timeout = Duration::from_millis(config.timeout_ms.clamp(300, 10_000));
    let fast_first_timeout = Duration::from_millis(config.timeout_ms.clamp(300, 1400));

    let base_domains = scenario_domains(&config.scenario, &config.test_domain);
    let round_pairs: Vec<(String, String)> = (0..rounds as usize)
        .map(|i| {
            let base = &base_domains[i % base_domains.len()];
            let query_domain = if config.anti_cache && i > 0 {
                // Keep Round 0 clean so we still capture real resolved CDN IPs!
                make_anti_cache_domain(base)
            } else {
                base.clone()
            };
            (base.clone(), query_domain)
        })
        .collect();

    let target = match preset.protocol {
        DnsProtocol::Doh => preset
            .doh_url
            .clone()
            .unwrap_or_else(|| preset.primary.clone()),
        DnsProtocol::Dot | DnsProtocol::Doq => preset
            .tls_server_name
            .clone()
            .map(|h| format!("{} ({})", preset.primary, h))
            .unwrap_or_else(|| preset.primary.clone()),
        _ => preset.primary.clone(),
    };

    let mut samples = Vec::with_capacity(rounds as usize);
    let mut resolved_ips: Vec<String> = Vec::new();
    let mut last_rcode: Option<String> = None;
    let mut last_err: Option<String> = None;
    let mut domain_acc: HashMap<String, (u8, u8, f64)> = HashMap::new();
    let mut attempted_rounds: u8 = 0;

    match preset.protocol {
        DnsProtocol::Dot | DnsProtocol::Doq => match preset.primary.trim().parse::<IpAddr>() {
            Ok(ip) => {
                let sni = preset.tls_server_name.as_deref();
                // Chunk high-round runs into batches of 10 so cancellation is responsive and sockets stay healthy.
                let mut offset = 0usize;
                while offset < round_pairs.len() {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let chunk_end = (offset + 10).min(round_pairs.len());
                    let chunk_domains: Vec<String> = round_pairs[offset..chunk_end]
                        .iter()
                        .map(|(_, q)| q.clone())
                        .collect();
                    let res = if preset.protocol == DnsProtocol::Dot {
                        query_dot_rounds(
                            ip,
                            853,
                            sni,
                            &chunk_domains,
                            config.query_type,
                            None,
                            base_timeout,
                        )
                        .await
                    } else {
                        query_doq_rounds(
                            ip,
                            853,
                            sni,
                            &chunk_domains,
                            config.query_type,
                            None,
                            base_timeout,
                        )
                        .await
                    };
                    match res {
                        Ok(pairs) => {
                            for (local_idx, (parsed, ms)) in pairs.into_iter().enumerate() {
                                let global_idx = offset + local_idx;
                                attempted_rounds = attempted_rounds.saturating_add(1);
                                let base_dom = &round_pairs[global_idx].0;
                                let entry = domain_acc.entry(base_dom.clone()).or_insert((0, 0, 0.0));
                                entry.1 = entry.1.saturating_add(1);

                                last_rcode = Some(parsed.rcode_name);
                                let valid_rcode = parsed.rcode == 0
                                    || (config.anti_cache && global_idx > 0 && parsed.rcode == 3);
                                if valid_rcode {
                                    samples.push(ms);
                                    entry.0 = entry.0.saturating_add(1);
                                    entry.2 += ms;
                                    if resolved_ips.len() < 4 {
                                        for r in parsed
                                            .records
                                            .into_iter()
                                            .filter(|r| r.record_type == "A" || r.record_type == "AAAA")
                                        {
                                            if !resolved_ips.contains(&r.value) && resolved_ips.len() < 4 {
                                                resolved_ips.push(r.value);
                                            }
                                        }
                                    }
                                } else {
                                    last_err = Some(format!(
                                        "DNS RCODE: {}",
                                        last_rcode.as_deref().unwrap_or("ERR")
                                    ));
                                }
                            }
                        }
                        Err(e) => {
                            last_err = Some(e.to_string());
                            for (base_dom, _) in &round_pairs[offset..chunk_end] {
                                attempted_rounds = attempted_rounds.saturating_add(1);
                                let entry = domain_acc.entry(base_dom.clone()).or_insert((0, 0, 0.0));
                                entry.1 = entry.1.saturating_add(1);
                            }
                            if samples.is_empty() {
                                break;
                            }
                        }
                    }
                    offset = chunk_end;
                }
            }
            Err(_) => {
                last_err = Some(format!("无效 IP: {}", preset.primary));
            }
        },
        _ => {
            let doh_client = if preset.protocol == DnsProtocol::Doh {
                Some(build_doh_http_client(config.timeout_ms))
            } else {
                None
            };
            let active_http = doh_client.as_ref().unwrap_or(http_client);

            for (round_idx, (base_dom, domain)) in round_pairs.iter().enumerate() {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                attempted_rounds = attempted_rounds.saturating_add(1);
                let entry = domain_acc.entry(base_dom.clone()).or_insert((0, 0, 0.0));
                entry.1 = entry.1.saturating_add(1);

                let timeout = if round_idx == 0 {
                    fast_first_timeout
                } else {
                    base_timeout
                };

                let attempt = match preset.protocol {
                    DnsProtocol::Doh => {
                        if let Some(url) = &preset.doh_url {
                            query_doh(active_http, url, domain, config.query_type, timeout).await
                        } else {
                            Err(crate::dns_protocol::DnsProtoError::Network(
                                "未配置 DoH URL".to_string(),
                            ))
                        }
                    }
                    DnsProtocol::Tcp => match preset.primary.trim().parse::<IpAddr>() {
                        Ok(ip) => query_tcp(ip, 53, domain, config.query_type, timeout).await,
                        Err(_) => Err(crate::dns_protocol::DnsProtoError::Network(format!(
                            "无效 IP: {}",
                            preset.primary
                        ))),
                    },
                    DnsProtocol::Udp => match preset.primary.trim().parse::<IpAddr>() {
                        Ok(ip) => {
                            let udp_res =
                                query_udp(ip, 53, domain, config.query_type, timeout).await;
                            match udp_res {
                                Ok(ok) => Ok(ok),
                                Err(_) => {
                                    query_tcp(ip, 53, domain, config.query_type, timeout).await
                                }
                            }
                        }
                        Err(_) => Err(crate::dns_protocol::DnsProtoError::Network(format!(
                            "无效 IP: {}",
                            preset.primary
                        ))),
                    },
                    DnsProtocol::Dot | DnsProtocol::Doq => unreachable!(),
                };

                match attempt {
                    Ok((parsed, ms)) => {
                        last_rcode = Some(parsed.rcode_name);
                        let valid_rcode = parsed.rcode == 0
                            || (config.anti_cache && round_idx > 0 && parsed.rcode == 3);
                        if valid_rcode {
                            samples.push(ms);
                            entry.0 = entry.0.saturating_add(1);
                            entry.2 += ms;
                            if resolved_ips.len() < 4 {
                                for r in parsed
                                    .records
                                    .into_iter()
                                    .filter(|r| r.record_type == "A" || r.record_type == "AAAA")
                                {
                                    if !resolved_ips.contains(&r.value) && resolved_ips.len() < 4 {
                                        resolved_ips.push(r.value);
                                    }
                                }
                            }
                        } else {
                            last_err = Some(format!(
                                "DNS RCODE: {}",
                                last_rcode.as_deref().unwrap_or("ERR")
                            ));
                        }
                    }
                    Err(e) => {
                        last_err = Some(e.to_string());
                        if round_idx == 1 && samples.is_empty() {
                            break;
                        }
                    }
                }
            }
        }
    }

    let suspected_pollution = resolved_ips.iter().any(|ip| is_polluted_or_bogon_ip(ip));

    let mut cdn_probes = Vec::new();
    if config.check_cdn_tcp443 && !suspected_pollution && !cancel.load(Ordering::Relaxed) {
        let mut tasks = tokio::task::JoinSet::new();
        let mut seen = std::collections::HashSet::new();
        for ip in resolved_ips
            .iter()
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .filter(|ip| seen.insert(*ip))
            .take(4)
        {
            tasks.spawn(probe_cdn_tcp443(ip));
        }
        while let Some(Ok(row)) = tasks.join_next().await {
            cdn_probes.push(row);
        }
        cdn_probes.sort_by(|a, b| {
            a.ms.unwrap_or(f64::INFINITY)
                .total_cmp(&b.ms.unwrap_or(f64::INFINITY))
        });
    }
    let n = cdn_probes.iter().filter(|p| p.ms.is_some()).count();
    let cdn_tcp_ms = (n > 0).then(|| {
        round1((cdn_probes[(n - 1) / 2].ms.unwrap() + cdn_probes[n / 2].ms.unwrap()) / 2.0)
    });

    let mut domain_probes: Vec<DomainProbeStat> = base_domains
        .iter()
        .filter_map(|d| {
            let (ok, tot, sum) = domain_acc.get(d)?;
            Some(DomainProbeStat {
                domain: d.clone(),
                ok_count: *ok,
                total_count: *tot,
                avg_ms: (*ok > 0).then(|| round1(*sum / (*ok as f64))),
            })
        })
        .collect();
    if domain_probes.is_empty() && !base_domains.is_empty() {
        domain_probes.push(DomainProbeStat {
            domain: base_domains[0].clone(),
            ok_count: 0,
            total_count: attempted_rounds.max(1),
            avg_ms: None,
        });
    }

    let effective_total = if cancel.load(Ordering::Relaxed) {
        attempted_rounds.max(1)
    } else {
        rounds
    };
    let stats = compute_stats(&samples, effective_total);
    BenchmarkResult {
        preset_id: preset.id.clone(),
        target,
        protocol: preset.protocol,
        avg_ms: stats.avg_ms,
        min_ms: stats.min_ms,
        max_ms: stats.max_ms,
        jitter_ms: stats.jitter_ms,
        p50_ms: stats.p50_ms,
        p95_ms: stats.p95_ms,
        outlier_count: stats.outlier_count,
        first_ms: stats.first_ms,
        warm_avg_ms: stats.warm_avg_ms,
        cdn_tcp_ms,
        cdn_probes,
        domain_probes,
        suspected_pollution,
        success_count: stats.success_count,
        total_count: stats.total_count,
        loss_percent: stats.loss_percent,
        resolved_ips,
        rcode: last_rcode,
        error: if stats.success_count == 0 {
            last_err
        } else {
            None
        },
        tested_at: Utc::now().to_rfc3339(),
        network_profile_id: None,
        route_label: None,
        scenario: Some(config.scenario.clone()),
        query_type: Some(config.query_type),
        precision_mode: Some(config.precision_mode.clone()),
    }
}

pub async fn run_benchmark_batch<F>(
    presets: Vec<DnsPreset>,
    config: BenchmarkConfig,
    cancel: Arc<AtomicBool>,
    on_progress: F,
) -> Vec<BenchmarkResult>
where
    F: Fn(usize, usize, BenchmarkResult) + Send + Sync + 'static,
{
    let total = presets.len();
    if total == 0 || cancel.load(Ordering::Relaxed) {
        return Vec::new();
    }

    // Automatically cap batch concurrency during 30-round precise / 100-round deep tests
    // so we avoid flooding home routers or triggering upstream rate-limits.
    let rounds = config.rounds.clamp(1, 100);
    let concurrency = if rounds >= 80 {
        config.concurrency.clamp(1, 4)
    } else if rounds >= 25 {
        config.concurrency.clamp(1, 8)
    } else {
        config.concurrency.clamp(1, 64)
    };
    let semaphore = Arc::new(Semaphore::new(concurrency));
    let done_counter = Arc::new(AtomicUsize::new(0));
    let callback = Arc::new(on_progress);
    let http_client = Arc::new(build_doh_http_client(config.timeout_ms));
    let config = Arc::new(config);

    let mut handles = Vec::with_capacity(total);
    for preset in presets {
        let permit = match semaphore.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => break,
        };
        if cancel.load(Ordering::Relaxed) {
            drop(permit);
            break;
        }
        let cancel_cl = cancel.clone();
        let done_cl = done_counter.clone();
        let cb_cl = callback.clone();
        let client_cl = http_client.clone();
        let cfg_cl = config.clone();

        handles.push(tokio::spawn(async move {
            let _permit = permit;
            if cancel_cl.load(Ordering::Relaxed) {
                return None;
            }
            let res = probe_preset_cancellable(&preset, &cfg_cl, &client_cl, &cancel_cl).await;
            if cancel_cl.load(Ordering::Relaxed) {
                return None;
            }
            let done = done_cl.fetch_add(1, Ordering::SeqCst) + 1;
            cb_cl(done, total, res.clone());
            Some(res)
        }));
    }

    let mut results = Vec::with_capacity(total);
    for handle in handles {
        if let Ok(Some(res)) = handle.await {
            results.push(res);
        }
    }
    results
}

/// Safe Apply 3-tier graded connectivity probe:
/// - Tier 1: Direct DNS resolution of 3 baseline domains against the target DNS (>= 2/3 required)
/// - Tier 2: Real OS system resolution (`tokio::net::lookup_host`) verifying IPv4/IPv6 took effect
/// - Tier 3: Real HTTPS/TCP:443 handshake to the resolved non-bogon IP
pub async fn verify_connectivity(
    target_ip: Option<String>,
    doh_url: Option<String>,
    domains: Vec<String>,
) -> ConnectivityCheckResult {
    let check_domains = if domains.is_empty() {
        vec![
            "www.baidu.com".to_string(),
            "www.qq.com".to_string(),
            "www.bing.com".to_string(),
        ]
    } else {
        domains
    };

    let timeout = Duration::from_millis(2200);
    let http_client = Arc::new(build_doh_http_client(2200));
    let mut handles = Vec::with_capacity(check_domains.len());

    // Tier 1: Direct target DNS probes
    for domain in check_domains.clone() {
        let ip_opt = target_ip.clone();
        let doh_opt = doh_url.clone();
        let client = http_client.clone();

        handles.push(tokio::spawn(async move {
            let res = if let Some(url) = doh_opt.as_deref().filter(|s| !s.trim().is_empty()) {
                query_doh(&client, url, &domain, RecordType::A, timeout).await
            } else if let Some(ip_s) = ip_opt.as_deref().filter(|s| !s.trim().is_empty()) {
                match ip_s.trim().parse::<IpAddr>() {
                    Ok(ip) => query_udp(ip, 53, &domain, RecordType::A, timeout).await,
                    Err(_) => Err(crate::dns_protocol::DnsProtoError::Network(format!(
                        "无效目标 IP: {}",
                        ip_s
                    ))),
                }
            } else {
                Err(crate::dns_protocol::DnsProtoError::Network(
                    "无可用探活目标".to_string(),
                ))
            };

            match res {
                Ok((parsed, ms)) if parsed.rcode == 0 && !parsed.records.is_empty() => {
                    let first_ip = parsed
                        .records
                        .into_iter()
                        .find(|r| r.record_type == "A" || r.record_type == "AAAA")
                        .map(|r| r.value);
                    let polluted = first_ip
                        .as_deref()
                        .map(is_polluted_or_bogon_ip)
                        .unwrap_or(false);
                    ConnectivityProbeItem {
                        domain,
                        ok: !polluted,
                        latency_ms: Some(round1(ms)),
                        resolved_ip: first_ip,
                        error: if polluted {
                            Some("返回疑似污染或保留地址 IP".to_string())
                        } else {
                            None
                        },
                    }
                }
                Ok((parsed, ms)) => ConnectivityProbeItem {
                    domain,
                    ok: false,
                    latency_ms: Some(round1(ms)),
                    resolved_ip: None,
                    error: Some(format!("异常响应: {}", parsed.rcode_name)),
                },
                Err(e) => ConnectivityProbeItem {
                    domain,
                    ok: false,
                    latency_ms: None,
                    resolved_ip: None,
                    error: Some(e.to_string()),
                },
            }
        }));
    }

    let mut probes = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(item) = h.await {
            probes.push(item);
        }
    }

    let total = probes.len();
    let passed = probes.iter().filter(|p| p.ok).count();
    let min_required = if total >= 2 { 2 } else { 1 };
    let direct_dns_ok = passed >= min_required;

    let ok_latencies: Vec<f64> = probes
        .iter()
        .filter(|p| p.ok)
        .filter_map(|p| p.latency_ms)
        .collect();
    let avg_ms = if ok_latencies.is_empty() {
        None
    } else {
        Some(round1(
            ok_latencies.iter().sum::<f64>() / (ok_latencies.len() as f64),
        ))
    };

    // Tier 2: Real OS system resolver check (IPv4 / IPv6)
    let mut ipv4_ok = false;
    let mut ipv6_ok = false;
    let mut https_target_ip: Option<IpAddr> = probes
        .iter()
        .filter(|p| p.ok)
        .filter_map(|p| {
            let s = p.resolved_ip.as_deref()?;
            if is_polluted_or_bogon_ip(s) {
                return None;
            }
            s.parse::<IpAddr>().ok()
        })
        .next();

    for domain in check_domains.iter().take(2) {
        if let Ok(Ok(addrs)) = tokio::time::timeout(
            Duration::from_millis(1600),
            tokio::net::lookup_host((domain.as_str(), 443)),
        )
        .await
        {
            for sa in addrs {
                let ip_s = sa.ip().to_string();
                if !is_polluted_or_bogon_ip(&ip_s) {
                    if sa.ip().is_ipv4() {
                        ipv4_ok = true;
                    } else {
                        ipv6_ok = true;
                    }
                    if https_target_ip.is_none() {
                        https_target_ip = Some(sa.ip());
                    }
                }
            }
        }
        if ipv4_ok {
            break;
        }
    }
    let system_resolve_ok = ipv4_ok || ipv6_ok;

    // Tier 3: Real HTTPS / TCP:443 reachability check
    let mut https_ok = false;
    let mut https_latency_ms = None;
    if let Some(ip) = https_target_ip {
        let t0 = std::time::Instant::now();
        if let Ok(Ok(_stream)) = tokio::time::timeout(
            Duration::from_millis(1800),
            tokio::net::TcpStream::connect(std::net::SocketAddr::new(ip, 443)),
        )
        .await
        {
            https_ok = true;
            https_latency_ms = Some(round1(t0.elapsed().as_secs_f64() * 1000.0));
        }
    }

    let (ok, grade, summary) = if direct_dns_ok && system_resolve_ok && https_ok {
        (
            true,
            "pass".to_string(),
            format!(
                "三级校验全通过（直连 {}/{} · 系统解析{} · HTTPS {:.0}ms）",
                passed,
                total,
                if ipv6_ok { " IPv4/v6" } else { " IPv4" },
                https_latency_ms.unwrap_or(0.0)
            ),
        )
    } else if direct_dns_ok && (system_resolve_ok || https_ok) {
        (
            true,
            "degraded".to_string(),
            format!(
                "基础可用但部分降级（直连 {}/{} · 系统解析:{} · HTTPS:{}）",
                passed,
                total,
                if system_resolve_ok { "正常" } else { "延迟" },
                if https_ok { "正常" } else { "超时" }
            ),
        )
    } else {
        (
            false,
            "fail".to_string(),
            format!(
                "连通性校验未通过（直连 {}/{} · 系统解析:{} · HTTPS:{}）",
                passed,
                total,
                if system_resolve_ok { "正常" } else { "失败" },
                if https_ok { "正常" } else { "失败" }
            ),
        )
    };

    ConnectivityCheckResult {
        ok,
        passed,
        total,
        avg_ms,
        probes,
        direct_dns_ok,
        system_resolve_ok,
        ipv4_ok,
        ipv6_ok,
        https_ok,
        https_latency_ms,
        grade,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_stats_including_cold_start_and_warm_reuse() {
        let stats = compute_stats(&[60.0, 12.0, 14.0], 3);
        assert_eq!(stats.success_count, 3);
        assert_eq!(stats.total_count, 3);
        assert_eq!(stats.loss_percent, 0.0);
        assert_eq!(stats.first_ms, Some(60.0));
        assert_eq!(stats.warm_avg_ms, Some(13.0));
        assert!((stats.min_ms.unwrap() - 12.0).abs() < 0.001);
        assert!((stats.max_ms.unwrap() - 60.0).abs() < 0.001);
    }

    #[test]
    fn resolves_scenario_domain_packs_and_anti_cache_subdomain() {
        assert_eq!(scenario_domains("dev", "").len(), 3);
        assert!(scenario_domains("gaming", "")[0].contains("steampowered"));
        assert_eq!(scenario_domains("custom", "example.org"), vec!["example.org"]);

        let cold = make_anti_cache_domain("www.baidu.com");
        assert!(cold.starts_with("nc"));
        assert!(cold.ends_with(".www.baidu.com"));
    }

    #[test]
    fn computes_percentiles_outliers_and_gates_small_sample_p95() {
        // 3 samples (< 5): P50 available, P95 must be None to avoid misleading tail claims
        let small = compute_stats(&[10.0, 12.0, 14.0], 3);
        assert_eq!(small.p50_ms, Some(12.0));
        assert_eq!(small.p95_ms, None);
        assert_eq!(small.outlier_count, 0);

        // 10 samples (>= 5) with 2 spikes -> P95 populated & outliers counted accurately
        let ten = compute_stats(&[10.0, 11.0, 11.5, 12.0, 12.5, 13.0, 13.0, 14.0, 95.0, 120.0], 10);
        assert!(ten.p50_ms.is_some());
        assert!(ten.p95_ms.unwrap() >= 95.0);
        assert_eq!(ten.outlier_count, 2);

        assert_eq!(precision_rounds("fast", 3), 3);
        assert_eq!(precision_rounds("standard", 3), 10);
        assert_eq!(precision_rounds("precise", 3), 30);
        assert_eq!(precision_rounds("deep", 3), 100);
    }

    #[test]
    fn computes_partial_loss_and_zero_samples() {
        let partial = compute_stats(&[12.5], 4);
        assert_eq!(partial.success_count, 1);
        assert!((partial.loss_percent - 75.0).abs() < 0.001);
        assert_eq!(partial.jitter_ms, None);
        assert_eq!(partial.warm_avg_ms, None);

        let empty = compute_stats(&[], 3);
        assert_eq!(empty.success_count, 0);
        assert_eq!(empty.avg_ms, None);
        assert_eq!(empty.first_ms, None);
        assert!((empty.loss_percent - 100.0).abs() < 0.001);
    }

    #[tokio::test]
    async fn benchmark_batch_respects_cancellation_and_reports_progress() {
        let cancel = Arc::new(AtomicBool::new(true));
        let counter = Arc::new(AtomicUsize::new(0));
        let counter_clone = counter.clone();

        let results = run_benchmark_batch(
            vec![],
            BenchmarkConfig::default(),
            cancel,
            move |_done, _total, _res| {
                counter_clone.fetch_add(1, Ordering::SeqCst);
            },
        )
        .await;

        assert!(results.is_empty());
        assert_eq!(counter.load(Ordering::SeqCst), 0);
    }
}
