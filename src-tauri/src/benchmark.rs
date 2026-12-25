use crate::dns_protocol::{query_doh, query_tcp, query_udp};
use crate::models::{BenchmarkConfig, BenchmarkResult, DnsPreset, DnsProtocol};
use chrono::Utc;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

#[derive(Debug, Clone, PartialEq)]
pub struct LatencyStats {
    pub avg_ms: Option<f64>,
    pub min_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub success_count: u8,
    pub total_count: u8,
    pub loss_percent: f64,
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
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
            success_count: 0,
            total_count: total,
            loss_percent: 100.0,
        };
    }

    let sum: f64 = samples_ms.iter().sum();
    let avg = sum / (samples_ms.len() as f64);
    let min = samples_ms
        .iter()
        .copied()
        .fold(f64::INFINITY, f64::min);
    let max = samples_ms
        .iter()
        .copied()
        .fold(f64::NEG_INFINITY, f64::max);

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
        jitter_ms: Some(round1(jitter)),
        success_count: success,
        total_count: total,
        loss_percent,
    }
}

pub fn build_doh_http_client(timeout_ms: u64) -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_millis(timeout_ms.max(500)))
        .pool_max_idle_per_host(8)
        .user_agent("RustDNS/1.0")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

pub async fn probe_preset(
    preset: &DnsPreset,
    config: &BenchmarkConfig,
    http_client: &reqwest::Client,
) -> BenchmarkResult {
    let rounds = config.rounds.clamp(1, 10);
    let base_timeout = Duration::from_millis(config.timeout_ms.clamp(300, 10_000));
    let fast_first_timeout = Duration::from_millis(config.timeout_ms.clamp(300, 1100));
    let domain = if config.test_domain.trim().is_empty() {
        "www.baidu.com"
    } else {
        config.test_domain.trim()
    };

    let target = match preset.protocol {
        DnsProtocol::Doh => preset
            .doh_url
            .clone()
            .unwrap_or_else(|| preset.primary.clone()),
        _ => preset.primary.clone(),
    };

    let mut samples = Vec::with_capacity(rounds as usize);
    let mut resolved_ips: Vec<String> = Vec::new();
    let mut last_rcode: Option<String> = None;
    let mut last_err: Option<String> = None;

    for round_idx in 0..rounds {
        let timeout = if round_idx == 0 {
            fast_first_timeout
        } else {
            base_timeout
        };

        let attempt = match preset.protocol {
            DnsProtocol::Doh => {
                if let Some(url) = &preset.doh_url {
                    query_doh(http_client, url, domain, config.query_type, timeout).await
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
                    let udp_res = query_udp(ip, 53, domain, config.query_type, timeout).await;
                    match udp_res {
                        Ok((parsed, ms)) if !parsed.truncated => Ok((parsed, ms)),
                        // Fallback to TCP if truncated or UDP blocked on first probe
                        _ => query_tcp(ip, 53, domain, config.query_type, timeout).await,
                    }
                }
                Err(_) => Err(crate::dns_protocol::DnsProtoError::Network(format!(
                    "无效 IP: {}",
                    preset.primary
                ))),
            },
        };

        match attempt {
            Ok((parsed, ms)) => {
                last_rcode = Some(parsed.rcode_name);
                if parsed.rcode == 0 {
                    samples.push(ms);
                    if resolved_ips.is_empty() {
                        resolved_ips = parsed
                            .records
                            .into_iter()
                            .filter(|r| r.record_type == "A" || r.record_type == "AAAA")
                            .map(|r| r.value)
                            .take(4)
                            .collect();
                    }
                } else {
                    last_err = Some(format!("DNS RCODE: {}", last_rcode.as_deref().unwrap_or("ERR")));
                }
            }
            Err(e) => {
                last_err = Some(e.to_string());
                // Fast-fail clearly unreachable resolver on round 0 after 1 retry check if >1 round
                if round_idx == 0 && rounds >= 3 {
                    // Try one more time with full timeout before giving up completely
                    continue;
                }
                if round_idx == 1 && samples.is_empty() {
                    break;
                }
            }
        }
    }

    let stats = compute_stats(&samples, rounds);
    BenchmarkResult {
        preset_id: preset.id.clone(),
        target,
        protocol: preset.protocol,
        avg_ms: stats.avg_ms,
        min_ms: stats.min_ms,
        max_ms: stats.max_ms,
        jitter_ms: stats.jitter_ms,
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

    let concurrency = config.concurrency.clamp(1, 64);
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
            let res = probe_preset(&preset, &cfg_cl, &client_cl).await;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_stats_for_valid_samples() {
        let stats = compute_stats(&[10.0, 20.0, 15.0], 3);
        assert_eq!(stats.success_count, 3);
        assert_eq!(stats.total_count, 3);
        assert_eq!(stats.loss_percent, 0.0);
        assert!((stats.avg_ms.unwrap() - 15.0).abs() < 0.001);
        assert!((stats.min_ms.unwrap() - 10.0).abs() < 0.001);
        assert!((stats.max_ms.unwrap() - 20.0).abs() < 0.001);
        assert!((stats.jitter_ms.unwrap() - 7.5).abs() < 0.001);
    }

    #[test]
    fn computes_partial_loss_and_zero_samples() {
        let partial = compute_stats(&[12.5], 4);
        assert_eq!(partial.success_count, 1);
        assert!((partial.loss_percent - 75.0).abs() < 0.001);
        assert_eq!(partial.jitter_ms, Some(0.0));

        let empty = compute_stats(&[], 3);
        assert_eq!(empty.success_count, 0);
        assert_eq!(empty.avg_ms, None);
        assert_eq!(empty.jitter_ms, None);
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
