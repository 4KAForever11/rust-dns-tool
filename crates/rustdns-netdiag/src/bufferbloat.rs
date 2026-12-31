//! Pure Rust Bufferbloat latency-inflation benchmark (`rustdns-netdiag::bufferbloat`).
//!
//! Compares unloaded baseline TCP connect latency against latency under concurrent
//! downlink load, producing A+..F grades, P50/P95 breakdown, and measured throughput.

use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BufferbloatReport {
    pub node: String,
    pub ip: String,
    /// Unloaded median latency (ms) — kept as `idle` alias compatibility via helper if needed
    pub idle: f64,
    pub idle_p95: f64,
    /// Loaded median latency (ms)
    pub loaded: f64,
    pub loaded_p95: f64,
    pub inflation_ms: f64,
    pub grade: String,
    pub bytes: u64,
    pub throughput_mbps: f64,
    pub verdict: String,
}

/// Grades latency inflation (`loaded_median - idle_median`) following Waveform-style thresholds.
pub fn grade_inflation(delta_ms: f64) -> &'static str {
    let d = delta_ms.max(0.0);
    if d <= 5.0 {
        "A+"
    } else if d <= 30.0 {
        "A"
    } else if d <= 60.0 {
        "B"
    } else if d <= 100.0 {
        "C"
    } else if d <= 200.0 {
        "D"
    } else {
        "F"
    }
}

pub fn verdict_for_grade(grade: &str) -> &'static str {
    match grade {
        "A+" => "几乎无缓冲膨胀，满载下载下游戏与通话延迟依然极稳",
        "A" => "队列调度良好，高负载下延迟增幅很低",
        "B" => "轻度缓冲膨胀，日常流畅，竞技游戏期间建议避免大文件满速下载",
        "C" => "中度缓冲膨胀，满载时会出现明显延迟抖动，建议开启路由器 SQM / QoS",
        "D" => "较严重缓冲膨胀，下载时会显著卡顿，建议在路由器启用 Cake / fq_codel 队列管理",
        _ => "严重缓冲膨胀（>200ms），满载排队阻塞明显，强烈建议开启路由器 QoS / SQM 限速",
    }
}

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

async fn sample_tcp_latency(
    addr: SocketAddr,
    rounds: usize,
    bytes: Option<&AtomicU64>,
    cancel: Option<&AtomicBool>,
) -> Result<(f64, f64), String> {
    let mut samples = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("测试已取消".into());
        }
        let t = Instant::now();
        let before = bytes.map(|b| b.load(Ordering::Relaxed));
        let ok = matches!(
            tokio::time::timeout(
                Duration::from_millis(1500),
                tokio::net::TcpStream::connect(addr)
            )
            .await,
            Ok(Ok(_))
        );
        let ms = t.elapsed().as_secs_f64() * 1000.0;
        tokio::time::sleep(Duration::from_millis(85)).await;
        if ok && bytes.is_none_or(|b| Some(b.load(Ordering::Relaxed)) != before) {
            samples.push(ms);
        }
    }
    if samples.len() < 3 {
        return Err("有效延迟样本不足，目标不可达或下载负载过短，无法评级".into());
    }
    samples.sort_by(f64::total_cmp);
    Ok((percentile(&samples, 0.50), percentile(&samples, 0.95)))
}

/// Runs a complete unloaded-vs-loaded Bufferbloat test against either a domestic
/// (`mirrors.aliyun.com`) or global (`speed.cloudflare.com`) HTTPS endpoint.
pub async fn run_bufferbloat_test(
    domestic: bool,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<BufferbloatReport, String> {
    let node = if domestic {
        "mirrors.aliyun.com"
    } else {
        "speed.cloudflare.com"
    };
    let addr = tokio::net::lookup_host((node, 443))
        .await
        .map_err(|e| format!("无法解析测试节点 {node}: {e}"))?
        .find(|a| a.is_ipv4())
        .ok_or_else(|| format!("测试节点 {node} 未返回 IPv4 地址"))?;

    let (idle, idle_p95) = sample_tcp_latency(addr, 8, None, cancel.as_deref()).await?;

    let client = reqwest::Client::builder()
        .user_agent("RustDNS/4.0 (netdiag bufferbloat)")
        .no_proxy()
        .resolve(node, addr)
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|e| format!("创建测试客户端失败: {e}"))?;

    let bytes = Arc::new(AtomicU64::new(0));
    let stop_streams = Arc::new(AtomicBool::new(false));
    let load_start = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();

    for i in 0..4 {
        let c = client.clone();
        let count = bytes.clone();
        let stop = stop_streams.clone();
        let ext_cancel = cancel.clone();
        tasks.spawn(async move {
            let req = if domestic {
                c.get("https://mirrors.aliyun.com/ubuntu/ls-lR.gz")
                    .header("Range", "bytes=0-16777215")
            } else {
                c.get(format!(
                    "https://speed.cloudflare.com/__down?bytes=16777216&stream={i}"
                ))
            };
            if let Ok(mut response) = req.send().await {
                if response.status().is_success() {
                    let mut total = 0usize;
                    while let Ok(Some(chunk)) = response.chunk().await {
                        if stop.load(Ordering::Relaxed)
                            || ext_cancel
                                .as_ref()
                                .is_some_and(|f| f.load(Ordering::Relaxed))
                        {
                            break;
                        }
                        total += chunk.len();
                        count.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                        if total >= 16_777_216 {
                            break;
                        }
                    }
                }
            }
        });
    }

    for _ in 0..80 {
        if cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
            stop_streams.store(true, Ordering::Relaxed);
            tasks.abort_all();
            return Err("测试已取消".into());
        }
        if bytes.load(Ordering::Relaxed) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    if bytes.load(Ordering::Relaxed) == 0 {
        stop_streams.store(true, Ordering::Relaxed);
        tasks.abort_all();
        return Err("未收到下载数据，无法评级".into());
    }

    let sample_res = sample_tcp_latency(addr, 10, Some(&bytes), cancel.as_deref()).await;
    stop_streams.store(true, Ordering::Relaxed);
    tasks.abort_all();
    let (loaded, loaded_p95) = sample_res?;

    let elapsed = load_start.elapsed().as_secs_f64().max(0.1);
    let transferred = bytes.load(Ordering::Relaxed);
    let throughput_mbps = ((transferred as f64) * 8.0) / (elapsed * 1_000_000.0);
    let inflation_ms = (loaded - idle).max(0.0);
    let grade = grade_inflation(inflation_ms).to_string();
    let verdict = verdict_for_grade(&grade).to_string();

    Ok(BufferbloatReport {
        node: node.to_string(),
        ip: addr.ip().to_string(),
        idle,
        idle_p95,
        loaded,
        loaded_p95,
        inflation_ms,
        grade,
        bytes: transferred,
        throughput_mbps,
        verdict,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grades_cover_all_boundaries() {
        assert_eq!(grade_inflation(-2.0), "A+");
        assert_eq!(grade_inflation(5.0), "A+");
        assert_eq!(grade_inflation(5.1), "A");
        assert_eq!(grade_inflation(30.0), "A");
        assert_eq!(grade_inflation(31.0), "B");
        assert_eq!(grade_inflation(60.0), "B");
        assert_eq!(grade_inflation(60.5), "C");
        assert_eq!(grade_inflation(100.0), "C");
        assert_eq!(grade_inflation(150.0), "D");
        assert_eq!(grade_inflation(201.0), "F");
    }

    #[test]
    fn percentile_math_is_accurate() {
        let data = vec![10.0, 12.0, 14.0, 16.0, 18.0, 20.0, 25.0, 40.0];
        let p50 = percentile(&data, 0.50);
        let p95 = percentile(&data, 0.95);
        assert!(p50 >= 14.0 && p50 <= 18.0);
        assert_eq!(p95, 40.0);
    }
}
