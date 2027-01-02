//! Multi-factor DNS Smart Recommendation & Scoring Engine.
//!
//! Replaces naive "lowest average latency" selection with a weighted 5-factor model:
//! - DNS resolution latency (25% balanced)
//! - Resolution success rate (30% balanced)
//! - CDN connection quality (25% balanced)
//! - Network jitter (10% balanced)
//! - Historical stability (10% balanced)
//!
//! Supports 5 user-selectable recommendation modes:
//! `balanced`, `gaming`, `video`, `dev`, `privacy`.

use crate::models::{
    BenchmarkResult, DnsPreset, DnsProtocol, PresetScore, PresetScoreBreakdown,
    PresetStabilityRecord, RecommendMode,
};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy)]
pub struct ScoreWeights {
    pub latency: f64,
    pub success: f64,
    pub cdn: f64,
    pub jitter: f64,
    pub stability: f64,
}

impl RecommendMode {
    pub fn weights(self) -> ScoreWeights {
        match self {
            // 综合最佳：延迟 25% + 成功率 30% + CDN 25% + 抖动 10% + 历史稳定性 10%
            RecommendMode::Balanced => ScoreWeights {
                latency: 0.25,
                success: 0.30,
                cdn: 0.25,
                jitter: 0.10,
                stability: 0.10,
            },
            // 游戏模式：优先低抖动与高成功率
            RecommendMode::Gaming => ScoreWeights {
                latency: 0.20,
                success: 0.30,
                cdn: 0.15,
                jitter: 0.25,
                stability: 0.10,
            },
            // 视频模式：优先 CDN 节点连接质量
            RecommendMode::Video => ScoreWeights {
                latency: 0.15,
                success: 0.25,
                cdn: 0.40,
                jitter: 0.10,
                stability: 0.10,
            },
            // 开发模式：更强调开发服务解析成功率、多域可达率与海外 CDN 质量
            RecommendMode::Dev => ScoreWeights {
                latency: 0.18,
                success: 0.35,
                cdn: 0.27,
                jitter: 0.08,
                stability: 0.12,
            },
            // 隐私模式：强制仅限加密协议 (DoH / DoT / DoQ)，注重稳定性与成功率
            RecommendMode::Privacy => ScoreWeights {
                latency: 0.20,
                success: 0.30,
                cdn: 0.20,
                jitter: 0.15,
                stability: 0.15,
            },
        }
    }

    pub fn is_encrypted_only(self) -> bool {
        matches!(self, RecommendMode::Privacy)
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn is_encrypted_protocol(proto: &DnsProtocol) -> bool {
    matches!(proto, DnsProtocol::Doh | DnsProtocol::Dot | DnsProtocol::Doq)
}

/// Evaluates whether a candidate preset is disqualified due to severe anomalies.
fn check_disqualification(
    preset: &DnsPreset,
    result: &BenchmarkResult,
    mode: RecommendMode,
) -> Option<String> {
    if mode.is_encrypted_only() && !is_encrypted_protocol(&preset.protocol) {
        return Some("隐私模式仅推荐 DoH / DoT / DoQ 加密节点".to_string());
    }
    let Some(avg_ms) = result.avg_ms else {
        return Some("不可达".to_string());
    };
    if result.success_count == 0 {
        return Some("解析全部失败".to_string());
    }
    if result.loss_percent >= 25.0 {
        return Some(format!("丢包率过高 ({:.0}%)", result.loss_percent));
    }
    if result.suspected_pollution {
        return Some("疑似返回污染或保留地址 IP".to_string());
    }
    if avg_ms > 800.0 {
        return Some(format!("解析延迟异常过高 ({:.0}ms)", avg_ms));
    }
    None
}

/// Computes a 0..=100 multi-factor score for a single benchmarked DNS preset.
pub fn score_preset(
    preset: &DnsPreset,
    result: &BenchmarkResult,
    stability: Option<&PresetStabilityRecord>,
    mode: RecommendMode,
) -> PresetScore {
    if let Some(reason) = check_disqualification(preset, result, mode) {
        return PresetScore {
            preset_id: preset.id.clone(),
            total_score: 0.0,
            eligible: false,
            disqualify_reason: Some(reason.clone()),
            breakdown: PresetScoreBreakdown {
                latency: 0.0,
                success: 0.0,
                cdn: 0.0,
                jitter: 0.0,
                stability: stability.map(|s| round1(s.stability_score)).unwrap_or(0.0),
            },
            summary: reason,
            confidence: "low".to_string(),
            confidence_label: "不可推荐".to_string(),
            confidence_reason: "未通过基础可达性与健康门槛".to_string(),
            sample_count: result.success_count,
        };
    }

    let weights = mode.weights();

    // 1. DNS Resolution Latency (prefer warm steady-state / median latency when available)
    let eff_ms = result
        .p50_ms
        .filter(|_| result.success_count >= 5)
        .or(result.warm_avg_ms)
        .or(result.avg_ms)
        .unwrap_or(999.0);
    let latency_score = (100.0 * (1.0 - ((eff_ms - 8.0).max(0.0) / 180.0).min(1.0)).powf(1.15))
        .clamp(0.0, 100.0);

    // 2. Resolution Success Rate (steep penalty for packet loss + dev-domain reachability in Dev mode)
    let mut success_score = (100.0 - result.loss_percent * 2.5).clamp(0.0, 100.0);
    if mode == RecommendMode::Dev && !result.domain_probes.is_empty() {
        let dom_total = result.domain_probes.len() as f64;
        let dom_ok = result
            .domain_probes
            .iter()
            .filter(|d| d.ok_count > 0)
            .count() as f64;
        let dom_ratio = dom_ok / dom_total;
        success_score = (success_score * (0.55 + 0.45 * dom_ratio)).clamp(0.0, 100.0);
    }

    let attempted = result.cdn_probes.len();
    let reached = result.cdn_probes.iter().filter(|p| p.ms.is_some()).count();
    let cdn_enabled = attempted > 0 || result.cdn_tcp_ms.is_some();
    let ratio = if attempted == 0 {
        1.0
    } else {
        reached as f64 / attempted as f64
    };
    let cdn_score = match result.cdn_tcp_ms {
        Some(cdn_ms) => (100.0 * (1.0 - ((cdn_ms - 15.0).max(0.0) / 220.0).min(1.0)).powf(1.1))
            .clamp(0.0, 100.0),
        None => 0.0,
    } * ratio;

    // 4. Network Jitter (with mild outlier penalty when large samples expose frequent spikes)
    let jitter = result.jitter_ms.filter(|_| result.success_count >= 2);
    let jitter_ms = jitter.unwrap_or(40.0);
    let outlier_penalty = if result.success_count >= 5 && result.outlier_count >= 2 {
        (result.outlier_count as f64 * 6.0).min(24.0)
    } else {
        0.0
    };
    let jitter_score =
        (100.0 * (1.0 - (jitter_ms / 40.0).min(1.0)) - outlier_penalty).clamp(0.0, 100.0);

    // 5. Historical Stability (default 75 when no prior runs exist yet)
    let stability_score = stability
        .map(|s| s.stability_score.clamp(0.0, 100.0))
        .unwrap_or(75.0);

    // Missing CDN is excluded. Failed attempts retain their weight. A
    // single successful reply provides no evidence of low jitter.
    let weight = if cdn_enabled { 1.0 } else { 1.0 - weights.cdn };
    let total = ((latency_score * weights.latency
        + success_score * weights.success
        + cdn_score * weights.cdn
        + jitter_score * weights.jitter
        + stability_score * weights.stability)
        / weight)
        .clamp(0., 100.);

    // Recommendation confidence based on sample size, loss, outliers & historical continuity
    let (confidence, confidence_label, confidence_reason) = if result.success_count < 3 {
        (
            "low",
            "低可信 · 样本不足",
            format!("仅 {} 次有效应答，建议用标准(10轮)或精准(30轮)复测", result.success_count),
        )
    } else if result.loss_percent >= 10.0 || result.outlier_count >= 3 {
        (
            "low",
            "低可信 · 波动明显",
            format!(
                "丢包 {:.0}% / 异常尖刺 {} 次，链路波动较大",
                result.loss_percent, result.outlier_count
            ),
        )
    } else if result.success_count >= 10 && result.loss_percent == 0.0 && result.outlier_count <= 1 {
        (
            "high",
            "高可信",
            format!(
                "{} 轮零丢包且尾部平稳{}",
                result.success_count,
                if cdn_enabled && reached > 0 { " · 含 CDN 实测" } else { "" }
            ),
        )
    } else {
        (
            "medium",
            "中可信",
            format!("{} 次有效样本，可满足常规选优；精准/深度模式可提高置信度", result.success_count),
        )
    };

    let cdn = match result.cdn_tcp_ms {
        Some(ms) if attempted > 0 => format!("可达 {reached}/{attempted} · 中位 {ms:.1}ms"),
        Some(ms) => format!("{ms:.1}ms"),
        None if cdn_enabled => format!(
            "0/{attempted} · {}",
            result.cdn_probes[0].error.as_deref().unwrap_or("失败")
        ),
        None => "未检测".to_string(),
    };
    let jitter_txt = jitter
        .map(|ms| format!("{ms:.1}ms"))
        .unwrap_or_else(|| "样本不足".into());
    let tail_txt = match result.p95_ms {
        Some(p95) if result.outlier_count > 0 => {
            format!(" · P95 {p95:.1}ms · 异常 {} 次", result.outlier_count)
        }
        Some(p95) => format!(" · P95 {p95:.1}ms"),
        None => String::new(),
    };
    let summary = format!(
        "延迟 {eff_ms:.1}ms{tail_txt} · 样本 {} · 抖动 {jitter_txt} · CDN {cdn}",
        result.success_count
    );

    PresetScore {
        preset_id: preset.id.clone(),
        total_score: round1(total),
        eligible: true,
        disqualify_reason: None,
        breakdown: PresetScoreBreakdown {
            latency: round1(latency_score),
            success: round1(success_score),
            cdn: round1(cdn_score),
            jitter: round1(jitter_score),
            stability: round1(stability_score),
        },
        summary,
        confidence: confidence.to_string(),
        confidence_label: confidence_label.to_string(),
        confidence_reason,
        sample_count: result.success_count,
    }
}

/// Scores and ranks all tested presets descending by `total_score` (eligible first).
pub fn rank_presets(
    presets: &[DnsPreset],
    results: &HashMap<String, BenchmarkResult>,
    stability: &HashMap<String, PresetStabilityRecord>,
    mode: RecommendMode,
) -> Vec<PresetScore> {
    let mut scores: Vec<PresetScore> = presets
        .iter()
        .filter_map(|p| {
            let res = results.get(&p.id)?;
            Some(score_preset(p, res, stability.get(&p.id), mode))
        })
        .collect();

    scores.sort_by(|a, b| {
        b.eligible
            .cmp(&a.eligible)
            .then_with(|| {
                b.total_score
                    .partial_cmp(&a.total_score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.preset_id.cmp(&b.preset_id))
    });
    scores
}

/// Updates a preset's exponential-moving-average historical stability record after a benchmark run.
pub fn update_stability_record(
    prev: Option<&PresetStabilityRecord>,
    result: &BenchmarkResult,
    now_iso: &str,
) -> PresetStabilityRecord {
    let run_success = if result.avg_ms.is_some() && !result.suspected_pollution {
        (100.0 - result.loss_percent * 2.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let jitter_penalty = (result.jitter_ms.unwrap_or(0.0) * 1.2).min(30.0);
    let run_score = (run_success - jitter_penalty).clamp(0.0, 100.0);

    match prev {
        Some(old) => {
            let alpha = 0.35;
            let new_ema = old.stability_score * (1.0 - alpha) + run_score * alpha;
            let new_lat_ema = match (old.ema_latency_ms, result.avg_ms) {
                (Some(o), Some(n)) => Some(round1(o * (1.0 - alpha) + n * alpha)),
                (None, Some(n)) => Some(round1(n)),
                (Some(o), None) => Some(o),
                (None, None) => None,
            };
            PresetStabilityRecord {
                preset_id: result.preset_id.clone(),
                samples: old.samples.saturating_add(1),
                stability_score: round1(new_ema),
                ema_latency_ms: new_lat_ema,
                last_updated: now_iso.to_string(),
            }
        }
        None => PresetStabilityRecord {
            preset_id: result.preset_id.clone(),
            samples: 1,
            stability_score: round1(75.0 * 0.5 + run_score * 0.5),
            ema_latency_ms: result.avg_ms.map(round1),
            last_updated: now_iso.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_preset(id: &str, proto: DnsProtocol) -> DnsPreset {
        DnsPreset {
            id: id.to_string(),
            group: "test".to_string(),
            name: id.to_string(),
            primary: "1.1.1.1".to_string(),
            secondary: None,
            ipv6_primary: None,
            ipv6_secondary: None,
            doh_url: if proto == DnsProtocol::Doh {
                Some("https://1.1.1.1/dns-query".to_string())
            } else {
                None
            },
            tls_server_name: None,
            protocol: proto,
            note: String::new(),
            tags: Vec::new(),
            is_builtin: true,
        }
    }

    fn mk_result(
        id: &str,
        avg: f64,
        loss: f64,
        jitter: f64,
        cdn: Option<f64>,
        polluted: bool,
    ) -> BenchmarkResult {
        BenchmarkResult {
            preset_id: id.to_string(),
            target: "1.1.1.1".to_string(),
            protocol: DnsProtocol::Udp,
            min_ms: Some((avg - jitter).max(1.0)),
            avg_ms: Some(avg),
            max_ms: Some(avg + jitter),
            jitter_ms: Some(jitter),
            p50_ms: Some(avg),
            p95_ms: None,
            outlier_count: 0,
            first_ms: Some(avg),
            warm_avg_ms: Some(avg),
            loss_percent: loss,
            success_count: if loss < 100.0 { 3 } else { 0 },
            total_count: 3,
            resolved_ips: vec!["1.2.3.4".to_string()],
            cdn_tcp_ms: cdn,
            cdn_probes: vec![],
            domain_probes: vec![],
            suspected_pollution: polluted,
            rcode: Some("NOERROR".to_string()),
            error: None,
            tested_at: "2026-12-28T00:00:00Z".to_string(),
            network_profile_id: None,
            route_label: None,
            scenario: None,
            query_type: None,
            precision_mode: None,
        }
    }

    #[test]
    fn confidence_and_dev_mode_domain_reachability_work_accurately() {
        let p = mk_preset("dev-dns", DnsProtocol::Doh);
        let mut r = mk_result("dev-dns", 15.0, 0.0, 2.0, Some(30.0), false);
        r.success_count = 1;
        let low = score_preset(&p, &r, None, RecommendMode::Balanced);
        assert_eq!(low.confidence, "low");

        r.success_count = 10;
        r.total_count = 10;
        let high = score_preset(&p, &r, None, RecommendMode::Balanced);
        assert_eq!(high.confidence, "high");

        // In Dev mode, failing 2 out of 3 dev domains materially lowers score
        let mut r_dev_bad = r.clone();
        r_dev_bad.domain_probes = vec![
            crate::models::DomainProbeStat { domain: "github.com".into(), ok_count: 0, total_count: 3, avg_ms: None },
            crate::models::DomainProbeStat { domain: "api.github.com".into(), ok_count: 0, total_count: 3, avg_ms: None },
            crate::models::DomainProbeStat { domain: "registry.npmjs.org".into(), ok_count: 3, total_count: 3, avg_ms: Some(15.0) },
        ];
        let mut r_dev_ok = r.clone();
        r_dev_ok.domain_probes = vec![
            crate::models::DomainProbeStat { domain: "github.com".into(), ok_count: 3, total_count: 3, avg_ms: Some(15.0) },
            crate::models::DomainProbeStat { domain: "api.github.com".into(), ok_count: 3, total_count: 3, avg_ms: Some(15.0) },
            crate::models::DomainProbeStat { domain: "registry.npmjs.org".into(), ok_count: 3, total_count: 3, avg_ms: Some(15.0) },
        ];
        assert!(
            score_preset(&p, &r_dev_ok, None, RecommendMode::Dev).total_score
                > score_preset(&p, &r_dev_bad, None, RecommendMode::Dev).total_score
        );
    }

    #[test]
    fn insufficient_samples_and_cdn_failure(){
        let p=mk_preset("a",DnsProtocol::Udp);
        let mut r=mk_result("a",10.,0.,0.,None,false);
        let score=|r:&BenchmarkResult|score_preset(&p,r,None,RecommendMode::Balanced);
        let baseline=score(&r);
        assert!(baseline.summary.contains("未检测"));
        r.cdn_probes.push(crate::models::CdnProbe{ip:"1.1.1.1".into(),error:Some("超时".into()),ms:None});
        assert!(score(&r).total_score<baseline.total_score);
        r.cdn_probes.clear();
        r.success_count=1;
        assert!(score(&r).summary.contains("样本不足"));
        assert!(score(&r).total_score<baseline.total_score);
    }

    #[test]
    fn prefers_stable_low_cdn_b_over_lossy_fast_a_and_slower_c() {
        let presets = vec![
            mk_preset("A", DnsProtocol::Udp),
            mk_preset("B", DnsProtocol::Udp),
            mk_preset("C", DnsProtocol::Udp),
        ];
        let mut results = HashMap::new();
        // Exact table from specification:
        // A: 8ms, 30% loss, 15ms jitter, 150ms CDN -> disqualified!
        // B: 12ms, 0% loss, 2ms jitter, 25ms CDN -> #1
        // C: 18ms, 0% loss, 4ms jitter, 40ms CDN -> #2
        results.insert("A".into(), mk_result("A", 8.0, 30.0, 15.0, Some(150.0), false));
        results.insert("B".into(), mk_result("B", 12.0, 0.0, 2.0, Some(25.0), false));
        results.insert("C".into(), mk_result("C", 18.0, 0.0, 4.0, Some(40.0), false));

        let ranked = rank_presets(&presets, &results, &HashMap::new(), RecommendMode::Balanced);
        assert_eq!(ranked[0].preset_id, "B");
        assert!(ranked[0].eligible);
        assert_eq!(ranked[1].preset_id, "C");
        assert!(ranked[0].total_score > ranked[1].total_score);
        assert_eq!(ranked[2].preset_id, "A");
        assert!(!ranked[2].eligible);
    }

    #[test]
    fn privacy_mode_filters_out_plaintext_udp_and_video_mode_favors_cdn() {
        let presets = vec![
            mk_preset("fast-udp", DnsProtocol::Udp),
            mk_preset("clean-doh", DnsProtocol::Doh),
            mk_preset("video-cdn-doh", DnsProtocol::Doh),
        ];
        let mut results = HashMap::new();
        results.insert("fast-udp".into(), mk_result("fast-udp", 5.0, 0.0, 1.0, Some(20.0), false));
        results.insert("clean-doh".into(), mk_result("clean-doh", 14.0, 0.0, 2.0, Some(90.0), false));
        results.insert("video-cdn-doh".into(), mk_result("video-cdn-doh", 24.0, 0.0, 3.0, Some(18.0), false));

        let privacy = rank_presets(&presets, &results, &HashMap::new(), RecommendMode::Privacy);
        assert!(!privacy.iter().find(|s| s.preset_id == "fast-udp").unwrap().eligible);
        assert!(privacy[0].eligible);

        let video = rank_presets(&presets, &results, &HashMap::new(), RecommendMode::Video);
        // Video mode weighs CDN 40%: video-cdn-doh (18ms CDN) beats clean-doh (90ms CDN)
        let idx_v = video.iter().position(|s| s.preset_id == "video-cdn-doh").unwrap();
        let idx_c = video.iter().position(|s| s.preset_id == "clean-doh").unwrap();
        assert!(idx_v < idx_c);
    }

    #[test]
    fn gaming_mode_favors_low_jitter_over_slightly_lower_latency() {
        let presets = vec![
            mk_preset("spiky", DnsProtocol::Udp),
            mk_preset("steady", DnsProtocol::Udp),
        ];
        let mut results = HashMap::new();
        results.insert("spiky".into(), mk_result("spiky", 10.0, 0.0, 28.0, Some(30.0), false));
        results.insert("steady".into(), mk_result("steady", 18.0, 0.0, 1.5, Some(30.0), false));

        let gaming = rank_presets(&presets, &results, &HashMap::new(), RecommendMode::Gaming);
        assert_eq!(gaming[0].preset_id, "steady");
    }
}
