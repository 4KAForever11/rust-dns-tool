import type {
  BenchmarkResult,
  BenchmarkScenario,
  DnsPreset,
  PresetScore,
  PresetStabilityRecord,
  RecommendMode,
} from "../types/dns";

export interface RecommendModeOption {
  id: RecommendMode;
  label: string;
  hint: string;
  suggestedScenario?: BenchmarkScenario;
}

export const RECOMMEND_MODE_OPTIONS: RecommendModeOption[] = [
  {
    id: "balanced",
    label: "综合最佳",
    hint: "延迟 25% · 成功率 30% · CDN 25% · 抖动 10% · 稳定 10%",
    suggestedScenario: "cn",
  },
  {
    id: "gaming",
    label: "游戏模式",
    hint: "优先低抖动 (25%) 与高成功率 (30%)",
    suggestedScenario: "gaming",
  },
  {
    id: "video",
    label: "视频模式",
    hint: "优先 CDN 节点质量 (40%) 与稳定性",
    suggestedScenario: "streaming",
  },
  {
    id: "dev",
    label: "开发模式",
    hint: "重点验证 GitHub / npm / Docker 与低污染",
    suggestedScenario: "dev",
  },
  {
    id: "privacy",
    label: "隐私模式",
    hint: "仅推荐 DoH / DoT / DoQ 加密节点",
    suggestedScenario: "pollution",
  },
];

const WEIGHTS: Record<
  RecommendMode,
  { latency: number; success: number; cdn: number; jitter: number; stability: number }
> = {
  balanced: { latency: 0.25, success: 0.3, cdn: 0.25, jitter: 0.1, stability: 0.1 },
  gaming: { latency: 0.2, success: 0.3, cdn: 0.15, jitter: 0.25, stability: 0.1 },
  video: { latency: 0.15, success: 0.25, cdn: 0.4, jitter: 0.1, stability: 0.1 },
  dev: { latency: 0.25, success: 0.3, cdn: 0.25, jitter: 0.1, stability: 0.1 },
  privacy: { latency: 0.2, success: 0.3, cdn: 0.2, jitter: 0.15, stability: 0.15 },
};

function round1(v: number): number {
  return Math.round(v * 10) / 10;
}

function clamp(v: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, v));
}

function isEncryptedProtocol(proto: DnsPreset["protocol"]): boolean {
  return proto === "doh" || proto === "dot" || proto === "doq";
}

/**
 * Mirrors `crates/rustdns-core/src/scoring.rs::score_preset` identically so live
 * streaming benchmark results re-rank at 60fps with zero IPC roundtrip overhead.
 */
export function scorePreset(
  preset: DnsPreset,
  result: BenchmarkResult,
  stability: PresetStabilityRecord | undefined,
  mode: RecommendMode
): PresetScore {
  const disqualify = (reason: string): PresetScore => ({
    presetId: preset.id,
    totalScore: 0,
    eligible: false,
    disqualifyReason: reason,
    breakdown: {
      latency: 0,
      success: 0,
      cdn: 0,
      jitter: 0,
      stability: stability ? round1(stability.stabilityScore) : 0,
    },
    summary: reason,
  });

  if (mode === "privacy" && !isEncryptedProtocol(preset.protocol)) {
    return disqualify("隐私模式仅推荐 DoH / DoT / DoQ 加密节点");
  }
  if (result.avgMs === null || result.successCount === 0) {
    return disqualify("不可达");
  }
  if (result.lossPercent >= 25) {
    return disqualify(`丢包率过高 (${Math.round(result.lossPercent)}%)`);
  }
  if (result.suspectedPollution) {
    return disqualify("疑似返回污染或保留地址 IP");
  }
  if (result.avgMs > 800) {
    return disqualify(`解析延迟异常过高 (${Math.round(result.avgMs)}ms)`);
  }

  const w = WEIGHTS[mode];
  const effMs = result.warmAvgMs ?? result.avgMs;
  const latencyScore = clamp(
    100 * Math.pow(1 - Math.min(1, Math.max(0, effMs - 8) / 180), 1.15),
    0,
    100
  );
  const successScore = clamp(100 - result.lossPercent * 2.5, 0, 100);
  const cdnScore =
    result.cdnTcpMs !== null && result.cdnTcpMs !== undefined
      ? clamp(
          100 * Math.pow(1 - Math.min(1, Math.max(0, result.cdnTcpMs - 15) / 220), 1.1),
          0,
          100
        )
      : 72;
  const jitterMs = result.jitterMs ?? 0;
  const jitterScore = clamp(100 * (1 - Math.min(1, jitterMs / 40)), 0, 100);
  const stabilityScore = stability ? clamp(stability.stabilityScore, 0, 100) : 75;

  const total = clamp(
    latencyScore * w.latency +
      successScore * w.success +
      cdnScore * w.cdn +
      jitterScore * w.jitter +
      stabilityScore * w.stability,
    0,
    100
  );

  let summary: string;
  if (mode === "gaming") {
    summary = `抖动 ${jitterMs.toFixed(1)}ms · 成功率 ${Math.round(
      100 - result.lossPercent
    )}% · 延迟 ${effMs.toFixed(1)}ms`;
  } else if (mode === "video") {
    summary =
      result.cdnTcpMs !== null && result.cdnTcpMs !== undefined
        ? `CDN ${Math.round(result.cdnTcpMs)}ms · 延迟 ${effMs.toFixed(1)}ms`
        : `延迟 ${effMs.toFixed(1)}ms · 建议开启 CDN 探测`;
  } else if (mode === "privacy") {
    summary = `${preset.protocol.toUpperCase()} 加密 · 延迟 ${effMs.toFixed(1)}ms · 成功率 ${Math.round(
      100 - result.lossPercent
    )}%`;
  } else {
    summary =
      result.cdnTcpMs !== null && result.cdnTcpMs !== undefined
        ? `延迟 ${effMs.toFixed(1)}ms · CDN ${Math.round(result.cdnTcpMs)}ms · 抖动 ${jitterMs.toFixed(1)}ms`
        : `延迟 ${effMs.toFixed(1)}ms · 成功率 ${Math.round(
            100 - result.lossPercent
          )}% · 抖动 ${jitterMs.toFixed(1)}ms`;
  }

  return {
    presetId: preset.id,
    totalScore: round1(total),
    eligible: true,
    disqualifyReason: null,
    breakdown: {
      latency: round1(latencyScore),
      success: round1(successScore),
      cdn: round1(cdnScore),
      jitter: round1(jitterScore),
      stability: round1(stabilityScore),
    },
    summary,
  };
}
