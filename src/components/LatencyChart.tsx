import { Play, Shield } from "lucide-react";
import { useState } from "react";
import { protocolBadgeLabel } from "../lib/format";
import type { Dict } from "../lib/i18n";
import type { BenchmarkConfig, BenchmarkResult, DnsPreset } from "../types/dns";

interface LatencyChartProps {
  dict: Dict;
  presets: DnsPreset[];
  results: Record<string, BenchmarkResult>;
  isPresetActive: (preset: DnsPreset) => boolean;
  benchmarking: boolean;
  progress: { done: number; total: number } | null;
  benchmarkConfig: BenchmarkConfig;
  isAdmin: boolean;
  canApply: boolean;
  onStartBenchmark: () => void;
  onLocatePreset: (id: string) => void;
  onApplyPreset: (preset: DnsPreset) => void;
}

export function LatencyChart({
  dict,
  presets,
  results,
  isPresetActive,
  benchmarking,
  progress,
  benchmarkConfig,
  isAdmin,
  canApply,
  onStartBenchmark,
  onLocatePreset,
  onApplyPreset,
}: LatencyChartProps) {
  const [limit, setLimit] = useState<8 | 10>(8);
  const [hoveredId, setHoveredId] = useState<string | null>(null);

  const allReachable = presets
    .map((preset) => ({
      preset,
      result: results[preset.id],
    }))
    .filter(
      (
        item
      ): item is { preset: DnsPreset; result: BenchmarkResult & { avgMs: number } } =>
        Boolean(item.result && item.result.avgMs !== null)
    )
    .sort((a, b) => a.result.avgMs - b.result.avgMs);

  const ranked = allReachable.slice(0, limit);
  const maxMs =
    ranked.length > 0
      ? Math.max(...ranked.map((r) => r.result.maxMs ?? r.result.avgMs), 30)
      : 100;

  const progressPct =
    benchmarking && progress && progress.total > 0
      ? Math.max(4, Math.min(100, (progress.done / progress.total) * 100))
      : 0;

  const hoveredItem = hoveredId
    ? ranked.find((r) => r.preset.id === hoveredId) ?? null
    : null;

  return (
    <section
      className="panel chart-panel"
      aria-label={dict.chartTitle}
      onMouseLeave={() => setHoveredId(null)}
    >
      {/* Sleek 2px hairline progress bar pinned along top edge during active benchmark */}
      {benchmarking && (
        <div
          className="hairline-progress"
          role="progressbar"
          aria-valuenow={progress?.done ?? 0}
          aria-valuemax={progress?.total ?? 100}
        >
          <div
            className="hairline-progress-fill"
            style={{ width: `${progressPct}%` }}
          />
        </div>
      )}

      <div className="panel-head">
        <div>
          <h2 className="panel-title">
            {limit === 8 ? "前 8 名实测延迟对比" : "前 10 名实测延迟对比"}
          </h2>
          <div className="panel-sub">
            {benchmarking && progress
              ? `实时测速中 ${progress.done} / ${progress.total} · 点击柱条定位并查看详情`
              : "悬停查看完整指标，点击柱条定位预设详情"}
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
          {allReachable.length > 8 && (
            <div className="mini-seg" role="group" aria-label="Show count">
              <button
                type="button"
                className={limit === 8 ? "active" : undefined}
                onClick={() => setLimit(8)}
              >
                Top 8
              </button>
              <button
                type="button"
                className={limit === 10 ? "active" : undefined}
                onClick={() => setLimit(10)}
              >
                Top 10
              </button>
            </div>
          )}
          {ranked.length > 0 && (
            <span className="pill pill-accent num mono">
              {ranked[0].result.avgMs.toFixed(1)} ms
            </span>
          )}
        </div>
      </div>

      {ranked.length === 0 ? (
        <div className="guide-empty">
          <div className="guide-empty-title">准备就绪，等待首次测速</div>
          <p className="guide-empty-desc">
            将通过 Tokio 并发向列表节点发送真实 RFC 1035 / DoH 查询，自动筛选当前网络下最快且最稳的 DNS。
          </p>
          <div className="guide-chips mono">
            <span className="guide-chip">测试域名 {benchmarkConfig.testDomain}</span>
            <span className="guide-chip">{benchmarkConfig.concurrency} 并发</span>
            <span className="guide-chip">{benchmarkConfig.rounds} 轮采样</span>
          </div>
          <div className="guide-empty-actions">
            <button
              type="button"
              className="btn btn-primary"
              onClick={onStartBenchmark}
              disabled={benchmarking || presets.length === 0}
            >
              <Play size={13} />
              <span>立即开始测速</span>
              <span className="kbd kbd-inv">F5</span>
            </button>
          </div>
        </div>
      ) : (
        <div className="latency-bars-wrap">
          <div className="latency-bars">
            {ranked.map(({ preset, result }, index) => {
              const pct = Math.max(4, Math.min(100, (result.avgMs / maxMs) * 100));
              const minPct =
                result.minMs !== null
                  ? Math.max(2, Math.min(100, (result.minMs / maxMs) * 100))
                  : pct;
              const maxPct =
                result.maxMs !== null
                  ? Math.max(pct, Math.min(100, (result.maxMs / maxMs) * 100))
                  : pct;
              const isActive = isPresetActive(preset);
              const proto = protocolBadgeLabel(preset);

              return (
                <div
                  key={preset.id}
                  className={`latency-bar-row${hoveredId === preset.id ? " hovered" : ""}`}
                  onMouseEnter={() => setHoveredId(preset.id)}
                  onClick={() => onLocatePreset(preset.id)}
                >
                  <div className="latency-bar-name">
                    <span
                      className="num mono"
                      style={{ color: "var(--faint)", marginRight: 5 }}
                    >
                      {index + 1}.
                    </span>
                    <span className="latency-bar-title">{preset.name}</span>
                    {isActive && (
                      <span
                        className="active-mini-dot"
                        title={dict.statusActive}
                      />
                    )}
                  </div>

                  <span
                    className={`proto-tag ${
                      proto === "DoH" || proto === "DoT" || proto === "DoQ"
                        ? "doh"
                        : proto === "IPv6"
                        ? "v6"
                        : "udp"
                    }`}
                  >
                    {proto}
                  </span>

                  <div className="latency-bar-track">
                    <div
                      className={`latency-bar-fill${index >= 3 ? " muted" : ""}`}
                      style={{ width: `${pct}%` }}
                    />
                    {maxPct - minPct > 1.2 && (
                      <div
                        className="latency-bar-whisker"
                        style={{
                          left: `${minPct}%`,
                          width: `${Math.max(1.5, maxPct - minPct)}%`,
                        }}
                      />
                    )}
                  </div>

                  <div className="latency-bar-tail">
                    <span className="latency-bar-val mono num">
                      {result.avgMs.toFixed(1)}
                      <span>ms</span>
                    </span>
                    {!isActive && canApply && (
                      <button
                        type="button"
                        className="bar-apply-btn"
                        title={`应用 ${preset.name}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          onApplyPreset(preset);
                        }}
                      >
                        {!isAdmin && <Shield size={10} />}
                        <span>应用</span>
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>

          {/* Interactive Rich Hover Readout Bar (zero clipping, zero jitter) */}
          {hoveredItem && (
            <div className="chart-tooltip-bar mono num" role="status">
              <span className="chart-tip-name">{hoveredItem.preset.name}</span>
              <span>
                Min {(hoveredItem.result.minMs ?? hoveredItem.result.avgMs).toFixed(1)} /
                Avg {hoveredItem.result.avgMs.toFixed(1)} /
                Max {(hoveredItem.result.maxMs ?? hoveredItem.result.avgMs).toFixed(1)} ms
              </span>
              <span>
                抖动 ±{(hoveredItem.result.jitterMs ?? 0).toFixed(1)} ms
              </span>
              <span>
                丢包 {hoveredItem.result.lossPercent.toFixed(0)}% ({hoveredItem.result.successCount}/{hoveredItem.result.totalCount})
              </span>
              {hoveredItem.result.warmAvgMs !== null &&
                hoveredItem.result.warmAvgMs !== undefined &&
                hoveredItem.result.firstMs !== null &&
                hoveredItem.result.firstMs !== undefined &&
                (hoveredItem.preset.protocol === "doh" ||
                  hoveredItem.preset.protocol === "dot" ||
                  hoveredItem.preset.protocol === "doq") && (
                  <span>
                    首包 {hoveredItem.result.firstMs.toFixed(1)} / 复用{" "}
                    {hoveredItem.result.warmAvgMs.toFixed(1)} ms
                  </span>
                )}
              {hoveredItem.result.cdnTcpMs !== null &&
                hoveredItem.result.cdnTcpMs !== undefined && (
                  <span>
                    CDN:443 {hoveredItem.result.cdnTcpMs.toFixed(1)} ms
                  </span>
                )}
              {hoveredItem.result.resolvedIps.length > 0 && (
                <span className="chart-tip-ip">
                  解析 {hoveredItem.result.resolvedIps[0]}
                </span>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
