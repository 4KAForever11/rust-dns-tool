import type { Dict } from "../lib/i18n";
import type { BenchmarkResult, DnsPreset } from "../types/dns";

interface LatencyChartProps {
  dict: Dict;
  presets: DnsPreset[];
  results: Record<string, BenchmarkResult>;
  onSelectPreset: (id: string) => void;
}

export function LatencyChart({
  dict,
  presets,
  results,
  onSelectPreset,
}: LatencyChartProps) {
  const ranked = presets
    .map((preset) => ({
      preset,
      result: results[preset.id],
    }))
    .filter(
      (item): item is { preset: DnsPreset; result: BenchmarkResult & { avgMs: number } } =>
        Boolean(item.result && item.result.avgMs !== null)
    )
    .sort((a, b) => a.result.avgMs - b.result.avgMs)
    .slice(0, 8);

  const maxMs = ranked.length > 0 ? Math.max(...ranked.map((r) => r.result.avgMs), 30) : 100;

  return (
    <section className="panel" aria-label={dict.chartTitle}>
      <div className="panel-head">
        <div>
          <h2 className="panel-title">{dict.chartTitle}</h2>
          <div className="panel-sub">{dict.chartSubtitle}</div>
        </div>
        {ranked.length > 0 && (
          <span className="pill pill-accent num">
            {ranked[0].result.avgMs.toFixed(1)} ms
          </span>
        )}
      </div>

      {ranked.length === 0 ? (
        <div className="empty-box">{dict.chartEmpty}</div>
      ) : (
        <div className="latency-bars">
          {ranked.map(({ preset, result }, index) => {
            const pct = Math.max(4, Math.min(100, (result.avgMs / maxMs) * 100));
            return (
              <div
                key={preset.id}
                className="latency-bar-row"
                onClick={() => onSelectPreset(preset.id)}
                style={{ cursor: "pointer" }}
                title={`${preset.name} (${result.target}) — avg ${result.avgMs.toFixed(1)} ms, jitter ${(result.jitterMs ?? 0).toFixed(1)} ms`}
              >
                <div className="latency-bar-name">
                  <span className="num" style={{ color: "var(--faint)", marginRight: 6 }}>
                    {index + 1}.
                  </span>
                  {preset.name}
                </div>
                <div className="latency-bar-track">
                  <div
                    className={`latency-bar-fill${index >= 3 ? " muted" : ""}`}
                    style={{ width: `${pct}%` }}
                  />
                </div>
                <div className="latency-bar-val">
                  {result.avgMs.toFixed(1)}
                  <span>ms</span>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
