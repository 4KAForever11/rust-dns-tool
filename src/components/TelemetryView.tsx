import {
  Bell,
  Database,
  LineChart,
  RefreshCw,
  Search,
  Send,
  Trash2,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { api } from "../lib/api";
import type { Dict } from "../lib/i18n";
import type {
  AlertConfig,
  AlertDispatchRecord,
  HistoryQueryFilter,
  HourlyMetricPoint,
  LocalProxyConfig,
  LocalProxyStatus,
  ProxyQueryLogEntry,
  TelemetryDbStats,
} from "../types/dns";
import { Copyable } from "./Copyable";

interface TelemetryViewProps {
  dict: Dict;
  lang: "zh" | "en";
  proxyStatus: LocalProxyStatus | null;
  hourlyMetrics: HourlyMetricPoint[];
  dbStats: TelemetryDbStats | null;
  alertHistory: AlertDispatchRecord[];
  historyResults: ProxyQueryLogEntry[];
  hoursRange: number;
  loading: boolean;
  searchingHistory: boolean;
  testingAlert: boolean;
  onChangeHours: (hours: number) => void;
  onRefresh: () => void;
  onSearchHistory: (filter: HistoryQueryFilter) => void;
  onSaveConfig: (cfg: LocalProxyConfig) => void;
  onSendTestAlert: () => void;
  onClearAlertHistory: () => void;
  onCopied: (val: string) => void;
}

type TelemetrySubTab = "trends" | "history" | "alerts";

const DEFAULT_ALERTS: AlertConfig = {
  enabled: true,
  cooldownSecs: 180,
  windowsToast: true,
  webhookUrl: "",
  barkUrl: "",
  serverchanKey: "",
  alertOnDgaTunnel: true,
  alertOnRebinding: true,
  alertOnUpstreamOutage: true,
};

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatHourShort(bucket: string): string {
  // "2026-12-26T14:00" -> "12-26 14:00" or "14:00"
  const parts = bucket.split("T");
  if (parts.length === 2) {
    return `${parts[0].slice(5)} ${parts[1].slice(0, 5)}`;
  }
  return bucket;
}

function formatTimeShort(iso: string): string {
  try {
    const d = new Date(iso);
    return d.toLocaleString("zh-CN", {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    });
  } catch {
    return iso;
  }
}

export function TelemetryView({
  dict,
  proxyStatus,
  hourlyMetrics,
  dbStats,
  alertHistory,
  historyResults,
  hoursRange,
  loading,
  searchingHistory,
  testingAlert,
  onChangeHours,
  onRefresh,
  onSearchHistory,
  onSaveConfig,
  onSendTestAlert,
  onClearAlertHistory,
  onCopied,
}: TelemetryViewProps) {
  const [subTab, setSubTab] = useState<TelemetrySubTab>("trends");
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  // History filter state
  const [domainFilter, setDomainFilter] = useState("");
  const [processFilter, setProcessFilter] = useState("");
  const [actionFilter, setActionFilter] = useState("");
  const [minLatencyFilter, setMinLatencyFilter] = useState("");

  // Alert config draft
  const [alertDraft, setAlertDraft] = useState<AlertConfig>(
    proxyStatus?.config.alerts ?? DEFAULT_ALERTS
  );

  useEffect(() => {
    if (proxyStatus?.config.alerts) {
      setAlertDraft(proxyStatus.config.alerts);
    }
  }, [proxyStatus?.config.alerts]);

  const summary = useMemo(() => {
    if (hourlyMetrics.length === 0) {
      return {
        totalQueries: 0,
        cacheHits: 0,
        blocked: 0,
        cacheRate: 0,
        avgP50: 0,
        avgP95: 0,
        maxP99: 0,
      };
    }
    const totalQueries = hourlyMetrics.reduce((s, p) => s + p.totalQueries, 0);
    const cacheHits = hourlyMetrics.reduce((s, p) => s + p.cacheHits, 0);
    const blocked = hourlyMetrics.reduce((s, p) => s + p.blockedQueries, 0);
    const avgP50 =
      hourlyMetrics.reduce((s, p) => s + p.p50Ms, 0) / hourlyMetrics.length;
    const avgP95 =
      hourlyMetrics.reduce((s, p) => s + p.p95Ms, 0) / hourlyMetrics.length;
    const maxP99 = hourlyMetrics.reduce((m, p) => Math.max(m, p.p99Ms), 0);
    const cacheRate = totalQueries > 0 ? (cacheHits / totalQueries) * 100 : 0;
    return {
      totalQueries,
      cacheHits,
      blocked,
      cacheRate,
      avgP50,
      avgP95,
      maxP99,
    };
  }, [hourlyMetrics]);

  const enabledChannels = useMemo(() => {
    const ch: string[] = [];
    if (alertDraft.windowsToast) ch.push("Windows 通知");
    if (alertDraft.webhookUrl.trim()) ch.push("Webhook");
    if (alertDraft.barkUrl.trim()) ch.push("Bark");
    if (alertDraft.serverchanKey.trim()) ch.push("Server酱");
    return ch;
  }, [alertDraft]);

  // SVG chart layout
  const chartW = 820;
  const chartH = 224;
  const padL = 52;
  const padR = 18;
  const padT = 18;
  const padB = 34;
  const plotW = chartW - padL - padR;
  const plotH = chartH - padT - padB;

  const chartData = useMemo(() => {
    if (hourlyMetrics.length === 0) return null;
    const maxVal = Math.max(
      20,
      ...hourlyMetrics.map((p) => Math.max(p.p99Ms, p.p95Ms, p.p50Ms))
    );
    const yMax = Math.ceil(maxVal / 10) * 10;
    const stepX =
      hourlyMetrics.length > 1 ? plotW / (hourlyMetrics.length - 1) : 0;

    const toXY = (idx: number, val: number) => {
      const x =
        hourlyMetrics.length > 1 ? padL + idx * stepX : padL + plotW / 2;
      const y = padT + plotH - Math.min(val / yMax, 1) * plotH;
      return { x, y };
    };

    const p50Pts = hourlyMetrics.map((p, i) => toXY(i, p.p50Ms));
    const p95Pts = hourlyMetrics.map((p, i) => toXY(i, p.p95Ms));
    const p99Pts = hourlyMetrics.map((p, i) => toXY(i, p.p99Ms));

    const toPath = (pts: { x: number; y: number }[]) =>
      pts
        .map(
          (pt, idx) =>
            `${idx === 0 ? "M" : "L"}${pt.x.toFixed(1)},${pt.y.toFixed(1)}`
        )
        .join(" ");

    const areaPath =
      p50Pts.length > 1
        ? `${toPath(p50Pts)} L${p50Pts[p50Pts.length - 1].x.toFixed(1)},${(
            padT + plotH
          ).toFixed(1)} L${p50Pts[0].x.toFixed(1)},${(padT + plotH).toFixed(
            1
          )} Z`
        : "";

    const yTicks = [0, 0.25, 0.5, 0.75, 1].map((r) => ({
      val: Math.round(yMax * r),
      y: padT + plotH - r * plotH,
    }));

    return { yMax, p50Pts, p95Pts, p99Pts, toPath, areaPath, yTicks };
  }, [hourlyMetrics, padL, padT, plotH, plotW]);

  const activePoint =
    hoverIdx !== null && hourlyMetrics[hoverIdx]
      ? hourlyMetrics[hoverIdx]
      : hourlyMetrics[hourlyMetrics.length - 1] ?? null;

  const runHistorySearch = () => {
    const parsedMin = parseFloat(minLatencyFilter);
    onSearchHistory({
      domain: domainFilter.trim() || null,
      processName: processFilter.trim() || null,
      action: actionFilter || null,
      minLatencyMs: !isNaN(parsedMin) && parsedMin > 0 ? parsedMin : null,
      limit: 120,
    });
  };

  const handleSaveAlerts = () => {
    if (!proxyStatus) return;
    onSaveConfig({
      ...proxyStatus.config,
      alerts: {
        ...alertDraft,
        cooldownSecs: Math.max(10, Number(alertDraft.cooldownSecs) || 180),
      },
    });
  };

  return (
    <div className="sheet-inner">
      <div className="page-header">
        <div className="page-title-block">
          <h1 className="page-title">趋势观测与主动告警</h1>
          <p className="page-subtitle">
            SQLite WAL 异步批量入库 · P50 / P95 / P99 分位延迟 · 7 天历史检索 · Windows / Webhook / Bark / Server酱告警
          </p>
        </div>

        <div className="page-actions">
          <div className="route-seg" role="radiogroup" aria-label="时间跨度">
            {[
              { label: "24 小时", value: 24 },
              { label: "72 小时", value: 72 },
              { label: "7 天", value: 168 },
            ].map((opt) => (
              <button
                key={opt.value}
                type="button"
                role="radio"
                aria-checked={hoursRange === opt.value}
                className={hoursRange === opt.value ? "active" : undefined}
                onClick={() => onChangeHours(opt.value)}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            className="btn"
            disabled={loading}
            onClick={onRefresh}
          >
            <RefreshCw size={14} className={loading ? "spin" : undefined} />
            <span>刷新数据</span>
          </button>
        </div>
      </div>

      {/* 4-cell KPI strip */}
      <div className="kpi-strip">
        <div className="kpi-cell">
          <span className="kpi-label">SQLite WAL 时序库</span>
          <span className="kpi-value mono num">
            {(dbStats?.totalEvents ?? 0).toLocaleString()} 条
          </span>
          <span className="kpi-sub mono num">
            {formatBytes(dbStats?.dbSizeBytes ?? 0)} · 明细{" "}
            {dbStats?.eventRetentionDays ?? 7}d / 聚合{" "}
            {dbStats?.hourlyRetentionDays ?? 90}d
          </span>
        </div>

        <div className="kpi-cell">
          <span className="kpi-label">P50 / P95 分位延迟</span>
          <span className="kpi-value mono num">
            {summary.avgP50.toFixed(1)} ms
          </span>
          <span className="kpi-sub mono num">
            P95 {summary.avgP95.toFixed(1)} ms · 峰值 P99{" "}
            {summary.maxP99.toFixed(1)} ms
          </span>
        </div>

        <div className="kpi-cell">
          <span className="kpi-label">周期缓存命中率</span>
          <span className="kpi-value mono num">
            {summary.cacheRate.toFixed(1)}%
          </span>
          <span className="kpi-sub mono num">
            {summary.totalQueries.toLocaleString()} 查询 · 拦截{" "}
            {summary.blocked.toLocaleString()}
          </span>
        </div>

        <div className="kpi-cell">
          <span className="kpi-label">主动告警通道</span>
          <span className="kpi-value mono num">
            {enabledChannels.length} 个通道
          </span>
          <span className="kpi-sub">
            {alertDraft.enabled
              ? `已启用 · 同类冷却 ${alertDraft.cooldownSecs}s`
              : "已暂停推送"}
          </span>
        </div>
      </div>

      {/* Sub-navigation */}
      <div className="tabs" role="tablist" aria-label="趋势观测模块">
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "trends"}
          className={`tab-btn${subTab === "trends" ? " active" : ""}`}
          onClick={() => setSubTab("trends")}
        >
          <LineChart size={14} />
          <span>P50 / P95 / P99 延迟趋势</span>
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={subTab === "history"}
          className={`tab-btn${subTab === "history" ? " active" : ""}`}
          onClick={() => {
            setSubTab("history");
            if (historyResults.length === 0) runHistorySearch();
          }}
        >
          <Database size={14} />
          <span>7 天历史检索</span>
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={subTab === "alerts"}
          className={`tab-btn${subTab === "alerts" ? " active" : ""}`}
          onClick={() => setSubTab("alerts")}
        >
          <Bell size={14} />
          <span>主动告警配置</span>
          {alertHistory.length > 0 && (
            <span className="nav-count">{alertHistory.length}</span>
          )}
        </button>
      </div>

      {/* Tab 1: P50 / P95 / P99 Trends */}
      {subTab === "trends" && (
        <>
          <section className="panel" aria-label="分位延迟趋势曲线">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">解析延迟分位趋势 (ms)</h2>
                <div className="panel-sub">
                  悬停曲线节点可查看单小时 P50/P95/P99、缓存命中与最速优选节省耗时
                </div>
              </div>

              <div className="telemetry-legend">
                <span className="telemetry-legend-item">
                  <i className="telemetry-swatch p50" />
                  P50 中位
                </span>
                <span className="telemetry-legend-item">
                  <i className="telemetry-swatch p95" />
                  P95 尾延迟
                </span>
                <span className="telemetry-legend-item">
                  <i className="telemetry-swatch p99" />
                  P99 极值
                </span>
              </div>
            </div>

            {activePoint && (
              <div className="telemetry-readout mono num">
                <span>
                  时段 <strong>{formatHourShort(activePoint.hourBucket)}</strong>
                </span>
                <span>
                  P50 <strong className="t-p50">{activePoint.p50Ms.toFixed(1)} ms</strong>
                </span>
                <span>
                  P95 <strong className="t-p95">{activePoint.p95Ms.toFixed(1)} ms</strong>
                </span>
                <span>
                  P99 <strong className="t-p99">{activePoint.p99Ms.toFixed(1)} ms</strong>
                </span>
                <span>
                  查询 <strong>{activePoint.totalQueries}</strong>
                </span>
                <span>
                  缓存 <strong>{activePoint.cacheHits}</strong>
                </span>
                <span>
                  拦截 <strong>{activePoint.blockedQueries}</strong>
                </span>
                <span>
                  优选省时 <strong>{activePoint.speedPickSavedMs.toFixed(1)} ms</strong>
                </span>
              </div>
            )}

            {chartData && hourlyMetrics.length > 0 ? (
              <div className="telemetry-chart-wrap">
                <svg
                  className="telemetry-svg"
                  viewBox={`0 0 ${chartW} ${chartH}`}
                  role="img"
                  aria-label="P50 P95 P99 DNS 延迟趋势图"
                  onMouseLeave={() => setHoverIdx(null)}
                >
                  {/* Horizontal gridlines & Y ticks */}
                  {chartData.yTicks.map((t) => (
                    <g key={t.val}>
                      <line
                        x1={padL}
                        x2={chartW - padR}
                        y1={t.y}
                        y2={t.y}
                        stroke="var(--rule)"
                        strokeWidth={1}
                      />
                      <text
                        x={padL - 8}
                        y={t.y + 4}
                        textAnchor="end"
                        className="telemetry-axis-label mono"
                      >
                        {t.val}ms
                      </text>
                    </g>
                  ))}

                  {/* Subtle P50 area fill */}
                  {chartData.areaPath && (
                    <path
                      d={chartData.areaPath}
                      fill="var(--accent)"
                      fillOpacity={0.08}
                    />
                  )}

                  {/* P99, P95, P50 lines */}
                  <path
                    d={chartData.toPath(chartData.p99Pts)}
                    fill="none"
                    stroke="#c4242a"
                    strokeWidth={1.75}
                    strokeLinejoin="round"
                  />
                  <path
                    d={chartData.toPath(chartData.p95Pts)}
                    fill="none"
                    stroke="#b4690e"
                    strokeWidth={2}
                    strokeLinejoin="round"
                  />
                  <path
                    d={chartData.toPath(chartData.p50Pts)}
                    fill="none"
                    stroke="#1b6c80"
                    strokeWidth={2.4}
                    strokeLinejoin="round"
                  />

                  {/* Hover guide line & active dots */}
                  {hoverIdx !== null && chartData.p50Pts[hoverIdx] && (
                    <g>
                      <line
                        x1={chartData.p50Pts[hoverIdx].x}
                        x2={chartData.p50Pts[hoverIdx].x}
                        y1={padT}
                        y2={padT + plotH}
                        stroke="var(--control)"
                        strokeDasharray="3 3"
                      />
                      <circle
                        cx={chartData.p99Pts[hoverIdx].x}
                        cy={chartData.p99Pts[hoverIdx].y}
                        r={3.5}
                        fill="#c4242a"
                      />
                      <circle
                        cx={chartData.p95Pts[hoverIdx].x}
                        cy={chartData.p95Pts[hoverIdx].y}
                        r={3.5}
                        fill="#b4690e"
                      />
                      <circle
                        cx={chartData.p50Pts[hoverIdx].x}
                        cy={chartData.p50Pts[hoverIdx].y}
                        r={4}
                        fill="#1b6c80"
                      />
                    </g>
                  )}

                  {/* X axis labels (sparse) */}
                  {hourlyMetrics.map((pt, i) => {
                    const step = Math.max(1, Math.floor(hourlyMetrics.length / 6));
                    const show = i === 0 || i === hourlyMetrics.length - 1 || i % step === 0;
                    if (!show) return null;
                    const x = chartData.p50Pts[i].x;
                    return (
                      <text
                        key={pt.hourBucket}
                        x={x}
                        y={chartH - 10}
                        textAnchor={
                          i === 0
                            ? "start"
                            : i === hourlyMetrics.length - 1
                            ? "end"
                            : "middle"
                        }
                        className="telemetry-axis-label mono"
                      >
                        {pt.hourBucket.slice(11, 16)}
                      </text>
                    );
                  })}

                  {/* Transparent hover hit columns */}
                  {chartData.p50Pts.map((pt, idx) => {
                    const colW = Math.max(
                      12,
                      plotW / Math.max(1, hourlyMetrics.length)
                    );
                    return (
                      <rect
                        key={idx}
                        x={pt.x - colW / 2}
                        y={padT}
                        width={colW}
                        height={plotH}
                        fill="transparent"
                        onMouseEnter={() => setHoverIdx(idx)}
                      />
                    );
                  })}
                </svg>
              </div>
            ) : (
              <div className="empty-state">
                尚无 SQLite 聚合统计数据。开启本地 DNS 代理后，系统每 2 秒自动以非阻塞 WAL 事务落盘查询与分位统计。
              </div>
            )}
          </section>

          <section className="panel" aria-label="小时聚合明细">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">小时级时序明细</h2>
                <div className="panel-sub">
                  最近 {hourlyMetrics.length} 个小时聚合快照（保留 90 天）
                </div>
              </div>
            </div>

            {hourlyMetrics.length === 0 ? (
              <div className="empty-state">暂无小时聚合记录。</div>
            ) : (
              <div className="sec-table">
                <div className="telemetry-tbl-head">
                  <span>小时桶</span>
                  <span className="num-col">查询数</span>
                  <span className="num-col">缓存命中</span>
                  <span className="num-col">拦截</span>
                  <span className="num-col">P50</span>
                  <span className="num-col">P95</span>
                  <span className="num-col">P99</span>
                  <span className="num-col">优选省时</span>
                </div>
                {[...hourlyMetrics]
                  .reverse()
                  .slice(0, 24)
                  .map((row) => (
                    <div key={row.hourBucket} className="telemetry-tbl-row mono num">
                      <span>{formatHourShort(row.hourBucket)}</span>
                      <span className="num-col">{row.totalQueries}</span>
                      <span className="num-col">{row.cacheHits}</span>
                      <span className="num-col">{row.blockedQueries}</span>
                      <span className="num-col t-p50">{row.p50Ms.toFixed(1)} ms</span>
                      <span className="num-col t-p95">{row.p95Ms.toFixed(1)} ms</span>
                      <span className="num-col t-p99">{row.p99Ms.toFixed(1)} ms</span>
                      <span className="num-col">{row.speedPickSavedMs.toFixed(1)} ms</span>
                    </div>
                  ))}
              </div>
            )}
          </section>
        </>
      )}

      {/* Tab 2: 7-Day SQLite History Search */}
      {subTab === "history" && (
        <section className="panel" aria-label="7 天 SQLite 历史检索">
          <div className="panel-head">
            <div>
              <h2 className="panel-title">7 天 SQLite 历史查询检索</h2>
              <div className="panel-sub">
                支持按域名关键字、进程名、处理动作与慢查询阈值检索 WAL 本地数据库
              </div>
            </div>
            {dbStats?.dbPath && (
              <span className="mono panel-sub">
                <Copyable
                  value={dbStats.dbPath}
                  display="telemetry.db"
                  onCopied={onCopied}
                  titlePrefix={dict.clickToCopy}
                />
              </span>
            )}
          </div>

          <div className="history-filter-bar" style={{ marginBottom: 10 }}>
            <select
              aria-label="历史存储模式"
              value={dbStats?.privacy?.mode ?? "full"}
              onChange={(e) => {
                const cur = dbStats?.privacy ?? {
                  mode: "full",
                  eventRetentionDays: 7,
                  hourlyRetentionDays: 90,
                  maskDomains: false,
                  excludedProcesses: [],
                  maxDbSizeMb: 100,
                };
                void api
                  .updateTelemetryPrivacy({ ...cur, mode: e.target.value })
                  .then(() => onRefresh());
              }}
            >
              <option value="full">模式：完整记录（明细 + 小时统计）</option>
              <option value="stats_only">模式：仅保存小时统计（零明细）</option>
              <option value="disabled">模式：完全关闭历史记录</option>
            </select>

            <button
              type="button"
              className={`btn btn-sm${dbStats?.privacy?.maskDomains ? " btn-primary" : ""}`}
              title="开启后将子域名脱敏为 ***.example.com 存储"
              onClick={() => {
                const cur = dbStats?.privacy ?? {
                  mode: "full",
                  eventRetentionDays: 7,
                  hourlyRetentionDays: 90,
                  maskDomains: false,
                  excludedProcesses: [],
                  maxDbSizeMb: 100,
                };
                void api
                  .updateTelemetryPrivacy({
                    ...cur,
                    maskDomains: !cur.maskDomains,
                  })
                  .then(() => onRefresh());
              }}
            >
              {dbStats?.privacy?.maskDomains ? "域名脱敏：已开" : "域名脱敏：关"}
            </button>

            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                const filter = {
                  domain: domainFilter.trim() || null,
                  processName: processFilter.trim() || null,
                  action: actionFilter || null,
                  minLatencyMs: Number(minLatencyFilter) > 0 ? Number(minLatencyFilter) : null,
                  limit: 2000,
                };
                void api.exportTelemetryHistory(filter, "csv").then((csv) => {
                  const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement("a");
                  a.href = url;
                  a.download = `rustdns-history-${new Date().toISOString().slice(0, 10)}.csv`;
                  a.click();
                  URL.revokeObjectURL(url);
                });
              }}
            >
              导出 CSV
            </button>

            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                const filter = {
                  domain: domainFilter.trim() || null,
                  processName: processFilter.trim() || null,
                  action: actionFilter || null,
                  minLatencyMs: Number(minLatencyFilter) > 0 ? Number(minLatencyFilter) : null,
                  limit: 2000,
                };
                void api.exportTelemetryHistory(filter, "json").then((json) => {
                  const blob = new Blob([json], { type: "application/json;charset=utf-8" });
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement("a");
                  a.href = url;
                  a.download = `rustdns-history-${new Date().toISOString().slice(0, 10)}.json`;
                  a.click();
                  URL.revokeObjectURL(url);
                });
              }}
            >
              导出 JSON
            </button>

            <button
              type="button"
              className="btn btn-sm btn-danger"
              onClick={() => {
                void api.purgeTelemetryRange(24).then(() => {
                  void onRefresh();
                  runHistorySearch();
                });
              }}
            >
              清除近 24h
            </button>

            <button
              type="button"
              className="btn btn-sm btn-danger"
              onClick={() => {
                void api.purgeTelemetryRange(null).then(() => {
                  void onRefresh();
                  runHistorySearch();
                });
              }}
            >
              清空全部历史
            </button>
          </div>

          <div className="history-filter-bar">
            <input
              type="text"
              value={domainFilter}
              onChange={(e) => setDomainFilter(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") runHistorySearch();
              }}
              placeholder="域名关键字（如 github.com）"
              aria-label="域名过滤"
            />
            <input
              type="text"
              value={processFilter}
              onChange={(e) => setProcessFilter(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") runHistorySearch();
              }}
              placeholder="进程名（如 chrome.exe）"
              aria-label="进程名过滤"
            />
            <select
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value)}
              aria-label="动作类型"
            >
              <option value="">全部动作</option>
              <option value="proxy">上游代理 (proxy)</option>
              <option value="cache">内存缓存 (cache)</option>
              <option value="stale_cache">乐观缓存 (stale_cache)</option>
              <option value="block">规则拦截 (block)</option>
              <option value="hosts">Hosts 接管 (hosts)</option>
              <option value="error">错误 (error)</option>
            </select>
            <input
              type="number"
              min={0}
              step={10}
              value={minLatencyFilter}
              onChange={(e) => setMinLatencyFilter(e.target.value)}
              placeholder="慢查询 ≥ ms"
              aria-label="最小耗时毫秒"
            />
            <button
              type="button"
              className="btn btn-primary"
              disabled={searchingHistory}
              onClick={runHistorySearch}
            >
              <Search size={14} />
              <span>{searchingHistory ? "检索中…" : "检索历史"}</span>
            </button>
          </div>

          {historyResults.length === 0 ? (
            <div className="empty-state">
              没有匹配当前筛选条件的历史查询记录。
            </div>
          ) : (
            <div className="sec-table">
              <div className="history-tbl-head">
                <span>时间</span>
                <span>进程</span>
                <span>查询域名</span>
                <span>动作</span>
                <span>上游 / 规则</span>
                <span className="num-col">耗时</span>
              </div>
              {historyResults.map((row) => (
                <div key={`${row.id}-${row.timestamp}`} className="history-tbl-row">
                  <span className="mono num muted-cell">
                    {formatTimeShort(row.timestamp)}
                  </span>
                  <span className="mono cell-ellipsis">
                    {row.processName ?? "—"}
                  </span>
                  <span className="mono cell-ellipsis">
                    <Copyable
                      value={row.domain}
                      onCopied={onCopied}
                      titlePrefix={dict.clickToCopy}
                    />
                  </span>
                  <span>
                    <span
                      className={`pill ${
                        row.action === "block" || row.action === "error"
                          ? "pill-negative"
                          : row.action === "cache" || row.action === "stale_cache"
                          ? "pill-positive"
                          : "pill-neutral"
                      }`}
                    >
                      {row.action}
                    </span>
                  </span>
                  <span className="cell-ellipsis muted-cell">{row.upstream}</span>
                  <span className="mono num num-col">
                    {row.latencyMs.toFixed(1)} ms
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {/* Tab 3: Proactive Alerting Config & History */}
      {subTab === "alerts" && (
        <div className="overview-grid">
          <section className="panel" aria-label="主动告警通道配置">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">告警策略与推送渠道</h2>
                <div className="panel-sub">
                  支持同类事件冷却去重，防止网络抖动触发告警风暴
                </div>
              </div>
            </div>

            <div className="apps-policy-grid">
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={alertDraft.enabled}
                  onChange={(e) =>
                    setAlertDraft((p) => ({ ...p, enabled: e.target.checked }))
                  }
                />
                <span>启用主动告警引擎</span>
              </label>

              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={alertDraft.windowsToast}
                  onChange={(e) =>
                    setAlertDraft((p) => ({
                      ...p,
                      windowsToast: e.target.checked,
                    }))
                  }
                />
                <span>Windows 系统通知 / 托盘提醒</span>
              </label>

              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={alertDraft.alertOnRebinding}
                  onChange={(e) =>
                    setAlertDraft((p) => ({
                      ...p,
                      alertOnRebinding: e.target.checked,
                    }))
                  }
                />
                <span>拦截 DNS Rebinding 攻击时告警</span>
              </label>

              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={alertDraft.alertOnDgaTunnel}
                  onChange={(e) =>
                    setAlertDraft((p) => ({
                      ...p,
                      alertOnDgaTunnel: e.target.checked,
                    }))
                  }
                />
                <span>检测到 DGA 突发 / DNS 隧道时告警</span>
              </label>

              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={alertDraft.alertOnUpstreamOutage}
                  onChange={(e) =>
                    setAlertDraft((p) => ({
                      ...p,
                      alertOnUpstreamOutage: e.target.checked,
                    }))
                  }
                />
                <span>上游 DNS 连续失败熔断时告警</span>
              </label>
            </div>

            <div className="form-grid-2">
              <div className="field">
                <label htmlFor="alert-cooldown">同类告警冷却时间 (秒)</label>
                <input
                  id="alert-cooldown"
                  type="number"
                  min={10}
                  max={86400}
                  value={alertDraft.cooldownSecs}
                  onChange={(e) =>
                    setAlertDraft((p) => ({
                      ...p,
                      cooldownSecs: Number(e.target.value) || 180,
                    }))
                  }
                />
              </div>

              <div className="field">
                <label htmlFor="alert-serverchan">Server酱 SendKey (可选)</label>
                <input
                  id="alert-serverchan"
                  type="password"
                  value={alertDraft.serverchanKey}
                  onChange={(e) =>
                    setAlertDraft((p) => ({
                      ...p,
                      serverchanKey: e.target.value,
                    }))
                  }
                  placeholder="SCT..."
                />
              </div>
            </div>

            <div className="field">
              <label htmlFor="alert-webhook">
                Webhook JSON 地址（兼容飞书 / 钉钉 / 企业微信 / Discord / Slack）
              </label>
              <input
                id="alert-webhook"
                className="mono"
                value={alertDraft.webhookUrl}
                onChange={(e) =>
                  setAlertDraft((p) => ({ ...p, webhookUrl: e.target.value }))
                }
                placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/..."
              />
            </div>

            <div className="field">
              <label htmlFor="alert-bark">Bark 推送 URL（可选，iOS 推送）</label>
              <input
                id="alert-bark"
                className="mono"
                value={alertDraft.barkUrl}
                onChange={(e) =>
                  setAlertDraft((p) => ({ ...p, barkUrl: e.target.value }))
                }
                placeholder="https://api.day.app/your-device-key"
              />
            </div>

            <div className="telemetry-alert-actions">
              <button
                type="button"
                className="btn btn-primary"
                onClick={handleSaveAlerts}
              >
                <span>保存告警配置</span>
              </button>
              <button
                type="button"
                className="btn"
                disabled={testingAlert}
                onClick={onSendTestAlert}
              >
                <Send size={14} />
                <span>{testingAlert ? "发送中…" : "发送测试告警"}</span>
              </button>
            </div>
          </section>

          <section className="panel" aria-label="告警推送历史">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">告警推送记录</h2>
                <div className="panel-sub">
                  最近 {alertHistory.length} 条告警分发状态与渠道回执
                </div>
              </div>
              {alertHistory.length > 0 && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={onClearAlertHistory}
                >
                  <Trash2 size={13} />
                  <span>清空记录</span>
                </button>
              )}
            </div>

            {alertHistory.length === 0 ? (
              <div className="empty-state">
                暂无告警推送记录，可点击左侧「发送测试告警」验证各通道联通性。
              </div>
            ) : (
              <div className="sec-events-list">
                {alertHistory.map((item) => (
                  <div key={item.id} className="sec-event-card">
                    <div className="sec-event-top">
                      <span
                        className={`pill ${
                          item.delivered ? "pill-positive" : "pill-negative"
                        }`}
                      >
                        {item.delivered ? "已送达" : "发送失败"}
                      </span>
                      <span className="sec-event-domain">{item.title}</span>
                      <span className="sec-event-time mono num">
                        {formatTimeShort(item.timestamp)}
                      </span>
                    </div>
                    <div className="sec-event-detail">
                      <span>{item.body}</span>
                    </div>
                    <div className="telemetry-ch-row">
                      {item.channels.map((c) => (
                        <span key={c} className="pill pill-neutral">
                          {c}
                        </span>
                      ))}
                      {item.error && (
                        <span className="telemetry-err-note">{item.error}</span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
