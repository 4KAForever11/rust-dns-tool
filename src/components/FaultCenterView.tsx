import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Copy,
  Download,
  FileText,
  Globe,
  Loader2,
  Play,
  Plus,
  RefreshCw,
  Shield,
  Trash2,
  X,
  XCircle,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { api } from "../lib/api";
import type {
  DailyQualityReport,
  ExportedDiagnosticReport,
  FaultTimelineResponse,
  RedactionOptions,
  SensitiveFieldPreview,
  SiteMonitorTarget,
} from "../types/dns";

interface FaultCenterViewProps {
  mode: "timeline" | "monitor";
  onToast: (kind: "ok" | "err" | "info", text: string) => void;
}

const CATEGORY_LABELS: Record<string, string> = {
  all: "全部分类",
  dns: "DNS 解析",
  adapter: "网卡/网络",
  proxy: "代理/TUN",
  gateway: "网关/ARP",
  fix: "切换与修复",
  recovery: "恢复事件",
  monitor: "网站监测",
  doctor: "网站诊断",
};

function formatTime(iso: string): string {
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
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

function triggerTextDownload(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function SeverityPill({ severity }: { severity: string }) {
  if (severity === "ok") {
    return (
      <span className="pill pill-positive" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
        <CheckCircle2 size={11} />
        正常
      </span>
    );
  }
  if (severity === "warn") {
    return (
      <span className="pill pill-warning" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
        <AlertTriangle size={11} />
        告警
      </span>
    );
  }
  if (severity === "error") {
    return (
      <span className="pill pill-negative" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
        <XCircle size={11} />
        异常
      </span>
    );
  }
  return (
    <span className="pill pill-accent" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
      <Activity size={11} />
      记录
    </span>
  );
}

export function FaultCenterView({ mode, onToast }: FaultCenterViewProps) {
  // Timeline state
  const [hours, setHours] = useState<number>(24);
  const [category, setCategory] = useState<string>("all");
  const [loadingTimeline, setLoadingTimeline] = useState(false);
  const [timeline, setTimeline] = useState<FaultTimelineResponse | null>(null);

  // Monitor & Daily Report state
  const [loadingMonitor, setLoadingMonitor] = useState(false);
  const [runningMonitor, setRunningMonitor] = useState(false);
  const [targets, setTargets] = useState<SiteMonitorTarget[]>([]);
  const [dailyReport, setDailyReport] = useState<DailyQualityReport | null>(null);
  const [newSiteName, setNewSiteName] = useState("");
  const [newSiteDomain, setNewSiteDomain] = useState("");

  // Sanitized Export Drawer / Modal state
  const [exportOpen, setExportOpen] = useState(false);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [exportingFmt, setExportingFmt] = useState<string | null>(null);
  const [preview, setPreview] = useState<SensitiveFieldPreview | null>(null);
  const [lastExport, setLastExport] = useState<ExportedDiagnosticReport | null>(null);
  const [redaction, setRedaction] = useState<RedactionOptions>({
    maskDomains: true,
    maskIps: true,
    maskSsids: true,
    maskPaths: true,
    hours: 24,
    includeTimeline: true,
    includeSiteMonitor: true,
    includeMtrHistory: true,
  });

  const loadTimeline = useCallback(async () => {
    setLoadingTimeline(true);
    try {
      const res = await api.getFaultTimeline(hours, category === "all" ? null : category);
      setTimeline(res);
    } catch (e) {
      onToast("err", `加载故障时间轴失败：${String(e)}`);
    } finally {
      setLoadingTimeline(false);
    }
  }, [hours, category, onToast]);

  const loadMonitorAndDaily = useCallback(async () => {
    setLoadingMonitor(true);
    try {
      const [sites, daily] = await Promise.all([
        api.getMonitorSites(),
        api.getDailyQualityReport(hours),
      ]);
      setTargets(sites);
      setDailyReport(daily);
    } catch (e) {
      onToast("err", `加载站点监测与日报失败：${String(e)}`);
    } finally {
      setLoadingMonitor(false);
    }
  }, [hours, onToast]);

  useEffect(() => {
    if (mode === "timeline") {
      void loadTimeline();
    } else {
      void loadMonitorAndDaily();
    }
  }, [mode, loadTimeline, loadMonitorAndDaily]);

  const refreshExportPreview = useCallback(
    async (opts: RedactionOptions) => {
      setLoadingPreview(true);
      try {
        const res = await api.previewDiagnosticExport(opts);
        setPreview(res);
      } catch (e) {
        onToast("err", `扫描敏感字段失败：${String(e)}`);
      } finally {
        setLoadingPreview(false);
      }
    },
    [onToast]
  );

  const openExportDialog = () => {
    const nextOpts = { ...redaction, hours };
    setRedaction(nextOpts);
    setLastExport(null);
    setExportOpen(true);
    void refreshExportPreview(nextOpts);
  };

  const handleRunExport = async (format: "html" | "json" | "csv") => {
    setExportingFmt(format);
    try {
      const res = await api.exportDiagnosticReport(format, redaction);
      setLastExport(res);
      const mime =
        format === "html"
          ? "text/html;charset=utf-8"
          : format === "json"
            ? "application/json;charset=utf-8"
            : "text/csv;charset=utf-8";
      triggerTextDownload(res.filename, res.content, mime);
      onToast(
        "ok",
        `已导出 ${res.filename}（脱敏 ${res.redactedDomains} 域名 / ${res.redactedIps} IP / ${res.redactedSsids} SSID / ${res.redactedPaths} 路径）`
      );
    } catch (e) {
      onToast("err", `导出报告失败：${String(e)}`);
    } finally {
      setExportingFmt(null);
    }
  };

  const handleClearTimeline = async () => {
    if (!confirm("确定清空所有已记录的网络故障时间轴历史？")) return;
    try {
      await api.clearFaultTimeline();
      onToast("ok", "故障时间轴历史已清空");
      await loadTimeline();
    } catch (e) {
      onToast("err", `清空失败：${String(e)}`);
    }
  };

  const handleRunMonitorOnce = async () => {
    setRunningMonitor(true);
    try {
      const samples = await api.runSiteMonitor();
      const okCnt = samples.filter((s) => s.ok).length;
      onToast("ok", `已完成 ${samples.length} 个常用站点检测（${okCnt}/${samples.length} 正常）`);
      await loadMonitorAndDaily();
    } catch (e) {
      onToast("err", `站点监测执行失败：${String(e)}`);
    } finally {
      setRunningMonitor(false);
    }
  };

  const handleAddMonitorSite = async () => {
    const domain = newSiteDomain.trim();
    if (!domain) return;
    const name = newSiteName.trim() || domain;
    const next: SiteMonitorTarget[] = [
      ...targets,
      {
        id: `site-${Date.now()}`,
        name,
        domain,
        enabled: true,
      },
    ];
    try {
      const saved = await api.saveMonitorSites(next);
      setTargets(saved);
      setNewSiteName("");
      setNewSiteDomain("");
      onToast("ok", `已添加监测站点：${name}`);
      await loadMonitorAndDaily();
    } catch (e) {
      onToast("err", `保存站点失败：${String(e)}`);
    }
  };

  const handleToggleSite = async (id: string) => {
    const next = targets.map((t) => (t.id === id ? { ...t, enabled: !t.enabled } : t));
    try {
      const saved = await api.saveMonitorSites(next);
      setTargets(saved);
    } catch (e) {
      onToast("err", `更新站点失败：${String(e)}`);
    }
  };

  const handleDeleteSite = async (id: string) => {
    const next = targets.filter((t) => t.id !== id);
    try {
      const saved = await api.saveMonitorSites(next);
      setTargets(saved);
      await loadMonitorAndDaily();
    } catch (e) {
      onToast("err", `删除站点失败：${String(e)}`);
    }
  };

  const summaryById = new Map(
    (dailyReport?.siteSummaries ?? []).map((s) => [s.targetId, s])
  );

  return (
    <div className="view-stack">
      {/* Mode 1: SQLite Fault Timeline */}
      {mode === "timeline" && (
        <>
          <section className="panel">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">
                  <Clock size={16} style={{ marginRight: 6, verticalAlign: "-2px" }} />
                  网络故障时间轴
                </h2>
                <div className="panel-sub">
                  {timeline?.summary ||
                    "基于按需懒加载本地 SQLite 串联网卡切换、DNS 超时、代理共存、网关 ARP 与修复恢复事件"}
                </div>
              </div>

              <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                <select
                  value={hours}
                  onChange={(e) => setHours(Number(e.target.value))}
                  aria-label="时间范围"
                >
                  <option value={24}>最近 24 小时</option>
                  <option value={168}>最近 7 天</option>
                  <option value={720}>最近 30 天</option>
                </select>
                <select
                  value={category}
                  onChange={(e) => setCategory(e.target.value)}
                  aria-label="事件分类"
                >
                  {Object.entries(CATEGORY_LABELS).map(([k, v]) => (
                    <option key={k} value={k}>
                      {v}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={loadingTimeline}
                  onClick={() => void loadTimeline()}
                >
                  <RefreshCw size={13} className={loadingTimeline ? "spin" : ""} />
                  <span>刷新</span>
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={openExportDialog}
                >
                  <Shield size={13} />
                  <span>脱敏导出报告</span>
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => void handleClearTimeline()}
                >
                  <Trash2 size={13} />
                  <span>清空</span>
                </button>
              </div>
            </div>

            {timeline && (
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(4, minmax(0, 1fr))",
                  gap: 10,
                  marginTop: 12,
                }}
              >
                <div className="panel" style={{ padding: "10px 12px" }}>
                  <div className="panel-sub">归并异常片段</div>
                  <strong className="mono num" style={{ fontSize: 18 }}>
                    {timeline.episodes.length} 次
                  </strong>
                </div>
                <div className="panel" style={{ padding: "10px 12px" }}>
                  <div className="panel-sub">累计异常跨度</div>
                  <strong className="mono num" style={{ fontSize: 18 }}>
                    {timeline.totalOutageSecs} 秒
                  </strong>
                </div>
                <div className="panel" style={{ padding: "10px 12px" }}>
                  <div className="panel-sub">异常 / 错误</div>
                  <strong className="mono num" style={{ fontSize: 18, color: timeline.errorCount > 0 ? "var(--color-negative)" : undefined }}>
                    {timeline.errorCount} 条
                  </strong>
                </div>
                <div className="panel" style={{ padding: "10px 12px" }}>
                  <div className="panel-sub">提醒 / 告警</div>
                  <strong className="mono num" style={{ fontSize: 18, color: timeline.warnCount > 0 ? "var(--color-warning)" : undefined }}>
                    {timeline.warnCount} 条
                  </strong>
                </div>
              </div>
            )}
          </section>

          {/* Clustered Episode Summaries with Honest Attribution */}
          {timeline && timeline.episodes.length > 0 && (
            <section className="panel">
              <div className="panel-head">
                <div>
                  <h2 className="panel-title">故障片段自动归因摘要</h2>
                  <div className="panel-sub">
                    按时间窗口自动串联关联事件；证据不足时明确标注「原因未知 / 现有证据无法进一步区分」，不做无依据猜测
                  </div>
                </div>
              </div>
              <div className="form-stack" style={{ marginTop: 10, gap: 10 }}>
                {timeline.episodes.map((ep) => (
                  <div
                    key={ep.id}
                    style={{
                      padding: "12px 14px",
                      borderRadius: 8,
                      border: "1px solid var(--border-subtle)",
                      borderLeft: `4px solid ${
                        ep.recovered
                          ? "var(--color-positive)"
                          : ep.confidence === "low"
                            ? "var(--color-warning)"
                            : "var(--color-negative)"
                      }`,
                    }}
                  >
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 10,
                        flexWrap: "wrap",
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                        <strong>本次异常持续 {ep.durationSecs} 秒</strong>
                        <span className={`pill ${ep.recovered ? "pill-positive" : "pill-warning"}`}>
                          {ep.recovered ? "已恢复" : "未记录恢复"}
                        </span>
                        <span
                          className={`pill ${
                            ep.confidence === "high"
                              ? "pill-accent"
                              : ep.confidence === "medium"
                                ? "pill-neutral"
                                : "pill-warning"
                          }`}
                        >
                          诊断可信度：{ep.confidenceLabel}
                        </span>
                      </div>
                      <span className="panel-sub mono" style={{ fontSize: 11.5 }}>
                        {formatTime(ep.startedAt)} → {formatTime(ep.endedAt)}（{ep.eventCount} 条事件）
                      </span>
                    </div>
                    <div style={{ marginTop: 6, fontSize: 13 }}>
                      <strong>可能原因：</strong>
                      {ep.probableCause}
                    </div>
                    <div className="panel-sub" style={{ marginTop: 4, fontSize: 12.5 }}>
                      {ep.narrative}
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}

          {/* Chronological Events Table */}
          <section className="panel">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">
                  时间轴事件明细（{timeline?.events.length ?? 0} 条）
                </h2>
              </div>
            </div>
            {!timeline || timeline.events.length === 0 ? (
              <div className="empty-box" style={{ padding: "32px 16px" }}>
                当前时间窗口内暂无记录。当你执行 DNS 切换、快照回滚、一键体检、网站诊断、ARP 监测或网站监测时，相关事件会自动沉淀至此时间轴。
              </div>
            ) : (
              <div className="table-wrap" style={{ marginTop: 10 }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th style={{ width: "16%" }}>时间</th>
                      <th style={{ width: "12%" }}>分类</th>
                      <th style={{ width: "10%" }}>状态</th>
                      <th style={{ width: "50%" }}>事件与观测详情</th>
                      <th className="num" style={{ width: "12%" }}>耗时</th>
                    </tr>
                  </thead>
                  <tbody>
                    {timeline.events.map((ev) => (
                      <tr key={ev.id}>
                        <td className="mono num" style={{ whiteSpace: "nowrap", fontSize: 12 }}>
                          {formatTime(ev.timestamp)}
                        </td>
                        <td>
                          <span className="pill pill-neutral">
                            {CATEGORY_LABELS[ev.category] ?? ev.category}
                          </span>
                        </td>
                        <td>
                          <SeverityPill severity={ev.severity} />
                        </td>
                        <td>
                          <div style={{ fontWeight: 500 }}>{ev.title}</div>
                          <div className="panel-sub" style={{ fontSize: 12, marginTop: 2 }}>
                            {ev.detail}
                          </div>
                          {(ev.adapterName || ev.domain || ev.ip) && (
                            <div
                              className="mono"
                              style={{
                                display: "flex",
                                gap: 6,
                                flexWrap: "wrap",
                                marginTop: 4,
                                fontSize: 11,
                                opacity: 0.85,
                              }}
                            >
                              {ev.adapterName && <span>网卡: {ev.adapterName}</span>}
                              {ev.domain && <span>域名: {ev.domain}</span>}
                              {ev.ip && <span>IP: {ev.ip}</span>}
                            </div>
                          )}
                        </td>
                        <td className="mono num">
                          {ev.latencyMs !== null ? `${ev.latencyMs.toFixed(1)} ms` : "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}

      {/* Mode 2: Common Site Monitor + Daily Quality Report */}
      {mode === "monitor" && (
        <>
          {/* 24h Daily Quality Report */}
          <section className="panel">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">
                  <FileText size={16} style={{ marginRight: 6, verticalAlign: "-2px" }} />
                  网络质量日报
                  {dailyReport && (
                    <span
                      className={`pill ${
                        dailyReport.grade.startsWith("A")
                          ? "pill-positive"
                          : dailyReport.grade === "B"
                            ? "pill-warning"
                            : "pill-negative"
                      }`}
                      style={{ marginLeft: 10 }}
                    >
                      评级 {dailyReport.grade}
                    </span>
                  )}
                </h2>
                <div className="panel-sub">
                  {dailyReport
                    ? `${dailyReport.headline} · ${dailyReport.adapterSummary}`
                    : "汇总本机 DNS 解析延迟、故障片段与常用网站可用率"}
                </div>
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <select
                  value={hours}
                  onChange={(e) => setHours(Number(e.target.value))}
                  aria-label="日报统计窗口"
                >
                  <option value={24}>最近 24 小时</option>
                  <option value={168}>最近 7 天</option>
                </select>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={loadingMonitor}
                  onClick={() => void loadMonitorAndDaily()}
                >
                  <RefreshCw size={13} className={loadingMonitor ? "spin" : ""} />
                  <span>刷新日报</span>
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={openExportDialog}
                >
                  <Shield size={13} />
                  <span>导出脱敏报告</span>
                </button>
              </div>
            </div>

            {dailyReport && (
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(4, minmax(0, 1fr))",
                  gap: 10,
                  marginTop: 12,
                }}
              >
                <div className="panel" style={{ padding: "10px 12px" }}>
                  <div className="panel-sub">常用网站综合可用率</div>
                  <strong className="mono num" style={{ fontSize: 18 }}>
                    {dailyReport.siteAvailabilityPct !== null
                      ? `${dailyReport.siteAvailabilityPct.toFixed(1)}%`
                      : "未监测"}
                  </strong>
                </div>
                <div className="panel" style={{ padding: "10px 12px" }}>
                  <div className="panel-sub">故障片段 / 跨度</div>
                  <strong className="mono num" style={{ fontSize: 18 }}>
                    {dailyReport.episodeCount} 次 / {dailyReport.totalOutageSecs}s
                  </strong>
                </div>
                <div className="panel" style={{ padding: "10px 12px" }}>
                  <div className="panel-sub">本地代理均值延迟</div>
                  <strong className="mono num" style={{ fontSize: 18 }}>
                    {dailyReport.proxyRunning
                      ? `${dailyReport.avgDnsLatencyMs.toFixed(1)} ms`
                      : "代理未启动"}
                  </strong>
                </div>
                <div className="panel" style={{ padding: "10px 12px" }}>
                  <div className="panel-sub">查询量 / 缓存命中</div>
                  <strong className="mono num" style={{ fontSize: 18 }}>
                    {dailyReport.totalQueries.toLocaleString()} / {dailyReport.cacheHitRatePct.toFixed(1)}%
                  </strong>
                </div>
              </div>
            )}
          </section>

          {/* Common Site Quality Monitor */}
          <section className="panel">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">
                  <Globe size={16} style={{ marginRight: 6, verticalAlign: "-2px" }} />
                  常用网站访问质量监测
                </h2>
                <div className="panel-sub">
                  按需触发并发探测各站点的 DNS 解析耗时、HTTPS 首字节 TTFB 与状态码（零后台常驻轮询）；失败记录自动写入故障时间轴
                </div>
              </div>
              <button
                type="button"
                className="btn btn-primary"
                disabled={runningMonitor}
                onClick={() => void handleRunMonitorOnce()}
              >
                {runningMonitor ? (
                  <Loader2 size={14} className="spin" />
                ) : (
                  <Play size={14} />
                )}
                <span>{runningMonitor ? "正在监测..." : "立即检测全部启用站点"}</span>
              </button>
            </div>

            <div style={{ display: "flex", gap: 8, marginTop: 12, flexWrap: "wrap" }}>
              <input
                type="text"
                style={{ width: 150 }}
                value={newSiteName}
                onChange={(e) => setNewSiteName(e.target.value)}
                placeholder="站点名称（如 B站）"
              />
              <input
                type="text"
                className="mono"
                style={{ flex: 1, minWidth: 200 }}
                value={newSiteDomain}
                onChange={(e) => setNewSiteDomain(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") void handleAddMonitorSite();
                }}
                placeholder="域名或网址（如 www.bilibili.com）"
              />
              <button
                type="button"
                className="btn btn-sm"
                disabled={!newSiteDomain.trim()}
                onClick={() => void handleAddMonitorSite()}
              >
                <Plus size={13} />
                <span>添加监测站点</span>
              </button>
            </div>

            <div className="table-wrap" style={{ marginTop: 12 }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th style={{ width: "8%" }}>启用</th>
                    <th style={{ width: "18%" }}>站点</th>
                    <th style={{ width: "22%" }}>域名</th>
                    <th className="num" style={{ width: "14%" }}>可用率</th>
                    <th className="num" style={{ width: "11%" }}>DNS 均值</th>
                    <th className="num" style={{ width: "11%" }}>TTFB 均值</th>
                    <th style={{ width: "10%" }}>最近状态</th>
                    <th style={{ width: "6%" }}>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {targets.map((t) => {
                    const stat = summaryById.get(t.id);
                    return (
                      <tr key={t.id} style={{ opacity: t.enabled ? 1 : 0.55 }}>
                        <td>
                          <input
                            type="checkbox"
                            checked={t.enabled}
                            onChange={() => void handleToggleSite(t.id)}
                          />
                        </td>
                        <td>
                          <strong>{t.name}</strong>
                        </td>
                        <td className="mono">{t.domain}</td>
                        <td className="mono num">
                          {stat && stat.totalChecks > 0
                            ? `${stat.availabilityPct.toFixed(1)}% (${stat.okChecks}/${stat.totalChecks})`
                            : "—"}
                        </td>
                        <td className="mono num">
                          {stat?.avgDnsMs != null ? `${stat.avgDnsMs.toFixed(1)} ms` : "—"}
                        </td>
                        <td className="mono num">
                          {stat?.avgTtfbMs != null ? `${stat.avgTtfbMs.toFixed(1)} ms` : "—"}
                        </td>
                        <td>
                          {stat?.lastOk === true ? (
                            <span className="pill pill-positive mono">
                              HTTP {stat.lastStatus ?? 200}
                            </span>
                          ) : stat?.lastOk === false ? (
                            <span
                              className="pill pill-negative"
                              title={stat.lastError ?? "异常"}
                            >
                              {stat.lastError ? stat.lastError.slice(0, 12) : "失败"}
                            </span>
                          ) : (
                            <span className="panel-sub">待检测</span>
                          )}
                        </td>
                        <td>
                          <button
                            type="button"
                            className="btn btn-sm"
                            title="删除站点"
                            onClick={() => void handleDeleteSite(t.id)}
                          >
                            <Trash2 size={12} />
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}

      {/* Pre-Export Sensitive Field Preview & Sanitized Report Modal */}
      {exportOpen && (
        <div
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(15, 23, 42, 0.48)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            zIndex: 90,
            padding: 16,
          }}
          role="dialog"
          aria-modal="true"
          aria-label="诊断报告敏感字段预览与脱敏导出"
        >
          <div
            className="panel"
            style={{
              width: "min(720px, 100%)",
              maxHeight: "86vh",
              overflowY: "auto",
              padding: 18,
              boxShadow: "0 20px 50px rgba(0,0,0,0.28)",
            }}
          >
            <div className="panel-head">
              <div>
                <h2 className="panel-title">
                  <Shield size={16} style={{ marginRight: 6, verticalAlign: "-2px" }} />
                  导出前敏感字段预览与脱敏设置
                </h2>
                <div className="panel-sub">
                  导出前先核对将要包含的域名、IP、Wi-Fi SSID 与本地进程路径，可自由勾选脱敏后再生成 CSV / JSON / 离线 HTML 报告
                </div>
              </div>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setExportOpen(false)}
                aria-label="关闭"
              >
                <X size={14} />
              </button>
            </div>

            {/* Redaction Toggles */}
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(2, minmax(0, 1fr))",
                gap: 8,
                marginTop: 12,
              }}
            >
              {(
                [
                  ["maskDomains", `脱敏域名（检测到 ${preview?.domains.length ?? 0} 个）`],
                  ["maskIps", `脱敏 IP 地址（检测到 ${preview?.ips.length ?? 0} 个）`],
                  ["maskSsids", `脱敏 Wi-Fi SSID（检测到 ${preview?.ssids.length ?? 0} 个）`],
                  ["maskPaths", `脱敏本地进程路径（检测到 ${preview?.paths.length ?? 0} 个）`],
                ] as const
              ).map(([key, label]) => (
                <label
                  key={key}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 8,
                    padding: "8px 10px",
                    borderRadius: 8,
                    border: "1px solid var(--border-subtle)",
                    cursor: "pointer",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={redaction[key]}
                    onChange={(e) => {
                      const next = { ...redaction, [key]: e.target.checked };
                      setRedaction(next);
                    }}
                  />
                  <span style={{ fontSize: 13 }}>{label}</span>
                </label>
              ))}
            </div>

            {/* Included Sections */}
            <div style={{ display: "flex", gap: 14, flexWrap: "wrap", marginTop: 10, fontSize: 12.5 }}>
              {(
                [
                  ["includeTimeline", `包含故障时间轴 (${preview?.eventCount ?? 0})`],
                  ["includeSiteMonitor", `包含常用网站监测 (${preview?.monitorSampleCount ?? 0})`],
                  ["includeMtrHistory", `包含 WinMTR 快照 (${preview?.mtrSnapshotCount ?? 0})`],
                ] as const
              ).map(([key, label]) => (
                <label key={key} style={{ display: "inline-flex", alignItems: "center", gap: 6, cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={redaction[key]}
                    onChange={(e) => {
                      const next = { ...redaction, [key]: e.target.checked };
                      setRedaction(next);
                      void refreshExportPreview(next);
                    }}
                  />
                  <span>{label}</span>
                </label>
              ))}
            </div>

            {/* Detected Sensitive Fields Preview Box */}
            <div
              style={{
                marginTop: 12,
                padding: 12,
                borderRadius: 8,
                background: "var(--surface-2)",
                border: "1px solid var(--border-subtle)",
                fontSize: 12,
              }}
            >
              {loadingPreview ? (
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <Loader2 size={14} className="spin" />
                  <span>正在扫描敏感字段…</span>
                </div>
              ) : (
                <div className="form-stack" style={{ gap: 8 }}>
                  <div>
                    <strong>域名样本：</strong>{" "}
                    <span className="mono panel-sub">
                      {preview?.domains.length
                        ? preview.domains.slice(0, 8).join(", ") +
                          (preview.domains.length > 8 ? ` 等 ${preview.domains.length} 项` : "")
                        : "无"}
                    </span>
                  </div>
                  <div>
                    <strong>IP 样本：</strong>{" "}
                    <span className="mono panel-sub">
                      {preview?.ips.length
                        ? preview.ips.slice(0, 8).join(", ") +
                          (preview.ips.length > 8 ? ` 等 ${preview.ips.length} 项` : "")
                        : "无"}
                    </span>
                  </div>
                  <div>
                    <strong>Wi-Fi SSID：</strong>{" "}
                    <span className="mono panel-sub">
                      {preview?.ssids.length ? preview.ssids.join(", ") : "无"}
                    </span>
                  </div>
                  <div>
                    <strong>进程路径样本：</strong>{" "}
                    <span className="mono panel-sub">
                      {preview?.paths.length
                        ? preview.paths.slice(0, 4).join(" | ") +
                          (preview.paths.length > 4 ? ` 等 ${preview.paths.length} 项` : "")
                        : "无"}
                    </span>
                  </div>
                </div>
              )}
            </div>

            {/* Export Action Buttons */}
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 14 }}>
              <button
                type="button"
                className="btn btn-primary"
                disabled={!!exportingFmt}
                onClick={() => void handleRunExport("html")}
              >
                {exportingFmt === "html" ? <Loader2 size={14} className="spin" /> : <Download size={14} />}
                <span>导出脱敏 HTML 报告</span>
              </button>
              <button
                type="button"
                className="btn"
                disabled={!!exportingFmt}
                onClick={() => void handleRunExport("json")}
              >
                {exportingFmt === "json" ? <Loader2 size={14} className="spin" /> : <Download size={14} />}
                <span>导出 JSON</span>
              </button>
              <button
                type="button"
                className="btn"
                disabled={!!exportingFmt}
                onClick={() => void handleRunExport("csv")}
              >
                {exportingFmt === "csv" ? <Loader2 size={14} className="spin" /> : <Download size={14} />}
                <span>导出 CSV</span>
              </button>
            </div>

            {lastExport && (
              <div
                style={{
                  marginTop: 12,
                  padding: "10px 12px",
                  borderRadius: 8,
                  border: "1px solid var(--border-subtle)",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 10,
                }}
              >
                <div style={{ fontSize: 12 }}>
                  <strong>已保存：</strong>
                  <span className="mono">{lastExport.savedPath || lastExport.filename}</span>
                  <div className="panel-sub">
                    脱敏统计：域名 {lastExport.redactedDomains} · IP {lastExport.redactedIps} · SSID {lastExport.redactedSsids} · 路径 {lastExport.redactedPaths}
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    void navigator.clipboard?.writeText(lastExport.content);
                    onToast("ok", "报告内容已复制到剪贴板");
                  }}
                >
                  <Copy size={12} />
                  <span>复制内容</span>
                </button>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
