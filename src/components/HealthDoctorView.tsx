import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  FileText,
  Globe,
  Loader2,
  Lock,
  Play,
  RotateCcw,
  Route,
  Search,
  Shield,
  Stethoscope,
  Wrench,
  XCircle,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { api } from "../lib/api";
import type {
  AdapterInfo,
  HealthFixExecutionResult,
  NetworkHealthReport,
  SiteDoctorReport,
  SystemEnvInfo,
} from "../types/dns";
import { FaultCenterView } from "./FaultCenterView";
import type { NavTab } from "./Sidebar";

interface HealthDoctorViewProps {
  simple: boolean;
  initial: "health" | "site";
  autoRun: boolean;
  onReport: (report: NetworkHealthReport) => void;
  adapter: AdapterInfo | null;
  env: SystemEnvInfo | null;
  onNavigate: (tab: NavTab) => void;
  onTraceRoute?: (host: string) => void;
  onRollbackSnapshot: (snapshotId: string) => Promise<void>;
  onRefreshState: () => Promise<void>;
  onToast: (kind: "ok" | "err" | "info", text: string) => void;
  onElevate: () => Promise<void>;
}

const QUICK_SITES = [
  "github.com",
  "store.steampowered.com",
  "www.bilibili.com",
  "registry.npmjs.org",
  "www.google.com",
];

function StatusBadge({ status, label }: { status: string; label: string }) {
  if (status === "ok") {
    return (
      <span
        className="pill pill-positive"
        style={{ display: "inline-flex", alignItems: "center", gap: 4 }}
      >
        <CheckCircle2 size={11} />
        <span>{label}</span>
      </span>
    );
  }
  if (status === "warn") {
    return (
      <span
        className="pill pill-warning"
        style={{ display: "inline-flex", alignItems: "center", gap: 4 }}
      >
        <AlertTriangle size={11} />
        <span>{label}</span>
      </span>
    );
  }
  if (status === "info") {
    return (
      <span
        className="pill pill-accent"
        style={{ display: "inline-flex", alignItems: "center", gap: 4 }}
      >
        <Activity size={11} />
        <span>{label}</span>
      </span>
    );
  }
  return (
    <span
      className="pill pill-negative"
      style={{ display: "inline-flex", alignItems: "center", gap: 4 }}
    >
      <XCircle size={11} />
      <span>{label}</span>
    </span>
  );
}

export function HealthDoctorView({
  simple,
  initial,
  autoRun,
  onReport,
  adapter,
  env,
  onNavigate,
  onTraceRoute,
  onRollbackSnapshot,
  onRefreshState,
  onToast,
  onElevate,
}: HealthDoctorViewProps) {
  const [subTab, setSubTab] = useState<"health" | "site" | "timeline" | "monitor">(initial);

  // 1. One-Click Network Health Check state
  const [checkingHealth, setCheckingHealth] = useState(false);
  const [healthReport, setHealthReport] = useState<NetworkHealthReport | null>(null);
  const [selectedFixes, setSelectedFixes] = useState<string[]>([]);
  const [showFixPreview, setShowFixPreview] = useState(false);
  const [applyingFixes, setApplyingFixes] = useState(false);
  const [lastFixResult, setLastFixResult] = useState<HealthFixExecutionResult | null>(null);
  const [healthFixDiff, setHealthFixDiff] = useState<{
    before: NetworkHealthReport;
    after: NetworkHealthReport;
    result: HealthFixExecutionResult;
  } | null>(null);

  // 2. Website Unreachable Diagnostic Assistant 2.0 state
  const [siteInput, setSiteInput] = useState("github.com");
  const [compareProxyDirect, setCompareProxyDirect] = useState(false);
  const [diagnosingSite, setDiagnosingSite] = useState(false);
  const [siteReport, setSiteReport] = useState<SiteDoctorReport | null>(null);
  const [siteFixDiff, setSiteFixDiff] = useState<{
    before: SiteDoctorReport;
    after: SiteDoctorReport;
    result: HealthFixExecutionResult;
  } | null>(null);

  const isAdmin = env?.isAdmin ?? true;

  const handleRunHealthCheck = async () => {
    setCheckingHealth(true);
    setLastFixResult(null);
    setHealthFixDiff(null);
    setShowFixPreview(false);
    try {
      const report = await api.runNetworkHealthCheck(adapter?.name ?? null);
      setHealthReport(report);
      onReport(report);
      setSelectedFixes(
        report.fixes.filter((f) => f.defaultSelected).map((f) => f.id)
      );
    } catch (e) {
      onToast("err", `网络体检失败：${String(e)}`);
    } finally {
      setCheckingHealth(false);
    }
  };

  const started = useRef(false);
  useEffect(() => {
    if (autoRun && !started.current) {
      started.current = true;
      void handleRunHealthCheck();
    }
  }, [autoRun]);

  const toggleFix = (id: string) => {
    setSelectedFixes((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const handleApplySelectedFixes = async () => {
    if (!healthReport || selectedFixes.length === 0) return;
    const needsAdmin = healthReport.fixes.some(
      (f) => selectedFixes.includes(f.id) && f.requiresAdmin
    );
    if (needsAdmin && !isAdmin) {
      onToast("info", "所选修复项包含修改网卡 DNS，需要管理员权限");
      await onElevate();
      return;
    }
    const beforeSnapshot = healthReport;
    setApplyingFixes(true);
    try {
      const res = await api.applyHealthFixes(
        healthReport.adapterName,
        selectedFixes
      );
      setLastFixResult(res);
      onToast(res.ok ? "ok" : "err", res.summary);
      await onRefreshState();
      // Auto-retest under the same conditions to show real before/after diff
      const refreshed = await api.runNetworkHealthCheck(adapter?.name ?? null);
      setHealthReport(refreshed);
      onReport(refreshed);
      setHealthFixDiff({ before: beforeSnapshot, after: refreshed, result: res });
      setShowFixPreview(false);
    } catch (e) {
      onToast("err", `执行修复失败：${String(e)}`);
    } finally {
      setApplyingFixes(false);
    }
  };

  const handleDiagnoseSite = async (
    overrideDomain?: string,
    preserveDiff = false
  ): Promise<SiteDoctorReport | null> => {
    const target = (overrideDomain ?? siteInput).trim();
    if (!target) return null;
    if (overrideDomain) setSiteInput(overrideDomain);
    if (!preserveDiff) setSiteFixDiff(null);
    setDiagnosingSite(true);
    try {
      const rep = await api.diagnoseWebsite(
        target,
        adapter?.name ?? null,
        compareProxyDirect
      );
      setSiteReport(rep);
      return rep;
    } catch (e) {
      onToast("err", `网站诊断失败：${String(e)}`);
      return null;
    } finally {
      setDiagnosingSite(false);
    }
  };

  const handleSiteQuickFix = async (fixId: string) => {
    const before = siteReport;
    try {
      const res = await api.applyHealthFixes(adapter?.name ?? "", [fixId]);
      onToast(res.ok ? "ok" : "err", res.results[0]?.message ?? res.summary);
      await onRefreshState();
      if (before) {
        const after = await handleDiagnoseSite(before.domain, true);
        if (after) {
          setSiteFixDiff({ before, after, result: res });
        }
      }
    } catch (e) {
      onToast("err", `执行修复失败：${String(e)}`);
    }
  };

  const changedHealthItems = healthFixDiff
    ? healthFixDiff.after.items.filter((afterItem) => {
        const prev = healthFixDiff.before.items.find((x) => x.id === afterItem.id);
        return prev && (prev.status !== afterItem.status || prev.summary !== afterItem.summary);
      })
    : [];

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">
            {simple
              ? initial === "health"
                ? "网络体检"
                : "网站故障诊断"
              : "网络故障分析与体检中心"}
          </h1>
          <p className="view-sub">
            {simple
              ? "一键 9 项网络体检与网站诊断，用通俗结论定位异常并支持安全预览修复与撤销"
              : "串联一键体检、网站诊断 2.0（TLS/TTFB/代理对照）、SQLite 故障时间轴、常用网站监测与脱敏报告导出"}
          </p>
        </div>

        {!simple && (
          <div className="tabs" role="tablist" aria-label="故障分析与体检子页面">
            <button
              type="button"
              role="tab"
              aria-selected={subTab === "health"}
              className={`tab-btn${subTab === "health" ? " active" : ""}`}
              onClick={() => setSubTab("health")}
            >
              <Stethoscope size={14} />
              <span>一键网络体检</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={subTab === "site"}
              className={`tab-btn${subTab === "site" ? " active" : ""}`}
              onClick={() => setSubTab("site")}
            >
              <Globe size={14} />
              <span>网站诊断 2.0</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={subTab === "timeline"}
              className={`tab-btn${subTab === "timeline" ? " active" : ""}`}
              onClick={() => setSubTab("timeline")}
            >
              <Clock size={14} />
              <span>故障时间轴</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={subTab === "monitor"}
              className={`tab-btn${subTab === "monitor" ? " active" : ""}`}
              onClick={() => setSubTab("monitor")}
            >
              <FileText size={14} />
              <span>监测与日报</span>
            </button>
          </div>
        )}
      </div>

      {/* Sub-tab 1: One-Click Network Health Check Center */}
      {subTab === "health" && (
        <div className="view-stack">
          <section className="panel">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">
                  一键网络体检中心
                  {healthReport && (
                    <span
                      className={`pill ${
                        healthReport.overallStatus === "ok"
                          ? "pill-positive"
                          : healthReport.overallStatus === "warn"
                            ? "pill-warning"
                            : "pill-negative"
                      }`}
                      style={{ marginLeft: 10 }}
                    >
                      健康分 {healthReport.score} / 100
                    </span>
                  )}
                </h2>
                <div className="panel-sub">
                  {healthReport
                    ? `${healthReport.adapterName} · ${healthReport.summary}`
                    : "并发检测网络连接、DNS 解析、响应速度、IPv6、HTTPS、Hosts、系统代理、缓存与本地代理 9 项指标"}
                </div>
              </div>

              <button
                type="button"
                className="btn btn-primary"
                disabled={checkingHealth}
                onClick={() => void handleRunHealthCheck()}
              >
                {checkingHealth ? (
                  <Loader2 size={14} className="spin" />
                ) : (
                  <Play size={14} />
                )}
                <span>{checkingHealth ? "正在体检..." : "开始体检"}</span>
              </button>
            </div>

            {!healthReport ? (
              <div className="empty-box" style={{ padding: "36px 20px" }}>
                点击右上角「开始体检」，约 2 秒内完成 9 项网络全链路健康扫描并给出可预览、可复测、可撤销的修复方案。
              </div>
            ) : (
              <div className="table-wrap" style={{ marginTop: 12 }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th style={{ width: "20%" }}>检测项目</th>
                      <th style={{ width: "16%" }}>检测结果</th>
                      <th style={{ width: "48%" }}>状态说明</th>
                      <th className="num" style={{ width: "16%" }}>
                        耗时
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {healthReport.items.map((item) => (
                      <tr key={item.id}>
                        <td>
                          <strong>{item.name}</strong>
                        </td>
                        <td>
                          <StatusBadge
                            status={item.status}
                            label={item.statusLabel}
                          />
                        </td>
                        <td>
                          <div>{item.summary}</div>
                          {item.detail && (
                            <div className="panel-sub" style={{ fontSize: 11.5 }}>
                              {item.detail}
                            </div>
                          )}
                        </td>
                        <td className="mono num">
                          {item.latencyMs !== null
                            ? `${item.latencyMs.toFixed(1)} ms`
                            : "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Before / After Auto-Retest Diff Card */}
          {healthFixDiff && (
            <section
              className="panel"
              style={{
                borderLeft: `4px solid ${
                  healthFixDiff.after.score >= healthFixDiff.before.score &&
                  healthFixDiff.after.overallStatus === "ok"
                    ? "var(--color-positive)"
                    : "var(--color-warning)"
                }`,
              }}
            >
              <div className="panel-head">
                <div>
                  <h2 className="panel-title">
                    修复前后自动复测对比
                    <span className="pill pill-accent mono" style={{ marginLeft: 8 }}>
                      {healthFixDiff.before.score} 分 → {healthFixDiff.after.score} 分
                    </span>
                  </h2>
                  <div className="panel-sub">
                    {healthFixDiff.result.summary} ·{" "}
                    {healthFixDiff.after.overallStatus === "ok"
                      ? "复测已恢复正常"
                      : `复测仍有提醒项：${healthFixDiff.after.summary}`}
                  </div>
                </div>
                {healthFixDiff.result.undoSnapshotId && (
                  <button
                    type="button"
                    className="btn btn-sm btn-danger"
                    onClick={() =>
                      void onRollbackSnapshot(healthFixDiff.result.undoSnapshotId!)
                    }
                  >
                    <RotateCcw size={12} />
                    <span>一键撤销本次修改</span>
                  </button>
                )}
              </div>

              {changedHealthItems.length > 0 ? (
                <div className="form-stack" style={{ marginTop: 10, gap: 6 }}>
                  {changedHealthItems.map((afterItem) => {
                    const beforeItem = healthFixDiff.before.items.find(
                      (x) => x.id === afterItem.id
                    );
                    return (
                      <div
                        key={afterItem.id}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: 8,
                          padding: "7px 10px",
                          borderRadius: 6,
                          background: "var(--surface-2)",
                          fontSize: 12.5,
                        }}
                      >
                        <strong>{afterItem.name}</strong>
                        <span className="panel-sub">
                          {beforeItem?.statusLabel} ({beforeItem?.summary})
                        </span>
                        <ArrowRight size={13} />
                        <StatusBadge
                          status={afterItem.status}
                          label={afterItem.statusLabel}
                        />
                        <span>{afterItem.summary}</span>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="panel-sub" style={{ marginTop: 8, fontSize: 12.5 }}>
                  修复操作已完成并按原条件复测，各检测项状态无新增异常。
                </div>
              )}
            </section>
          )}

          {/* Selectable Fixes + Preview + Undo */}
          {healthReport && healthReport.fixes.length > 0 && (
            <section className="panel">
              <div className="panel-head">
                <div>
                  <h2 className="panel-title">
                    <Wrench
                      size={15}
                      style={{ marginRight: 6, verticalAlign: "-2px" }}
                    />
                    可选修复建议（{selectedFixes.length}/{healthReport.fixes.length} 已选）
                  </h2>
                  <div className="panel-sub">
                    勾选需要执行的修复项目，可先预览具体改动，执行后自动按原条件复测并保留撤销快照
                  </div>
                </div>

                <div style={{ display: "flex", gap: 8 }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={selectedFixes.length === 0}
                    onClick={() => setShowFixPreview((v) => !v)}
                  >
                    {showFixPreview ? "收起改动预览" : "预览改动"}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    disabled={applyingFixes || selectedFixes.length === 0}
                    onClick={() => void handleApplySelectedFixes()}
                  >
                    {applyingFixes ? (
                      <Loader2 size={12} className="spin" />
                    ) : !isAdmin ? (
                      <Shield size={12} />
                    ) : (
                      <Wrench size={12} />
                    )}
                    <span>执行修复并自动复测</span>
                  </button>
                </div>
              </div>

              <div className="form-stack" style={{ marginTop: 10, gap: 8 }}>
                {healthReport.fixes.map((fix) => {
                  const checked = selectedFixes.includes(fix.id);
                  return (
                    <label
                      key={fix.id}
                      style={{
                        display: "flex",
                        alignItems: "flex-start",
                        gap: 10,
                        padding: "10px 12px",
                        borderRadius: 8,
                        border: "1px solid var(--border-subtle)",
                        cursor: "pointer",
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleFix(fix.id)}
                        style={{ marginTop: 3 }}
                      />
                      <div style={{ flex: 1 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <strong>{fix.title}</strong>
                          {fix.requiresAdmin && (
                            <span
                              className="pill pill-neutral"
                              style={{ fontSize: 10.5 }}
                            >
                              需管理员
                            </span>
                          )}
                          {fix.reversible && (
                            <span
                              className="pill pill-positive"
                              style={{ fontSize: 10.5 }}
                            >
                              支持撤销
                            </span>
                          )}
                        </div>
                        <div className="panel-sub" style={{ marginTop: 2 }}>
                          {fix.description}
                        </div>
                        {showFixPreview && checked && (
                          <div
                            className="mono"
                            style={{
                              marginTop: 6,
                              padding: "6px 8px",
                              borderRadius: 6,
                              background: "var(--surface-2)",
                              fontSize: 11.5,
                            }}
                          >
                            改动预览：{fix.preview}
                          </div>
                        )}
                      </div>
                    </label>
                  );
                })}
              </div>

              {lastFixResult && !healthFixDiff && (
                <div
                  style={{
                    marginTop: 12,
                    padding: "10px 12px",
                    borderRadius: 8,
                    background: "var(--surface-2)",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 12,
                  }}
                >
                  <div>
                    <strong>{lastFixResult.summary}</strong>
                    <div className="panel-sub" style={{ fontSize: 12 }}>
                      {lastFixResult.results.map((r) => r.message).join(" · ")}
                    </div>
                  </div>
                  {lastFixResult.undoSnapshotId && (
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      onClick={() =>
                        void onRollbackSnapshot(lastFixResult.undoSnapshotId!)
                      }
                    >
                      <RotateCcw size={12} />
                      <span>撤销 DNS 改动</span>
                    </button>
                  )}
                </div>
              )}
            </section>
          )}
        </div>
      )}

      {/* Sub-tab 2: Website Unreachable Diagnostic Assistant 2.0 */}
      {subTab === "site" && (
        <div className="view-stack">
          <section className="panel">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">网站打不开诊断助手 2.0</h2>
                <div className="panel-sub">
                  输入域名/网址，独立拆分检测 Hosts/规则 → 分来源 A/AAAA 对比 → 多地址 TCP 443 → 独立 TLS 证书与协议 → HTTP 首字节 TTFB 与重定向链 → 代理/直连对照
                </div>
              </div>
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                void handleDiagnoseSite();
              }}
              style={{ display: "flex", gap: 8, marginTop: 10 }}
            >
              <input
                type="text"
                className="mono"
                style={{ flex: 1 }}
                value={siteInput}
                onChange={(e) => setSiteInput(e.target.value)}
                placeholder="输入域名或网址，例如 github.com 或 store.steampowered.com"
                aria-label="目标网站域名"
              />
              <button
                type="submit"
                className="btn btn-primary"
                disabled={diagnosingSite || !siteInput.trim()}
              >
                {diagnosingSite ? (
                  <Loader2 size={14} className="spin" />
                ) : (
                  <Search size={14} />
                )}
                <span>{diagnosingSite ? "正在诊断..." : "开始诊断"}</span>
              </button>
            </form>

            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 10,
                flexWrap: "wrap",
                marginTop: 10,
              }}
            >
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                {QUICK_SITES.map((s) => (
                  <button
                    key={s}
                    type="button"
                    className="btn btn-sm"
                    disabled={diagnosingSite}
                    onClick={() => void handleDiagnoseSite(s)}
                  >
                    {s}
                  </button>
                ))}
              </div>
              <label
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 6,
                  fontSize: 12.5,
                  cursor: "pointer",
                }}
              >
                <input
                  type="checkbox"
                  checked={compareProxyDirect}
                  onChange={(e) => setCompareProxyDirect(e.target.checked)}
                />
                <span>同时对比系统代理与直连路径</span>
              </label>
            </div>
          </section>

          {/* Website Quick-Fix Before/After Diff */}
          {siteFixDiff && (
            <section
              className="panel"
              style={{
                borderLeft: `4px solid ${
                  siteFixDiff.after.severity === "ok"
                    ? "var(--color-positive)"
                    : "var(--color-warning)"
                }`,
              }}
            >
              <div className="panel-head">
                <div>
                  <h2 className="panel-title">修复前后自动复测对比（{siteFixDiff.after.domain}）</h2>
                  <div className="panel-sub">
                    {siteFixDiff.result.summary} ·{" "}
                    {siteFixDiff.before.verdictTitle} →{" "}
                    <strong>{siteFixDiff.after.verdictTitle}</strong>
                    {siteFixDiff.after.ttfbMs != null
                      ? ` · TTFB ${siteFixDiff.after.ttfbMs.toFixed(1)} ms`
                      : ""}
                  </div>
                </div>
                {siteFixDiff.result.undoSnapshotId && (
                  <button
                    type="button"
                    className="btn btn-sm btn-danger"
                    onClick={() =>
                      void onRollbackSnapshot(siteFixDiff.result.undoSnapshotId!)
                    }
                  >
                    <RotateCcw size={12} />
                    <span>撤销配置修改</span>
                  </button>
                )}
              </div>
            </section>
          )}

          {siteReport && (
            <>
              {/* Plain-Language Verdict Card */}
              <section
                className="panel"
                style={{
                  borderLeft: `4px solid ${
                    siteReport.severity === "ok"
                      ? "var(--color-positive)"
                      : siteReport.severity === "warn"
                        ? "var(--color-warning)"
                        : "var(--color-negative)"
                  }`,
                }}
              >
                <div className="panel-head">
                  <div>
                    <h2 className="panel-title">
                      检测结果：{siteReport.verdictTitle}
                    </h2>
                    <div style={{ marginTop: 6, fontSize: 13.5 }}>
                      {siteReport.verdictDetail}
                    </div>
                    <div className="panel-sub" style={{ marginTop: 6 }}>
                      <strong>修复建议：</strong>
                      {siteReport.suggestion}
                    </div>
                  </div>
                  <StatusBadge
                    status={siteReport.severity}
                    label={
                      siteReport.severity === "ok"
                        ? "链路正常"
                        : siteReport.severity === "warn"
                          ? "存在提醒"
                          : "发现异常"
                    }
                  />
                </div>

                {/* TLS + HTTP TTFB + Redirects Summary Strip */}
                {(siteReport.tlsInfo || siteReport.ttfbMs != null) && (
                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns: "repeat(3, minmax(0, 1fr))",
                      gap: 10,
                      marginTop: 12,
                    }}
                  >
                    {siteReport.tlsInfo && (
                      <div
                        style={{
                          padding: "9px 11px",
                          borderRadius: 8,
                          background: "var(--surface-2)",
                          fontSize: 12,
                        }}
                      >
                        <div className="panel-sub" style={{ display: "flex", alignItems: "center", gap: 4 }}>
                          <Lock size={12} />
                          <span>TLS 证书与握手</span>
                        </div>
                        <div style={{ marginTop: 3, fontWeight: 600 }}>
                          {siteReport.tlsInfo.verified
                            ? `${siteReport.tlsInfo.protocolVersion} · ${siteReport.tlsInfo.handshakeMs.toFixed(1)} ms`
                            : `握手失败 (${siteReport.tlsInfo.handshakeMs.toFixed(1)} ms)`}
                        </div>
                        <div className="panel-sub mono" style={{ fontSize: 11, marginTop: 2 }}>
                          {siteReport.tlsInfo.verified
                            ? `${siteReport.tlsInfo.leafSubject ? `CN=${siteReport.tlsInfo.leafSubject} · ` : ""}链长 ${siteReport.tlsInfo.certChainLen} · ${siteReport.tlsInfo.cipherSuite}`
                            : siteReport.tlsInfo.error || "证书验证未通过"}
                        </div>
                      </div>
                    )}
                    <div
                      style={{
                        padding: "9px 11px",
                        borderRadius: 8,
                        background: "var(--surface-2)",
                        fontSize: 12,
                      }}
                    >
                      <div className="panel-sub">HTTP 响应与首字节 TTFB</div>
                      <div className="mono num" style={{ marginTop: 3, fontWeight: 600 }}>
                        {siteReport.httpStatus != null ? `HTTP ${siteReport.httpStatus}` : "无响应"}
                        {siteReport.ttfbMs != null ? ` · TTFB ${siteReport.ttfbMs.toFixed(1)} ms` : ""}
                      </div>
                      <div className="panel-sub" style={{ fontSize: 11, marginTop: 2 }}>
                        {siteReport.redirects && siteReport.redirects.length > 0
                          ? `检测到 ${siteReport.redirects.length} 次重定向`
                          : "未发生 HTTP 重定向"}
                      </div>
                    </div>
                    <div
                      style={{
                        padding: "9px 11px",
                        borderRadius: 8,
                        background: "var(--surface-2)",
                        fontSize: 12,
                      }}
                    >
                      <div className="panel-sub">双栈地址探测概览</div>
                      <div className="mono" style={{ marginTop: 3, fontWeight: 600 }}>
                        IPv4: {siteReport.ipv4Ips.length ? (siteReport.ipv4Reachable ? "可达" : "未连通") : "无 A"} · IPv6:{" "}
                        {siteReport.ipv6Ips.length ? (siteReport.ipv6Reachable ? "可达" : "未连通") : "无 AAAA"}
                      </div>
                      <div className="panel-sub" style={{ fontSize: 11, marginTop: 2 }}>
                        共并发测试 {siteReport.ipProbes?.length ?? 0} 个解析地址
                      </div>
                    </div>
                  </div>
                )}

                {siteReport.redirects && siteReport.redirects.length > 0 && (
                  <div
                    className="mono"
                    style={{
                      marginTop: 10,
                      padding: "8px 10px",
                      borderRadius: 6,
                      background: "var(--surface-2)",
                      fontSize: 11.5,
                    }}
                  >
                    <strong>重定向链：</strong>
                    https://{siteReport.domain}/ → {siteReport.redirects.join(" → ")}
                  </div>
                )}

                {/* Proxy vs Direct Path Comparison */}
                {siteReport.pathComparison && siteReport.pathComparison.length > 0 && (
                  <div style={{ marginTop: 12 }}>
                    <h3 style={{ fontSize: 13, marginBottom: 6 }}>系统代理 vs 直连路径对比</h3>
                    <div
                      style={{
                        display: "grid",
                        gridTemplateColumns: "repeat(2, minmax(0, 1fr))",
                        gap: 8,
                      }}
                    >
                      {siteReport.pathComparison.map((p) => (
                        <div
                          key={p.path}
                          style={{
                            padding: "8px 10px",
                            borderRadius: 8,
                            border: "1px solid var(--border-subtle)",
                            fontSize: 12,
                          }}
                        >
                          <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                            <strong>{p.label}</strong>
                            <StatusBadge
                              status={p.ok ? "ok" : "warn"}
                              label={p.ok ? `HTTP ${p.httpStatus}` : "未通过"}
                            />
                          </div>
                          <div className="panel-sub mono" style={{ marginTop: 4 }}>
                            {p.ok
                              ? `TTFB ${p.ttfbMs?.toFixed(1) ?? "—"} ms`
                              : p.error || "连接失败"}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Resolver comparison table */}
                {siteReport.resolvers && (
                  <section className="panel" style={{ overflowX: "auto", marginTop: 12 }}>
                    <h3>解析路径 · {adapter?.name || "未选择网卡"}</h3>
                    <table style={{ width: "100%", textAlign: "left", fontSize: 13, lineHeight: 1.7 }}>
                      <thead>
                        <tr>
                          <th>来源</th>
                          <th>协议 / 记录</th>
                          <th>结果</th>
                          <th>耗时</th>
                        </tr>
                      </thead>
                      <tbody>
                        {siteReport.resolvers.map((r, i) => (
                          <tr key={i}>
                            <td title={r.server}>
                              {({ Windows: "系统", Adapter: "网卡", Proxy: "本地代理", Public: "公共" })[r.source]} ·{" "}
                              {r.server.replace("https://", "").split("/")[0]}
                            </td>
                            <td>
                              {r.protocol} · {r.family}
                            </td>
                            <td className="mono" style={{ maxWidth: 280, overflowWrap: "anywhere" }}>
                              {r.error || r.ips.join(" · ")}
                            </td>
                            <td className="mono num" style={{ whiteSpace: "nowrap" }}>
                              {r.ms == null ? "—" : `${r.ms} ms`}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </section>
                )}

                {/* Multi-IP TCP 443 Probes */}
                {siteReport.ipProbes && siteReport.ipProbes.length > 0 && (
                  <section className="panel" style={{ overflowX: "auto", marginTop: 10 }}>
                    <h3>多地址 TCP 443 并发探测明细（{siteReport.ipProbes.length} 个地址）</h3>
                    <table style={{ width: "100%", textAlign: "left", fontSize: 12.5, lineHeight: 1.65 }}>
                      <thead>
                        <tr>
                          <th>地址族</th>
                          <th>目标 IP</th>
                          <th>连通结果</th>
                          <th className="num">TCP 建连耗时</th>
                        </tr>
                      </thead>
                      <tbody>
                        {siteReport.ipProbes.map((p) => (
                          <tr key={`${p.family}-${p.ip}`}>
                            <td>
                              <span className="pill pill-neutral">{p.family}</span>
                            </td>
                            <td className="mono">{p.ip}</td>
                            <td>
                              {p.ok ? (
                                <span className="pill pill-positive">已连通</span>
                              ) : (
                                <span className="pill pill-negative">{p.error || "连接失败"}</span>
                              )}
                            </td>
                            <td className="mono num">{p.ms.toFixed(1)} ms</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </section>
                )}

                {siteReport.actions.length > 0 && (
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 12 }}>
                    {siteReport.actions.map((act) => (
                      <button
                        key={act.id}
                        type="button"
                        className="btn btn-sm btn-primary"
                        title={act.description}
                        onClick={() => {
                          if (act.fixId) {
                            void handleSiteQuickFix(act.fixId);
                          } else if (act.id === "open_mtr" && onTraceRoute) {
                            onTraceRoute(siteReport.domain);
                          } else if (act.navTab) {
                            onNavigate(act.navTab as NavTab);
                          }
                        }}
                      >
                        {act.id === "open_mtr" ? <Route size={12} /> : <Wrench size={12} />}
                        <span>{act.label}</span>
                      </button>
                    ))}
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={diagnosingSite}
                      onClick={() => void handleDiagnoseSite(siteReport.domain)}
                    >
                      重新测试
                    </button>
                  </div>
                )}
              </section>

              {/* 6-Step Detailed Diagnostic Pipeline */}
              <section className="panel">
                <div className="panel-head">
                  <div>
                    <h2 className="panel-title">
                      全链路逐步排查详情（{siteReport.domain}）
                    </h2>
                    <div className="panel-sub mono">
                      IPv4: {siteReport.ipv4Ips.slice(0, 3).join(", ") || "无 A 记录"} · IPv6:{" "}
                      {siteReport.ipv6Ips.slice(0, 2).join(", ") || "无 AAAA 记录"}
                    </div>
                  </div>
                </div>

                <div className="form-stack" style={{ marginTop: 10, gap: 8 }}>
                  {siteReport.steps.map((st) => (
                    <div
                      key={st.id}
                      style={{
                        display: "flex",
                        alignItems: "flex-start",
                        justifyContent: "space-between",
                        gap: 12,
                        padding: "10px 12px",
                        borderRadius: 8,
                        border: "1px solid var(--border-subtle)",
                      }}
                    >
                      <div style={{ flex: 1 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <strong>{st.title}</strong>
                          <StatusBadge
                            status={st.status}
                            label={
                              st.status === "ok"
                                ? "正常"
                                : st.status === "warn"
                                  ? "提醒"
                                  : st.status === "info"
                                    ? "信息"
                                    : "异常"
                            }
                          />
                        </div>
                        <div style={{ marginTop: 4, fontSize: 13 }}>{st.summary}</div>
                        {st.detail && (
                          <div
                            className="panel-sub mono"
                            style={{ marginTop: 3, fontSize: 11.5 }}
                          >
                            {st.detail}
                          </div>
                        )}
                      </div>
                      <span
                        className="mono num panel-sub"
                        style={{ whiteSpace: "nowrap" }}
                      >
                        {st.latencyMs !== null ? `${st.latencyMs.toFixed(0)} ms` : "—"}
                      </span>
                    </div>
                  ))}
                </div>
              </section>
            </>
          )}
        </div>
      )}

      {/* Sub-tab 3: SQLite Fault Timeline (Pro Mode only) */}
      {!simple && subTab === "timeline" && (
        <FaultCenterView mode="timeline" onToast={onToast} />
      )}

      {/* Sub-tab 4: Common Site Monitor & Daily Quality Report (Pro Mode only) */}
      {!simple && subTab === "monitor" && (
        <FaultCenterView mode="monitor" onToast={onToast} />
      )}
    </div>
  );
}
