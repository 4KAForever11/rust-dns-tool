import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Globe,
  Loader2,
  Play,
  RotateCcw,
  Search,
  Shield,
  Stethoscope,
  Wrench,
  XCircle,
} from "lucide-react";
import { useState,useRef,useEffect } from "react";
import { api } from "../lib/api";
import type {
  AdapterInfo,
  HealthFixExecutionResult,
  NetworkHealthReport,
  SiteDoctorReport,
  SystemEnvInfo,
} from "../types/dns";
import type { NavTab } from "./Sidebar";

interface HealthDoctorViewProps {
  simple:boolean; initial:"health"|"site"; autoRun:boolean; onReport:(report:NetworkHealthReport)=>void;
  adapter: AdapterInfo | null;
  env: SystemEnvInfo | null;
  onNavigate: (tab: NavTab) => void;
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
      <span className="pill pill-positive" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
        <CheckCircle2 size={11} />
        <span>{label}</span>
      </span>
    );
  }
  if (status === "warn") {
    return (
      <span className="pill pill-warning" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
        <AlertTriangle size={11} />
        <span>{label}</span>
      </span>
    );
  }
  if (status === "info") {
    return (
      <span className="pill pill-accent" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
        <Activity size={11} />
        <span>{label}</span>
      </span>
    );
  }
  return (
    <span className="pill pill-negative" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
      <XCircle size={11} />
      <span>{label}</span>
    </span>
  );
}

export function HealthDoctorView({
  simple,initial,autoRun,onReport,
  adapter,
  env,
  onNavigate,
  onRollbackSnapshot,
  onRefreshState,
  onToast,
  onElevate,
}: HealthDoctorViewProps) {
  const [subTab, setSubTab] = useState<"health" | "site">(initial);

  // 1. One-Click Network Health Check state
  const [checkingHealth, setCheckingHealth] = useState(false);
  const [healthReport, setHealthReport] = useState<NetworkHealthReport | null>(null);
  const [selectedFixes, setSelectedFixes] = useState<string[]>([]);
  const [showFixPreview, setShowFixPreview] = useState(false);
  const [applyingFixes, setApplyingFixes] = useState(false);
  const [lastFixResult, setLastFixResult] = useState<HealthFixExecutionResult | null>(null);

  // 2. Website Unreachable Diagnostic Assistant state
  const [siteInput, setSiteInput] = useState("github.com");
  const [diagnosingSite, setDiagnosingSite] = useState(false);
  const [siteReport, setSiteReport] = useState<SiteDoctorReport | null>(null);

  const isAdmin = env?.isAdmin ?? true;

  const handleRunHealthCheck = async () => {
    setCheckingHealth(true);
    setLastFixResult(null);
    setShowFixPreview(false);
    try {
      const report = await api.runNetworkHealthCheck(adapter?.name ?? null);
      setHealthReport(report); onReport(report);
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
  useEffect(()=>{
    if(autoRun && !started.current){started.current=true; void handleRunHealthCheck()}
  },[autoRun]);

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
    setApplyingFixes(true);
    try {
      const res = await api.applyHealthFixes(
        healthReport.adapterName,
        selectedFixes
      );
      setLastFixResult(res);
      onToast(res.ok ? "ok" : "err", res.summary);
      await onRefreshState();
      // Automatically re-run health check to verify improvements
      const refreshed = await api.runNetworkHealthCheck(adapter?.name ?? null);
      setHealthReport(refreshed); onReport(refreshed);
      setShowFixPreview(false);
    } catch (e) {
      onToast("err", `执行修复失败：${String(e)}`);
    } finally {
      setApplyingFixes(false);
    }
  };

  const handleDiagnoseSite = async (overrideDomain?: string) => {
    const target = (overrideDomain ?? siteInput).trim();
    if (!target) return;
    if (overrideDomain) setSiteInput(overrideDomain);
    setDiagnosingSite(true);
    try {
      const rep = await api.diagnoseWebsite(target);
      setSiteReport(rep);
    } catch (e) {
      onToast("err", `网站诊断失败：${String(e)}`);
    } finally {
      setDiagnosingSite(false);
    }
  };

  const handleSiteQuickFix = async (fixId: string) => {
    try {
      const res = await api.applyHealthFixes(adapter?.name ?? "", [fixId]);
      onToast(res.ok ? "ok" : "err", res.results[0]?.message ?? res.summary);
      await onRefreshState();
      if (siteReport) {
        await handleDiagnoseSite(siteReport.domain);
      }
    } catch (e) {
      onToast("err", `执行修复失败：${String(e)}`);
    }
  };

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">{simple ? (initial==="health"?"网络体检":"网站故障诊断") : "网络体检与排障中心"}</h1>
          <p className="view-sub">
            一键 9 项全链路网络体检 + 网站打不开 7 步智能诊断，用通俗结论直接定位原因并支持安全预览修复与撤销
          </p>
        </div>

        {!simple && <div className="tabs" role="tablist" aria-label="体检与排障子页面">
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
            <span>网站打不开诊断助手</span>
          </button>
        </div>}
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
                点击右上角「开始体检」，约 2 秒内完成 9 项网络全链路健康扫描并给出可预览、可撤销的修复方案。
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

          {/* Selectable Fixes + Preview + Undo */}
          {healthReport && healthReport.fixes.length > 0 && (
            <section className="panel">
              <div className="panel-head">
                <div>
                  <h2 className="panel-title">
                    <Wrench size={15} style={{ marginRight: 6, verticalAlign: "-2px" }} />
                    可选修复建议（{selectedFixes.length}/{healthReport.fixes.length} 已选）
                  </h2>
                  <div className="panel-sub">
                    勾选需要执行的修复项目，可先预览具体改动，修改网卡 DNS 前会自动创建快照支持撤销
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
                    <span>执行所选修复</span>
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
                            <span className="pill pill-neutral" style={{ fontSize: 10.5 }}>
                              需管理员
                            </span>
                          )}
                          {fix.reversible && (
                            <span className="pill pill-positive" style={{ fontSize: 10.5 }}>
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

              {lastFixResult && (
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

      {/* Sub-tab 2: Website Unreachable Diagnostic Assistant */}
      {subTab === "site" && (
        <div className="view-stack">
          <section className="panel">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">网站打不开诊断助手</h2>
                <div className="panel-sub">
                  输入任意打不开或加载慢的网站域名/网址，自动完成 Hosts/规则 → 多上游 DNS 对比 → IPv4/IPv6 → TLS → HTTP → 代理分流 7 步排查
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

            <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 10 }}>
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
          </section>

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
                          } else if (act.navTab) {
                            onNavigate(act.navTab as NavTab);
                          }
                        }}
                      >
                        <Wrench size={12} />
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
                      IPv4: {siteReport.ipv4Ips.slice(0, 2).join(", ") || "无"} · IPv6:{" "}
                      {siteReport.ipv6Ips.slice(0, 1).join(", ") || "无"}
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
                          <div className="panel-sub mono" style={{ marginTop: 3, fontSize: 11.5 }}>
                            {st.detail}
                          </div>
                        )}
                      </div>
                      <span className="mono num panel-sub" style={{ whiteSpace: "nowrap" }}>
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
    </div>
  );
}
