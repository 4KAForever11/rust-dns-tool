import { useVirtualizer } from "@tanstack/react-virtual";
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  GitBranch,
  Loader2,
  Pause,
  Play,
  Plus,
  Radio,
  RotateCcw,
  Save,
  Search,
  Shield,
  Square,
  Trash2,
  Zap,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import type { Dict } from "../lib/i18n";
import type {
  AdapterInfo,
  DnsPreset,
  LocalProxyConfig,
  LocalProxyStatus,
  PortCheckResult,
  ProxyBlockMode,
  ProxyQueryLogEntry,
  ProxyRouteRule,
  SystemEnvInfo,
} from "../types/dns";
import { Copyable } from "./Copyable";

interface ProxyViewProps {
  dict: Dict;
  env: SystemEnvInfo | null;
  adapter: AdapterInfo | null;
  presets: DnsPreset[];
  status: LocalProxyStatus | null;
  logs: ProxyQueryLogEntry[];
  portCheck: PortCheckResult | null;
  checkingPort: boolean;
  toggling: boolean;
  onCheckPort: () => Promise<void>;
  onStartProxy: () => Promise<void>;
  onStopProxy: () => Promise<void>;
  onSaveConfig: (config: LocalProxyConfig) => Promise<void>;
  onClearLogs: () => Promise<void>;
  onClearCache: () => Promise<void>;
  onQuickBlockDomain: (domain: string) => Promise<void>;
  onCopied: (val: string) => void;
}

type ProxySubTab = "logs" | "routing" | "blocklist";
type LogFilterMode = "all" | "block" | "slow" | "error" | "cache";

const COMMON_TRACKER_RULES = [
  "||doubleclick.net^",
  "||googlesyndication.com^",
  "||googleadservices.com^",
  "||adservice.google.com^",
  "||telemetry.microsoft.com^",
  "||vortex.data.microsoft.com^",
  "||log-ingestion.tiktokv.com^",
  "||ads.pangle.io^",
  "||hm.baidu.com^",
  "||pos.baidu.com^",
];

function formatClock(iso: string): string {
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso.slice(11, 19) || iso;
    return d.toLocaleTimeString("zh-CN", {
      hour12: false,
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return iso.slice(11, 19) || iso;
  }
}

function actionLabel(action: string): { text: string; tone: string } {
  switch (action) {
    case "cache":
      return { text: "缓存", tone: "pill-positive" };
    case "stale_cache":
      return { text: "乐观缓存", tone: "pill-accent" };
    case "block":
      return { text: "拦截", tone: "pill-warning" };
    case "hosts":
      return { text: "Hosts", tone: "pill-accent" };
    case "error":
      return { text: "失败", tone: "pill-negative" };
    default:
      return { text: "代理", tone: "pill-neutral" };
  }
}

function latencyClass(ms: number, action: string): string {
  if (action === "error") return "fail";
  if (ms <= 20) return "fast";
  if (ms <= 100) return "mid";
  return "slow";
}

function formatPresetOption(p: DnsPreset): string {
  const proto = p.protocol.toUpperCase();
  const ep = p.dohUrl
    ? p.dohUrl.replace(/^https:\/\//, "")
    : p.tlsServerName
    ? `${p.primary} (${p.tlsServerName})`
    : p.primary;
  return `[${proto}] ${p.name} — ${ep}`;
}

export function ProxyView({
  dict,
  env,
  adapter,
  presets,
  status,
  logs,
  portCheck,
  checkingPort,
  toggling,
  onCheckPort,
  onStartProxy,
  onStopProxy,
  onSaveConfig,
  onClearLogs,
  onClearCache,
  onQuickBlockDomain,
  onCopied,
}: ProxyViewProps) {
  const [subTab, setSubTab] = useState<ProxySubTab>("logs");

  // Live Log controls
  const [logSearch, setLogSearch] = useState("");
  const [logFilter, setLogFilter] = useState<LogFilterMode>("all");
  const [paused, setPaused] = useState(false);
  const [frozenLogs, setFrozenLogs] = useState<ProxyQueryLogEntry[]>([]);

  // Draft config for Routing & Blocklist editors
  const [draft, setDraft] = useState<LocalProxyConfig | null>(
    status?.config ?? null
  );
  const [blockText, setBlockText] = useState("");
  const [savingConfig, setSavingConfig] = useState(false);

  // Inline new route rule form
  const [newRulePattern, setNewRulePattern] = useState("");
  const [newRuleTarget, setNewRuleTarget] = useState("dhcp");
  const [newRuleNote, setNewRuleNote] = useState("");

  useEffect(() => {
    if (status?.config) {
      setDraft(status.config);
      setBlockText(status.config.blockRules.join("\n"));
    }
  }, [status?.config]);

  const togglePause = () => {
    if (!paused) {
      setFrozenLogs(logs);
      setPaused(true);
    } else {
      setPaused(false);
      setFrozenLogs([]);
    }
  };

  const sourceLogs = paused ? frozenLogs : logs;

  const filteredLogs = useMemo(() => {
    const q = logSearch.trim().toLowerCase();
    return sourceLogs.filter((entry) => {
      if (logFilter === "block" && entry.action !== "block") return false;
      if (logFilter === "slow" && entry.latencyMs <= 100) return false;
      if (logFilter === "error" && entry.action !== "error") return false;
      if (
        logFilter === "cache" &&
        entry.action !== "cache" &&
        entry.action !== "stale_cache"
      ) {
        return false;
      }
      if (!q) return true;
      return (
        entry.domain.toLowerCase().includes(q) ||
        entry.upstream.toLowerCase().includes(q) ||
        entry.qtype.toLowerCase().includes(q) ||
        entry.answers.some((a) => a.toLowerCase().includes(q))
      );
    });
  }, [sourceLogs, logSearch, logFilter]);

  const logScrollRef = useRef<HTMLDivElement>(null);
  const rowVirtualizer = useVirtualizer({
    count: filteredLogs.length,
    getScrollElement: () => logScrollRef.current,
    estimateSize: () => 40,
    overscan: 12,
  });

  const isAdmin = env?.isAdmin ?? true;
  const running = status?.running ?? false;
  const stats = status?.stats;

  const cacheHitRate = useMemo(() => {
    if (!stats || stats.totalQueries === 0) return "0.0%";
    const hits = stats.cacheHits + stats.staleHits;
    return `${((hits / stats.totalQueries) * 100).toFixed(1)}%`;
  }, [stats]);

  const handleSaveDraft = async (nextConfig?: LocalProxyConfig) => {
    const target = nextConfig ?? draft;
    if (!target) return;
    setSavingConfig(true);
    try {
      await onSaveConfig(target);
    } finally {
      setSavingConfig(false);
    }
  };

  const handleSaveBlockRules = async () => {
    if (!draft) return;
    const lines = blockText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith("#"));
    const dedup = Array.from(new Set(lines));
    const next: LocalProxyConfig = { ...draft, blockRules: dedup };
    setDraft(next);
    setBlockText(dedup.join("\n"));
    await handleSaveDraft(next);
  };

  const handleAppendCommonTrackers = () => {
    const existing = new Set(
      blockText
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean)
    );
    for (const r of COMMON_TRACKER_RULES) {
      existing.add(r);
    }
    setBlockText(Array.from(existing).join("\n"));
  };

  const handleAddRouteRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!draft || !newRulePattern.trim()) return;
    const rule: ProxyRouteRule = {
      id: `route-${Date.now().toString(36)}`,
      pattern: newRulePattern.trim(),
      target: newRuleTarget,
      enabled: true,
      note: newRuleNote.trim() || "自定义分流规则",
    };
    const next: LocalProxyConfig = {
      ...draft,
      routeRules: [rule, ...draft.routeRules],
    };
    setDraft(next);
    setNewRulePattern("");
    setNewRuleNote("");
    await handleSaveDraft(next);
  };

  const handleToggleRouteRule = async (id: string) => {
    if (!draft) return;
    const next: LocalProxyConfig = {
      ...draft,
      routeRules: draft.routeRules.map((r) =>
        r.id === id ? { ...r, enabled: !r.enabled } : r
      ),
    };
    setDraft(next);
    await handleSaveDraft(next);
  };

  const handleDeleteRouteRule = async (id: string) => {
    if (!draft) return;
    const next: LocalProxyConfig = {
      ...draft,
      routeRules: draft.routeRules.filter((r) => r.id !== id),
    };
    setDraft(next);
    await handleSaveDraft(next);
  };

  const handleQuickRouteFromLog = (domain: string) => {
    setNewRulePattern(`||${domain}^`);
    setNewRuleTarget("global");
    setNewRuleNote(`来自实时日志：${domain}`);
    setSubTab("routing");
  };

  const describeRouteTarget = (target: string): string => {
    if (target === "dhcp") return "原网卡 DHCP 上游";
    if (target === "primary") return "主上游";
    if (target === "secondary") return "备用竞速上游";
    if (target === "global") return "海外分流上游";
    if (target.startsWith("preset:")) {
      const id = target.slice("preset:".length);
      const p = presets.find((x) => x.id === id);
      return p ? `${p.name} (${p.protocol.toUpperCase()})` : id;
    }
    return target;
  };

  return (
    <div className="sheet-inner">
      {/* Page Header */}
      <div className="page-header">
        <div className="page-title-block">
          <div className="proxy-title-row">
            <h1 className="page-title">本地 DNS 代理</h1>
            <span
              className={`pill ${running ? "pill-positive" : "pill-neutral"}`}
            >
              {running ? "监听中 127.0.0.1:53" : "未启动（按需开启）"}
            </span>
          </div>
          <p className="page-subtitle">
            {running
              ? `已接管网卡「${status?.boundAdapter ?? "—"}」· 主上游：${
                  status?.activePrimaryLabel ?? "—"
                }${
                  status?.activeSecondaryLabel
                    ? ` · 竞速：${status.activeSecondaryLabel}`
                    : ""
                }`
              : "在 127.0.0.1:53 运行轻量 UDP/TCP 代理，全局桥接 DoH / DoT / DoQ，内置乐观缓存、并发竞速与实时日志。"}
          </p>
        </div>

        <div className="page-actions">
          <button
            type="button"
            className="btn"
            onClick={() => void onCheckPort()}
            disabled={checkingPort}
          >
            {checkingPort ? (
              <Loader2 className="spin" />
            ) : (
              <Radio />
            )}
            <span>检测 53 端口</span>
          </button>

          <button
            type="button"
            className="btn"
            onClick={() => void onClearCache()}
            disabled={!running && (stats?.cacheEntries ?? 0) === 0}
          >
            <RotateCcw />
            <span>清空缓存</span>
          </button>

          {running ? (
            <button
              type="button"
              className="btn btn-danger"
              onClick={() => void onStopProxy()}
              disabled={toggling}
            >
              {toggling ? <Loader2 className="spin" /> : <Square />}
              <span>停止代理并还原网卡</span>
            </button>
          ) : (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void onStartProxy()}
              disabled={toggling || !adapter}
              title={
                !adapter
                  ? "请先在顶部选择目标网卡"
                  : !isAdmin
                  ? "启动并接管网卡 DNS 需要管理员权限"
                  : "启动 127.0.0.1:53 代理，自检通过后切换当前网卡"
              }
            >
              {toggling ? <Loader2 className="spin" /> : <Play />}
              <span>启动本地代理</span>
              {!isAdmin && <Shield size={13} className="uac-shield" />}
            </button>
          )}
        </div>
      </div>

      {/* Port 53 Conflict Diagnostic Card */}
      {portCheck && !portCheck.available && (
        <section
          className="port-conflict-card"
          role="alert"
          aria-label="53 端口占用诊断"
        >
          <div className="port-conflict-head">
            <AlertTriangle size={16} />
            <strong>检测到 53 端口已被其他程序占用，已阻止启动以防断网</strong>
          </div>
          <div className="port-conflict-list">
            {portCheck.conflicts.map((c, idx) => (
              <div
                key={`${c.protocol}-${c.pid}-${idx}`}
                className="port-conflict-row"
              >
                <span className="pill pill-negative mono">
                  {c.protocol} {c.localAddr}:{c.port}
                </span>
                <span className="mono num">
                  {c.processName} (PID {c.pid})
                </span>
                {c.hint && (
                  <span className="port-conflict-hint">{c.hint}</span>
                )}
              </div>
            ))}
          </div>
        </section>
      )}

      {portCheck && portCheck.available && !running && (
        <div className="notice-bar positive">
          <span className="proxy-notice-inline">
            <CheckCircle2 size={15} />
            <span>{portCheck.message}</span>
          </span>
          <span className="mono num">UDP + TCP 127.0.0.1:53</span>
        </div>
      )}

      {/* 4-Cell KPI Telemetry Strip */}
      <section className="kpi-strip" aria-label="本地代理运行指标">
        <div className="kpi-cell">
          <span className="kpi-label">总查询数</span>
          <span className="kpi-value num">
            {(stats?.totalQueries ?? 0).toLocaleString()}
          </span>
          <span className="kpi-meta">
            {stats && stats.hedgedWins > 0
              ? `并发竞速胜出 ${stats.hedgedWins} 次`
              : `监听 ${status?.listenAddr ?? "127.0.0.1:53"}`}
          </span>
        </div>

        <div className="kpi-cell">
          <span className="kpi-label">缓存命中率</span>
          <span className="kpi-value num">{cacheHitRate}</span>
          <span className="kpi-meta good">
            命中 {stats?.cacheHits ?? 0} · 乐观 {stats?.staleHits ?? 0} · 容量{" "}
            {stats?.cacheEntries ?? 0}
          </span>
        </div>

        <div className="kpi-cell">
          <span className="kpi-label">本地拦截 / Hosts</span>
          <span className="kpi-value num">
            {((stats?.blockedQueries ?? 0) + (stats?.hostsOverrides ?? 0)).toLocaleString()}
          </span>
          <span className="kpi-meta">
            拦截 {stats?.blockedQueries ?? 0} · Hosts 覆写{" "}
            {stats?.hostsOverrides ?? 0}
          </span>
        </div>

        <div className="kpi-cell">
          <span className="kpi-label">平均响应耗时</span>
          <span className="kpi-value num">
            {(stats?.avgLatencyMs ?? 0).toFixed(1)}
            <span className="kpi-unit">ms</span>
          </span>
          <span className="kpi-meta">
            {(stats?.upstreamErrors ?? 0) > 0
              ? `上游异常 ${stats?.upstreamErrors} 次`
              : status?.dhcpUpstream
              ? `内网 DHCP：${status.dhcpUpstream}`
              : "退出或关机时自动还原网卡"}
          </span>
        </div>
      </section>

      {/* Sub-Tabs */}
      <div className="tabs-bar">
        <div className="tabs-list" role="tablist">
          <button
            type="button"
            role="tab"
            className="tab-btn"
            aria-selected={subTab === "logs"}
            onClick={() => setSubTab("logs")}
          >
            实时查询日志
            <span className="tab-count">{filteredLogs.length}</span>
          </button>
          <button
            type="button"
            role="tab"
            className="tab-btn"
            aria-selected={subTab === "routing"}
            onClick={() => setSubTab("routing")}
          >
            上游与分流
            <span className="tab-count">
              {draft?.routeRules.filter((r) => r.enabled).length ?? 0}
            </span>
          </button>
          <button
            type="button"
            role="tab"
            className="tab-btn"
            aria-selected={subTab === "blocklist"}
            onClick={() => setSubTab("blocklist")}
          >
            屏蔽规则
            <span className="tab-count">{draft?.blockRules.length ?? 0}</span>
          </button>
        </div>
      </div>

      {/* Tab 1: Virtualized Live Query Log */}
      {subTab === "logs" && (
        <section className="panel proxy-log-panel" aria-label="实时 DNS 查询日志">
          <div className="proxy-filter-bar">
            <div className="proxy-search-wrap">
              <Search size={14} className="proxy-search-icon" />
              <input
                type="text"
                className="proxy-search-input"
                placeholder="过滤域名、上游协议或返回 IP…"
                value={logSearch}
                onChange={(e) => setLogSearch(e.target.value)}
              />
            </div>

            <div className="proxy-filter-chips" role="group" aria-label="日志筛选">
              {(
                [
                  ["all", "全部"],
                  ["block", "仅看拦截"],
                  ["slow", "慢查询 >100ms"],
                  ["error", "仅看失败"],
                  ["cache", "缓存命中"],
                ] as [LogFilterMode, string][]
              ).map(([mode, label]) => (
                <button
                  key={mode}
                  type="button"
                  className={`proxy-chip${logFilter === mode ? " active" : ""}`}
                  onClick={() => setLogFilter(mode)}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="proxy-log-toolbar-right">
              <button
                type="button"
                className={`btn btn-sm${paused ? " btn-primary" : ""}`}
                onClick={togglePause}
              >
                {paused ? <Play size={13} /> : <Pause size={13} />}
                <span>{paused ? "恢复滚动" : "暂停刷新"}</span>
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => void onClearLogs()}
                disabled={logs.length === 0}
              >
                <Trash2 size={13} />
                <span>清空</span>
              </button>
            </div>
          </div>

          <div className="proxy-log-table">
            <div className="proxy-log-head" aria-hidden="true">
              <span>时间</span>
              <span>查询域名</span>
              <span>类型</span>
              <span>状态</span>
              <span>上游与解析结果</span>
              <span className="num-col">耗时</span>
              <span className="act-col">快捷规则</span>
            </div>

            {filteredLogs.length === 0 ? (
              <div className="empty-box proxy-log-empty">
                {logs.length === 0
                  ? running
                    ? "代理已就绪，等待本机应用发起 DNS 查询…"
                    : "启动本地代理后，本机所有 DNS 请求将在此低开销实时流式呈现（RingBuffer 2000 条 · 虚拟滚动）。"
                  : "当前过滤条件下暂无匹配日志"}
              </div>
            ) : (
              <div
                ref={logScrollRef}
                className="proxy-log-viewport"
                role="region"
                aria-label="虚拟滚动查询日志列表"
              >
                <div
                  style={{
                    height: `${rowVirtualizer.getTotalSize()}px`,
                    width: "100%",
                    position: "relative",
                  }}
                >
                  {rowVirtualizer.getVirtualItems().map((vRow) => {
                    const item = filteredLogs[vRow.index];
                    const badge = actionLabel(item.action);
                    const ansSummary =
                      item.answers.length > 0
                        ? item.answers.join(", ")
                        : item.rcode;

                    return (
                      <div
                        key={item.id}
                        className={`proxy-log-row${
                          item.action === "block"
                            ? " is-block"
                            : item.action === "error"
                            ? " is-error"
                            : ""
                        }`}
                        style={{
                          position: "absolute",
                          top: 0,
                          left: 0,
                          width: "100%",
                          height: `${vRow.size}px`,
                          transform: `translateY(${vRow.start}px)`,
                        }}
                      >
                        <span className="mono num proxy-log-time">
                          {formatClock(item.timestamp)}
                        </span>

                        <span className="proxy-log-domain" title={item.domain}>
                          <Copyable
                            value={item.domain}
                            onCopied={onCopied}
                            titlePrefix={dict.clickToCopy}
                          />
                        </span>

                        <span className="mono proxy-log-qtype">
                          {item.qtype}
                        </span>

                        <span>
                          <span className={`pill ${badge.tone}`}>
                            {badge.text}
                          </span>
                        </span>

                        <span
                          className="proxy-log-result"
                          title={`${item.upstream} -> ${ansSummary}`}
                        >
                          <span className="proxy-log-upstream">
                            {item.upstream}
                          </span>
                          <span className="proxy-log-arrow">→</span>
                          <span className="mono proxy-log-answers">
                            {ansSummary}
                          </span>
                        </span>

                        <span
                          className={`latency-num num-col ${latencyClass(
                            item.latencyMs,
                            item.action
                          )}`}
                        >
                          {item.latencyMs.toFixed(1)} ms
                        </span>

                        <span className="proxy-log-actions">
                          <button
                            type="button"
                            className="proxy-row-btn"
                            title={`屏蔽 ${item.domain}`}
                            onClick={() => void onQuickBlockDomain(item.domain)}
                          >
                            <Ban size={12} />
                            <span>屏蔽</span>
                          </button>
                          <button
                            type="button"
                            className="proxy-row-btn"
                            title={`为 ${item.domain} 指定上游分流`}
                            onClick={() => handleQuickRouteFromLog(item.domain)}
                          >
                            <GitBranch size={12} />
                            <span>分流</span>
                          </button>
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        </section>
      )}

      {/* Tab 2: Upstream Protocol Bridging, Hedged Racing & Domain Routing */}
      {subTab === "routing" && draft && (
        <div className="proxy-routing-stack">
          <div className="proxy-config-grid">
            {/* Upstream & Performance Panel */}
            <section className="panel" aria-label="上游协议桥接与性能加速">
              <div className="panel-head">
                <div>
                  <h2 className="panel-title">上游协议桥接与并发竞速</h2>
                  <div className="panel-sub">
                    将 DoH / DoT / DoQ 暴露给全系统应用，无需等待 Windows 原生支持
                  </div>
                </div>
                <Zap size={16} className="proxy-head-icon" />
              </div>

              <div className="form-stack">
                <div className="field">
                  <label htmlFor="proxy-primary-select">主上游解析器</label>
                  <select
                    id="proxy-primary-select"
                    value={draft.primaryPresetId}
                    onChange={(e) =>
                      setDraft({ ...draft, primaryPresetId: e.target.value })
                    }
                  >
                    {presets.map((p) => (
                      <option key={p.id} value={p.id}>
                        {formatPresetOption(p)}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="field">
                  <label htmlFor="proxy-secondary-select">
                    备用 / 竞速上游（Hedged Request）
                  </label>
                  <select
                    id="proxy-secondary-select"
                    value={draft.secondaryPresetId ?? ""}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        secondaryPresetId: e.target.value || null,
                      })
                    }
                  >
                    <option value="">不启用备用上游</option>
                    {presets.map((p) => (
                      <option key={p.id} value={p.id}>
                        {formatPresetOption(p)}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="switch-row">
                  <div>
                    <div className="switch-label">
                      Hedged Request 并发竞速
                    </div>
                    <div className="panel-sub">
                      主上游超时未响应时自动追加备用上游，先到先得消除尾部卡顿
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    className="toggle"
                    aria-checked={draft.hedgedEnabled}
                    onClick={() =>
                      setDraft({
                        ...draft,
                        hedgedEnabled: !draft.hedgedEnabled,
                      })
                    }
                  />
                </div>

                <div className="form-grid-2">
                  <div className="field">
                    <label htmlFor="proxy-hedged-delay">竞速触发阈值 (ms)</label>
                    <input
                      id="proxy-hedged-delay"
                      type="number"
                      min={10}
                      max={500}
                      value={draft.hedgedDelayMs}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          hedgedDelayMs: Math.max(
                            10,
                            Math.min(500, Number(e.target.value) || 40)
                          ),
                        })
                      }
                    />
                  </div>

                  <div className="field">
                    <label htmlFor="proxy-stale-grace">乐观缓存宽限期 (秒)</label>
                    <input
                      id="proxy-stale-grace"
                      type="number"
                      min={0}
                      max={86400}
                      value={draft.staleGraceSecs}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          staleGraceSecs: Math.max(
                            0,
                            Math.min(86400, Number(e.target.value) || 3600)
                          ),
                        })
                      }
                    />
                  </div>
                </div>

                <div className="switch-row">
                  <div>
                    <div className="switch-label">
                      启用乐观内存缓存（Stale-While-Revalidate）
                    </div>
                    <div className="panel-sub">
                      动态扣减剩余 TTL；宽限期内先秒回旧记录，后台静默刷新
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    className="toggle"
                    aria-checked={draft.cacheEnabled}
                    onClick={() =>
                      setDraft({ ...draft, cacheEnabled: !draft.cacheEnabled })
                    }
                  />
                </div>
              </div>
            </section>

            {/* Intranet & Geo-Split Panel */}
            <section className="panel" aria-label="智能分流与防断网保护">
              <div className="panel-head">
                <div>
                  <h2 className="panel-title">内网回落与国内外分流</h2>
                  <div className="panel-sub">
                    配合 Hosts 覆写与企业内网后缀自动回落，防止办公域名解析失败
                  </div>
                </div>
                <GitBranch size={16} className="proxy-head-icon" />
              </div>

              <div className="form-stack">
                <div className="switch-row">
                  <div>
                    <div className="switch-label">联动 Hosts 分组优先覆写</div>
                    <div className="panel-sub">
                      阶段 [1] 直接命中已启用的 Hosts 托管规则，响应低于 0.1ms
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    className="toggle"
                    aria-checked={draft.enableHostsOverride}
                    onClick={() =>
                      setDraft({
                        ...draft,
                        enableHostsOverride: !draft.enableHostsOverride,
                      })
                    }
                  />
                </div>

                <div className="switch-row">
                  <div>
                    <div className="switch-label">
                      内网后缀自动回落原网卡 DHCP 上游
                    </div>
                    <div className="panel-sub">
                      *.local / *.lan / *.corp / *.internal 自动转发至启动前捕获的{" "}
                      {status?.dhcpUpstream ?? "原 DHCP 上游"}
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    className="toggle"
                    aria-checked={draft.enableIntranetDhcpFallback}
                    onClick={() =>
                      setDraft({
                        ...draft,
                        enableIntranetDhcpFallback:
                          !draft.enableIntranetDhcpFallback,
                      })
                    }
                  />
                </div>

                <div className="switch-row">
                  <div>
                    <div className="switch-label">启用国内外域名基础分流</div>
                    <div className="panel-sub">
                      常见国内域名走主上游，其余海外域名自动路由至下方海外上游
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    className="toggle"
                    aria-checked={draft.enableGeoSplit}
                    onClick={() =>
                      setDraft({
                        ...draft,
                        enableGeoSplit: !draft.enableGeoSplit,
                      })
                    }
                  />
                </div>

                <div className="field">
                  <label htmlFor="proxy-global-select">海外分流上游</label>
                  <select
                    id="proxy-global-select"
                    value={draft.globalPresetId ?? ""}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        globalPresetId: e.target.value || null,
                      })
                    }
                  >
                    <option value="">回落至主上游</option>
                    {presets.map((p) => (
                      <option key={p.id} value={p.id}>
                        {formatPresetOption(p)}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="proxy-save-bar">
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => void handleSaveDraft()}
                    disabled={savingConfig}
                  >
                    {savingConfig ? <Loader2 className="spin" /> : <Save />}
                    <span>保存配置并热更新</span>
                  </button>
                </div>
              </div>
            </section>
          </div>

          {/* Custom Domain Route Rules Table */}
          <section className="panel" aria-label="自定义域名分流规则">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">自定义域名分流规则</h2>
                <div className="panel-sub">
                  支持后缀 *.corp.local、AdGuard 语法 ||github.com^、通配符与 /regex/
                </div>
              </div>
            </div>

            <form className="proxy-rule-form" onSubmit={handleAddRouteRule}>
              <input
                type="text"
                placeholder="匹配模式，如 *.corp.local 或 ||github.com^"
                value={newRulePattern}
                onChange={(e) => setNewRulePattern(e.target.value)}
                required
              />
              <select
                value={newRuleTarget}
                onChange={(e) => setNewRuleTarget(e.target.value)}
              >
                <option value="dhcp">原网卡 DHCP 上游</option>
                <option value="primary">主上游</option>
                <option value="secondary">备用竞速上游</option>
                <option value="global">海外分流上游</option>
                {presets.map((p) => (
                  <option key={p.id} value={`preset:${p.id}`}>
                    指定：{p.name} ({p.protocol.toUpperCase()})
                  </option>
                ))}
              </select>
              <input
                type="text"
                placeholder="备注（可选）"
                value={newRuleNote}
                onChange={(e) => setNewRuleNote(e.target.value)}
              />
              <button type="submit" className="btn btn-primary">
                <Plus />
                <span>添加分流</span>
              </button>
            </form>

            {draft.routeRules.length === 0 ? (
              <div className="empty-box">
                尚未配置自定义分流规则，可在上方添加或在实时日志中点击「分流」快速生成。
              </div>
            ) : (
              <div className="proxy-rules-list">
                {draft.routeRules.map((rule) => (
                  <div key={rule.id} className="proxy-rule-item">
                    <button
                      type="button"
                      role="switch"
                      className="toggle"
                      aria-checked={rule.enabled}
                      onClick={() => void handleToggleRouteRule(rule.id)}
                    />
                    <span className="mono proxy-rule-pattern">
                      {rule.pattern}
                    </span>
                    <span className="pill pill-accent">
                      {describeRouteTarget(rule.target)}
                    </span>
                    <span className="proxy-rule-note">{rule.note}</span>
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      title="删除规则"
                      onClick={() => void handleDeleteRouteRule(rule.id)}
                    >
                      <Trash2 size={14} />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}

      {/* Tab 3: Block Rules */}
      {subTab === "blocklist" && draft && (
        <section className="panel" aria-label="静态屏蔽规则">
          <div className="panel-head">
            <div>
              <h2 className="panel-title">静态域名拦截规则</h2>
              <div className="panel-sub">
                在流水线阶段 [1] 直接拦截广告追踪与遥测域名（耗时 &lt; 0.1ms），支持每行一条精确域名、*.suffix、||domain^ 或 /regex/
              </div>
            </div>
            <div className="page-actions">
              <button
                type="button"
                className="btn btn-sm"
                onClick={handleAppendCommonTrackers}
              >
                <Plus size={13} />
                <span>导入常见遥测屏蔽</span>
              </button>
            </div>
          </div>

          <div className="form-grid-2">
            <div className="field">
              <label htmlFor="proxy-block-mode">拦截应答模式</label>
              <select
                id="proxy-block-mode"
                value={draft.blockMode}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    blockMode: e.target.value as ProxyBlockMode,
                  })
                }
              >
                <option value="zeroIp">
                  返回 0.0.0.0 / ::（推荐，极速无重试）
                </option>
                <option value="nxDomain">返回 NXDOMAIN（域名不存在）</option>
              </select>
            </div>
          </div>

          <div className="field">
            <label htmlFor="proxy-block-textarea">
              规则列表（共 {blockText.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith("#")).length} 条生效规则）
            </label>
            <textarea
              id="proxy-block-textarea"
              className="proxy-block-textarea"
              value={blockText}
              onChange={(e) => setBlockText(e.target.value)}
              placeholder={"||doubleclick.net^\n*.ads.example.com\n/^(ad|track)\\d+\\./"}
            />
          </div>

          <div className="proxy-save-bar">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void handleSaveBlockRules()}
              disabled={savingConfig}
            >
              {savingConfig ? <Loader2 className="spin" /> : <Save />}
              <span>保存屏蔽规则并热更新</span>
            </button>
          </div>
        </section>
      )}
    </div>
  );
}
