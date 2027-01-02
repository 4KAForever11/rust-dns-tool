import {LocalRules} from "./LocalRules";
import {CacheManager} from "./CacheManager";
import { useVirtualizer } from "@tanstack/react-virtual";
import {
  AlertTriangle,
  AppWindow,
  Ban,
  CheckCircle2,
  ClipboardCopy,
  Clock,
  ExternalLink,
  FileCode2,
  GitBranch,
  Loader2,
  Pause,
  Play,
  Plus,
  Radio,
  RotateCcw,
  Route,
  Save,
  Search,
  Shield,
  Square,
  Trash2,
  Zap,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "../lib/api";
import type { Dict } from "../lib/i18n";
import type {
  AdapterInfo,
  DnsPreset,
  LocalProxyConfig,
  LocalProxyStatus,
  PortCheckResult,
  ProxyBlockMode,
  ProxyCoexistStatus,
  ProxyQueryLogEntry,
  ProxyRouteRule,
  SpeedPickConfig,
  SpeedPickMode,
  SystemEnvInfo,
  TempAllowEntry,
} from "../types/dns";
import { Copyable } from "./Copyable";

interface ProxyViewProps {
  riskTags:Record<string,string>;
  onTraceRoute:(host:string)=>void;
  initialSubTab?: ProxySubTab | null;
  onRetestDomain?: (domain: string) => void;
  onToast?: (kind: "ok" | "err" | "info", msg: string) => void;
  dict: Dict;
  env: SystemEnvInfo | null;
  adapter: AdapterInfo | null;
  presets: DnsPreset[];
  status: LocalProxyStatus | null;
  coexistStatus?: ProxyCoexistStatus | null;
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
  onQuickAllowDomain: (domain: string) => Promise<void>;
  onQuickDropAaaaDomain: (domain: string) => Promise<void>;
  onResetUpstreamHealth: () => Promise<void>;
  onInspectApp: (processKey: string) => void;
  onAddDomainToHosts: (domain: string, ip: string) => void;
  onOpenExternal: (url: string) => void;
  appIconMap: Record<string, string | null>;
  onCopied: (val: string) => void;
}

type ProxySubTab = "local" | "logs" | "cache" | "routing" | "blocklist";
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
  coexistStatus,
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
  riskTags,
  onTraceRoute,
  initialSubTab,
  onRetestDomain,
  onToast,
  onQuickBlockDomain,
  onQuickAllowDomain,
  onQuickDropAaaaDomain,
  onResetUpstreamHealth,
  onInspectApp,
  onAddDomainToHosts,
  onOpenExternal,
  appIconMap,
  onCopied,
}: ProxyViewProps) {
  const [subTab, setSubTab] = useState<ProxySubTab>(initialSubTab ?? "logs");
  const [tempAllows, setTempAllows] = useState<TempAllowEntry[]>([]);
  const [ctxMenu, setCtxMenu] = useState<{
    x: number;
    y: number;
    entry: ProxyQueryLogEntry;
  } | null>(null);

  useEffect(() => {
    if (initialSubTab) {
      setSubTab(initialSubTab);
    }
  }, [initialSubTab]);

  const reloadTempAllows = useCallback(async () => {
    try {
      setTempAllows(await api.listTempAllows());
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    void reloadTempAllows();
  }, [reloadTempAllows]);

  useEffect(() => {
    if (tempAllows.length === 0) return;
    const t = window.setInterval(() => {
      setTempAllows((prev) =>
        prev
          .map((e) => ({ ...e, remainingSecs: Math.max(0, e.remainingSecs - 1) }))
          .filter((e) => e.remainingSecs > 0)
      );
    }, 1000);
    return () => window.clearInterval(t);
  }, [tempAllows.length]);

  const handleAddTempAllow = async (
    entry: ProxyQueryLogEntry,
    mins: 5 | 30 | 60,
    scopedToApp: boolean
  ) => {
    try {
      const next = await api.addTempAllow(
        entry.domain,
        mins,
        scopedToApp ? entry.processKey : null,
        scopedToApp ? entry.processName : null
      );
      setTempAllows(next);
      onToast?.(
        "ok",
        `已临时放行 ${entry.domain}（${mins} 分钟 · ${
          scopedToApp && entry.processName ? `仅 ${entry.processName}` : "全局生效"
        }）`
      );
    } catch (e) {
      onToast?.("err", `临时放行失败：${String(e)}`);
    }
  };

  const handleRevokeTempAllow = async (id: string, domain: string) => {
    try {
      setTempAllows(await api.revokeTempAllow(id));
      onToast?.("info", `已提前撤销 ${domain} 的临时放行`);
    } catch (e) {
      onToast?.("err", String(e));
    }
  };

  useEffect(() => {
    if (!ctxMenu) return;
    const dismiss = () => setCtxMenu(null);
    window.addEventListener("click", dismiss);
    window.addEventListener("scroll", dismiss, true);
    return () => {
      window.removeEventListener("click", dismiss);
      window.removeEventListener("scroll", dismiss, true);
    };
  }, [ctxMenu]);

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
  const [strictDomainsText, setStrictDomainsText] = useState("");
  const [dropAaaaText, setDropAaaaText] = useState("");
  const [savingConfig, setSavingConfig] = useState(false);

  // Inline new route rule form
  const [newRulePattern, setNewRulePattern] = useState("");
  const [newRuleTarget, setNewRuleTarget] = useState("dhcp");
  const [newRuleNote, setNewRuleNote] = useState("");

  useEffect(() => {
    if (status?.config) {
      setDraft(status.config);
      setBlockText(status.config.blockRules.join("\n"));
      setStrictDomainsText(
        (status.config.speedPick?.strictDomains ?? []).join("\n")
      );
      setDropAaaaText((status.config.dropAaaaRules ?? []).join("\n"));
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
        (entry.processName ?? "").toLowerCase().includes(q) ||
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
  const observed = running ? logs.find(item=>item.action==="proxy" && (!status?.startedAt || Date.parse(item.timestamp)>=Date.parse(status.startedAt)))?.upstream : undefined;
  const stats = status?.stats;

  const cacheHitRate = useMemo(() => {
    if (!stats || stats.totalQueries === 0) return "0.0%";
    const hits = stats.cacheHits + stats.staleHits;
    return `${((hits / stats.totalQueries) * 100).toFixed(1)}%`;
  }, [stats]);

  const defaultSpeedPick = (cfg: LocalProxyConfig): SpeedPickConfig => ({
    enabled: cfg.speedPick?.enabled ?? true,
    mode: cfg.speedPick?.mode ?? "fastFirst",
    probePorts: cfg.speedPick?.probePorts ?? [443, 80],
    icmpFallback: cfg.speedPick?.icmpFallback ?? true,
    maxCandidates: cfg.speedPick?.maxCandidates ?? 6,
    cacheTtlSecs: cfg.speedPick?.cacheTtlSecs ?? 300,
    strictBudgetMs: cfg.speedPick?.strictBudgetMs ?? 150,
    strictDomains: cfg.speedPick?.strictDomains ?? [],
  });

  const handleSaveDraft = async (nextConfig?: LocalProxyConfig) => {
    const base = nextConfig ?? draft;
    if (!base) return;
    const strictDomains = strictDomainsText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0 && !s.startsWith("#"));
    const dropAaaaRules = dropAaaaText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0 && !s.startsWith("#"));
    const target: LocalProxyConfig = nextConfig
      ? nextConfig
      : {
          ...base,
          speedPick: { ...defaultSpeedPick(base), strictDomains },
          dropAaaaRules,
        };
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
            {running && status?.etw && (
              <span
                className={`pill ${
                  status.etw.active ? "pill-accent" : "pill-neutral"
                }`}
                title={status.etw.statusMessage}
              >
                {status.etw.active ? "ETW 进程归因" : "Socket 归因"}
              </span>
            )}
            {coexistStatus?.effectiveGeoSplit && (
              <span
                className="pill pill-positive"
                title={coexistStatus.recommendedSummary}
              >
                {coexistStatus.globalDohProxied
                  ? "国内外分流 · 海外 DoH 经代理"
                  : "国内外 DNS 分流"}
              </span>
            )}
            {coexistStatus?.localProxyPausedForTun && (
              <span className="pill pill-warning">已为 TUN 自动退让</span>
            )}
          </div>
          <p className="page-subtitle">
            {running
              ? `已接管网卡「${status?.boundAdapter ?? "—"}」· 配置主上游：${
                  status?.activePrimaryLabel ?? "—"
                }${
                  status?.activeSecondaryLabel
                    ? ` · 竞速：${status.activeSecondaryLabel}`
                    : ""
                }`
              : "在 127.0.0.1:53 运行轻量 UDP/TCP 代理，全局桥接 DoH / DoT / DoQ，内置乐观缓存、并发竞速与实时日志。"}
          </p>
          {running && <p className="page-subtitle">最近实测上游 · {observed || "等待非缓存应答"}{observed && observed===status?.activeSecondaryLabel?" · 命中备用":""}</p>}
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
            并发合并 {stats?.singleflightMerged ?? 0} · 竞速{" "}
            {stats?.hedgedWins ?? 0}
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
          <span className="kpi-label">IP 优选平均提速</span>
          <span className="kpi-value num">
            {(stats?.speedPickAvgSavedMs ?? 0) > 0
              ? `-${(stats?.speedPickAvgSavedMs ?? 0).toFixed(1)}`
              : "0.0"}
            <span className="kpi-unit">ms</span>
          </span>
          <span className="kpi-meta good">
            优选命中 {stats?.speedPickHits ?? 0} · 禁 IPv6{" "}
            {stats?.aaaaSuppressed ?? 0} · Type65 {stats?.httpsRewritten ?? 0}
          </span>
        </div>

        <div className="kpi-cell">
          <span className="kpi-label">本地拦截 / 平均耗时</span>
          <span className="kpi-value num">
            {(stats?.avgLatencyMs ?? 0).toFixed(1)}
            <span className="kpi-unit">ms</span>
          </span>
          <span className="kpi-meta">
            拦截 {stats?.blockedQueries ?? 0} · Hosts{" "}
            {stats?.hostsOverrides ?? 0} · 异常 {stats?.upstreamErrors ?? 0}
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
            aria-selected={subTab === "cache"}
            onClick={() => setSubTab("cache")}
          >
            缓存管理
            <span className="tab-count">{stats?.cacheEntries ?? 0}</span>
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
          <button type="button" role="tab" className="tab-btn"
            aria-selected={subTab === "local"} onClick={() => setSubTab("local")}>
            本地覆写
          </button>
        </div>
      </div>

      {subTab === "local" && <LocalRules running={running} />}

      {subTab === "cache" && (
        <CacheManager
          running={running}
          config={draft}
          onSaveConfig={onSaveConfig}
          onToast={onToast}
        />
      )}

      {/* Tab 1: Virtualized Live Query Log */}
      {subTab === "logs" && (
        <section className="panel proxy-log-panel" aria-label="实时 DNS 查询日志">
          {tempAllows.length > 0 && (
            <div
              style={{
                display: "flex",
                flexWrap: "wrap",
                alignItems: "center",
                gap: 8,
                padding: "8px 12px",
                marginBottom: 8,
                borderRadius: 8,
                background: "var(--pill-positive-bg)",
                border: "1px solid var(--border)",
                fontSize: 12,
              }}
            >
              <Clock size={13} style={{ color: "var(--accent)" }} />
              <strong>临时放行中 ({tempAllows.length})：</strong>
              {tempAllows.map((ta) => {
                const mm = Math.floor(ta.remainingSecs / 60);
                const ss = String(ta.remainingSecs % 60).padStart(2, "0");
                return (
                  <span
                    key={ta.id}
                    className="pill pill-neutral mono"
                    style={{ display: "inline-flex", alignItems: "center", gap: 6, height: 24 }}
                  >
                    <span>
                      {ta.domain}
                      {ta.processName ? ` (${ta.processName})` : " (全局)"} · {mm}:{ss}
                    </span>
                    {onRetestDomain && (
                      <button
                        type="button"
                        style={{
                          background: "none",
                          border: "none",
                          color: "var(--accent)",
                          cursor: "pointer",
                          padding: 0,
                          fontSize: 11,
                        }}
                        onClick={() => onRetestDomain(ta.domain)}
                      >
                        复测
                      </button>
                    )}
                    <button
                      type="button"
                      style={{
                        background: "none",
                        border: "none",
                        color: "var(--negative)",
                        cursor: "pointer",
                        padding: 0,
                        fontSize: 11,
                      }}
                      onClick={() => void handleRevokeTempAllow(ta.id, ta.domain)}
                    >
                      撤销
                    </button>
                  </span>
                );
              })}
            </div>
          )}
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
              <span>发起进程</span>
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

                    const pKey = (item.processKey ?? "").toLowerCase();
                    const pIcon = pKey ? appIconMap[pKey] : null;
                    const procTip = item.processName
                      ? `${item.processName} (PID ${item.processPid ?? "?"})${
                          item.processCompany ? ` · ${item.processCompany}` : ""
                        }${
                          item.processSigned === true
                            ? " · 已签名"
                            : item.processSigned === false
                            ? " · 未签名"
                            : ""
                        }${
                          item.attributionSource
                            ? ` [${item.attributionSource.toUpperCase()}]`
                            : ""
                        }${item.processPath ? `\n${item.processPath}` : ""}`
                      : "未识别进程（点击或右键可快捷处置）";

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
                        onContextMenu={(e) => {
                          e.preventDefault();
                          const x = Math.min(e.clientX, window.innerWidth - 210);
                          const y = Math.min(e.clientY, window.innerHeight - 330);
                          setCtxMenu({ x, y, entry: item });
                        }}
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

                        <span className="proxy-log-proc" title={procTip}>
                          {item.processName ? (
                            <button
                              type="button"
                              className="proxy-proc-btn"
                              onClick={() => {
                                if (item.processKey) onInspectApp(item.processKey);
                              }}
                            >
                              {pIcon ? (
                                <img
                                  src={pIcon}
                                  alt=""
                                  className="proxy-proc-icon"
                                />
                              ) : (
                                <AppWindow size={13} className="proxy-proc-fallback" />
                              )}
                              <span className="proxy-proc-name">
                                {item.processName}
                              </span>
                              {item.processSigned !== null &&
                                item.processSigned !== undefined && (
                                  <span
                                    className={`apps-sign-dot sm ${
                                      item.processSigned ? "signed" : "unsigned"
                                    }`}
                                  />
                                )}
                            </button>
                          ) : (
                            <span className="dash">—</span>
                          )}
                        </span>

                        <span className="proxy-log-domain" title={item.domain}>
                          {riskTags[item.id] && <strong className="risk-tag" title={riskTags[item.id]}>{riskTags[item.id].includes("IP")?"风险 IP":"风险域名"}</strong>}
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
                          {item.latencyMs > 100 && (
                            <button
                              type="button"
                              className="proxy-row-btn"
                              title={`对慢域名 ${item.domain} 一键发起无驱动 MTR 路由追踪`}
                              onClick={() => onTraceRoute(item.domain)}
                            >
                              <Route size={12} />
                              <span>追踪</span>
                            </button>
                          )}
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

          {/* v3.1 SmartDNS Speed-Pick, Smart Dual-Stack & Type 65 Rewriting */}
          <div className="proxy-config-grid">
            <section className="panel" aria-label="最速 IP 优选引擎">
              <div className="panel-head">
                <div>
                  <h2 className="panel-title">SmartDNS 级最速 IP 优选</h2>
                  <div className="panel-sub">
                    按 /24 与 /48 网段去重并并发探测 TCP:443 / 80 与 Win32 ICMP RTT，自动优选最快业务 IP
                  </div>
                </div>
                <Zap size={16} className="proxy-head-icon" />
              </div>

              <div className="form-stack">
                <div className="switch-row">
                  <div>
                    <div className="switch-label">启用最速 IP 优选引擎</div>
                    <div className="panel-sub">
                      对上游返回的多 IP 边缘节点实测建连耗时，显著降低首包与下载延迟
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    className="toggle"
                    aria-checked={defaultSpeedPick(draft).enabled}
                    onClick={() => {
                      const sp = defaultSpeedPick(draft);
                      setDraft({
                        ...draft,
                        speedPick: { ...sp, enabled: !sp.enabled },
                      });
                    }}
                  />
                </div>

                <div className="form-grid-2">
                  <div className="field">
                    <label htmlFor="sp-mode">默认优选策略</label>
                    <select
                      id="sp-mode"
                      value={defaultSpeedPick(draft).mode}
                      onChange={(e) => {
                        const sp = defaultSpeedPick(draft);
                        setDraft({
                          ...draft,
                          speedPick: {
                            ...sp,
                            mode: e.target.value as SpeedPickMode,
                          },
                        });
                      }}
                    >
                      <option value="fastFirst">
                        先返后测 FastFirst（推荐 · 零首包阻塞）
                      </option>
                      <option value="strictRace">
                        严格竞速 StrictRace（测完再返 Top 2）
                      </option>
                    </select>
                  </div>

                  <div className="field">
                    <label htmlFor="sp-budget">严格竞速超时预算 (ms)</label>
                    <input
                      id="sp-budget"
                      type="number"
                      min={40}
                      max={400}
                      value={defaultSpeedPick(draft).strictBudgetMs}
                      onChange={(e) => {
                        const sp = defaultSpeedPick(draft);
                        setDraft({
                          ...draft,
                          speedPick: {
                            ...sp,
                            strictBudgetMs: Math.max(
                              40,
                              Math.min(400, Number(e.target.value) || 150)
                            ),
                          },
                        });
                      }}
                    />
                  </div>
                </div>

                <div className="switch-row">
                  <div>
                    <div className="switch-label">TCP 端口不通时降级 Win32 ICMP 探活</div>
                    <div className="panel-sub">
                      调用 iphlpapi.dll IcmpSendEcho 探测 RTT，无需 Raw Socket
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    className="toggle"
                    aria-checked={defaultSpeedPick(draft).icmpFallback}
                    onClick={() => {
                      const sp = defaultSpeedPick(draft);
                      setDraft({
                        ...draft,
                        speedPick: { ...sp, icmpFallback: !sp.icmpFallback },
                      });
                    }}
                  />
                </div>

                <div className="field">
                  <label htmlFor="sp-strict-domains">
                    游戏 / 下载严格竞速加速域名名单（每行一条）
                  </label>
                  <textarea
                    id="sp-strict-domains"
                    value={strictDomainsText}
                    onChange={(e) => setStrictDomainsText(e.target.value)}
                    placeholder={"*.steampowered.com\n*.steamcontent.com\n*.github.com"}
                  />
                </div>
              </div>
            </section>

            <section className="panel" aria-label="智能双栈与 HTTPS Type 65 改写">
              <div className="panel-head">
                <div>
                  <h2 className="panel-title">智能双栈与 HTTPS (Type 65) 改写</h2>
                  <div className="panel-sub">
                    自动识别 IPv6 绕路并温和引导回 IPv4，同时剥离浏览器 HTTPS 记录中的 ipv6hint
                  </div>
                </div>
              </div>

              <div className="form-stack">
                <div className="switch-row">
                  <div>
                    <div className="switch-label">启用动态双栈竞速（IPv4 显著更快时抑制 AAAA）</div>
                    <div className="panel-sub">
                      当 IPv4 比 IPv6 快超过阈值或 IPv6 建连失败时，返回 NODATA 引导走 IPv4
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    className="toggle"
                    aria-checked={draft.smartDualStackEnabled ?? true}
                    onClick={() =>
                      setDraft({
                        ...draft,
                        smartDualStackEnabled: !(draft.smartDualStackEnabled ?? true),
                      })
                    }
                  />
                </div>

                <div className="switch-row">
                  <div>
                    <div className="switch-label">
                      同步剥离 Type 65 (HTTPS) 记录中的 ipv6hint
                    </div>
                    <div className="panel-sub">
                      防止 Chrome / Edge 忽略 AAAA 抑制而通过 HTTPS ipv6hint 强走慢速 IPv6
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    className="toggle"
                    aria-checked={draft.stripHttpsIpv6hint ?? true}
                    onClick={() =>
                      setDraft({
                        ...draft,
                        stripHttpsIpv6hint: !(draft.stripHttpsIpv6hint ?? true),
                      })
                    }
                  />
                </div>

                <div className="switch-row">
                  <div>
                    <div className="switch-label">按需过滤 HTTPS 记录中的 ECH 参数</div>
                    <div className="panel-sub">
                      部分网络下若 ECH 握手异常，可开启此项仅保留 ALPN 与 IPv4 提示
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    className="toggle"
                    aria-checked={draft.stripHttpsEch ?? false}
                    onClick={() =>
                      setDraft({
                        ...draft,
                        stripHttpsEch: !(draft.stripHttpsEch ?? false),
                      })
                    }
                  />
                </div>

                <div className="field">
                  <label htmlFor="drop-aaaa-rules">
                    规则级禁用 IPv6 域名名单（drop_aaaa，每行一条）
                  </label>
                  <textarea
                    id="drop-aaaa-rules"
                    value={dropAaaaText}
                    onChange={(e) => setDropAaaaText(e.target.value)}
                    placeholder={"||example-slow-v6.com^\n*.legacy-cdn.net"}
                  />
                </div>

                <div className="proxy-save-bar">
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => void handleSaveDraft()}
                    disabled={savingConfig}
                  >
                    {savingConfig ? <Loader2 className="spin" /> : <Save />}
                    <span>保存加速与双栈策略</span>
                  </button>
                </div>
              </div>
            </section>
          </div>

          {/* v3.1 Adaptive Upstream Health & Circuit Breaker Monitor */}
          <section className="panel" aria-label="上游自适应健康评分与熔断器">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">上游自适应健康评分与熔断状态</h2>
                <div className="panel-sub">
                  连续失败 3 次自动触发指数退避熔断（15s → 60s → 300s），期间零等待无缝切往健康备用节点
                </div>
              </div>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => void onResetUpstreamHealth()}
                disabled={(status?.upstreamHealth?.length ?? 0) === 0}
              >
                <RotateCcw size={13} />
                <span>重置熔断器</span>
              </button>
            </div>

            {(status?.upstreamHealth?.length ?? 0) === 0 ? (
              <div className="empty-box">
                代理转发上游流量后，将在此实时呈现各节点的 EWMA 延迟、成功率、综合健康分与熔断器状态。
              </div>
            ) : (
              <div className="health-grid">
                {status?.upstreamHealth?.map((h) => (
                  <div key={h.label} className="health-card">
                    <div className="health-card-top">
                      <span className="health-label">{h.label}</span>
                      <span
                        className={`pill ${
                          h.circuitState === "open"
                            ? "pill-negative"
                            : h.circuitState === "half_open"
                            ? "pill-warning"
                            : "pill-positive"
                        }`}
                      >
                        {h.circuitState === "open"
                          ? `熔断中 (${h.backoffRemainingSecs}s)`
                          : h.circuitState === "half_open"
                          ? "半开探活"
                          : "健康"}
                      </span>
                    </div>
                    <div className="health-metrics num">
                      <span>
                        EWMA <strong>{h.ewmaMs.toFixed(1)} ms</strong>
                      </span>
                      <span>
                        成功率 <strong>{h.successRate.toFixed(1)}%</strong>
                      </span>
                      <span>
                        评分 <strong>{h.healthScore.toFixed(0)}</strong>
                      </span>
                      <span>
                        成功/失败 {h.successCount}/{h.failureCount}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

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

      {/* Right-click Quick Action Context Menu for Live Query Log */}
      {ctxMenu && (
        <div
          className="proxy-context-menu"
          role="menu"
          style={{ left: `${ctxMenu.x}px`, top: `${Math.max(0,ctxMenu.y)}px`, maxHeight:"min(330px,100vh)",overflowY:"auto" }}
          onClick={(e) => e.stopPropagation()}
        >
          <div className="proxy-ctx-header mono">{ctxMenu.entry.domain}</div>
          <button
            type="button"
            className="proxy-ctx-item"
            role="menuitem"
            onClick={() => {
              onTraceRoute(ctxMenu.entry.domain);
              setCtxMenu(null);
            }}
          >
            <Route size={13} />
            <span>一键路由追踪 (MTR) · {ctxMenu.entry.domain}</span>
          </button>
          {ctxMenu.entry.answers
            .filter((ip) => /^\d+(?:\.\d+){3}$/.test(ip))
            .slice(0, 3)
            .map((ip) => (
              <button
                key={ip}
                type="button"
                className="proxy-ctx-item"
                role="menuitem"
                onClick={() => {
                  onTraceRoute(ip);
                  setCtxMenu(null);
                }}
              >
                <Route size={13} />
                <span className="mono">追踪目标 IP · {ip}</span>
              </button>
            ))}
          <button
            type="button"
            className="proxy-ctx-item"
            role="menuitem"
            onClick={() => {
              void onQuickBlockDomain(ctxMenu.entry.domain);
              setCtxMenu(null);
            }}
          >
            <Ban size={13} />
            <span>屏蔽该域名</span>
          </button>
          <button
            type="button"
            className="proxy-ctx-item"
            role="menuitem"
            onClick={() => {
              void onQuickAllowDomain(ctxMenu.entry.domain);
              setCtxMenu(null);
            }}
          >
            <CheckCircle2 size={13} />
            <span>永久放行该域名（移出屏蔽）</span>
          </button>
          {([5, 30, 60] as const).map((mins) => (
            <button
              key={mins}
              type="button"
              className="proxy-ctx-item"
              role="menuitem"
              onClick={() => {
                void handleAddTempAllow(ctxMenu.entry, mins, false);
                setCtxMenu(null);
              }}
            >
              <Clock size={13} />
              <span>临时放行 {mins} 分钟（全局 · 到期自动恢复）</span>
            </button>
          ))}
          {ctxMenu.entry.processKey && (
            <button
              type="button"
              className="proxy-ctx-item"
              role="menuitem"
              onClick={() => {
                void handleAddTempAllow(ctxMenu.entry, 30, true);
                setCtxMenu(null);
              }}
            >
              <Clock size={13} />
              <span>仅对 {ctxMenu.entry.processName} 临时放行 30 分钟</span>
            </button>
          )}
          {onRetestDomain && (
            <button
              type="button"
              className="proxy-ctx-item"
              role="menuitem"
              onClick={() => {
                onRetestDomain(ctxMenu.entry.domain);
                setCtxMenu(null);
              }}
            >
              <Search size={13} />
              <span>在解析追踪中复测此域名</span>
            </button>
          )}
          <button
            type="button"
            className="proxy-ctx-item"
            role="menuitem"
            onClick={() => {
              void onQuickDropAaaaDomain(ctxMenu.entry.domain);
              setCtxMenu(null);
            }}
          >
            <Zap size={13} />
            <span>仅对此域名禁用 IPv6 (drop_aaaa)</span>
          </button>
          <button
            type="button"
            className="proxy-ctx-item"
            role="menuitem"
            onClick={() => {
              handleQuickRouteFromLog(ctxMenu.entry.domain);
              setCtxMenu(null);
            }}
          >
            <GitBranch size={13} />
            <span>为此域名指定上游分流</span>
          </button>
          {ctxMenu.entry.processKey && (
            <button
              type="button"
              className="proxy-ctx-item"
              role="menuitem"
              onClick={() => {
                onInspectApp(ctxMenu.entry.processKey!);
                setCtxMenu(null);
              }}
            >
              <AppWindow size={13} />
              <span>查看进程画像（{ctxMenu.entry.processName}）</span>
            </button>
          )}
          <button
            type="button"
            className="proxy-ctx-item"
            role="menuitem"
            onClick={() => {
              const firstIp = ctxMenu.entry.answers[0] || "127.0.0.1";
              onAddDomainToHosts(ctxMenu.entry.domain, firstIp);
              setCtxMenu(null);
            }}
          >
            <FileCode2 size={13} />
            <span>添加到本地 Hosts</span>
          </button>
          <button
            type="button"
            className="proxy-ctx-item"
            role="menuitem"
            onClick={() => {
              void navigator.clipboard?.writeText(ctxMenu.entry.domain);
              onCopied(ctxMenu.entry.domain);
              setCtxMenu(null);
            }}
          >
            <ClipboardCopy size={13} />
            <span>复制域名</span>
          </button>
          <button
            type="button"
            className="proxy-ctx-item"
            role="menuitem"
            onClick={() => {
              onOpenExternal(
                `https://www.virustotal.com/gui/domain/${encodeURIComponent(
                  ctxMenu.entry.domain
                )}`
              );
              setCtxMenu(null);
            }}
          >
            <ExternalLink size={13} />
            <span>在 VirusTotal 查信誉</span>
          </button>
        </div>
      )}
    </div>
  );
}
