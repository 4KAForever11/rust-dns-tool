import {
  AppWindow,
  Ban,
  CheckCircle2,
  ExternalLink,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { formatRelativeTime } from "../lib/format";
import type { Dict, Lang } from "../lib/i18n";
import type {
  AppProcessPolicy,
  AppProcessSummary,
  DnsPreset,
  LocalProxyStatus,
} from "../types/dns";
import { Copyable } from "./Copyable";

import { AuditPanel } from "./Firewall";

interface AppsViewProps {
  onFirewall: () => void;
  dict: Dict;
  lang: Lang;
  presets: DnsPreset[];
  proxyStatus: LocalProxyStatus | null;
  apps: AppProcessSummary[];
  initialSelectedKey?: string | null;
  onRefresh: () => Promise<void>;
  onSavePolicy: (policy: AppProcessPolicy) => Promise<void>;
  onResetStats: () => Promise<void>;
  onQuickBlockDomain: (domain: string) => Promise<void>;
  onQuickAllowDomain: (domain: string) => Promise<void>;
  onOpenProxyTab: () => void;
  onOpenExternal: (url: string) => void;
  onCopied: (val: string) => void;
}

type SortKey = "queries" | "blocked" | "unsigned";

function formatPresetOption(p: DnsPreset): string {
  return `[${p.protocol.toUpperCase()}] ${p.name}`;
}

export function AppsView({
  onFirewall,
  dict,
  lang,
  presets,
  proxyStatus,
  apps,
  initialSelectedKey,
  onRefresh,
  onSavePolicy,
  onResetStats,
  onQuickBlockDomain,
  onQuickAllowDomain,
  onOpenProxyTab,
  onOpenExternal,
  onCopied,
}: AppsViewProps) {
  const [search, setSearch] = useState("");
  const [sortBy, setSortBy] = useState<SortKey>("queries");
  const [selectedKey, setSelectedKey] = useState<string | null>(
    initialSelectedKey ?? null
  );
  const [refreshing, setRefreshing] = useState(false);
  const [showTimeline, setShowTimeline] = useState(false);

  useEffect(() => {
    if (initialSelectedKey) {
      setSelectedKey(initialSelectedKey.toLowerCase());
    }
  }, [initialSelectedKey]);

  const filteredApps = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = apps.filter((a) => {
      if (!q) return true;
      return (
        a.name.toLowerCase().includes(q) ||
        (a.productName ?? "").toLowerCase().includes(q) ||
        (a.company ?? "").toLowerCase().includes(q) ||
        (a.exePath ?? "").toLowerCase().includes(q) ||
        a.topDomains.some((d) => d.domain.toLowerCase().includes(q))
      );
    });

    return [...list].sort((a, b) => {
      if (sortBy === "blocked") {
        return (
          b.blockedQueries - a.blockedQueries ||
          b.totalQueries - a.totalQueries
        );
      }
      if (sortBy === "unsigned") {
        const ua = a.signed ? 1 : 0;
        const ub = b.signed ? 1 : 0;
        return ua - ub || b.totalQueries - a.totalQueries;
      }
      return b.totalQueries - a.totalQueries || b.blockedQueries - a.blockedQueries;
    });
  }, [apps, search, sortBy]);

  useEffect(() => {
    if (
      selectedKey &&
      filteredApps.some((a) => a.processKey.toLowerCase() === selectedKey.toLowerCase())
    ) {
      return;
    }
    setSelectedKey(filteredApps[0]?.processKey ?? null);
  }, [filteredApps, selectedKey]);

  const currentApp = useMemo(
    () =>
      apps.find(
        (a) =>
          selectedKey &&
          a.processKey.toLowerCase() === selectedKey.toLowerCase()
      ) ?? null,
    [apps, selectedKey]
  );

  const etw = proxyStatus?.etw;
  const stats = proxyStatus?.stats;

  const summaryMetrics = useMemo(() => {
    const totalAttributed = apps.reduce((acc, a) => acc + a.totalQueries, 0);
    const totalBlocked = apps.reduce((acc, a) => acc + a.blockedQueries, 0);
    const signedCount = apps.filter((a) => a.signed).length;
    const unsignedCount = apps.length - signedCount;
    const totalQueries = Math.max(stats?.totalQueries ?? 0, totalAttributed);
    const attrRate =
      totalQueries > 0
        ? Math.min(100, (totalAttributed / totalQueries) * 100)
        : 0;
    const cacheRate =
      stats && stats.totalQueries > 0
        ? ((stats.cacheHits + stats.staleHits) / stats.totalQueries) * 100
        : 0;
    return {
      totalAttributed,
      totalBlocked,
      signedCount,
      unsignedCount,
      attrRate,
      cacheRate,
    };
  }, [apps, stats]);

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setRefreshing(false);
    }
  };

  const updatePolicy = (patch: Partial<AppProcessPolicy>) => {
    if (!currentApp) return;
    void onSavePolicy({
      ...currentApp.policy,
      processKey: currentApp.processKey,
      displayName: currentApp.name,
      ...patch,
    });
  };

  const blockRate =
    currentApp && currentApp.totalQueries > 0
      ? ((currentApp.blockedQueries / currentApp.totalQueries) * 100).toFixed(1)
      : "0.0";

  return (
    <div className="sheet-inner">
      {/* Page Header */}
      <div className="page-header">
        <div className="page-title-block">
          <div className="proxy-title-row">
            <h1 className="page-title">应用联网画像</h1>
            <span
              className={`pill ${
                etw?.active ? "pill-positive" : "pill-neutral"
              }`}
            >
              {etw?.active
                ? "ETW 进程归因运行中"
                : proxyStatus?.running
                ? "Socket 端口归因模式"
                : "等待本地代理启动"}
            </span>
          </div>
          <p className="page-subtitle">
            通过 Windows ETW（Microsoft-Windows-DNS-Client 3006/3008/3018/3020）、IPv4/IPv6 本地端口表与系统代理连接三重归因，实时还原 Steam / 浏览器等应用的数字签名、访问域名与专属策略。
          </p>
        </div>

        <div className="page-actions">
          <button
            type="button"
            className="btn"
            onClick={() => void handleRefresh()}
            disabled={refreshing}
          >
            <RefreshCw className={refreshing ? "spin" : ""} />
            <span>刷新画像</span>
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => void onResetStats()}
            disabled={apps.length === 0}
          >
            <Trash2 />
            <span>清空统计</span>
          </button>
          {!proxyStatus?.running && (
            <button
              type="button"
              className="btn btn-primary"
              onClick={onOpenProxyTab}
            >
              <span>前往开启本地代理</span>
            </button>
          )}
        </div>
      </div>

      <AuditPanel manage={onFirewall} />

      {/* 4-Cell Security Posture KPI Strip */}
      <section className="kpi-strip" aria-label="应用安防态势指标">
        <div className="kpi-cell">
          <span className="kpi-label">进程归因命中率</span>
          <span className="kpi-value num">
            {summaryMetrics.attrRate.toFixed(1)}%
          </span>
          <span className="kpi-meta good">
            ETW {etw?.etwMatched ?? 0} · Socket {etw?.socketMatched ?? 0}
          </span>
        </div>

        <div className="kpi-cell">
          <span className="kpi-label">已识别进程</span>
          <span className="kpi-value num">{apps.length}</span>
          <span className="kpi-meta">
            已签名 {summaryMetrics.signedCount} · 未签名{" "}
            {summaryMetrics.unsignedCount}
          </span>
        </div>

        <div className="kpi-cell">
          <span className="kpi-label">应用追踪拦截</span>
          <span className="kpi-value num">
            {summaryMetrics.totalBlocked.toLocaleString()}
          </span>
          <span className="kpi-meta">
            归因总请求 {summaryMetrics.totalAttributed.toLocaleString()} 次
          </span>
        </div>

        <div className="kpi-cell">
          <span className="kpi-label">代理缓存命中率</span>
          <span className="kpi-value num">
            {summaryMetrics.cacheRate.toFixed(1)}%
          </span>
          <span className="kpi-meta">
            ETW 捕获事件 {(etw?.eventsCaptured ?? 0).toLocaleString()} 条
          </span>
        </div>
      </section>

      {/* Master-Detail Apps Workbench */}
      {apps.length === 0 ? (
        <section className="panel">
          <div className="empty-box">
            尚未采集到应用进程 DNS 请求。请在「本地代理」页面启动 `127.0.0.1:53` 本地代理，系统内浏览器、IDE 与游戏发出的 DNS 查询将自动按真实 EXE 聚合呈现。
          </div>
        </section>
      ) : (
        <div className="apps-workbench">
          {/* Left Process Rail */}
          <aside className="apps-rail" aria-label="联网进程列表">
            <div className="apps-rail-controls">
              <div className="proxy-search-wrap apps-search">
                <Search size={14} className="proxy-search-icon" />
                <input
                  type="text"
                  className="proxy-search-input"
                  placeholder="搜索进程、厂商或域名…"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>

              <div className="apps-sort-row" role="group" aria-label="排序方式">
                {(
                  [
                    ["queries", "按请求量"],
                    ["blocked", "按拦截数"],
                    ["unsigned", "未签名优先"],
                  ] as [SortKey, string][]
                ).map(([k, label]) => (
                  <button
                    key={k}
                    type="button"
                    className={`proxy-chip${sortBy === k ? " active" : ""}`}
                    onClick={() => setSortBy(k)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="apps-list">
              {filteredApps.map((app) => {
                const isActive =
                  selectedKey?.toLowerCase() === app.processKey.toLowerCase();
                return (
                  <button
                    key={app.processKey}
                    type="button"
                    className={`apps-rail-item${isActive ? " active" : ""}${
                      !app.signed ? " is-unsigned" : ""
                    }`}
                    onClick={() => setSelectedKey(app.processKey)}
                  >
                    <div className="apps-rail-top">
                      <span className="apps-icon-box" aria-hidden="true">
                        {app.iconDataUrl ? (
                          <img
                            src={app.iconDataUrl}
                            alt=""
                            className="apps-exe-icon"
                          />
                        ) : (
                          <AppWindow size={16} />
                        )}
                      </span>
                      <div className="apps-rail-ident">
                        <div className="apps-rail-name">
                          <span className="apps-rail-title">{app.name}</span>
                          {app.signed ? (
                            <span
                              className="apps-sign-dot signed"
                              title={`已通过 WinVerifyTrust 签名验证：${
                                app.signer ?? app.company ?? "可信签发者"
                              }`}
                            />
                          ) : (
                            <span
                              className="apps-sign-dot unsigned"
                              title="未检测到有效 Authenticode 数字签名"
                            />
                          )}
                        </div>
                        <div className="apps-rail-sub">
                          {app.company || app.productName || "未知厂商"}
                        </div>
                      </div>
                      <div className="apps-rail-nums num">
                        <span className="apps-rail-q">{app.totalQueries}</span>
                        {app.blockedQueries > 0 && (
                          <span className="pill pill-warning">
                            拦 {app.blockedQueries}
                          </span>
                        )}
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          </aside>

          {/* Right Process Detail Pane */}
          {currentApp && (
            <section className="panel apps-detail" aria-label="应用联网画像详情">
              {/* Process Identity Header */}
              <div className="apps-detail-head">
                <div className="apps-detail-ident">
                  <span className="apps-icon-box lg" aria-hidden="true">
                    {currentApp.iconDataUrl ? (
                      <img
                        src={currentApp.iconDataUrl}
                        alt=""
                        className="apps-exe-icon lg"
                      />
                    ) : (
                      <AppWindow size={22} />
                    )}
                  </span>
                  <div className="apps-detail-meta">
                    <div className="apps-detail-title-row">
                      <h2 className="panel-title">{currentApp.name}</h2>
                      {currentApp.productName && (
                        <span className="pill pill-neutral">
                          {currentApp.productName}
                        </span>
                      )}
                      {currentApp.signed ? (
                        <span className="pill pill-positive apps-badge-inline">
                          <ShieldCheck size={12} />
                          <span>
                            已签名
                            {currentApp.signer ? ` · ${currentApp.signer}` : ""}
                          </span>
                        </span>
                      ) : (
                        <span className="pill pill-warning apps-badge-inline">
                          <ShieldAlert size={12} />
                          <span>未签名进程</span>
                        </span>
                      )}
                    </div>
                    <div className="apps-detail-path mono">
                      {currentApp.exePath ? (
                        <Copyable
                          value={currentApp.exePath}
                          onCopied={onCopied}
                          titlePrefix={dict.clickToCopy}
                        />
                      ) : (
                        <span>未获取到完整可执行路径</span>
                      )}
                    </div>
                  </div>
                </div>

                <div className="apps-detail-stats num">
                  <span>
                    实测均延迟{" "}
                    <strong>
                      {currentApp.hasMeasuredLatency
                        ? `${currentApp.avgLatencyMs.toFixed(1)} ms`
                        : "未实测"}
                    </strong>
                  </span>
                  <span>
                    实测 / 观测{" "}
                    <strong>
                      {currentApp.measuredQueries ?? currentApp.totalQueries} /{" "}
                      {currentApp.observedEvents ?? 0}
                    </strong>
                  </span>
                  <span>
                    拦截占比 <strong>{blockRate}%</strong>
                  </span>
                  <span
                    className={`pill ${
                      currentApp.confidence === "high"
                        ? "pill-positive"
                        : currentApp.confidence === "medium"
                        ? "pill-accent"
                        : "pill-neutral"
                    }`}
                    title="高可信：直连 Socket/ETW 实测 DNS 查询；中可信：ETW 系统缓存观测；低可信：系统代理连接观测"
                  >
                    {currentApp.confidence === "high"
                      ? "高可信归因"
                      : currentApp.confidence === "medium"
                      ? "中可信 · ETW观测"
                      : "低可信 · 代理观测"}
                  </span>
                  {currentApp.lastSeenAt && (
                    <span>
                      最近活跃 {formatRelativeTime(currentApp.lastSeenAt, lang)}
                    </span>
                  )}
                </div>
              </div>

              {/* Per-App Policy Controls */}
              <div className="apps-policy-box">
                <div className="apps-section-title">进程级专属策略（实时生效）</div>
                <div className="apps-policy-grid">
                  <div className="switch-row">
                    <div>
                      <div className="switch-label">屏蔽该应用广告与追踪域名</div>
                      <div className="panel-sub">
                        关闭后该进程将跳过静态屏蔽规则，适合排查误拦
                      </div>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      className="toggle"
                      aria-checked={currentApp.policy.blockTrackers}
                      onClick={() =>
                        updatePolicy({
                          blockTrackers: !currentApp.policy.blockTrackers,
                        })
                      }
                    />
                  </div>

                  <div className="switch-row">
                    <div>
                      <div className="switch-label">
                        优先启用最速 IP 优选（v3.1 加速名单）
                      </div>
                      <div className="panel-sub">
                        标记该软件为游戏/下载加速对象，优选最低 RTT 边缘节点
                      </div>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      className="toggle"
                      aria-checked={currentApp.policy.preferSpeedPick}
                      onClick={() =>
                        updatePolicy({
                          preferSpeedPick: !currentApp.policy.preferSpeedPick,
                        })
                      }
                    />
                  </div>

                  <div className="switch-row">
                    <div>
                      <div className="switch-label">
                        严格防泄漏白名单（v3.2 放行直连）
                      </div>
                      <div className="panel-sub">
                        开启防泄漏锁后允许该进程直连外部 DNS（如代理内核）
                      </div>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      className="toggle"
                      aria-checked={currentApp.policy.allowDirectBypass}
                      onClick={() =>
                        updatePolicy({
                          allowDirectBypass:
                            !currentApp.policy.allowDirectBypass,
                        })
                      }
                    />
                  </div>

                  <div className="field">
                    <label htmlFor="app-custom-upstream">
                      该进程专属上游解析器
                    </label>
                    <select
                      id="app-custom-upstream"
                      value={currentApp.policy.customUpstreamPresetId ?? ""}
                      onChange={(e) =>
                        updatePolicy({
                          customUpstreamPresetId: e.target.value || null,
                        })
                      }
                    >
                      <option value="">跟随全局代理默认分流策略</option>
                      {presets.map((p) => (
                        <option key={p.id} value={p.id}>
                          {formatPresetOption(p)}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
              </div>

              {/* Top Domains / App Timeline Switcher */}
              <div className="apps-domains-section">
                <div
                  className="apps-section-title"
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                  }}
                >
                  <span>
                    {showTimeline
                      ? `应用联网时间线（最近 ${currentApp.recentTimeline?.length ?? 0} 条）`
                      : `该进程 Top 访问域名（${currentApp.topDomains.length}${
                          (currentApp.newDomainCount ?? 0) > 0
                            ? ` · 新发现 ${currentApp.newDomainCount}`
                            : ""
                        }）`}
                  </span>
                  <div style={{ display: "flex", gap: 6 }}>
                    <button
                      type="button"
                      className={`btn btn-sm${!showTimeline ? " btn-primary" : ""}`}
                      onClick={() => setShowTimeline(false)}
                    >
                      Top 域名
                    </button>
                    <button
                      type="button"
                      className={`btn btn-sm${showTimeline ? " btn-primary" : ""}`}
                      onClick={() => setShowTimeline(true)}
                    >
                      联网时间线
                    </button>
                  </div>
                </div>
                {showTimeline ? (
                  (currentApp.recentTimeline?.length ?? 0) === 0 ? (
                    <div className="empty-box">暂无该进程的时间线记录</div>
                  ) : (
                    <div className="apps-domain-table">
                      <div className="apps-domain-head">
                        <span>域名</span>
                        <span className="num-col">实测延迟</span>
                        <span className="num-col">来源</span>
                        <span>时间</span>
                        <span className="act-col">状态</span>
                      </div>
                      {(currentApp.recentTimeline ?? []).map((ev, idx) => (
                        <div
                          key={`${ev.timestamp}-${ev.domain}-${idx}`}
                          className="apps-domain-row"
                        >
                          <span className="mono apps-domain-name" title={ev.domain}>
                            {ev.isNewDomain && (
                              <span
                                className="pill pill-accent"
                                style={{ marginRight: 5, fontSize: 10 }}
                              >
                                NEW
                              </span>
                            )}
                            <Copyable
                              value={ev.domain}
                              onCopied={onCopied}
                              titlePrefix={dict.clickToCopy}
                            />
                          </span>
                          <span className="mono num num-col">
                            {ev.latencyMs !== null ? `${ev.latencyMs.toFixed(1)}ms` : "观测"}
                          </span>
                          <span className="mono num-col">{ev.source}</span>
                          <span className="panel-sub">
                            {formatRelativeTime(ev.timestamp, lang)}
                          </span>
                          <span>
                            <span className="pill pill-neutral">{ev.action}</span>
                          </span>
                        </div>
                      ))}
                    </div>
                  )
                ) : currentApp.topDomains.length === 0 ? (
                  <div className="empty-box">暂无该进程的域名记录</div>
                ) : (
                  <div className="apps-domain-table">
                    <div className="apps-domain-head">
                      <span>域名</span>
                      <span className="num-col">请求次数</span>
                      <span className="num-col">拦截次数</span>
                      <span>最近状态</span>
                      <span className="act-col">处置</span>
                    </div>
                    {currentApp.topDomains.map((d) => (
                      <div key={d.domain} className="apps-domain-row">
                        <span className="mono apps-domain-name" title={d.domain}>
                          {d.isNewDomain && (
                            <span
                              className="pill pill-accent"
                              style={{ marginRight: 5, fontSize: 10 }}
                              title={`首次发现于 ${d.firstSeenAt ?? d.lastSeenAt}`}
                            >
                              NEW
                            </span>
                          )}
                          <Copyable
                            value={d.domain}
                            onCopied={onCopied}
                            titlePrefix={dict.clickToCopy}
                          />
                        </span>
                        <span className="mono num num-col">{d.queries}</span>
                        <span
                          className={`mono num num-col${
                            d.blocked > 0 ? " latency-num mid" : ""
                          }`}
                        >
                          {d.blocked}
                        </span>
                        <span>
                          <span
                            className={`pill ${
                              d.lastAction === "block"
                                ? "pill-warning"
                                : d.lastAction === "cache" || d.lastAction === "etw"
                                ? "pill-positive"
                                : d.lastAction === "hosts" ||
                                  d.lastAction === "stale_cache" ||
                                  d.lastAction === "system_proxy"
                                ? "pill-accent"
                                : "pill-neutral"
                            }`}
                          >
                            {d.lastAction === "block"
                              ? "已拦截"
                              : d.lastAction === "cache"
                              ? "缓存"
                              : d.lastAction === "stale_cache"
                              ? "乐观缓存"
                              : d.lastAction === "hosts"
                              ? "Hosts"
                              : d.lastAction === "etw"
                              ? "ETW 解析"
                              : d.lastAction === "system_proxy"
                              ? "经系统代理"
                              : "代理"}
                          </span>
                        </span>
                        <span className="proxy-log-actions">
                          {d.lastAction === "block" ? (
                            <button
                              type="button"
                              className="proxy-row-btn"
                              onClick={() => void onQuickAllowDomain(d.domain)}
                            >
                              <CheckCircle2 size={12} />
                              <span>放行</span>
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="proxy-row-btn"
                              onClick={() => void onQuickBlockDomain(d.domain)}
                            >
                              <Ban size={12} />
                              <span>屏蔽</span>
                            </button>
                          )}
                          <button
                            type="button"
                            className="proxy-row-btn"
                            title="在 VirusTotal 查询域名信誉"
                            onClick={() =>
                              onOpenExternal(
                                `https://www.virustotal.com/gui/domain/${encodeURIComponent(
                                  d.domain
                                )}`
                              )
                            }
                          >
                            <ExternalLink size={12} />
                            <span>VT</span>
                          </button>
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </section>
          )}
        </div>
      )}
    </div>
  );
}
