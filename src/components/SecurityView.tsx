import {FilterPanel} from "./FilterPanel";
import {
  AlertTriangle,
  CloudDownload,
  Lock,
  Plus,
  Radar,
  Save,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Unlock,
} from "lucide-react";
import { useEffect, useState } from "react";
import { formatRelativeTime } from "../lib/format";
import type { Dict, Lang } from "../lib/i18n";
import type {
  AntiLeakStatus,
  DnsBypassFinding,
  LocalProxyConfig,
  LocalProxyStatus,
  RuleSubscription,
  SecurityEvent,
  SecurityPolicyConfig,
  SystemEnvInfo,
} from "../types/dns";
import { Copyable } from "./Copyable";

interface SecurityViewProps {
  simple?: boolean;
  dict: Dict;
  lang: Lang;
  env: SystemEnvInfo | null;
  proxyStatus: LocalProxyStatus | null;
  antiLeak: AntiLeakStatus | null;
  bypassFindings: DnsBypassFinding[];
  securityEvents: SecurityEvent[];
  scanningBypass: boolean;
  togglingLock: boolean;
  syncingSubId: string | null;
  onScanBypass: () => Promise<void>;
  onToggleAntiLeak: (enabled: boolean) => Promise<void>;
  onSaveConfig: (config: LocalProxyConfig) => Promise<void>;
  refreshFilters:()=>void;
  onSyncRuleSub: (subId: string) => Promise<void>;
  onClearSecurityEvents: () => Promise<void>;
  onInspectApp: (processKey: string) => void;
  onJumpToRule?: (tab: string, subTab?: string | null) => void;
  onRetestDomain?: (domain: string) => void;
  onCopied: (val: string) => void;
}

type SecuritySubTab = "antileak" | "threats" | "rules";

function severityBadge(sev: string): { text: string; tone: string } {
  switch (sev) {
    case "critical":
      return { text: "严重", tone: "pill-negative" };
    case "high":
      return { text: "高危", tone: "pill-warning" };
    default:
      return { text: "中危", tone: "pill-neutral" };
  }
}

function eventKindLabel(kind: string): string {
  switch (kind) {
    case "rebinding":
      return "DNS 重绑定";
    case "dga":
      return "疑似 DGA 爆发";
    case "tunnel":
      return "疑似 DNS 隧道";
    case "qps_flood":
      return "QPS 异常洪泛";
    default:
      return "安防事件";
  }
}

export function SecurityView({
  simple,
  dict,
  lang,
  env,
  proxyStatus,
  antiLeak,
  bypassFindings,
  securityEvents,
  scanningBypass,
  togglingLock,
  syncingSubId,
  onScanBypass,
  onToggleAntiLeak,
  onSaveConfig,
  refreshFilters,
  onSyncRuleSub,
  onClearSecurityEvents,
  onInspectApp,
  onJumpToRule,
  onRetestDomain,
  onCopied,
}: SecurityViewProps) {
  const [subTab, setSubTab] = useState<SecuritySubTab>("antileak");
  const [secDraft, setSecDraft] = useState<SecurityPolicyConfig>({
    rebindingProtection: true,
    dgaDetection: true,
    tunnelDetection: true,
    qpsLimitPerProcess: 80,
  });
  const [newSubName, setNewSubName] = useState("");
  const [newSubUrl, setNewSubUrl] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (proxyStatus?.config.security) {
      setSecDraft(proxyStatus.config.security);
    }
  }, [proxyStatus?.config.security]);

  const isAdmin = env?.isAdmin ?? true;
  const locked = antiLeak?.locked ?? proxyStatus?.antiLeakLocked ?? false;
  const ruleStats = proxyStatus?.ruleEngine;
  const stats = proxyStatus?.stats;
  const subscriptions = proxyStatus?.config.ruleSubscriptions ?? [];

  const handleSaveSecurity = async () => {
    if (!proxyStatus) return;
    setSaving(true);
    try {
      await onSaveConfig({
        ...proxyStatus.config,
        security: secDraft,
      });
    } finally {
      setSaving(false);
    }
  };

  const handleAddSub = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!proxyStatus || !newSubName.trim() || !newSubUrl.trim()) return;
    const sub: RuleSubscription = {
      id: `sub-${Date.now().toString(36)}`,
      name: newSubName.trim(),
      url: newSubUrl.trim(),
      enabled: true,
      ruleCount: 0,
      lastSyncedAt: null,
      lastError: null,
    };
    await onSaveConfig({
      ...proxyStatus.config,
      ruleSubscriptions: [...subscriptions, sub],
    });
    setNewSubName("");
    setNewSubUrl("");
  };

  const handleToggleSub = async (id: string) => {
    if (!proxyStatus) return;
    await onSaveConfig({
      ...proxyStatus.config,
      ruleSubscriptions: subscriptions.map((s) =>
        s.id === id ? { ...s, enabled: !s.enabled } : s
      ),
    });
  };

  const handleDeleteSub = async (id: string) => {
    if (!proxyStatus) return;
    await onSaveConfig({
      ...proxyStatus.config,
      ruleSubscriptions: subscriptions.filter((s) => s.id !== id),
    });
  };

  return (
    <div className="sheet-inner">
      {simple ? <h1 className="view-title">广告过滤</h1> : <>
      {/* Header */}
      <div className="page-header">
        <div className="page-title-block">
          <div className="proxy-title-row">
            <h1 className="page-title">安防与规则引擎</h1>
            <span className={`pill ${locked ? "pill-positive" : "pill-neutral"}`}>
              {locked ? "防泄漏严格锁已开启" : "仅审计模式"}
            </span>
          </div>
          <p className="page-subtitle">
            十万级反转前缀树 + ArcSwap 无锁热更新、DNS 绕过审计、Windows 防火墙防泄漏严格锁，以及零云端依赖的 Rebinding / DGA / 隧道启发式防御。
          </p>
        </div>

        <div className="page-actions">
          <button
            type="button"
            className="btn"
            onClick={() => void onScanBypass()}
            disabled={scanningBypass}
          >
            <Radar className={scanningBypass ? "spin" : ""} />
            <span>扫描 DNS 绕过</span>
          </button>

          {locked ? (
            <button
              type="button"
              className="btn btn-danger"
              onClick={() => void onToggleAntiLeak(false)}
              disabled={togglingLock}
            >
              <Unlock />
              <span>解除防泄漏严格锁</span>
            </button>
          ) : (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void onToggleAntiLeak(true)}
              disabled={togglingLock}
              title="下发 RustDNS_AntiLeak_* Windows 防火墙出站规则，阻止非白名单进程直连外网 53/853"
            >
              <Lock />
              <span>开启防泄漏严格锁</span>
              {!isAdmin && <Shield size={13} className="uac-shield" />}
            </button>
          )}
        </div>
      </div>

      {/* 4-Cell Security Posture KPI Strip */}
      <section className="kpi-strip" aria-label="安防与规则引擎概览">
        <div className="kpi-cell">
          <span className="kpi-label">规则引擎规模</span>
          <span className="kpi-value num">
            {(ruleStats?.totalRules ?? 0).toLocaleString()}
          </span>
          <span className="kpi-meta good">
            前缀树节点 {(ruleStats?.trieNodes ?? 0).toLocaleString()} · ArcSwap 无锁
          </span>
        </div>

        <div className="kpi-cell">
          <span className="kpi-label">本地威胁阻断 / 预警</span>
          <span className="kpi-value num">
            {(
              (stats?.threatsBlocked ?? 0) + (stats?.qpsThrottled ?? 0)
            ).toLocaleString()}
          </span>
          <span className="kpi-meta">
            启发式事件 {securityEvents.length} · QPS 限流 {stats?.qpsThrottled ?? 0}
          </span>
        </div>

        <div className="kpi-cell">
          <span className="kpi-label">DNS 绕过发现</span>
          <span className="kpi-value num">{bypassFindings.length}</span>
          <span className="kpi-meta">
            {bypassFindings.length > 0
              ? "检测到直连外网 53 / 853 / DoH 进程"
              : "未发现绕过本地代理的外部连接"}
          </span>
        </div>

        <div className="kpi-cell">
          <span className="kpi-label">防泄漏严格锁</span>
          <span className="kpi-value">
            {locked ? "已锁定" : "未开启"}
          </span>
          <span className="kpi-meta">
            规则 {antiLeak?.ruleCount ?? 0} 条 · 白名单{" "}
            {antiLeak?.whitelistedApps.length ?? 0} 个应用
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
            aria-selected={subTab === "antileak"}
            onClick={() => setSubTab("antileak")}
          >
            防绕过审计与防泄漏锁
            <span className="tab-count">{bypassFindings.length}</span>
          </button>
          <button
            type="button"
            role="tab"
            className="tab-btn"
            aria-selected={subTab === "threats"}
            onClick={() => setSubTab("threats")}
          >
            本地威胁启发式
            <span className="tab-count">{securityEvents.length}</span>
          </button>
          <button
            type="button"
            role="tab"
            className="tab-btn"
            aria-selected={subTab === "rules"}
            onClick={() => setSubTab("rules")}
          >
            十万级规则订阅
            <span className="tab-count">{subscriptions.length}</span>
          </button>
        </div>
      </div>

      {/* Tab 1: Bypass Audit & Anti-Leak Lock */}
      {subTab === "antileak" && (
        <div className="proxy-routing-stack">
          <section className="panel" aria-label="Windows 防火墙防泄漏严格锁">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">一键「防泄漏严格锁」说明</h2>
                <div className="panel-sub">
                  {antiLeak?.message ??
                    "下发 RustDNS_AntiLeak_* 专属前缀出站防火墙规则：放行 RustDNS 本体、127.0.0.1:53 及白名单应用，拦截其他进程硬编码直连外网 53 / 853 端口。"}
                </div>
              </div>
              {locked ? (
                <ShieldCheck size={18} className="sec-ok-icon" />
              ) : (
                <ShieldAlert size={18} className="proxy-head-icon" />
              )}
            </div>

            <div className="notice-bar">
              <span>
                安全兜底保障：当停止本地 DNS 代理、托盘退出或 Windows 关机（WM_ENDSESSION）时，程序将自动清理全部{" "}
                <code className="mono">RustDNS_AntiLeak_*</code> 防火墙规则，绝不残留导致断网。
              </span>
              <span className="pill pill-neutral">
                白名单应用 {antiLeak?.whitelistedApps.length ?? 0} 个
              </span>
            </div>
          </section>

          <section className="panel" aria-label="DNS 绕过审计结果">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">活跃 DNS 绕过连接审计</h2>
                <div className="panel-sub">
                  扫描非 RustDNS 进程发起的外部 TCP/UDP 53、DoT 853 及已知公共 DoH (1.1.1.1 / 8.8.8.8 / 223.5.5.5:443) 直连
                </div>
              </div>
            </div>

            {bypassFindings.length === 0 ? (
              <div className="empty-box">
                当前未检测到绕过本地代理直连外部 DNS / DoT / 公共 DoH 的活跃连接。点击右上角「扫描 DNS 绕过」可随时重新检测。
              </div>
            ) : (
              <div className="sec-table">
                <div className="sec-bypass-head">
                  <span>进程</span>
                  <span>PID</span>
                  <span>绕过协议</span>
                  <span>远端目标</span>
                  <span>识别提示</span>
                </div>
                {bypassFindings.map((f, i) => (
                  <div
                    key={`${f.pid}-${f.remoteAddr}-${f.remotePort}-${i}`}
                    className="sec-bypass-row"
                  >
                    <button
                      type="button"
                      className="proxy-proc-btn"
                      onClick={() => onInspectApp(f.processKey)}
                    >
                      <span className="proxy-proc-name">{f.processName}</span>
                      <span
                        className={`apps-sign-dot sm ${
                          f.signed ? "signed" : "unsigned"
                        }`}
                      />
                    </button>
                    <span className="mono num">{f.pid}</span>
                    <span>
                      <span className="pill pill-warning mono">{f.protocol}</span>
                    </span>
                    <span className="mono num">
                      <Copyable
                        value={`${f.remoteAddr}:${f.remotePort}`}
                        onCopied={onCopied}
                        titlePrefix={dict.clickToCopy}
                      />
                    </span>
                    <span className="sec-hint">{f.providerHint ?? "外部直连"}</span>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}

      {/* Tab 2: Local Threat Heuristics */}
      {subTab === "threats" && (
        <div className="proxy-routing-stack">
          <section className="panel" aria-label="本地威胁启发式开关">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">本地启发式安全检查层（延迟 &lt; 0.05ms）</h2>
                <div className="panel-sub">
                  完全在本地完成 Rebinding、DGA 熵值、DNS 隧道与单进程 QPS 防自爆检测，无需上传查询到云端
                </div>
              </div>
            </div>

            <div className="apps-policy-grid">
              <div className="switch-row">
                <div>
                  <div className="switch-label">DNS Rebinding（重绑定）防护</div>
                  <div className="panel-sub">
                    公网域名解析出 127.0.0.0/8、10/8、192.168/16 等私网地址时拦截（自动放行 *.lan / *.local）
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  className="toggle"
                  aria-checked={secDraft.rebindingProtection}
                  onClick={() =>
                    setSecDraft({
                      ...secDraft,
                      rebindingProtection: !secDraft.rebindingProtection,
                    })
                  }
                />
              </div>

              <div className="switch-row">
                <div>
                  <div className="switch-label">恶意软件 DGA 异常爆发检测</div>
                  <div className="panel-sub">
                    监控单进程 60 秒内高频高信息熵（&gt; 3.8）随机子域 NXDOMAIN 爆发
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  className="toggle"
                  aria-checked={secDraft.dgaDetection}
                  onClick={() =>
                    setSecDraft({
                      ...secDraft,
                      dgaDetection: !secDraft.dgaDetection,
                    })
                  }
                />
              </div>

              <div className="switch-row">
                <div>
                  <div className="switch-label">DNS 隧道特征检测</div>
                  <div className="panel-sub">
                    识别单级子域名 &gt; 50 字符或总长 &gt; 120 字符配合 TXT / CNAME / NULL 的异常载荷
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  className="toggle"
                  aria-checked={secDraft.tunnelDetection}
                  onClick={() =>
                    setSecDraft({
                      ...secDraft,
                      tunnelDetection: !secDraft.tunnelDetection,
                    })
                  }
                />
              </div>

              <div className="field">
                <label htmlFor="sec-qps-limit">
                  单进程 QPS 防自爆限流阈值（0 表示不限流）
                </label>
                <input
                  id="sec-qps-limit"
                  type="number"
                  min={0}
                  max={2000}
                  value={secDraft.qpsLimitPerProcess}
                  onChange={(e) =>
                    setSecDraft({
                      ...secDraft,
                      qpsLimitPerProcess: Math.max(
                        0,
                        Math.min(2000, Number(e.target.value) || 0)
                      ),
                    })
                  }
                />
              </div>
            </div>

            <div className="proxy-save-bar">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void handleSaveSecurity()}
                disabled={saving}
              >
                <Save />
                <span>保存启发式策略并热更新</span>
              </button>
            </div>
          </section>

          <section className="panel" aria-label="实时安全预警记录">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">安全预警事件流</h2>
                <div className="panel-sub">
                  记录触发 Rebinding、DGA、DNS 隧道与 QPS 限流的所有高危进程事件
                </div>
              </div>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => void onClearSecurityEvents()}
                disabled={securityEvents.length === 0}
              >
                <Trash2 size={13} />
                <span>清空事件</span>
              </button>
            </div>

            {securityEvents.length === 0 ? (
              <div className="empty-box">
                当前系统运行平稳，尚未触发 Rebinding、DGA、DNS 隧道或 QPS 异常告警。
              </div>
            ) : (
              <div className="sec-events-list">
                {securityEvents.map((ev) => {
                  const badge = severityBadge(ev.severity);
                  return (
                    <div key={ev.id} className="sec-event-card">
                      <div className="sec-event-top">
                        <AlertTriangle size={14} className="sec-warn-icon" />
                        <span className={`pill ${badge.tone}`}>{badge.text}</span>
                        <span className="pill pill-neutral">
                          {eventKindLabel(ev.kind)}
                        </span>
                        <span className="mono sec-event-domain">{ev.domain}</span>
                        {ev.processName && (
                          <button
                            type="button"
                            className="proxy-row-btn"
                            onClick={() => {
                              if (ev.processKey) onInspectApp(ev.processKey);
                            }}
                          >
                            <span>{ev.processName}</span>
                          </button>
                        )}
                        <span className="sec-event-time">
                          {formatRelativeTime(ev.timestamp, lang)}
                        </span>
                      </div>
                      <div className="sec-event-detail">
                        <span>{ev.detail}</span>
                        <span className="pill pill-accent">{ev.actionTaken}</span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      )}

      </>}
      {/* Tab 3: 100k+ Rule Engine Subscriptions */}
      {(simple || subTab === "rules") && (
        <section className="panel" aria-label="十万级规则订阅与无锁热重载">
          <div className="panel-head">
            <div>
              <h2 className="panel-title">规则订阅与过滤管理</h2>
              <div className="panel-sub">
                内置 AdGuard DNS 与 anti-AD 可选订阅。先拉取规则，再打开开关。更新前会验证并备份旧版。
              </div>
            </div>
          </div>

          <FilterPanel
            subs={subscriptions}
            refresh={refreshFilters}
            onJumpToRule={onJumpToRule}
            onRetestDomain={onRetestDomain}
          />
          <form className="sec-sub-form" onSubmit={handleAddSub}>
            <input
              type="text"
              placeholder="订阅名称，如 OISD Small"
              value={newSubName}
              onChange={(e) => setNewSubName(e.target.value)}
              required
            />
            <input
              type="url"
              placeholder="规则 URL（支持 GitHub 自动加速）"
              value={newSubUrl}
              onChange={(e) => setNewSubUrl(e.target.value)}
              required
            />
            <button type="submit" className="btn btn-primary">
              <Plus />
              <span>添加订阅</span>
            </button>
          </form>

          <div className="proxy-rules-list">
            {subscriptions.map((sub) => (
              <div key={sub.id} className="sec-sub-row">
                <button
                  type="button"
                  role="switch"
                  className="toggle"
                  aria-checked={sub.enabled}
                  onClick={() => void handleToggleSub(sub.id)}
                />
                <div className="sec-sub-meta">
                  <div className="sec-sub-name">{sub.name}</div>
                  <div className="sec-sub-url mono">{sub.url}</div>
                </div>
                <span className="pill pill-neutral mono num">
                  {sub.ruleCount.toLocaleString()} 条
                </span>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={syncingSubId === sub.id}
                  onClick={() => void onSyncRuleSub(sub.id)}
                >
                  <CloudDownload
                    size={13}
                    className={syncingSubId === sub.id ? "spin" : ""}
                  />
                  <span>{syncingSubId === sub.id ? "同步编译中…" : "拉取并热重载"}</span>
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-ghost"
                  title="删除订阅"
                  onClick={() => void handleDeleteSub(sub.id)}
                >
                  <Trash2 size={14} />
                </button>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
