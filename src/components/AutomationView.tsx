import {
  CheckCircle2,
  Clock,
  Edit3,
  Play,
  Plus,
  RefreshCw,
  Shield,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import { useState } from "react";
import { formatRelativeTime } from "../lib/format";
import type { Dict, Lang } from "../lib/i18n";
import type {
  ActionKind,
  AdapterInfo,
  AutomationEventLog,
  DnsPreset,
  MatcherKind,
  NetworkContextSnapshot,
  NetworkRule,
  ProxyCoexistConfig,
  ProxyCoexistStatus,
  SystemEnvInfo,
} from "../types/dns";
import { Copyable } from "./Copyable";

interface AutomationViewProps {
  dict: Dict;
  lang: Lang;
  env: SystemEnvInfo | null;
  adapters: AdapterInfo[];
  presets: DnsPreset[];
  automationEnabled: boolean;
  onToggleAutomationEnabled: (enabled: boolean) => void;
  context: NetworkContextSnapshot | null;
  rules: NetworkRule[];
  logs: AutomationEventLog[];
  onRefreshContext: () => Promise<void>;
  onEvaluateNow: () => Promise<void>;
  onSaveRule: (rule: NetworkRule) => Promise<void>;
  onDeleteRule: (ruleId: string) => Promise<void>;
  onClearLogs: () => Promise<void>;
  coexistStatus: ProxyCoexistStatus | null;
  onUpdateCoexistConfig: (next: ProxyCoexistConfig) => Promise<void>;
  onSyncCoexistNow: () => Promise<void>;
  onSuspendHostsForProxy: () => Promise<void>;
  onResumeHostsAfterProxy: () => Promise<void>;
  onElevate: () => void;
  onCopied: (val: string) => void;
}

const MATCHER_LABELS: Record<MatcherKind, string> = {
  ssid: "Wi-Fi 名称 (SSID)",
  bssid: "路由器无线 MAC (BSSID)",
  gatewayMac: "默认网关 ARP MAC (有线/无线通用)",
  dnsSuffix: "DHCP 内网域名后缀 (DNS Suffix)",
  adapterName: "网络适配器名称",
};

const MATCHER_PLACEHOLDERS: Record<MatcherKind, string> = {
  ssid: "例如 MyHome_5G 或 Corp_WiFi",
  bssid: "例如 AA:BB:CC:11:22:33",
  gatewayMac: "例如 8C-53-C3-91-04-B2",
  dnsSuffix: "例如 corp.internal 或 lan",
  adapterName: "例如 以太网 或 WLAN",
};

export function AutomationView({
  dict,
  lang,
  env,
  adapters,
  presets,
  automationEnabled,
  onToggleAutomationEnabled,
  context,
  rules,
  logs,
  onRefreshContext,
  onEvaluateNow,
  onSaveRule,
  onDeleteRule,
  onClearLogs,
  coexistStatus,
  onUpdateCoexistConfig,
  onSyncCoexistNow,
  onSuspendHostsForProxy,
  onResumeHostsAfterProxy,
  onElevate,
  onCopied,
}: AutomationViewProps) {
  const [showEditor, setShowEditor] = useState(false);
  const [editingId, setEditingId] = useState("");
  const [name, setName] = useState("");
  const [priority, setPriority] = useState<number>(10);
  const [matcherKind, setMatcherKind] = useState<MatcherKind>("gatewayMac");
  const [matcherValue, setMatcherValue] = useState("");
  const [actionKind, setActionKind] = useState<ActionKind>("applyPreset");
  const [presetId, setPresetId] = useState<string>(
    presets[0]?.id ?? "builtin-ali"
  );
  const [targetAdapter, setTargetAdapter] = useState<string>("");
  const [skipIfVpnActive, setSkipIfVpnActive] = useState(true);
  const [busy, setBusy] = useState(false);
  const [syncingCoexist, setSyncingCoexist] = useState(false);

  const coexistCfg: ProxyCoexistConfig = coexistStatus?.config ?? {
    enabled: true,
    autoSuspendHostsOnProxy: true,
    autoGeoSplitOnProxy: true,
    routeGlobalDohViaSystemProxy: true,
    autoPauseLocalProxyOnTun: true,
    autoWhitelistProxyClients: true,
    skipAutoProfileOnSystemProxy: true,
  };

  const toggleCoexistFlag = async (key: keyof ProxyCoexistConfig) => {
    const next: ProxyCoexistConfig = {
      ...coexistCfg,
      [key]: !coexistCfg[key],
    };
    await onUpdateCoexistConfig(next);
  };

  const coexistModeLabel = (mode?: string) => {
    switch (mode) {
      case "tun_and_system_proxy":
        return { text: "TUN + 系统代理双开", cls: "pill-warning" };
      case "tun":
        return { text: "TUN 虚拟网卡活跃", cls: "pill-warning" };
      case "system_proxy":
        return { text: "系统代理活跃", cls: "pill-accent" };
      default:
        return { text: "直连（未开外部代理）", cls: "pill-positive" };
    }
  };

  const isAdmin = env?.isAdmin ?? true;
  const primaryIface = context?.primaryInterface ?? null;

  const openNewFromFingerprint = (
    kind: MatcherKind,
    val: string,
    suggestedName: string
  ) => {
    setEditingId("");
    setName(suggestedName);
    setPriority((rules.length + 1) * 10);
    setMatcherKind(kind);
    setMatcherValue(val);
    setActionKind("applyPreset");
    setPresetId(presets[0]?.id ?? "builtin-ali");
    setTargetAdapter("");
    setSkipIfVpnActive(true);
    setShowEditor(true);
  };

  const openEditRule = (r: NetworkRule) => {
    setEditingId(r.id);
    setName(r.name);
    setPriority(r.priority);
    setMatcherKind(r.matcher.kind);
    setMatcherValue(r.matcher.value);
    setActionKind(r.action.kind);
    setPresetId(r.action.presetId ?? presets[0]?.id ?? "builtin-ali");
    setTargetAdapter(r.targetAdapter ?? "");
    setSkipIfVpnActive(r.skipIfVpnActive);
    setShowEditor(true);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !matcherValue.trim()) return;
    setBusy(true);
    try {
      await onSaveRule({
        id: editingId,
        name: name.trim(),
        enabled: true,
        priority: Math.max(1, Number(priority) || 10),
        targetAdapter: targetAdapter.trim() || null,
        matcher: {
          kind: matcherKind,
          value: matcherValue.trim(),
        },
        action: {
          kind: actionKind,
          presetId: actionKind === "applyPreset" ? presetId : null,
        },
        skipIfVpnActive,
      });
      setShowEditor(false);
    } finally {
      setBusy(false);
    }
  };

  const resolvePresetName = (pid?: string | null) => {
    if (!pid) return "—";
    return presets.find((p) => p.id === pid)?.name ?? pid;
  };

  return (
    <div className="sheet-inner">
      <div className="page-header">
        <div className="page-title-block">
          <h1 className="page-title">网络环境感知与规则自动切换</h1>
          <p className="page-subtitle">
            基于 Win32 事件回调（NotifyIpInterfaceChange + NotifyRouteChange2 + wlanapi）零轮询监听，1.5s 防抖自动匹配
          </p>
        </div>
        <div className="page-actions">
          <button
            type="button"
            className="btn"
            onClick={() => onToggleAutomationEnabled(!automationEnabled)}
          >
            <span
              className={`status-dot ${automationEnabled ? "online" : "offline"}`}
              aria-hidden="true"
            />
            <span>{automationEnabled ? "自动切换：已启用" : "自动切换：已暂停"}</span>
          </button>

          <button
            type="button"
            className="btn"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              try {
                await onEvaluateNow();
              } finally {
                setBusy(false);
              }
            }}
          >
            {!isAdmin && <Shield size={12} className="uac-shield" />}
            <Play size={13} />
            <span>立即匹配执行</span>
          </button>

          <button
            type="button"
            className="btn btn-primary"
            onClick={() => {
              setEditingId("");
              setName("");
              setPriority((rules.length + 1) * 10);
              setMatcherValue("");
              setShowEditor((v) => !v);
            }}
          >
            <Plus size={14} />
            <span>新建规则</span>
          </button>
        </div>
      </div>

      {/* Balanced 2-Column Live Network Fingerprint & Engine Status */}
      <div className="overview-grid">
        <section className="panel" aria-label="当前活动网络指纹">
          <div className="panel-head">
            <div>
              <h2 className="panel-title">当前活动网络指纹</h2>
              <div className="panel-sub">
                {primaryIface
                  ? `${primaryIface.adapterName} (${primaryIface.adapterType}) · 可点击特征一键创建规则`
                  : "未检测到已连接的物理网络适配器"}
              </div>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
              {context?.matchedRuleName ? (
                <span className="pill pill-positive">
                  命中：{context.matchedRuleName}
                </span>
              ) : (
                <span className="pill pill-neutral">未命中规则</span>
              )}
              <button
                type="button"
                className="tb-icon-btn"
                title="重新采集网络指纹"
                onClick={() => void onRefreshContext()}
              >
                <RefreshCw size={13} />
              </button>
            </div>
          </div>

          <div className="kv-list">
            <div className="kv-row">
              <span className="kv-key">Wi-Fi SSID / BSSID</span>
              <span className="kv-val mono">
                {primaryIface?.wifiSsid ? (
                  <span className="fp-inline-group">
                    <Copyable
                      value={primaryIface.wifiSsid}
                      onCopied={onCopied}
                      titlePrefix={dict.clickToCopy}
                    />
                    {primaryIface.wifiBssid && (
                      <span className="panel-sub">
                        ({primaryIface.wifiBssid})
                      </span>
                    )}
                    <button
                      type="button"
                      className="link-action-btn"
                      onClick={() =>
                        openNewFromFingerprint(
                          "ssid",
                          primaryIface.wifiSsid!,
                          `Wi-Fi · ${primaryIface.wifiSsid}`
                        )
                      }
                    >
                      以此建规则
                    </button>
                  </span>
                ) : (
                  <span className="dash">有线连接 / 无 SSID</span>
                )}
              </span>
            </div>

            <div className="kv-row">
              <span className="kv-key">默认网关 IP 与 ARP MAC</span>
              <span className="kv-val mono">
                {primaryIface?.gatewayMac ? (
                  <span className="fp-inline-group">
                    <Copyable
                      value={primaryIface.gatewayMac}
                      display={`${primaryIface.gatewayIp ?? ""} (${primaryIface.gatewayMac})`}
                      onCopied={onCopied}
                      titlePrefix={dict.clickToCopy}
                    />
                    <button
                      type="button"
                      className="link-action-btn"
                      onClick={() =>
                        openNewFromFingerprint(
                          "gatewayMac",
                          primaryIface.gatewayMac!,
                          `网络 · ${primaryIface.gatewayIp ?? primaryIface.adapterName}`
                        )
                      }
                    >
                      以此建规则
                    </button>
                  </span>
                ) : primaryIface?.gatewayIp ? (
                  <Copyable
                    value={primaryIface.gatewayIp}
                    onCopied={onCopied}
                    titlePrefix={dict.clickToCopy}
                  />
                ) : (
                  <span className="dash">—</span>
                )}
              </span>
            </div>

            <div className="kv-row">
              <span className="kv-key">DHCP DNS 域名后缀</span>
              <span className="kv-val mono">
                {primaryIface?.dnsSuffix ? (
                  <span className="fp-inline-group">
                    <Copyable
                      value={primaryIface.dnsSuffix}
                      onCopied={onCopied}
                      titlePrefix={dict.clickToCopy}
                    />
                    <button
                      type="button"
                      className="link-action-btn"
                      onClick={() =>
                        openNewFromFingerprint(
                          "dnsSuffix",
                          primaryIface.dnsSuffix!,
                          `内网 · ${primaryIface.dnsSuffix}`
                        )
                      }
                    >
                      以此建规则
                    </button>
                  </span>
                ) : (
                  <span className="dash">—</span>
                )}
              </span>
            </div>

            <div className="kv-row">
              <span className="kv-key">本机内网 IPv4</span>
              <span className="kv-val mono">
                {primaryIface?.ipv4Addresses[0] ? (
                  <Copyable
                    value={primaryIface.ipv4Addresses[0]}
                    onCopied={onCopied}
                    titlePrefix={dict.clickToCopy}
                  />
                ) : (
                  <span className="dash">—</span>
                )}
              </span>
            </div>
          </div>
        </section>

        <section className="panel" aria-label="引擎运行态与 TUN 避让协同">
          <div className="panel-head">
            <div>
              <h2 className="panel-title">底层引擎与代理避让协同</h2>
              <div className="panel-sub">
                自动识别虚拟隧道网卡与权限状态，防止与代理分流冲突
              </div>
            </div>
            <span
              className={`pill ${
                context?.vpnActive ? "pill-warning" : "pill-positive"
              }`}
            >
              {context?.vpnActive ? "TUN/VPN 活跃" : "无 TUN 干扰"}
            </span>
          </div>

          <div className="kv-list">
            <div className="kv-row">
              <span className="kv-key">TUN / VPN 虚拟网卡状态</span>
              <span className="kv-val">
                {context?.vpnActive
                  ? context.vpnAdapters.join(", ")
                  : "未检测到活跃的 Clash / Sing-box / WireGuard 隧道"}
              </span>
            </div>

            <div className="kv-row">
              <span className="kv-key">系统 HTTP/SOCKS 代理</span>
              <span className="kv-val mono">
                {context?.systemProxy ?? "未启用"}
              </span>
            </div>

            <div className="kv-row">
              <span className="kv-key">DNS 原子写入通道</span>
              <span className="kv-val">
                {env?.nativeDnsApiSupported !== false
                  ? "iphlpapi!SetInterfaceDnsSettings (零黑窗原生 Win32)"
                  : "netsh 兼容回退通道"}
              </span>
            </div>

            <div className="kv-row">
              <span className="kv-key">权限协同模式</span>
              <span className="kv-val">
                {isAdmin ? (
                  <span style={{ color: "var(--positive)" }}>
                    管理员权限 · 命中规则自动静默切换
                  </span>
                ) : (
                  <span className="fp-inline-group">
                    <span style={{ color: "var(--tier-mid)" }}>
                      只读模式 · 仅提醒不自动改写
                    </span>
                    <button
                      type="button"
                      className="link-action-btn"
                      onClick={onElevate}
                    >
                      立即提权
                    </button>
                  </span>
                )}
              </span>
            </div>
          </div>
        </section>
      </div>

      {/* v3.4 Proxy Coexistence & Smart Geo-Split Panel (Clash Verge / v2rayN / TUN / System Proxy) */}
      <section className="panel" aria-label="代理共存与国内外分流适配">
        <div className="panel-head">
          <div>
            <h2 className="panel-title">
              外部代理共存与智能分流（Clash Verge / v2rayN / TUN）
            </h2>
            <div className="panel-sub">
              零轮询监听 Windows 注册表代理开关与 TUN 虚拟网卡，自动协调受管 Hosts、国内外 DNS 分流、防泄漏白名单与端口冲突
            </div>
          </div>
          <div className="coexist-head-actions">
            <span className={`pill ${coexistModeLabel(coexistStatus?.mode).cls}`}>
              {coexistModeLabel(coexistStatus?.mode).text}
            </span>
            <button
              type="button"
              className="btn btn-sm"
              disabled={syncingCoexist}
              onClick={async () => {
                setSyncingCoexist(true);
                try {
                  await onSyncCoexistNow();
                } finally {
                  setSyncingCoexist(false);
                }
              }}
            >
              <RefreshCw size={13} className={syncingCoexist ? "spin" : undefined} />
              <span>立即同步共存策略</span>
            </button>
          </div>
        </div>

        <div className="coexist-summary">
          <div className="coexist-summary-text">
            {coexistStatus?.recommendedSummary ??
              "正在检测系统代理、TUN 虚拟网卡与运行中的代理客户端…"}
          </div>
          <div className="coexist-chips">
            {coexistStatus?.systemProxy && (
              <span className="pill pill-neutral mono">
                代理 {coexistStatus.systemProxy}
              </span>
            )}
            {coexistStatus?.pacUrl && (
              <span className="pill pill-neutral mono">PAC 已启用</span>
            )}
            {coexistStatus?.detectedClients.map((c) => (
              <span
                key={`${c.processName}-${c.pid}`}
                className="pill pill-accent mono"
                title={c.exePath ?? c.processName}
              >
                {c.displayName} ({c.processName})
              </span>
            ))}
            <span
              className={`pill ${
                coexistStatus?.hostsSuspended ? "pill-warning" : "pill-neutral"
              }`}
            >
              Hosts：{coexistStatus?.hostsSuspended ? "已暂停恢复默认" : "正常托管"}
            </span>
            <span
              className={`pill ${
                coexistStatus?.effectiveGeoSplit ? "pill-positive" : "pill-neutral"
              }`}
            >
              国内外 DNS 分流：
              {coexistStatus?.effectiveGeoSplit
                ? coexistStatus.globalDohProxied
                  ? "已激活（海外 DoH 经代理）"
                  : "已激活"
                : "待机"}
            </span>
            {coexistStatus?.localProxyPausedForTun && (
              <span className="pill pill-warning">
                本地 53 代理已为 TUN 自动退让
              </span>
            )}
          </div>
        </div>

        <div className="coexist-grid">
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={coexistCfg.enabled}
              onChange={() => void toggleCoexistFlag("enabled")}
            />
            <span>启用代理共存智能适配总开关</span>
          </label>

          <label className="checkbox-row">
            <input
              type="checkbox"
              disabled={!coexistCfg.enabled}
              checked={coexistCfg.autoSuspendHostsOnProxy}
              onChange={() => void toggleCoexistFlag("autoSuspendHostsOnProxy")}
            />
            <span>
              开启代理 / TUN 时自动暂停受管 Hosts 恢复默认（关闭后自动还原）
            </span>
          </label>

          <label className="checkbox-row">
            <input
              type="checkbox"
              disabled={!coexistCfg.enabled}
              checked={coexistCfg.autoGeoSplitOnProxy}
              onChange={() => void toggleCoexistFlag("autoGeoSplitOnProxy")}
            />
            <span>系统代理活跃时，本地代理自动激活国内外 DNS 分流（150+ 国内域名直连）</span>
          </label>

          <label className="checkbox-row">
            <input
              type="checkbox"
              disabled={!coexistCfg.enabled}
              checked={coexistCfg.routeGlobalDohViaSystemProxy}
              onChange={() => void toggleCoexistFlag("routeGlobalDohViaSystemProxy")}
            />
            <span>海外 DoH 上游经由系统代理转发（防污染零超时，国内上游强制直连）</span>
          </label>

          <label className="checkbox-row">
            <input
              type="checkbox"
              disabled={!coexistCfg.enabled}
              checked={coexistCfg.autoPauseLocalProxyOnTun}
              onChange={() => void toggleCoexistFlag("autoPauseLocalProxyOnTun")}
            />
            <span>TUN 模式激活时自动退让停止本地 53 端口代理（关闭 TUN 后自动恢复）</span>
          </label>

          <label className="checkbox-row">
            <input
              type="checkbox"
              disabled={!coexistCfg.enabled}
              checked={coexistCfg.autoWhitelistProxyClients}
              onChange={() => void toggleCoexistFlag("autoWhitelistProxyClients")}
            />
            <span>防泄漏严格锁自动放行 Clash Verge / Mihomo / v2rayN / Xray / Sing-box</span>
          </label>

          <label className="checkbox-row">
            <input
              type="checkbox"
              disabled={!coexistCfg.enabled}
              checked={coexistCfg.skipAutoProfileOnSystemProxy}
              onChange={() => void toggleCoexistFlag("skipAutoProfileOnSystemProxy")}
            />
            <span>系统代理活跃时，场景自动切换规则同样自动避让保护当前网络</span>
          </label>
        </div>

        <div className="coexist-footer-actions">
          {coexistStatus?.hostsSuspended ? (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => void onResumeHostsAfterProxy()}
            >
              {!isAdmin && <Shield size={12} className="uac-shield" />}
              <span>立即恢复受管 Hosts</span>
            </button>
          ) : (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => void onSuspendHostsForProxy()}
            >
              {!isAdmin && <Shield size={12} className="uac-shield" />}
              <span>手动暂停受管 Hosts 恢复默认</span>
            </button>
          )}
          <span className="panel-sub">
            注：RustDNS 负责 DNS 层国内外分流与 Hosts/防火墙协同，完整 TCP/UDP 代理转发由 Clash Verge / v2rayN 承担；已原生兼容 Fake-IP (198.18.0.0/15)。
          </span>
        </div>
      </section>

      {/* Inline Rule Builder Form */}
      {showEditor && (
        <form className="panel" onSubmit={handleSubmit}>
          <div className="panel-head">
            <div>
              <h2 className="panel-title">
                {editingId ? "编辑自动切换规则" : "新建自动切换规则"}
              </h2>
              <div className="panel-sub">
                数字越小优先级越高（例如 10 优先于 20）；满足首条启用规则即停止继续匹配
              </div>
            </div>
          </div>

          <div className="form-grid-2">
            <div className="field">
              <label htmlFor="rule-name">场景规则名称</label>
              <input
                id="rule-name"
                required
                placeholder="例如：公司有线内网 / 家里 Wi-Fi / 手机热点"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>

            <div className="field">
              <label htmlFor="rule-priority">优先级（数字越小越优先）</label>
              <input
                id="rule-priority"
                type="number"
                min={1}
                max={999}
                className="mono"
                value={priority}
                onChange={(e) => setPriority(Number(e.target.value) || 10)}
              />
            </div>

            <div className="field">
              <label htmlFor="rule-matcher-kind">网络识别条件</label>
              <select
                id="rule-matcher-kind"
                value={matcherKind}
                onChange={(e) => setMatcherKind(e.target.value as MatcherKind)}
              >
                {(Object.keys(MATCHER_LABELS) as MatcherKind[]).map((k) => (
                  <option key={k} value={k}>
                    {MATCHER_LABELS[k]}
                  </option>
                ))}
              </select>
            </div>

            <div className="field">
              <label htmlFor="rule-matcher-val">匹配特征值</label>
              <input
                id="rule-matcher-val"
                required
                className="mono"
                placeholder={MATCHER_PLACEHOLDERS[matcherKind]}
                value={matcherValue}
                onChange={(e) => setMatcherValue(e.target.value)}
              />
            </div>

            <div className="field">
              <label htmlFor="rule-action-kind">触发执行动作</label>
              <select
                id="rule-action-kind"
                value={actionKind}
                onChange={(e) => setActionKind(e.target.value as ActionKind)}
              >
                <option value="applyPreset">切换至指定 DNS 预设（支持 DoH）</option>
                <option value="enableLocalProxy">使用已有本地 DNS 代理 (127.0.0.1:53)</option>
                <option value="resetDhcp">恢复自动获取 DNS (DHCP)</option>
              </select>
            </div>

            {actionKind === "applyPreset" ? (
              <div className="field">
                <label htmlFor="rule-preset">目标 DNS 预设</label>
                <select
                  id="rule-preset"
                  value={presetId}
                  onChange={(e) => setPresetId(e.target.value)}
                >
                  {presets
                    .filter((p) => p.protocol !== "dot" && p.protocol !== "doq")
                    .map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name} ({p.protocol === "doh" ? "DoH 加密" : p.primary})
                      </option>
                    ))}
                </select>
              </div>
            ) : (
              <div className="field">
                <label htmlFor="rule-adapter-scope">限定作用网卡（可选）</label>
                <select
                  id="rule-adapter-scope"
                  value={targetAdapter}
                  onChange={(e) => setTargetAdapter(e.target.value)}
                >
                  <option value="">自动作用于命中该指纹的物理网卡</option>
                  {adapters.map((a) => (
                    <option key={a.guid || a.name} value={a.name}>
                      {a.name} ({a.adapterType})
                    </option>
                  ))}
                </select>
              </div>
            )}
          </div>

          <div className="switch-row" style={{ marginTop: 4 }}>
            <span className="switch-label">
              检测到 Clash / Mihomo / Sing-box / WireGuard 等 TUN 虚拟网卡活跃时自动避让跳过（推荐）
            </span>
            <button
              type="button"
              role="switch"
              className="toggle"
              aria-checked={skipIfVpnActive}
              onClick={() => setSkipIfVpnActive((v) => !v)}
            />
          </div>

          <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
            <button
              type="button"
              className="btn"
              onClick={() => setShowEditor(false)}
            >
              {dict.cancel}
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              保存场景规则
            </button>
          </div>
        </form>
      )}

      {/* Configured Auto-Profile Rules Table */}
      <section aria-label="自动切换规则列表">
        <div className="tabs-bar">
          <div className="tabs-list">
            <span className="tab-btn" aria-selected="true">
              场景规则列表
              <span className="tab-count">{rules.length}</span>
            </span>
          </div>
          <div className="toolbar-meta">
            <span className="panel-sub">按优先级从小到大依次匹配</span>
          </div>
        </div>

        {rules.length === 0 ? (
          <div className="empty-box">
            尚未配置任何网络自动切换规则。可点击上方「当前活动网络指纹」旁的「以此建规则」一键生成。
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <colgroup>
                <col style={{ width: "8%" }} />
                <col style={{ width: "22%" }} />
                <col style={{ width: "26%" }} />
                <col style={{ width: "22%" }} />
                <col style={{ width: "10%" }} />
                <col style={{ width: "12%" }} />
              </colgroup>
              <thead>
                <tr>
                  <th className="num">优先级</th>
                  <th>场景名称</th>
                  <th>匹配指纹条件</th>
                  <th>自动执行动作</th>
                  <th>启用</th>
                  <th className="num">操作</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((r) => {
                  const isMatched = context?.matchedRuleId === r.id;
                  return (
                    <tr
                      key={r.id}
                      className={isMatched ? "active-dns" : undefined}
                    >
                      <td className="num mono">{r.priority}</td>
                      <td>
                        <div className="resolver-name">
                          <span>{r.name}</span>
                          {isMatched && (
                            <span className="pill pill-positive">当前命中</span>
                          )}
                        </div>
                        <div className="resolver-sub">
                          {r.skipIfVpnActive ? "TUN 活跃自动避让" : "强制覆盖物理网卡"}
                        </div>
                      </td>
                      <td>
                        <div className="addr-primary mono">{r.matcher.value}</div>
                        <div className="addr-secondary">
                          {MATCHER_LABELS[r.matcher.kind]}
                        </div>
                      </td>
                      <td>
                        {r.action.kind === "enableLocalProxy" ? <span className="pill pill-accent">本地代理 · 127.0.0.1</span> : r.action.kind === "resetDhcp" ? (
                          <span className="pill pill-neutral">
                            恢复自动获取 (DHCP)
                          </span>
                        ) : (
                          <span className="pill pill-accent">
                            切换：{resolvePresetName(r.action.presetId)}
                          </span>
                        )}
                      </td>
                      <td>
                        <button
                          type="button"
                          role="switch"
                          className="toggle"
                          aria-label={`启用规则 ${r.name}`}
                          aria-checked={r.enabled}
                          onClick={() =>
                            void onSaveRule({ ...r, enabled: !r.enabled })
                          }
                        />
                      </td>
                      <td className="num">
                        <div className="row-actions-inline">
                          <button
                            type="button"
                            className="btn btn-sm"
                            aria-label="编辑规则"
                            onClick={() => openEditRule(r)}
                          >
                            <Edit3 size={12} />
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-danger"
                            aria-label="删除规则"
                            onClick={() => void onDeleteRule(r.id)}
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Recent Automation Trigger History */}
      <section className="panel" aria-label="最近自动化执行记录">
        <div className="panel-head">
          <div>
            <h2 className="panel-title">最近自动化触发记录</h2>
            <div className="panel-sub">
              记录网络切换、TUN 虚拟网卡避让与只读权限提醒事件
            </div>
          </div>
          {logs.length > 0 && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => void onClearLogs()}
            >
              <Trash2 size={12} />
              <span>清空记录</span>
            </button>
          )}
        </div>

        {logs.length === 0 ? (
          <div className="panel-sub">暂无自动化触发记录。</div>
        ) : (
          <div className="auto-log-list">
            {logs.slice(0, 10).map((item) => (
              <div key={item.id} className="auto-log-row">
                <div className="auto-log-main">
                  {item.status === "applied" ? (
                    <CheckCircle2
                      size={14}
                      style={{ color: "var(--positive)", flex: "none" }}
                    />
                  ) : (
                    <ShieldAlert
                      size={14}
                      style={{
                        color:
                          item.status === "error"
                            ? "var(--negative)"
                            : "var(--tier-mid)",
                        flex: "none",
                      }}
                    />
                  )}
                  <span className="auto-log-msg">{item.message}</span>
                </div>
                <span className="timeline-time">
                  <Clock size={11} />
                  <span>{formatRelativeTime(item.timestamp, lang)}</span>
                </span>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
