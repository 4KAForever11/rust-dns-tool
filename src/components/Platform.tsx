import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  CheckCircle2,
  Cloud,
  Code2,
  Copy,
  Download,
  Eye,
  EyeOff,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Share2,
  ShieldCheck,
  Sparkles,
  Trash2,
  Upload,
  XCircle,
} from "lucide-react";
import "./platform.css";

type HookStage = "pre" | "post" | "both";

type HookScript = {
  id: string;
  name: string;
  enabled: boolean;
  stage: HookStage;
  code: string;
  description: string;
  updatedAt: string;
};

type HooksConfig = {
  enabled: boolean;
  webhookUrl: string;
  scripts: HookScript[];
};

type HookRuntimeEvent = {
  timestamp: string;
  scriptName: string;
  stage: string;
  domain: string;
  outcome: string;
  isError: boolean;
};

type HooksStatusSnapshot = {
  enabled: boolean;
  activeScripts: number;
  totalScripts: number;
  webhookConfigured: boolean;
  preHits: number;
  postHits: number;
  errors: number;
  webhooksSent: number;
  recentEvents: HookRuntimeEvent[];
};

type HooksViewPayload = {
  config: HooksConfig;
  status: HooksStatusSnapshot;
  examples: HookScript[];
};

type HookTestResult = {
  ok: boolean;
  elapsedUs: number;
  stage: string;
  action: string;
  upstream: string | null;
  redirectIp: string | null;
  overrideTtl: number | null;
  tag: string | null;
  webhookEvent: string | null;
  error: string | null;
};

type SyncProvider = "webdav" | "git" | "s3";

type SyncConfig = {
  provider: SyncProvider;
  passphrase: string;
  webdavUrl: string;
  webdavUser: string;
  webdavPassword: string;
  gitApiBase: string;
  gitRepo: string;
  gitBranch: string;
  gitFilePath: string;
  gitToken: string;
  s3Endpoint: string;
  s3Region: string;
  s3Bucket: string;
  s3ObjectKey: string;
  s3AccessKey: string;
  s3SecretKey: string;
  lastSyncAt: string | null;
  lastSyncDirection: string | null;
  lastSyncMessage: string | null;
};

type BundleSummary = {
  exportedAt: string;
  deviceName: string;
  customPresets: number;
  hostsGroups: number;
  networkRules: number;
  appPolicies: number;
  proxyBlockRules: number;
  ruleSubscriptions: number;
  hookScripts: number;
};

type SyncPullPreview = {
  updatedAt: string;
  sha256: string;
  remote: BundleSummary;
  local: BundleSummary;
};

type PlatformBackupMeta = {
  id: string;
  createdAt: string;
  reason: string;
  summary: BundleSummary;
};

type RedactionReport = {
  strippedIntranetHostsLines: number;
  strippedIntranetPresets: number;
  strippedAutomationRules: number;
  strippedSecretsCount: number;
  notes: string[];
};

type ShareBundle = {
  format: string;
  title: string;
  description: string;
  exportedAt: string;
  appVersion: string;
  sanitized: boolean;
  redaction: RedactionReport;
  bundle: {
    customPresets: unknown[];
    hostsGroups: unknown[];
    networkRules: unknown[];
    appPolicies: Record<string, unknown>;
    proxyConfig: { blockRules?: unknown[]; ruleSubscriptions?: unknown[] };
    hooksConfig: { scripts?: unknown[] };
  };
};

type BuiltinTemplateInfo = {
  id: string;
  name: string;
  subtitle: string;
  badge: string;
  highlights: string[];
};

type DrillStepResult = {
  id: string;
  title: string;
  passed: boolean;
  elapsedMs: number;
  detail: string;
};

type RollbackDrillReport = {
  executedAt: string;
  allPassed: boolean;
  totalElapsedMs: number;
  steps: DrillStepResult[];
};

function isTauri(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

function fmtTime(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("zh-CN", { hour12: false });
}

const DEFAULT_SYNC_CFG: SyncConfig = {
  provider: "webdav",
  passphrase: "",
  webdavUrl: "",
  webdavUser: "",
  webdavPassword: "",
  gitApiBase: "https://api.github.com",
  gitRepo: "",
  gitBranch: "main",
  gitFilePath: "rustdns-sync.enc.json",
  gitToken: "",
  s3Endpoint: "",
  s3Region: "auto",
  s3Bucket: "",
  s3ObjectKey: "rustdns-sync.enc.json",
  s3AccessKey: "",
  s3SecretKey: "",
  lastSyncAt: null,
  lastSyncDirection: null,
  lastSyncMessage: null,
};

export function Platform({
  visible,
  lang = "zh",
  onToast,
  onReloadAll,
}: {
  visible: boolean;
  lang?: "zh" | "en";
  onToast: (kind: "ok" | "err" | "info", text: string) => void;
  onReloadAll: () => Promise<void>;
}) {
  const isEn = lang === "en";
  const [subTab, setSubTab] = useState<"hooks" | "sync" | "share">("hooks");
  const [busy, setBusy] = useState(false);

  // ── 1. Rhai Hooks state ──
  const [hooksCfg, setHooksCfg] = useState<HooksConfig>({
    enabled: false,
    webhookUrl: "",
    scripts: [],
  });
  const [hooksStatus, setHooksStatus] = useState<HooksStatusSnapshot | null>(null);
  const [hookExamples, setHookExamples] = useState<HookScript[]>([]);
  const [selectedScriptId, setSelectedScriptId] = useState<string>("");
  const [testDomain, setTestDomain] = useState("api.github.com");
  const [testQtype, setTestQtype] = useState("A");
  const [testProcess, setTestProcess] = useState("code.exe");
  const [testHour, setTestHour] = useState("23");
  const [testIps, setTestIps] = useState("140.82.114.4");
  const [testResult, setTestResult] = useState<HookTestResult | null>(null);

  // ── 2. E2EE Sync state ──
  const [syncCfg, setSyncCfg] = useState<SyncConfig>(DEFAULT_SYNC_CFG);
  const [showSecrets, setShowSecrets] = useState(false);
  const [syncMsg, setSyncMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [pullPreview, setPullPreview] = useState<SyncPullPreview | null>(null);
  const [backups, setBackups] = useState<PlatformBackupMeta[]>([]);

  // ── 3. Templates, Share & Rollback Drill state ──
  const [templates, setTemplates] = useState<BuiltinTemplateInfo[]>([]);
  const [shareTitle, setShareTitle] = useState("我的 RustDNS 加速与过滤配置");
  const [shareDesc, setShareDesc] = useState("脱敏导出的可复用 DNS 预设、分流与本地代理规则");
  const [exportedShare, setExportedShare] = useState<{ meta: ShareBundle; json: string } | null>(null);
  const [importText, setImportText] = useState("");
  const [importPreview, setImportPreview] = useState<ShareBundle | null>(null);
  const [drillReport, setDrillReport] = useState<RollbackDrillReport | null>(null);

  const loadAll = useCallback(async () => {
    if (!isTauri()) return;
    try {
      const [h, s, t, b] = await Promise.all([
        invoke<HooksViewPayload>("platform_hooks_get"),
        invoke<SyncConfig>("platform_sync_config_get"),
        invoke<BuiltinTemplateInfo[]>("platform_templates_list"),
        invoke<PlatformBackupMeta[]>("platform_backups_list"),
      ]);
      setHooksCfg(h.config);
      setHooksStatus(h.status);
      setHookExamples(h.examples);
      setSelectedScriptId((prev) =>
        prev && h.config.scripts.some((x) => x.id === prev)
          ? prev
          : h.config.scripts[0]?.id ?? "",
      );
      setSyncCfg(s);
      setTemplates(t);
      setBackups(b);
    } catch (e) {
      onToast("err", `加载平台扩展状态失败：${String(e)}`);
    }
  }, [onToast]);

  useEffect(() => {
    if (visible) {
      void loadAll();
    }
  }, [visible, loadAll]);

  if (!visible) return null;

  const selectedScript =
    hooksCfg.scripts.find((s) => s.id === selectedScriptId) ?? null;

  const updateSelectedScript = (patch: Partial<HookScript>) => {
    if (!selectedScript) return;
    setHooksCfg((prev) => ({
      ...prev,
      scripts: prev.scripts.map((s) =>
        s.id === selectedScript.id
          ? { ...s, ...patch, updatedAt: new Date().toISOString() }
          : s,
      ),
    }));
  };

  const addNewScript = (template?: HookScript) => {
    const id = `hook-${Date.now().toString(36)}`;
    const next: HookScript = template
      ? {
          ...template,
          id,
          enabled: true,
          updatedAt: new Date().toISOString(),
        }
      : {
          id,
          name: `自定义钩子 ${hooksCfg.scripts.length + 1}`,
          enabled: true,
          stage: "pre",
          description: "自定义 Rhai 沙盒脚本",
          updatedAt: new Date().toISOString(),
          code: `// 请求前钩子示例\nfn on_request(ctx) {\n    if domain_matches(ctx.domain, "example.com") {\n        return #{ action: "allow", upstream: "builtin-doh-ali", tag: "自定义路由" };\n    }\n    #{}\n}`,
        };
    setHooksCfg((prev) => ({
      ...prev,
      scripts: [...prev.scripts, next],
    }));
    setSelectedScriptId(id);
  };

  const deleteScript = (id: string) => {
    setHooksCfg((prev) => {
      const remaining = prev.scripts.filter((s) => s.id !== id);
      if (selectedScriptId === id) {
        setSelectedScriptId(remaining[0]?.id ?? "");
      }
      return { ...prev, scripts: remaining };
    });
  };

  const handleSaveHooks = async (overrideCfg?: HooksConfig) => {
    const target = overrideCfg ?? hooksCfg;
    setBusy(true);
    try {
      const res = await invoke<HooksViewPayload>("platform_hooks_save", {
        config: target,
      });
      setHooksCfg(res.config);
      setHooksStatus(res.status);
      onToast(
        "ok",
        res.config.enabled
          ? `已编译并启用 ${res.status.activeScripts} 个 Rhai 脚本钩子`
          : "已保存脚本配置（全局钩子处于关闭状态，零热路径开销）",
      );
    } catch (e) {
      onToast("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleTestHook = async () => {
    if (!selectedScript) return;
    setBusy(true);
    try {
      const res = await invoke<HookTestResult>("platform_hooks_test", {
        input: {
          code: selectedScript.code,
          stage: selectedScript.stage,
          domain: testDomain.trim() || "example.com",
          qtype: testQtype,
          process: testProcess.trim(),
          rcode: "NOERROR",
          upstream: "阿里 DoH",
          ips: testIps
            .split(/[,，\s]+/)
            .map((s) => s.trim())
            .filter(Boolean),
          hour: Number.isFinite(Number(testHour)) ? Number(testHour) : null,
          weekday: null,
        },
      });
      setTestResult(res);
    } catch (e) {
      onToast("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveSync = async () => {
    setBusy(true);
    setSyncMsg(null);
    try {
      const saved = await invoke<SyncConfig>("platform_sync_config_save", {
        config: syncCfg,
      });
      setSyncCfg(saved);
      setSyncMsg({
        kind: "ok",
        text: "同步配置已使用 Windows DPAPI 加密保存（凭据与口令均不以明文落盘）",
      });
    } catch (e) {
      setSyncMsg({ kind: "err", text: String(e) });
    } finally {
      setBusy(false);
    }
  };

  const handleTestSync = async () => {
    setBusy(true);
    setSyncMsg(null);
    try {
      const msg = await invoke<string>("platform_sync_test", { config: syncCfg });
      setSyncMsg({ kind: "ok", text: msg });
    } catch (e) {
      setSyncMsg({ kind: "err", text: String(e) });
    } finally {
      setBusy(false);
    }
  };

  const handlePushSync = async () => {
    setBusy(true);
    setSyncMsg(null);
    try {
      const msg = await invoke<string>("platform_sync_push", { config: syncCfg });
      setSyncMsg({ kind: "ok", text: msg });
      onToast("ok", msg);
      await loadAll();
    } catch (e) {
      setSyncMsg({ kind: "err", text: String(e) });
      onToast("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handlePullPreview = async () => {
    setBusy(true);
    setSyncMsg(null);
    setPullPreview(null);
    try {
      const prev = await invoke<SyncPullPreview>("platform_sync_pull_preview", {
        config: syncCfg,
      });
      setPullPreview(prev);
      setSyncMsg({
        kind: "ok",
        text: `远端密文解密与校验通过（来源设备：${prev.remote.deviceName}），请确认差异后点击应用`,
      });
    } catch (e) {
      setSyncMsg({ kind: "err", text: String(e) });
    } finally {
      setBusy(false);
    }
  };

  const handlePullApply = async () => {
    setBusy(true);
    setSyncMsg(null);
    try {
      const bak = await invoke<PlatformBackupMeta>("platform_sync_pull_apply", {
        config: syncCfg,
      });
      setPullPreview(null);
      setSyncMsg({
        kind: "ok",
        text: `已拉取并应用远端配置（已自动创建还原点 ${bak.id}）`,
      });
      onToast("ok", "远端加密配置已同步生效，原配置已自动备份");
      await loadAll();
      await onReloadAll();
    } catch (e) {
      setSyncMsg({ kind: "err", text: String(e) });
      onToast("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleRestoreBackup = async (backupId: string) => {
    setBusy(true);
    try {
      await invoke<BundleSummary>("platform_backup_restore", { backupId });
      onToast("ok", `已从备份 ${backupId} 完整还原配置`);
      await loadAll();
      await onReloadAll();
    } catch (e) {
      onToast("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleExportShare = async () => {
    setBusy(true);
    try {
      const [meta, json] = await invoke<[ShareBundle, string]>("platform_share_export", {
        title: shareTitle,
        description: shareDesc,
      });
      setExportedShare({ meta, json });
      onToast("ok", "脱敏配置分享包已生成，所有内网域名与密钥均已剔除");
    } catch (e) {
      onToast("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleDownloadShare = () => {
    if (!exportedShare) return;
    const blob = new Blob([exportedShare.json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `rustdns-share-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handlePreviewImport = async () => {
    if (!importText.trim()) return;
    setBusy(true);
    try {
      const res = await invoke<ShareBundle>("platform_share_preview", {
        jsonText: importText,
      });
      setImportPreview(res);
    } catch (e) {
      setImportPreview(null);
      onToast("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleApplyImport = async () => {
    if (!importText.trim()) return;
    setBusy(true);
    try {
      const bak = await invoke<PlatformBackupMeta>("platform_share_apply", {
        jsonText: importText,
      });
      setImportPreview(null);
      setImportText("");
      onToast("ok", `已导入社区分享配置（原配置已备份至 ${bak.id}）`);
      await loadAll();
      await onReloadAll();
    } catch (e) {
      onToast("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleApplyTemplate = async (templateId: string) => {
    setBusy(true);
    try {
      const [, msg] = await invoke<[PlatformBackupMeta, string]>(
        "platform_template_apply",
        { templateId },
      );
      onToast("ok", msg);
      await loadAll();
      await onReloadAll();
    } catch (e) {
      onToast("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleRunDrill = async () => {
    setBusy(true);
    try {
      const rep = await invoke<RollbackDrillReport>("platform_rollback_drill");
      setDrillReport(rep);
      onToast(
        rep.allPassed ? "ok" : "err",
        rep.allPassed
          ? `安全回滚演练全部通过（${rep.steps.length}/${rep.steps.length} 项，耗时 ${rep.totalElapsedMs} ms）`
          : "安全回滚演练发现异常项，请查看下方报告",
      );
    } catch (e) {
      onToast("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="sheet-inner platform">
      <div className="plat-head">
        <div>
          <h1>{isEn ? "Platform Extensions & Multi-Device Sync" : "平台扩展与多机协同"}</h1>
          <p className="plat-sub">
            {isEn
              ? "Sandboxed Rhai Script Hooks · Zero-Knowledge E2EE Sync (WebDAV / Git / S3) · Scenario Templates, Sanitized Sharing & Safe Rollback Drill (lazy-loaded, zero idle RAM)."
              : "Rhai 沙盒脚本钩子 · 端到端加密配置同步（WebDAV / Git / S3）· 场景模板、脱敏分享与安全回滚演练（默认按需加载，未启用不占内存）。"}
          </p>
        </div>
        <div className="plat-tabs" role="tablist">
          <button
            type="button"
            className={subTab === "hooks" ? "active" : ""}
            onClick={() => setSubTab("hooks")}
          >
            <Code2 size={14} />
            <span>{isEn ? "Rhai Hooks" : "脚本钩子 (Rhai)"}</span>
          </button>
          <button
            type="button"
            className={subTab === "sync" ? "active" : ""}
            onClick={() => setSubTab("sync")}
          >
            <Cloud size={14} />
            <span>{isEn ? "E2EE Sync" : "端到端加密同步"}</span>
          </button>
          <button
            type="button"
            className={subTab === "share" ? "active" : ""}
            onClick={() => setSubTab("share")}
          >
            <Share2 size={14} />
            <span>{isEn ? "Templates · Share · Drill" : "模板 · 分享 · 演练"}</span>
          </button>
        </div>
      </div>

      {/* ────────────────── TAB 1: Rhai Sandbox Script Hooks ────────────────── */}
      {subTab === "hooks" && (
        <>
          <div className="panel" style={{ display: "grid", gap: 14 }}>
            <div className="plat-between">
              <div>
                <h2 style={{ margin: 0, fontSize: 16 }}>轻量脚本钩子（Rhai 沙盒）</h2>
                <p className="plat-sub">
                  在本地代理「请求前 <code>on_request</code> / 响应后 <code>on_response</code>」暴露无文件/无网络权限的纯内存沙盒，单次调用限 5,000 步防死循环。
                </p>
              </div>
              <div className="plat-row">
                <label style={{ display: "inline-flex", alignItems: "center", gap: 8, cursor: "pointer", fontSize: 13 }}>
                  <input
                    type="checkbox"
                    checked={hooksCfg.enabled}
                    onChange={(e) => {
                      const next = { ...hooksCfg, enabled: e.target.checked };
                      setHooksCfg(next);
                      void handleSaveHooks(next);
                    }}
                  />
                  <strong>{hooksCfg.enabled ? "已启用钩子引擎" : "已关闭（零热路径开销）"}</strong>
                </label>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busy}
                  onClick={() => void handleSaveHooks()}
                >
                  <Save size={14} />
                  <span>保存并热更新</span>
                </button>
              </div>
            </div>

            <div className="plat-kpis">
              <div className="plat-kpi">
                <small>生效脚本</small>
                <strong>
                  {hooksStatus?.activeScripts ?? 0} / {hooksCfg.scripts.length}
                </strong>
              </div>
              <div className="plat-kpi">
                <small>请求前命中</small>
                <strong>{hooksStatus?.preHits ?? 0}</strong>
              </div>
              <div className="plat-kpi">
                <small>响应后命中</small>
                <strong>{hooksStatus?.postHits ?? 0}</strong>
              </div>
              <div className="plat-kpi">
                <small>Webhook 推送 / 异常</small>
                <strong>
                  {hooksStatus?.webhooksSent ?? 0} / {hooksStatus?.errors ?? 0}
                </strong>
              </div>
            </div>

            <div className="plat-field">
              <span>自动化事件 Webhook 地址（可选，脚本返回 <code>webhook_event</code> 时异步 POST JSON，内置 30 秒去重冷却）</span>
              <input
                type="text"
                placeholder="https://hooks.example.com/rustdns-event"
                value={hooksCfg.webhookUrl}
                onChange={(e) => setHooksCfg({ ...hooksCfg, webhookUrl: e.target.value })}
              />
            </div>

            <div className="plat-between">
              <div className="plat-row">
                <button type="button" className="btn" onClick={() => addNewScript()}>
                  <Plus size={14} />
                  <span>新建脚本</span>
                </button>
                {hookExamples.map((ex) => (
                  <button
                    key={ex.id}
                    type="button"
                    className="btn"
                    onClick={() => addNewScript(ex)}
                    title={ex.description}
                  >
                    <Sparkles size={13} />
                    <span>+ 示例：{ex.name.split("（")[0]}</span>
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="plat-grid-2">
            <div className="panel" style={{ display: "grid", gap: 12, alignContent: "start" }}>
              <div className="plat-between">
                <h2 style={{ margin: 0, fontSize: 15 }}>脚本列表与编辑</h2>
                {selectedScript && (
                  <button
                    type="button"
                    className="btn"
                    onClick={() => deleteScript(selectedScript.id)}
                  >
                    <Trash2 size={13} />
                    <span>删除当前</span>
                  </button>
                )}
              </div>

              {hooksCfg.scripts.length === 0 ? (
                <div className="plat-banner">
                  尚未添加任何脚本。可点击上方「新建脚本」或直接导入内置示例（如夜间切 DoH、开发域名延长 TTL、Webhook 推送）。
                </div>
              ) : (
                <div className="plat-script-list">
                  {hooksCfg.scripts.map((s) => (
                    <button
                      key={s.id}
                      type="button"
                      className={`plat-script-item${s.id === selectedScriptId ? " active" : ""}`}
                      onClick={() => setSelectedScriptId(s.id)}
                    >
                      <div style={{ minWidth: 0 }}>
                        <strong style={{ fontSize: 13 }}>{s.name}</strong>
                        <div style={{ fontSize: 12, color: "var(--muted)", marginTop: 2 }}>
                          阶段：{s.stage === "pre" ? "请求前" : s.stage === "post" ? "响应后" : "双向"} ·{" "}
                          {s.enabled ? "已启用" : "已暂停"}
                        </div>
                      </div>
                      <span className={`pill ${s.enabled ? "pill-positive" : ""}`}>
                        {s.enabled ? "ON" : "OFF"}
                      </span>
                    </button>
                  ))}
                </div>
              )}

              {selectedScript && (
                <>
                  <div className="plat-grid-2">
                    <label className="plat-field">
                      <span>脚本名称</span>
                      <input
                        type="text"
                        value={selectedScript.name}
                        onChange={(e) => updateSelectedScript({ name: e.target.value })}
                      />
                    </label>
                    <label className="plat-field">
                      <span>执行阶段</span>
                      <select
                        value={selectedScript.stage}
                        onChange={(e) =>
                          updateSelectedScript({ stage: e.target.value as HookStage })
                        }
                      >
                        <option value="pre">请求前 (on_request)</option>
                        <option value="post">响应后 (on_response)</option>
                        <option value="both">双向 (on_request + on_response)</option>
                      </select>
                    </label>
                  </div>
                  <label style={{ display: "inline-flex", alignItems: "center", gap: 8, fontSize: 13 }}>
                    <input
                      type="checkbox"
                      checked={selectedScript.enabled}
                      onChange={(e) => updateSelectedScript({ enabled: e.target.checked })}
                    />
                    <span>启用该脚本</span>
                  </label>
                  <label className="plat-field">
                    <span>
                      Rhai 脚本代码（内置函数：<code>domain_matches</code> · <code>hour_in_range</code> · <code>in_time_range</code> · <code>has_ip_prefix</code>）
                    </span>
                    <textarea
                      className="plat-code"
                      value={selectedScript.code}
                      onChange={(e) => updateSelectedScript({ code: e.target.value })}
                      spellCheck={false}
                    />
                  </label>
                </>
              )}
            </div>

            <div className="panel" style={{ display: "grid", gap: 12, alignContent: "start" }}>
              <h2 style={{ margin: 0, fontSize: 15 }}>沙盒试运行（不影响真实流量）</h2>
              <div className="plat-grid-2">
                <label className="plat-field">
                  <span>模拟域名 (ctx.domain)</span>
                  <input
                    type="text"
                    value={testDomain}
                    onChange={(e) => setTestDomain(e.target.value)}
                  />
                </label>
                <label className="plat-field">
                  <span>记录类型 (ctx.qtype)</span>
                  <select value={testQtype} onChange={(e) => setTestQtype(e.target.value)}>
                    <option value="A">A</option>
                    <option value="AAAA">AAAA</option>
                    <option value="HTTPS">HTTPS</option>
                  </select>
                </label>
                <label className="plat-field">
                  <span>模拟进程 (ctx.process)</span>
                  <input
                    type="text"
                    value={testProcess}
                    onChange={(e) => setTestProcess(e.target.value)}
                  />
                </label>
                <label className="plat-field">
                  <span>模拟小时 0-23 (ctx.hour)</span>
                  <input
                    type="number"
                    min={0}
                    max={23}
                    value={testHour}
                    onChange={(e) => setTestHour(e.target.value)}
                  />
                </label>
              </div>
              <label className="plat-field">
                <span>模拟应答 IP（响应后阶段用，逗号分隔）</span>
                <input
                  type="text"
                  value={testIps}
                  onChange={(e) => setTestIps(e.target.value)}
                />
              </label>
              <div className="plat-row">
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busy || !selectedScript}
                  onClick={() => void handleTestHook()}
                >
                  <Play size={14} />
                  <span>在沙盒中试运行</span>
                </button>
              </div>

              {testResult && (
                <div className={testResult.ok ? "plat-ok" : "plat-err"}>
                  <div>
                    <strong>
                      {testResult.ok ? "试运行通过" : "执行失败"} · 阶段 {testResult.stage} · 耗时{" "}
                      {testResult.elapsedUs} μs
                    </strong>
                  </div>
                  {testResult.error ? (
                    <div style={{ marginTop: 6 }} className="plat-mono">
                      {testResult.error}
                    </div>
                  ) : (
                    <div style={{ marginTop: 6, display: "grid", gap: 4 }}>
                      <div>动作 (action)：<code>{testResult.action}</code></div>
                      {testResult.upstream && <div>切换上游 (upstream)：<code>{testResult.upstream}</code></div>}
                      {testResult.redirectIp && <div>静态重定向 IP：<code>{testResult.redirectIp}</code></div>}
                      {testResult.overrideTtl != null && <div>改写 TTL：<code>{testResult.overrideTtl}s</code></div>}
                      {testResult.tag && <div>日志标签：<code>{testResult.tag}</code></div>}
                      {testResult.webhookEvent && <div>Webhook 事件预览：<code>{testResult.webhookEvent}</code></div>}
                    </div>
                  )}
                </div>
              )}

              <h3 style={{ margin: "6px 0 0", fontSize: 14 }}>近期钩子命中记录</h3>
              <div style={{ maxHeight: 220, overflow: "auto" }}>
                <table className="plat-table">
                  <thead>
                    <tr>
                      <th>时间</th>
                      <th>脚本</th>
                      <th>域名</th>
                      <th>结果</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(hooksStatus?.recentEvents ?? []).length === 0 ? (
                      <tr>
                        <td colSpan={4} style={{ color: "var(--muted)", textAlign: "center" }}>
                          暂无命中记录（开启本地代理并启用脚本后自动记录）
                        </td>
                      </tr>
                    ) : (
                      (hooksStatus?.recentEvents ?? []).map((ev, i) => (
                        <tr key={i}>
                          <td className="plat-mono">{fmtTime(ev.timestamp).slice(11)}</td>
                          <td>{ev.scriptName}</td>
                          <td className="plat-mono">{ev.domain}</td>
                          <td style={{ color: ev.isError ? "var(--negative)" : undefined }}>
                            {ev.outcome}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </>
      )}

      {/* ────────────────── TAB 2: End-to-End Encrypted Sync ────────────────── */}
      {subTab === "sync" && (
        <>
          <div className="panel" style={{ display: "grid", gap: 14 }}>
            <div className="plat-between">
              <div>
                <h2 style={{ margin: 0, fontSize: 16 }}>端到端加密配置同步（零知识）</h2>
                <p className="plat-sub">
                  同步范围：自定义预设、Hosts 分组、Wi-Fi 自动切换规则、进程策略、过滤规则/订阅、Rhai 脚本与偏好设置。
                </p>
              </div>
              <button
                type="button"
                className="btn"
                onClick={() => setShowSecrets((v) => !v)}
              >
                {showSecrets ? <EyeOff size={14} /> : <Eye size={14} />}
                <span>{showSecrets ? "隐藏密钥" : "显示密钥"}</span>
              </button>
            </div>

            <div className="plat-banner">
              <strong>安全承诺：</strong>所有配置在本地先 Gzip 压缩，再用您设定的同步口令通过{" "}
              <code>PBKDF2-HMAC-SHA256 (210,000 次)</code> 派生密钥并执行{" "}
              <code>AES-256-GCM</code> 认证加密，远端仅存放密文。本机保存的 Token、密码与口令均经{" "}
              <strong>Windows DPAPI</strong> 加密保护，且每次拉取覆盖前都会自动创建本地还原点。
            </div>

            <div className="plat-grid-2">
              <label className="plat-field">
                <span>同步后端类型</span>
                <select
                  value={syncCfg.provider}
                  onChange={(e) =>
                    setSyncCfg({ ...syncCfg, provider: e.target.value as SyncProvider })
                  }
                >
                  <option value="webdav">WebDAV（坚果云 / Nextcloud / Alist / 群晖）</option>
                  <option value="git">Git 仓库（GitHub / Gitea Contents API）</option>
                  <option value="s3">S3 兼容存储（Cloudflare R2 / AWS S3 / MinIO / OSS）</option>
                </select>
              </label>

              <label className="plat-field">
                <span>端到端加密口令（多台设备填写同一口令，至少 6 位）</span>
                <input
                  type={showSecrets ? "text" : "password"}
                  placeholder="请输入用于本地加解密的口令"
                  value={syncCfg.passphrase}
                  onChange={(e) => setSyncCfg({ ...syncCfg, passphrase: e.target.value })}
                />
              </label>
            </div>

            {syncCfg.provider === "webdav" && (
              <div className="plat-grid-2">
                <label className="plat-field" style={{ gridColumn: "1 / -1" }}>
                  <span>WebDAV 目标文件完整 URL</span>
                  <input
                    type="text"
                    placeholder="https://dav.jianguoyun.com/dav/RustDNS/rustdns-sync.enc.json"
                    value={syncCfg.webdavUrl}
                    onChange={(e) => setSyncCfg({ ...syncCfg, webdavUrl: e.target.value })}
                  />
                </label>
                <label className="plat-field">
                  <span>用户名</span>
                  <input
                    type="text"
                    value={syncCfg.webdavUser}
                    onChange={(e) => setSyncCfg({ ...syncCfg, webdavUser: e.target.value })}
                  />
                </label>
                <label className="plat-field">
                  <span>应用专用密码</span>
                  <input
                    type={showSecrets ? "text" : "password"}
                    value={syncCfg.webdavPassword}
                    onChange={(e) => setSyncCfg({ ...syncCfg, webdavPassword: e.target.value })}
                  />
                </label>
              </div>
            )}

            {syncCfg.provider === "git" && (
              <div className="plat-grid-2">
                <label className="plat-field">
                  <span>Git API 地址</span>
                  <input
                    type="text"
                    placeholder="https://api.github.com"
                    value={syncCfg.gitApiBase}
                    onChange={(e) => setSyncCfg({ ...syncCfg, gitApiBase: e.target.value })}
                  />
                </label>
                <label className="plat-field">
                  <span>私有仓库（owner/repo）</span>
                  <input
                    type="text"
                    placeholder="yourname/rustdns-sync-private"
                    value={syncCfg.gitRepo}
                    onChange={(e) => setSyncCfg({ ...syncCfg, gitRepo: e.target.value })}
                  />
                </label>
                <label className="plat-field">
                  <span>分支名</span>
                  <input
                    type="text"
                    value={syncCfg.gitBranch}
                    onChange={(e) => setSyncCfg({ ...syncCfg, gitBranch: e.target.value })}
                  />
                </label>
                <label className="plat-field">
                  <span>文件路径</span>
                  <input
                    type="text"
                    value={syncCfg.gitFilePath}
                    onChange={(e) => setSyncCfg({ ...syncCfg, gitFilePath: e.target.value })}
                  />
                </label>
                <label className="plat-field" style={{ gridColumn: "1 / -1" }}>
                  <span>Personal Access Token (需 repo / contents:write 权限)</span>
                  <input
                    type={showSecrets ? "text" : "password"}
                    placeholder="github_pat_..."
                    value={syncCfg.gitToken}
                    onChange={(e) => setSyncCfg({ ...syncCfg, gitToken: e.target.value })}
                  />
                </label>
              </div>
            )}

            {syncCfg.provider === "s3" && (
              <div className="plat-grid-2">
                <label className="plat-field">
                  <span>S3 Endpoint URL</span>
                  <input
                    type="text"
                    placeholder="https://<account>.r2.cloudflarestorage.com"
                    value={syncCfg.s3Endpoint}
                    onChange={(e) => setSyncCfg({ ...syncCfg, s3Endpoint: e.target.value })}
                  />
                </label>
                <label className="plat-field">
                  <span>Region（Cloudflare R2 填 auto）</span>
                  <input
                    type="text"
                    value={syncCfg.s3Region}
                    onChange={(e) => setSyncCfg({ ...syncCfg, s3Region: e.target.value })}
                  />
                </label>
                <label className="plat-field">
                  <span>Bucket 名称</span>
                  <input
                    type="text"
                    value={syncCfg.s3Bucket}
                    onChange={(e) => setSyncCfg({ ...syncCfg, s3Bucket: e.target.value })}
                  />
                </label>
                <label className="plat-field">
                  <span>Object Key（文件路径）</span>
                  <input
                    type="text"
                    value={syncCfg.s3ObjectKey}
                    onChange={(e) => setSyncCfg({ ...syncCfg, s3ObjectKey: e.target.value })}
                  />
                </label>
                <label className="plat-field">
                  <span>Access Key ID</span>
                  <input
                    type="text"
                    value={syncCfg.s3AccessKey}
                    onChange={(e) => setSyncCfg({ ...syncCfg, s3AccessKey: e.target.value })}
                  />
                </label>
                <label className="plat-field">
                  <span>Secret Access Key</span>
                  <input
                    type={showSecrets ? "text" : "password"}
                    value={syncCfg.s3SecretKey}
                    onChange={(e) => setSyncCfg({ ...syncCfg, s3SecretKey: e.target.value })}
                  />
                </label>
              </div>
            )}

            <div className="plat-between">
              <div className="plat-row">
                <button type="button" className="btn" disabled={busy} onClick={() => void handleSaveSync()}>
                  <Save size={14} />
                  <span>保存配置</span>
                </button>
                <button type="button" className="btn" disabled={busy} onClick={() => void handleTestSync()}>
                  <RefreshCw size={14} />
                  <span>测试连接</span>
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busy}
                  onClick={() => void handlePushSync()}
                >
                  <Upload size={14} />
                  <span>加密上传到云端</span>
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={busy}
                  onClick={() => void handlePullPreview()}
                >
                  <Download size={14} />
                  <span>拉取并预览差异</span>
                </button>
              </div>
              {syncCfg.lastSyncAt && (
                <small style={{ color: "var(--muted)" }}>
                  上次同步：{fmtTime(syncCfg.lastSyncAt)}（{syncCfg.lastSyncMessage ?? syncCfg.lastSyncDirection}）
                </small>
              )}
            </div>

            {syncMsg && (
              <div className={syncMsg.kind === "ok" ? "plat-ok" : "plat-err"}>{syncMsg.text}</div>
            )}

            {pullPreview && (
              <div className="plat-card">
                <div className="plat-between">
                  <div>
                    <h3>远端同步包预览（来源：{pullPreview.remote.deviceName}）</h3>
                    <small style={{ color: "var(--muted)" }}>
                      更新时间：{fmtTime(pullPreview.updatedAt)} · SHA-256：{pullPreview.sha256.slice(0, 16)}…
                    </small>
                  </div>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={busy}
                    onClick={() => void handlePullApply()}
                  >
                    <CheckCircle2 size={14} />
                    <span>确认拉取并应用（自动备份本机）</span>
                  </button>
                </div>
                <table className="plat-table">
                  <thead>
                    <tr>
                      <th>配置项</th>
                      <th>当前本机</th>
                      <th>远端密文包</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr><td>自定义预设</td><td>{pullPreview.local.customPresets}</td><td>{pullPreview.remote.customPresets}</td></tr>
                    <tr><td>Hosts 分组</td><td>{pullPreview.local.hostsGroups}</td><td>{pullPreview.remote.hostsGroups}</td></tr>
                    <tr><td>Wi-Fi 场景规则</td><td>{pullPreview.local.networkRules}</td><td>{pullPreview.remote.networkRules}</td></tr>
                    <tr><td>应用进程策略</td><td>{pullPreview.local.appPolicies}</td><td>{pullPreview.remote.appPolicies}</td></tr>
                    <tr><td>代理过滤规则</td><td>{pullPreview.local.proxyBlockRules}</td><td>{pullPreview.remote.proxyBlockRules}</td></tr>
                    <tr><td>Rhai 脚本钩子</td><td>{pullPreview.local.hookScripts}</td><td>{pullPreview.remote.hookScripts}</td></tr>
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="panel" style={{ display: "grid", gap: 10 }}>
            <h2 style={{ margin: 0, fontSize: 15 }}>本地配置还原点（同步 / 模板 / 导入前自动留存，最多 10 份）</h2>
            <table className="plat-table">
              <thead>
                <tr>
                  <th>创建时间</th>
                  <th>备份原因</th>
                  <th>包含条目</th>
                  <th style={{ textAlign: "right" }}>操作</th>
                </tr>
              </thead>
              <tbody>
                {backups.length === 0 ? (
                  <tr>
                    <td colSpan={4} style={{ color: "var(--muted)", textAlign: "center" }}>
                      暂无还原点（套用模板、拉取同步或导入分享包前将自动创建）
                    </td>
                  </tr>
                ) : (
                  backups.map((b) => (
                    <tr key={b.id}>
                      <td className="plat-mono">{fmtTime(b.createdAt)}</td>
                      <td>{b.reason}</td>
                      <td>
                        预设 {b.summary.customPresets} · Hosts {b.summary.hostsGroups} · 规则 {b.summary.networkRules} · 脚本 {b.summary.hookScripts}
                      </td>
                      <td style={{ textAlign: "right" }}>
                        <button
                          type="button"
                          className="btn"
                          disabled={busy}
                          onClick={() => void handleRestoreBackup(b.id)}
                        >
                          <RotateCcw size={13} />
                          <span>一键还原</span>
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </>
      )}

      {/* ────────────────── TAB 3: Templates, Sanitized Share & Rollback Drill ────────────────── */}
      {subTab === "share" && (
        <>
          <div className="panel" style={{ display: "grid", gap: 12 }}>
            <div>
              <h2 style={{ margin: 0, fontSize: 16 }}>新手一键场景模板</h2>
              <p className="plat-sub">
                套用模板前自动备份您的当前完整配置，随时可在「加密同步 → 本地配置还原点」中一键回滚。
              </p>
            </div>
            <div className="plat-grid-3">
              {templates.map((tpl) => (
                <div key={tpl.id} className="plat-card">
                  <div className="plat-between">
                    <h3>{tpl.name}</h3>
                    <span className="pill pill-accent">{tpl.badge}</span>
                  </div>
                  <p className="plat-sub" style={{ margin: 0 }}>{tpl.subtitle}</p>
                  <ul className="plat-list">
                    {tpl.highlights.map((h, i) => (
                      <li key={i}>{h}</li>
                    ))}
                  </ul>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={busy}
                    onClick={() => void handleApplyTemplate(tpl.id)}
                  >
                    <Sparkles size={14} />
                    <span>一键套用此模板</span>
                  </button>
                </div>
              ))}
            </div>
          </div>

          <div className="plat-grid-2">
            <div className="panel" style={{ display: "grid", gap: 12, alignContent: "start" }}>
              <h2 style={{ margin: 0, fontSize: 15 }}>一键脱敏导出配置分享包</h2>
              <label className="plat-field">
                <span>分享包标题</span>
                <input
                  type="text"
                  value={shareTitle}
                  onChange={(e) => setShareTitle(e.target.value)}
                />
              </label>
              <label className="plat-field">
                <span>简介说明</span>
                <input
                  type="text"
                  value={shareDesc}
                  onChange={(e) => setShareDesc(e.target.value)}
                />
              </label>
              <div className="plat-row">
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busy}
                  onClick={() => void handleExportShare()}
                >
                  <Share2 size={14} />
                  <span>生成脱敏分享包</span>
                </button>
                {exportedShare && (
                  <>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => {
                        void navigator.clipboard.writeText(exportedShare.json);
                        onToast("ok", "已复制脱敏配置 JSON 到剪贴板");
                      }}
                    >
                      <Copy size={13} />
                      <span>复制 JSON</span>
                    </button>
                    <button type="button" className="btn" onClick={handleDownloadShare}>
                      <Download size={13} />
                      <span>保存 .json</span>
                    </button>
                  </>
                )}
              </div>

              {exportedShare && (
                <>
                  <div className="plat-ok">
                    <strong>脱敏审计报告：</strong>
                    <ul className="plat-list" style={{ marginTop: 6, color: "inherit" }}>
                      {exportedShare.meta.redaction.notes.map((n, i) => (
                        <li key={i}>{n}</li>
                      ))}
                    </ul>
                  </div>
                  <textarea
                    className="plat-code"
                    readOnly
                    value={exportedShare.json}
                    style={{ minHeight: 140 }}
                  />
                </>
              )}
            </div>

            <div className="panel" style={{ display: "grid", gap: 12, alignContent: "start" }}>
              <h2 style={{ margin: 0, fontSize: 15 }}>导入社区配置分享包</h2>
              <label className="plat-field">
                <span>粘贴 <code>rustdns-share-v1</code> JSON 文本</span>
                <textarea
                  className="plat-code"
                  placeholder='{"format": "rustdns-share-v1", ...}'
                  value={importText}
                  onChange={(e) => {
                    setImportText(e.target.value);
                    setImportPreview(null);
                  }}
                  style={{ minHeight: 160 }}
                />
              </label>
              <div className="plat-row">
                <button
                  type="button"
                  className="btn"
                  disabled={busy || !importText.trim()}
                  onClick={() => void handlePreviewImport()}
                >
                  <span>校验并预览</span>
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busy || !importPreview}
                  onClick={() => void handleApplyImport()}
                >
                  <CheckCircle2 size={14} />
                  <span>导入并套用（自动备份）</span>
                </button>
              </div>
              {importPreview && (
                <div className="plat-card">
                  <strong>{importPreview.title}</strong>
                  <small style={{ color: "var(--muted)" }}>{importPreview.description}</small>
                  <div style={{ fontSize: 12.5 }}>
                    自定义预设：{importPreview.bundle.customPresets.length} · Hosts 分组：
                    {importPreview.bundle.hostsGroups.length} · 过滤规则：
                    {importPreview.bundle.proxyConfig?.blockRules?.length ?? 0} · Rhai 脚本：
                    {importPreview.bundle.hooksConfig?.scripts?.length ?? 0}
                  </div>
                </div>
              )}
            </div>
          </div>

          <div className="panel" style={{ display: "grid", gap: 12 }}>
            <div className="plat-between">
              <div>
                <h2 style={{ margin: 0, fontSize: 16 }}>安全回滚与防护链路演练</h2>
                <p className="plat-sub">
                  一键无损演练全量快照序列化、AES-256-GCM 篡改拒绝、Rhai 死循环沙盒熔断、配置脱敏防泄漏与网卡 DNS 回滚通道就绪状态。
                </p>
              </div>
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy}
                onClick={() => void handleRunDrill()}
              >
                <ShieldCheck size={14} />
                <span>运行安全回滚演练</span>
              </button>
            </div>

            {drillReport && (
              <>
                <div className={drillReport.allPassed ? "plat-ok" : "plat-err"}>
                  <strong>
                    {drillReport.allPassed ? "全部安全演练项通过" : "部分演练项未通过"} · 总耗时{" "}
                    {drillReport.totalElapsedMs} ms · 执行于 {fmtTime(drillReport.executedAt)}
                  </strong>
                </div>
                <table className="plat-table">
                  <thead>
                    <tr>
                      <th>状态</th>
                      <th>演练项目</th>
                      <th>耗时</th>
                      <th>校验细节</th>
                    </tr>
                  </thead>
                  <tbody>
                    {drillReport.steps.map((st) => (
                      <tr key={st.id}>
                        <td>
                          {st.passed ? (
                            <span className="pill pill-positive" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                              <CheckCircle2 size={12} /> 通过
                            </span>
                          ) : (
                            <span className="pill pill-negative" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                              <XCircle size={12} /> 失败
                            </span>
                          )}
                        </td>
                        <td><strong>{st.title}</strong></td>
                        <td className="plat-mono">{st.elapsedMs} ms</td>
                        <td>{st.detail}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </>
            )}
          </div>
        </>
      )}
    </div>
  );
}
