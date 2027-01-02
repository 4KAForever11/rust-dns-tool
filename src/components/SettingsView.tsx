import { Cpu, RefreshCw, Save, ShieldAlert, Sparkles, Trash2 } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { BENCHMARK_SCENARIOS } from "../lib/format";
import type { Dict } from "../lib/i18n";
import type {
  AppSettings,
  BenchmarkScenario,
  SystemEnvInfo,
  ThemeMode,
} from "../types/dns";

type OptionalModuleState = {
  id: string;
  name: string;
  active: boolean;
  loadedInMemory: boolean;
  detail: string;
};

type RuntimeBudgetSnapshot = {
  workingSetMb: number;
  privateBytesMb: number;
  cpuPercent: number;
  memoryBudgetMb: number;
  cpuBudgetPct: number;
  withinMemoryBudget: boolean;
  withinCpuBudget: boolean;
  modules: OptionalModuleState[];
};

type IdleReleaseOutcome = {
  beforeWorkingSetMb: number;
  afterWorkingSetMb: number;
  releasedItems: string[];
  trimmedWorkingSet: boolean;
};

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

interface SettingsViewProps {
  dict: Dict;
  settings: AppSettings;
  env: SystemEnvInfo | null;
  onChangeLang: (lang: "zh" | "en") => void;
  onSaveSettings: (next: AppSettings) => Promise<void>;
  onClearCache: () => Promise<void>;
  onElevate: () => void;
}

export function SettingsView({
  dict,
  settings,
  env,
  onChangeLang,
  onSaveSettings,
  onClearCache,
  onElevate,
}: SettingsViewProps) {
  const isEn = settings.language === "en";
  const [draft, setDraft] = useState<AppSettings>(settings);
  const [saving, setSaving] = useState(false);
  const [budget, setBudget] = useState<RuntimeBudgetSnapshot | null>(null);
  const [trimming, setTrimming] = useState(false);
  const [trimMsg, setTrimMsg] = useState<string | null>(null);

  useEffect(() => {
    setDraft(settings);
  }, [settings]);

  const loadBudget = useCallback(async () => {
    if (!isTauriRuntime()) return;
    try {
      const snap = await invoke<RuntimeBudgetSnapshot>("get_runtime_budget");
      setBudget(snap);
    } catch {
      // ignore in non-tauri preview
    }
  }, []);

  useEffect(() => {
    void loadBudget();
    const timer = window.setInterval(() => void loadBudget(), 4000);
    return () => window.clearInterval(timer);
  }, [loadBudget]);

  const handleReleaseIdle = async () => {
    if (!isTauriRuntime()) return;
    setTrimming(true);
    setTrimMsg(null);
    try {
      const res = await invoke<IdleReleaseOutcome>("release_idle_memory");
      setTrimMsg(
        `工作集 ${res.beforeWorkingSetMb.toFixed(1)} MB → ${res.afterWorkingSetMb.toFixed(1)} MB` +
          (res.releasedItems.length ? `（${res.releasedItems.join("；")}）` : ""),
      );
      await loadBudget();
    } catch (e) {
      setTrimMsg(`释放失败：${String(e)}`);
    } finally {
      setTrimming(false);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      await onSaveSettings(draft);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="sheet-inner">
      <div className="page-header">
        <div className="page-title-block">
          <h1 className="page-title">{dict.pageTitleSettings}</h1>
          <p className="page-subtitle">
            {env ? `${env.windowsVersion} · RustDNS v${env.appVersion}` : "RustDNS"}
          </p>
        </div>
        <div className="page-actions">
          <button
            type="button"
            className="btn"
            onClick={onClearCache}
          >
            <Trash2 />
            <span>{dict.clearCache}</span>
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={saving}
            onClick={handleSave}
          >
            <Save />
            <span>{dict.saveSettings}</span>
          </button>
        </div>
      </div>

      <form onSubmit={handleSave}>
        <section className="settings-section">
          <div className="settings-meta">
            <h2>{dict.sectionBenchmark}</h2>
            <p>{dict.sectionBenchmarkDesc}</p>
          </div>
          <div className="settings-panel">
            <div className="form-grid-2">
              <div className="field">
                <label htmlFor="set-scenario">默认测速场景包</label>
                <select
                  id="set-scenario"
                  value={draft.benchmark.scenario}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      benchmark: {
                        ...draft.benchmark,
                        scenario: e.target.value as BenchmarkScenario,
                      },
                    })
                  }
                >
                  {BENCHMARK_SCENARIOS.map((sc) => (
                    <option key={sc.id} value={sc.id}>
                      {sc.label} ({sc.domainsLabel})
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label htmlFor="set-domain">{dict.testDomainLabel}</label>
                <input
                  id="set-domain"
                  className="mono"
                  value={draft.benchmark.testDomain}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      benchmark: { ...draft.benchmark, testDomain: e.target.value },
                    })
                  }
                />
              </div>
              <div className="field">
                <label htmlFor="set-rounds">{dict.roundsLabel} (1–100)</label>
                <input
                  id="set-rounds"
                  type="number"
                  min={1}
                  max={100}
                  className="mono"
                  value={draft.benchmark.rounds}
                  onChange={(e) => {
                    const r = Math.max(1, Math.min(100, Number(e.target.value) || 10));
                    const precisionMode =
                      r >= 80
                        ? "deep"
                        : r >= 25
                        ? "precise"
                        : r >= 8
                        ? "standard"
                        : "fast";
                    setDraft({
                      ...draft,
                      benchmark: {
                        ...draft.benchmark,
                        rounds: r,
                        precisionMode,
                      },
                    });
                  }}
                />
              </div>
              <div className="field">
                <label htmlFor="set-timeout">{dict.timeoutLabel}</label>
                <input
                  id="set-timeout"
                  type="number"
                  min={300}
                  max={10000}
                  step={100}
                  className="mono"
                  value={draft.benchmark.timeoutMs}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      benchmark: {
                        ...draft.benchmark,
                        timeoutMs: Math.max(300, Math.min(10000, Number(e.target.value) || 1500)),
                      },
                    })
                  }
                />
              </div>
              <div className="field">
                <label htmlFor="set-conc">{dict.concurrencyLabel}</label>
                <input
                  id="set-conc"
                  type="number"
                  min={1}
                  max={64}
                  className="mono"
                  value={draft.benchmark.concurrency}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      benchmark: {
                        ...draft.benchmark,
                        concurrency: Math.max(1, Math.min(64, Number(e.target.value) || 24)),
                      },
                    })
                  }
                />
              </div>
            </div>
            <div className="switch-row">
              <span className="switch-label">
                防缓存冷测（附带随机子域，绕过递归 DNS 内存缓存）
              </span>
              <button
                type="button"
                role="switch"
                className="toggle"
                aria-checked={draft.benchmark.antiCache}
                onClick={() =>
                  setDraft({
                    ...draft,
                    benchmark: {
                      ...draft.benchmark,
                      antiCache: !draft.benchmark.antiCache,
                    },
                  })
                }
              />
            </div>
            <div className="switch-row">
              <span className="switch-label">
                CDN 调度质量校验（对解析 IP 并发测试 TCP:443 建连延迟与污染判定）
              </span>
              <button
                type="button"
                role="switch"
                className="toggle"
                aria-checked={draft.benchmark.checkCdnTcp443}
                onClick={() =>
                  setDraft({
                    ...draft,
                    benchmark: {
                      ...draft.benchmark,
                      checkCdnTcp443: !draft.benchmark.checkCdnTcp443,
                    },
                  })
                }
              />
            </div>
          </div>
        </section>

        <section className="settings-section">
          <div className="settings-meta">
            <h2>{dict.sectionBehavior}</h2>
            <p>{dict.sectionBehaviorDesc}</p>
          </div>
          <div className="settings-panel">
            <div className="switch-row">
              <span className="switch-label">
                Auto-Profile 场景自动切换（按 Wi-Fi SSID / 网关 MAC / 内网后缀自动切 DNS）
              </span>
              <button
                type="button"
                role="switch"
                className="toggle"
                aria-checked={draft.automationEnabled}
                onClick={() =>
                  setDraft({
                    ...draft,
                    automationEnabled: !draft.automationEnabled,
                  })
                }
              />
            </div>
            <div className="switch-row">
              <span className="switch-label">
                Safe Apply 安全切换（应用后立即探活连通性，15 秒未确认或失败自动回滚）
              </span>
              <button
                type="button"
                role="switch"
                className="toggle"
                aria-checked={draft.safeApplyEnabled}
                onClick={() =>
                  setDraft({
                    ...draft,
                    safeApplyEnabled: !draft.safeApplyEnabled,
                  })
                }
              />
            </div>
            <div className="switch-row">
              <span className="switch-label">{dict.autoFlushLabel}</span>
              <button
                type="button"
                role="switch"
                className="toggle"
                aria-checked={draft.autoFlushCache}
                onClick={() =>
                  setDraft({ ...draft, autoFlushCache: !draft.autoFlushCache })
                }
              />
            </div>
            <div className="switch-row">
              <span className="switch-label">{dict.autoBackupLabel}</span>
              <button
                type="button"
                role="switch"
                className="toggle"
                aria-checked={draft.autoBackupBeforeApply}
                onClick={() =>
                  setDraft({
                    ...draft,
                    autoBackupBeforeApply: !draft.autoBackupBeforeApply,
                  })
                }
              />
            </div>
            <div className="switch-row">
              <span className="switch-label">{dict.minimizeTrayLabel}</span>
              <button
                type="button"
                role="switch"
                className="toggle"
                aria-checked={draft.minimizeToTray}
                onClick={() =>
                  setDraft({ ...draft, minimizeToTray: !draft.minimizeToTray })
                }
              />
            </div>
            <div className="field" style={{ paddingTop: 6 }}>
              <label htmlFor="set-doh-fallback">
                Windows 11 DoH 加密回退策略
              </label>
              <select
                id="set-doh-fallback"
                value={draft.dohAllowFallback ? "fallback" : "strict"}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    dohAllowFallback: e.target.value === "fallback",
                  })
                }
              >
                <option value="fallback">
                  允许回退明文 UDP（推荐，防止 443 被拦截的校园网/企业网断网）
                </option>
                <option value="strict">
                  严格加密模式（禁止回退明文，仅走 DoH 加密通道）
                </option>
              </select>
            </div>
          </div>
        </section>

        <section className="settings-section">
          <div className="settings-meta">
            <h2>{dict.sectionAppearance}</h2>
            <p>{dict.sectionAppearanceDesc}</p>
          </div>
          <div className="settings-panel">
            <div className="form-grid-2">
              <div className="field">
                <label htmlFor="set-theme">主题</label>
                <select
                  id="set-theme"
                  value={draft.theme}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      theme: e.target.value as ThemeMode,
                    })
                  }
                >
                  <option value="system">{dict.themeSystem}</option>
                  <option value="light">{dict.themeLight}</option>
                  <option value="dark">{dict.themeDark}</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="set-lang">{isEn ? "Interface Language / 界面语言" : "界面语言 / Language"}</label>
                <select
                  id="set-lang"
                  value={draft.language}
                  onChange={(e) => {
                    const nextLang = e.target.value as "zh" | "en";
                    setDraft({
                      ...draft,
                      language: nextLang,
                    });
                    onChangeLang(nextLang);
                  }}
                >
                  <option value="zh">简体中文 (默认)</option>
                  <option value="en">English</option>
                </select>
              </div>
            </div>
          </div>
        </section>

        <section className="settings-section">
          <div className="settings-meta">
            <h2>{dict.envInfoTitle}</h2>
            <p>权限状态、系统原生 DoH 支持与常用键盘快捷键。</p>
          </div>
          <div className="settings-panel">
            <div className="kv-list">
              <div className="kv-row">
                <span className="kv-key">操作系统</span>
                <span className="kv-val">{env?.windowsVersion ?? "—"}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">管理员权限</span>
                <span className="kv-val">
                  {env?.isAdmin ? "已授权 (可写入 DNS)" : "未授权 (仅测速与诊断)"}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Windows 原生 DoH 模板写入</span>
                <span className="kv-val">
                  {env?.dohSupported
                    ? "支持 (Windows 11 Build ≥ 22000)"
                    : "仅测速与诊断 (需 Windows 11 原生写入)"}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-key">开始测速 / 应用最优 / 刷新缓存</span>
                <span className="kv-val">
                  <span className="kbd">F5</span>{" "}
                  <span className="kbd">Ctrl+B</span>{" "}
                  <span className="kbd">Ctrl+F</span>
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-key">恢复 DHCP / 命令面板 / 刷新网卡</span>
                <span className="kv-val">
                  <span className="kbd">Ctrl+R</span>{" "}
                  <span className="kbd">Ctrl+K</span>{" "}
                  <span className="kbd">Ctrl+Shift+R</span>
                </span>
              </div>
            </div>
            {env && !env.isAdmin && (
              <div>
                <button type="button" className="btn" onClick={onElevate}>
                  <ShieldAlert />
                  <span>{dict.elevateAction}</span>
                </button>
              </div>
            )}
          </div>
        </section>

        <section className="settings-section">
          <div className="settings-meta">
            <h2>{isEn ? "Resource Budget & On-Demand Modules" : "资源预算与按需模块"}</h2>
            <p>
              {isEn
                ? "Heavy modules (WFP/GeoIP, Local Proxy, SQLite logs, Threat Baseline, Rhai Hooks) load strictly on demand. Idle budget target: Rust backend RAM < 30 MB, CPU < 1%."
                : "重能力（WFP/GeoIP、本地代理、SQLite 明细、行为基线、Rhai 钩子）全部按需加载，常驻目标：Rust 后端内存 < 30 MB、日常 CPU < 1%。"}
            </p>
          </div>
          <div className="settings-panel" style={{ display: "grid", gap: 12 }}>
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 10,
                flexWrap: "wrap",
              }}
            >
              <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center" }}>
                <span className={`pill ${budget?.withinMemoryBudget ?? true ? "pill-positive" : "pill-warning"}`}>
                  <Cpu size={12} style={{ marginRight: 4 }} />
                  {isEn ? "Backend RAM:" : "后端内存："}{" "}
                  {budget ? `${budget.privateBytesMb.toFixed(1)} MB (WS ${budget.workingSetMb.toFixed(1)} MB)` : "—"} / 30 MB
                </span>
                <span className={`pill ${budget?.withinCpuBudget ?? true ? "pill-positive" : "pill-warning"}`}>
                  {isEn ? "Backend CPU:" : "后端 CPU："}{" "}
                  {budget ? `${budget.cpuPercent.toFixed(2)}%` : "—"} / 1.0%
                </span>
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <button
                  type="button"
                  className="btn"
                  onClick={() => void loadBudget()}
                >
                  <RefreshCw size={13} />
                  <span>{isEn ? "Refresh" : "刷新采样"}</span>
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={trimming}
                  onClick={() => void handleReleaseIdle()}
                >
                  <Sparkles size={13} />
                  <span>{trimming ? (isEn ? "Releasing…" : "释放中…") : isEn ? "Trim Idle Cache" : "释放空闲缓存"}</span>
                </button>
              </div>
            </div>
            {trimMsg && (
              <div style={{ fontSize: 12.5, color: "var(--muted)" }}>{trimMsg}</div>
            )}
            <div className="kv-list">
              {(budget?.modules ?? []).map((m) => (
                <div className="kv-row" key={m.id}>
                  <span className="kv-key">{m.name}</span>
                  <span className="kv-val" style={{ display: "inline-flex", alignItems: "center", gap: 8, flexWrap: "wrap", justifyContent: "flex-end" }}>
                    <span className={`pill ${m.active ? "pill-accent" : m.loadedInMemory ? "pill-warning" : "pill-positive"}`}>
                      {m.active
                        ? isEn ? "Active" : "运行中"
                        : m.loadedInMemory
                          ? isEn ? "Cached (Idle)" : "空闲已载入"
                          : isEn ? "Unloaded · 0 RAM" : "未加载 · 0 占用"}
                    </span>
                    <span style={{ fontSize: 12, color: "var(--muted)" }}>{m.detail}</span>
                  </span>
                </div>
              ))}
            </div>
          </div>
        </section>
      </form>
    </div>
  );
}
