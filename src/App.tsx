import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { BenchmarkView } from "./components/BenchmarkView";
import { DiagnosticsView } from "./components/DiagnosticsView";
import { PresetsView } from "./components/PresetsView";
import { SettingsView } from "./components/SettingsView";
import { Sidebar, type NavTab } from "./components/Sidebar";
import { ToastStack, type ToastMessage } from "./components/Toast";
import { TopBar } from "./components/TopBar";
import { api } from "./lib/api";
import { getDict } from "./lib/i18n";
import type {
  AdapterInfo,
  ApplyDnsRequest,
  AppSettings,
  BenchmarkResult,
  DnsPreset,
  DnsSnapshot,
  SystemEnvInfo,
} from "./types/dns";

const DEFAULT_SETTINGS: AppSettings = {
  theme: "light",
  language: "zh",
  benchmark: {
    testDomain: "www.baidu.com",
    rounds: 3,
    timeoutMs: 1500,
    concurrency: 24,
    queryType: "A",
  },
  minimizeToTray: false,
  autoFlushCache: true,
  autoBackupBeforeApply: true,
};

export function App() {
  const [activeTab, setActiveTab] = useState<NavTab>("benchmark");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [env, setEnv] = useState<SystemEnvInfo | null>(null);
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [adapters, setAdapters] = useState<AdapterInfo[]>([]);
  const [selectedAdapter, setSelectedAdapter] = useState<string>("");
  const [loadingAdapters, setLoadingAdapters] = useState(false);

  const [presets, setPresets] = useState<DnsPreset[]>([]);
  const [results, setResults] = useState<Record<string, BenchmarkResult>>({});
  const [snapshots, setSnapshots] = useState<DnsSnapshot[]>([]);

  const [searchQuery, setSearchQuery] = useState("");
  const [selectedPresetId, setSelectedPresetId] = useState<string | null>(null);

  const [benchmarking, setBenchmarking] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const [applying, setApplying] = useState(false);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const searchInputRef = useRef<HTMLInputElement>(null);
  const toastSeq = useRef(1);

  const dict = useMemo(() => getDict(settings.language), [settings.language]);

  const pushToast = useCallback((kind: ToastMessage["kind"], text: string) => {
    const id = toastSeq.current++;
    setToasts((prev) => [...prev.slice(-3), { id, kind, text }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4000);
  }, []);

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  // Apply light/dark theme to document root
  useEffect(() => {
    document.documentElement.setAttribute("data-theme", settings.theme);
  }, [settings.theme]);

  const loadAdapters = useCallback(async () => {
    setLoadingAdapters(true);
    try {
      const list = await api.listAdapters();
      setAdapters(list);
      setSelectedAdapter((prev) => {
        if (prev && list.some((a) => a.name === prev)) return prev;
        return list[0]?.name ?? "";
      });
    } catch (e) {
      pushToast("err", `读取网卡失败：${String(e)}`);
    } finally {
      setLoadingAdapters(false);
    }
  }, [pushToast]);

  // Initial hydration
  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const [sysEnv, appSettings, presetList, cacheMap, snapList] =
          await Promise.all([
            api.getSystemEnv(),
            api.getSettings(),
            api.listPresets(),
            api.getBenchmarkCache(),
            api.listSnapshots(),
          ]);
        if (!active) return;
        setEnv(sysEnv);
        setSettings(appSettings);
        setPresets(presetList);
        setResults(cacheMap);
        setSnapshots(snapList);
      } catch (e) {
        if (active) pushToast("err", `初始化失败：${String(e)}`);
      }
      if (active) {
        await loadAdapters();
      }
    })();
    return () => {
      active = false;
    };
  }, [loadAdapters, pushToast]);

  // Subscribe to streaming benchmark progress events from Rust backend
  useEffect(() => {
    let unlisten: (() => void) | null = null;
    api
      .onBenchmarkProgress((evt) => {
        setProgress({ done: evt.done, total: evt.total });
        setResults((prev) => ({
          ...prev,
          [evt.result.presetId]: evt.result,
        }));
      })
      .then((fn) => {
        unlisten = fn;
      });
    return () => {
      if (unlisten) unlisten();
    };
  }, []);

  const currentAdapter = useMemo(
    () => adapters.find((a) => a.name === selectedAdapter) ?? null,
    [adapters, selectedAdapter]
  );

  const handleStartBenchmark = useCallback(
    async (presetIds: string[]) => {
      if (benchmarking || presetIds.length === 0) return;
      setBenchmarking(true);
      setProgress({ done: 0, total: presetIds.length });
      try {
        const list = await api.startBenchmark(presetIds, settings.benchmark);
        setResults((prev) => {
          const next = { ...prev };
          for (const item of list) next[item.presetId] = item;
          return next;
        });
        const okCount = list.filter((r) => r.avgMs !== null).length;
        pushToast("ok", `测速完成：${okCount}/${list.length} 组 DNS 可达`);
      } catch (e) {
        pushToast("err", `测速失败：${String(e)}`);
      } finally {
        setBenchmarking(false);
        setProgress(null);
      }
    },
    [benchmarking, settings.benchmark, pushToast]
  );

  const handleCancelBenchmark = useCallback(async () => {
    await api.cancelBenchmark();
    setBenchmarking(false);
    setProgress(null);
    pushToast("info", "已停止当前测速任务");
  }, [pushToast]);

  const handleApplyRequest = useCallback(
    async (req: ApplyDnsRequest) => {
      setApplying(true);
      try {
        const outcome = await api.applyDns(req);
        pushToast(outcome.ok ? "ok" : "err", outcome.message);
        if (outcome.ok) {
          await loadAdapters();
          const snaps = await api.listSnapshots();
          setSnapshots(snaps);
        }
      } catch (e) {
        pushToast("err", `应用 DNS 失败：${String(e)}`);
      } finally {
        setApplying(false);
      }
    },
    [loadAdapters, pushToast]
  );

  const handleApplyPreset = useCallback(
    (preset: DnsPreset) => {
      if (!currentAdapter) return;
      const isPureIpv6 = preset.primary.includes(":");
      const req: ApplyDnsRequest = {
        adapterName: currentAdapter.name,
        ipv4Primary: isPureIpv6 ? null : preset.primary || null,
        ipv4Secondary: isPureIpv6 ? null : preset.secondary,
        ipv6Primary: isPureIpv6 ? preset.primary : preset.ipv6Primary,
        ipv6Secondary: isPureIpv6 ? preset.secondary : preset.ipv6Secondary,
        dohUrl: preset.protocol === "doh" ? preset.dohUrl : null,
        label: preset.name,
      };
      void handleApplyRequest(req);
    },
    [currentAdapter, handleApplyRequest]
  );

  const handleResetDhcp = useCallback(async () => {
    if (!currentAdapter) return;
    setApplying(true);
    try {
      const outcome = await api.resetDns(currentAdapter.name);
      pushToast(outcome.ok ? "ok" : "err", outcome.message);
      if (outcome.ok) {
        await loadAdapters();
        setSnapshots(await api.listSnapshots());
      }
    } catch (e) {
      pushToast("err", `恢复 DHCP 失败：${String(e)}`);
    } finally {
      setApplying(false);
    }
  }, [currentAdapter, loadAdapters, pushToast]);

  const handleFlushCache = useCallback(async () => {
    try {
      const outcome = await api.flushDnsCache();
      pushToast(outcome.ok ? "ok" : "err", outcome.message);
    } catch (e) {
      pushToast("err", `刷新缓存失败：${String(e)}`);
    }
  }, [pushToast]);

  const handleElevate = useCallback(async () => {
    try {
      const outcome = await api.relaunchAsAdmin();
      pushToast(outcome.ok ? "info" : "err", outcome.message);
    } catch (e) {
      pushToast("err", `提权失败：${String(e)}`);
    }
  }, [pushToast]);

  const handleSaveSettings = useCallback(
    async (next: AppSettings) => {
      try {
        const saved = await api.saveSettings(next);
        setSettings(saved);
        pushToast("ok", "设置已保存");
      } catch (e) {
        pushToast("err", `保存设置失败：${String(e)}`);
      }
    },
    [pushToast]
  );

  const handleToggleTheme = useCallback(() => {
    const next: AppSettings = {
      ...settings,
      theme: settings.theme === "light" ? "dark" : "light",
    };
    setSettings(next);
    void api.saveSettings(next);
  }, [settings]);

  // Global keyboard shortcuts matching dgdns muscle memory + Ctrl+K search
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement | null)?.tagName;
      const inInput = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";

      if (e.key === "F5") {
        e.preventDefault();
        setActiveTab("benchmark");
        void handleStartBenchmark(presets.map((p) => p.id));
        return;
      }
      if (e.ctrlKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        searchInputRef.current?.focus();
        return;
      }
      if (inInput) return;

      if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === "r") {
        e.preventDefault();
        void loadAdapters();
      } else if (e.ctrlKey && e.key.toLowerCase() === "r") {
        e.preventDefault();
        void handleResetDhcp();
      } else if (e.ctrlKey && e.key.toLowerCase() === "f") {
        e.preventDefault();
        void handleFlushCache();
      } else if (e.ctrlKey && e.key.toLowerCase() === "b") {
        e.preventDefault();
        const best = presets
          .filter((p) => results[p.id]?.avgMs !== null && results[p.id]?.avgMs !== undefined)
          .sort((a, b) => (results[a.id].avgMs ?? 9999) - (results[b.id].avgMs ?? 9999))[0];
        if (best) handleApplyPreset(best);
      } else if (e.ctrlKey && e.key === "Enter" && selectedPresetId) {
        const chosen = presets.find((p) => p.id === selectedPresetId);
        if (chosen) handleApplyPreset(chosen);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    presets,
    results,
    selectedPresetId,
    handleStartBenchmark,
    loadAdapters,
    handleResetDhcp,
    handleFlushCache,
    handleApplyPreset,
  ]);

  return (
    <div className="shell">
      <Sidebar
        active={activeTab}
        onSelect={setActiveTab}
        dict={dict}
        env={env}
        snapshotCount={snapshots.length}
        onElevate={handleElevate}
        mobileOpen={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
      />

      <TopBar
        dict={dict}
        adapters={adapters}
        selectedAdapter={selectedAdapter}
        onSelectAdapter={setSelectedAdapter}
        onRefreshAdapters={loadAdapters}
        onFlushCache={handleFlushCache}
        onResetDhcp={handleResetDhcp}
        searchQuery={searchQuery}
        onSearchChange={(q) => {
          setSearchQuery(q);
          if (q && activeTab !== "benchmark") setActiveTab("benchmark");
        }}
        searchInputRef={searchInputRef}
        theme={settings.theme}
        onToggleTheme={handleToggleTheme}
        onOpenMobileNav={() => setMobileNavOpen(true)}
        loadingAdapters={loadingAdapters}
      />

      <main className="sheet">
        {activeTab === "benchmark" && (
          <BenchmarkView
            dict={dict}
            adapter={currentAdapter}
            presets={presets}
            results={results}
            searchQuery={searchQuery}
            selectedPresetId={selectedPresetId}
            onSelectPreset={setSelectedPresetId}
            benchmarking={benchmarking}
            progress={progress}
            onStartBenchmark={handleStartBenchmark}
            onCancelBenchmark={handleCancelBenchmark}
            onApplyPreset={handleApplyPreset}
            onApplyCustom={handleApplyRequest}
            applying={applying}
          />
        )}

        {activeTab === "presets" && (
          <PresetsView
            dict={dict}
            presets={presets}
            snapshots={snapshots}
            selectedAdapter={selectedAdapter}
            onSaveCustomPreset={async (preset) => {
              try {
                const updated = await api.saveCustomPreset(preset);
                setPresets(updated);
                pushToast("ok", `已保存自定义预设「${preset.name}」`);
              } catch (e) {
                pushToast("err", String(e));
              }
            }}
            onDeleteCustomPreset={async (id) => {
              try {
                setPresets(await api.deleteCustomPreset(id));
                pushToast("info", "已删除自定义预设");
              } catch (e) {
                pushToast("err", String(e));
              }
            }}
            onImportJson={async (jsonText) => {
              try {
                setPresets(await api.importPresetsJson(jsonText));
                pushToast("ok", "JSON 预设导入成功");
              } catch (e) {
                pushToast("err", String(e));
              }
            }}
            onExportJson={() => api.exportCustomPresetsJson()}
            onCreateSnapshot={async () => {
              if (!selectedAdapter) return;
              try {
                setSnapshots(await api.createManualSnapshot(selectedAdapter));
                pushToast("ok", `已为「${selectedAdapter}」创建配置快照`);
              } catch (e) {
                pushToast("err", String(e));
              }
            }}
            onRollbackSnapshot={async (id) => {
              try {
                const outcome = await api.rollbackSnapshot(id);
                pushToast(outcome.ok ? "ok" : "err", outcome.message);
                if (outcome.ok) await loadAdapters();
              } catch (e) {
                pushToast("err", String(e));
              }
            }}
            onDeleteSnapshot={async (id) => {
              try {
                setSnapshots(await api.deleteSnapshot(id));
                pushToast("info", "已删除快照");
              } catch (e) {
                pushToast("err", String(e));
              }
            }}
            onApplyPreset={handleApplyPreset}
          />
        )}

        {activeTab === "diagnostics" && (
          <DiagnosticsView
            dict={dict}
            adapter={currentAdapter}
            presets={presets}
            onRunLookup={(domain, rtype, srv, label, proto) =>
              api.runDnsLookup(domain, rtype, srv, label, proto)
            }
            onCompareResolvers={(domain, rtype) =>
              api.compareDnsResolvers(domain, rtype, selectedAdapter || null)
            }
          />
        )}

        {activeTab === "settings" && (
          <SettingsView
            dict={dict}
            settings={settings}
            env={env}
            onSaveSettings={handleSaveSettings}
            onClearCache={async () => {
              await api.clearBenchmarkCache();
              setResults({});
              pushToast("info", "已清空本地测速缓存");
            }}
            onElevate={handleElevate}
          />
        )}
      </main>

      <ToastStack toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}

export default App;
