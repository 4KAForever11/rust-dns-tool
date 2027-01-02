import {Platform} from "./components/Platform";
import {Risk} from "./components/Risk";
import {Links} from "./components/Links";
import { Firewall } from "./components/Firewall";
import { Home, Setup } from "./components/Home";
import type {NetworkHealthReport} from "./types/dns";
import {TraceView,QualityView} from "./components/Insights";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AboutView } from "./components/AboutView";
import { AppsView } from "./components/AppsView";
import { AutomationView } from "./components/AutomationView";
import { BenchmarkView } from "./components/BenchmarkView";
import { CommandPalette } from "./components/CommandPalette";
import { DiagnosticsView } from "./components/DiagnosticsView";
import { HealthDoctorView } from "./components/HealthDoctorView";
import { HostsView } from "./components/HostsView";
import { PresetsView } from "./components/PresetsView";
import { ProxyView } from "./components/ProxyView";
import { SafeApplyBar } from "./components/SafeApplyBar";
import { SecurityView } from "./components/SecurityView";
import { SettingsView } from "./components/SettingsView";
import { Sidebar, type NavTab } from "./components/Sidebar";
import { TelemetryView } from "./components/TelemetryView";
import { TitleBar } from "./components/TitleBar";
import {
  ToastStack,
  type ToastAction,
  type ToastMessage,
} from "./components/Toast";
import { UpdateModal } from "./components/UpdateModal";
import { api } from "./lib/api";
import { getDict } from "./lib/i18n";
import type { PresetScore } from "./types/dns";
import { invoke } from "@tauri-apps/api/core";
import type {
  AdapterInfo,
  AlertDispatchRecord,
  AntiLeakStatus,
  AppProcessPolicy,
  AppProcessSummary,
  ApplyDnsRequest,
  AppSettings,
  AutomationEventLog,
  BenchmarkConfig,
  BenchmarkResult,
  DnsBypassFinding,
  DnsPreset,
  DnsSnapshot,
  HistoryQueryFilter,
  HostsWorkbenchState,
  HourlyMetricPoint,
  LocalProxyConfig,
  LocalProxyStatus,
  NetworkBenchmarkProfile,
  NetworkContextSnapshot,
  NetworkProfileSummary,
  NetworkRule,
  PortCheckResult,
  PresetStabilityRecord,
  ProxyCoexistConfig,
  ProxyCoexistStatus,
  ProxyQueryLogEntry,
  RecommendMode,
  SafeApplyStateEvent,
  SecurityEvent,
  SystemEnvInfo,
  TelemetryDbStats,
  ThemeMode,
  UpdateChannel,
  UpdateCheckResult,
} from "./types/dns";

function readCachedTheme(): ThemeMode {
  try {
    const v = localStorage.getItem("rustdns-theme");
    if (v === "light" || v === "dark" || v === "system") return v;
  } catch {
    // ignore
  }
  return "system";
}

function resolveTheme(mode: ThemeMode): "light" | "dark" {
  if (mode === "light" || mode === "dark") return mode;
  if (
    typeof window !== "undefined" &&
    window.matchMedia &&
    window.matchMedia("(prefers-color-scheme: dark)").matches
  ) {
    return "dark";
  }
  return "light";
}

const DEFAULT_SETTINGS: AppSettings = {
  theme: readCachedTheme(),
  language: "zh",
  benchmark: {
    testDomain: "www.baidu.com",
    scenario: "cn",
    antiCache: false,
    checkCdnTcp443: false,
    rounds: 10,
    timeoutMs: 1500,
    concurrency: 24,
    queryType: "A",
    precisionMode: "standard",
    continuousIntervalSecs: 60,
  },
  minimizeToTray: false,
  autoFlushCache: true,
  autoBackupBeforeApply: true,
  dohAllowFallback: true,
  safeApplyEnabled: true,
  favoriteIds: [
    "builtin-ali",
    "builtin-dnspod",
    "builtin-cloudflare",
    "builtin-doh-ali",
  ],
  automationEnabled: true,
  updateRouteMode: "auto",
  updateMirrorUrl: "https://gh-proxy.gdpicp.top/",
  updateChannel: "stable",
  autoCheckUpdateOnStartup: true,
  proxyCoexist: {
    enabled: true,
    autoSuspendHostsOnProxy: true,
    autoGeoSplitOnProxy: true,
    routeGlobalDohViaSystemProxy: true,
    autoPauseLocalProxyOnTun: true,
    autoWhitelistProxyClients: true,
    skipAutoProfileOnSystemProxy: true,
  },
};

function initialTabFromHash(): NavTab {
  if (typeof window === "undefined") return "home";
  const h = window.location.hash.replace(/^#/, "");
  if (
    h === "benchmark" ||
    h === "presets" ||
    h === "diagnostics" ||
    h === "hosts" ||
    h === "proxy" ||
    h === "apps" ||
    h === "security" ||
    h === "telemetry" ||
    h === "automation" ||
    h === "settings" ||
    h === "about"
  ) {
    return h;
  }
  return "home";
}

export function App() {
  useEffect(()=>{
    const listener=import("@tauri-apps/api/event").then(({listen})=>listen("filters-updated",()=>void api.getLocalProxyStatus().then(setProxyStatus))).catch(()=>undefined)
    return ()=>{void listener.then(stop=>stop?.())}
  },[])
  const [simple,setSimple]=useState(()=>localStorage.getItem("ui.mode")!=="pro" && initialTabFromHash()==="home");
  const [setup,setSetup]=useState(()=>!localStorage.getItem("ui.mode") && initialTabFromHash()==="home");
  const [report,setReport]=useState<NetworkHealthReport|null>(null);
  const [autoRun,setAutoRun]=useState(false);
  const [activeTab, setActiveTab] = useState<NavTab>(initialTabFromHash);
  function changeMode(value:boolean){
    localStorage.setItem("ui.mode",value?"simple":"pro");
    setSimple(value);
    setActiveTab("home");
    setAutoRun(false);
  }
  const [aboutOpened, setAboutOpened] = useState(false);
  useEffect(() => { if (activeTab === "about") setAboutOpened(true); }, [activeTab]);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [maximized, setMaximized] = useState(false);
  const [diagServerId, setDiagServerId] = useState<string | null>(null);
  const [hostsFocusGroupId, setHostsFocusGroupId] = useState<string | null>(null);
  const [proxyFocusSubTab, setProxyFocusSubTab] = useState<
    "local" | "logs" | "cache" | "routing" | "blocklist" | null
  >(null);
  const [traceFocusDomain, setTraceFocusDomain] = useState<string | null>(null);

  const [env, setEnv] = useState<SystemEnvInfo | null>(null);
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [adapters, setAdapters] = useState<AdapterInfo[]>([]);
  const [selectedAdapter, setSelectedAdapter] = useState<string>("");
  const [loadingAdapters, setLoadingAdapters] = useState(false);

  const [presets, setPresets] = useState<DnsPreset[]>([]);
  const [results, setResults] = useState<Record<string, BenchmarkResult>>({});
  const [activeNetworkProfile, setActiveNetworkProfile] =
    useState<NetworkBenchmarkProfile | null>(null);
  const [savedNetworkProfiles, setSavedNetworkProfiles] = useState<
    NetworkProfileSummary[]
  >([]);
  const [inspectingProfileId, setInspectingProfileId] = useState<string | null>(
    null
  );
  const [continuousActive, setContinuousActive] = useState(false);
  const activeProfileIdRef = useRef<string | null>(null);
  const inspectingProfileIdRef = useRef<string | null>(null);
  const continuousTimerRef = useRef<number | null>(null);
  const continuousPresetIdsRef = useRef<string[]>([]);
  const [snapshots, setSnapshots] = useState<DnsSnapshot[]>([]);
  const [networkContext, setNetworkContext] =
    useState<NetworkContextSnapshot | null>(null);
  const [networkRules, setNetworkRules] = useState<NetworkRule[]>([]);
  const [automationLogs, setAutomationLogs] = useState<AutomationEventLog[]>([]);
  const [hostsState, setHostsState] = useState<HostsWorkbenchState | null>(null);
  const [proxyStatus, setProxyStatus] = useState<LocalProxyStatus | null>(null);
  const [riskTags,setRiskTags]=useState<Record<string,string>>({});
  const [proxyLogs, setProxyLogs] = useState<ProxyQueryLogEntry[]>([]);
  const [appProfiles, setAppProfiles] = useState<AppProcessSummary[]>([]);
  const [appsFocusKey, setAppsFocusKey] = useState<string | null>(null);
  const [antiLeakStatus, setAntiLeakStatus] = useState<AntiLeakStatus | null>(null);
  const [bypassFindings, setBypassFindings] = useState<DnsBypassFinding[]>([]);
  const [securityEvents, setSecurityEvents] = useState<SecurityEvent[]>([]);
  const [scanningBypass, setScanningBypass] = useState(false);
  const [togglingAntiLeak, setTogglingAntiLeak] = useState(false);
  const [syncingRuleSubId, setSyncingRuleSubId] = useState<string | null>(null);
  const [hourlyMetrics, setHourlyMetrics] = useState<HourlyMetricPoint[]>([]);
  const [telemetryStats, setTelemetryStats] = useState<TelemetryDbStats | null>(null);
  const [alertHistory, setAlertHistory] = useState<AlertDispatchRecord[]>([]);
  const [historyResults, setHistoryResults] = useState<ProxyQueryLogEntry[]>([]);
  const [telemetryHours, setTelemetryHours] = useState<number>(24);
  const [loadingTelemetry, setLoadingTelemetry] = useState(false);
  const [searchingHistory, setSearchingHistory] = useState(false);
  const [testingAlert, setTestingAlert] = useState(false);
  const [coexistStatus, setCoexistStatus] = useState<ProxyCoexistStatus | null>(null);
  const [proxyPortCheck, setProxyPortCheck] = useState<PortCheckResult | null>(null);
  const [checkingProxyPort, setCheckingProxyPort] = useState(false);
  const [togglingProxy, setTogglingProxy] = useState(false);
  const [recoveringProxy, setRecoveringProxy] = useState(false);
  const [hasUpdateBadge, setHasUpdateBadge] = useState(false);
  const [updateModalResult, setUpdateModalResult] =
    useState<UpdateCheckResult | null>(null);

  const [searchQuery, setSearchQuery] = useState("");
  const [selectedPresetId, setSelectedPresetId] = useState<string | null>(null);

  const [benchmarking, setBenchmarking] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const [mtr,setMtr]=useState<{host:string}|null>(null);
  const [applying, setApplying] = useState(false);
  const [safeApplySession, setSafeApplySession] =
    useState<SafeApplyStateEvent | null>(null);
  const [stabilityMap, setStabilityMap] = useState<
    Record<string, PresetStabilityRecord>
  >({});
  const [recommendMode, setRecommendMode] =
    useState<RecommendMode>("balanced");
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const toastSeq = useRef(1);
  const dict = useMemo(() => getDict(settings.language), [settings.language]);

  const pushToast = useCallback(
    (kind: ToastMessage["kind"], text: string, action?: ToastAction) => {
      const id = toastSeq.current++;
      setToasts((prev) => [...prev.slice(-3), { id, kind, text, action }]);
      const ttl = action ? 6800 : 3200;
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, ttl);
    },
    []
  );

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const handleCopied = useCallback(
    (value: string) => {
      pushToast("info", `${dict.copiedPrefix} ${value}`);
    },
    [dict.copiedPrefix, pushToast]
  );

  // Sync theme (including live OS system preference tracking) & native Win11 Mica polarity
  useEffect(() => {
    const applyResolved = () => {
      const resolved = resolveTheme(settings.theme);
      const root = document.documentElement;
      root.setAttribute("data-theme", resolved);
      root.style.colorScheme = resolved;
      root.style.backgroundColor = "";
      try {
        localStorage.setItem("rustdns-theme", settings.theme);
      } catch {
        // ignore
      }
      void api.syncWindowAppearance(resolved);
    };

    applyResolved();

    if (settings.theme !== "system" || !window.matchMedia) return;
    const mql = window.matchMedia("(prefers-color-scheme: dark)");
    const listener = () => applyResolved();
    mql.addEventListener("change", listener);
    return () => mql.removeEventListener("change", listener);
  }, [settings.theme]);

  useEffect(() => {
    const mat =
      api.isDesktop() && env?.backdropMaterial === "mica" ? "mica" : "solid";
    document.documentElement.setAttribute("data-material", mat);
  }, [env?.backdropMaterial]);

  useEffect(() => {
    let unlistenResize: (() => void) | null = null;
    const syncMax = () => {
      void api.windowIsMaximized().then(setMaximized);
    };
    syncMax();
    void api.onWindowResized(syncMax).then((fn) => {
      unlistenResize = fn;
    });

    const raf = requestAnimationFrame(() => {
      void api.showMainWindow();
    });
    return () => {
      cancelAnimationFrame(raf);
      if (unlistenResize) unlistenResize();
    };
  }, []);

  const loadAdapters = useCallback(async () => {
    setLoadingAdapters(true);
    try {
      const list = await api.listAdapters();
      setAdapters(list);
      setSelectedAdapter((prev) => {
        if (prev && list.some((a) => a.name === prev)) return prev;
        return list.find(a=>a.guid===localStorage.getItem("ui.adapter"))?.name ?? list[0]?.name ?? "";
      });
    } catch (e) {
      pushToast("err", `读取网卡失败：${String(e)}`);
    } finally {
      setLoadingAdapters(false);
    }
  }, [pushToast]);

  useEffect(() => {
    activeProfileIdRef.current = activeNetworkProfile?.profileId ?? null;
  }, [activeNetworkProfile?.profileId]);

  useEffect(() => {
    inspectingProfileIdRef.current = inspectingProfileId;
  }, [inspectingProfileId]);

  const refreshActiveNetworkProfile = useCallback(
    async (adapterOverride?: string | null, inspectId?: string | null) => {
      try {
        const targetAdapter =
          adapterOverride !== undefined ? adapterOverride : selectedAdapter || null;
        const [activeProf, profList] = await Promise.all([
          api.getActiveNetworkProfile(targetAdapter),
          api.listNetworkProfiles(),
        ]);
        setActiveNetworkProfile(activeProf);
        setSavedNetworkProfiles(profList);
        const viewId =
          inspectId !== undefined ? inspectId : inspectingProfileIdRef.current;
        if (viewId && viewId !== activeProf.profileId) {
          try {
            const inspected = await api.getNetworkProfileById(viewId);
            setResults(inspected.results ?? {});
            setStabilityMap(inspected.stability ?? {});
            return;
          } catch {
            setInspectingProfileId(null);
          }
        }
        setResults(activeProf.results ?? {});
        setStabilityMap(activeProf.stability ?? {});
      } catch {
        // ignore transient refresh failure
      }
    },
    [selectedAdapter]
  );

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const [
          sysEnv,
          appSettings,
          presetList,
          activeProf,
          profList,
          snapList,
          netCtx,
          ruleList,
          autoLogs,
          hostsWb,
          pStatus,
          pLogs,
          aProfiles,
          alStatus,
          bFindings,
          sEvents,
          hMetrics,
          tStats,
          aHistory,
          cStatus,
          saState,
        ] = await Promise.all([
          api.getSystemEnv(),
          api.getSettings(),
          api.listPresets(),
          api.getActiveNetworkProfile(),
          api.listNetworkProfiles(),
          api.listSnapshots(),
          api.getNetworkContext(),
          api.listNetworkRules(),
          api.listAutomationLogs(),
          api.getHostsWorkbench(),
          api.getLocalProxyStatus(),
          api.getProxyLogs(),
          api.getAppProfiles(),
          api.getAntiLeakStatus(),
          api.scanDnsBypass(),
          api.getSecurityEvents(),
          api.getHourlyMetrics(24),
          api.getTelemetryDbStats(),
          api.getAlertHistory(),
          api.getProxyCoexistStatus(),
          api.getSafeApplyState(),
        ]);
        if (!active) return;
        setEnv(sysEnv);
        setSettings(appSettings);
        setPresets(presetList);
        setActiveNetworkProfile(activeProf);
        setSavedNetworkProfiles(profList);
        setResults(activeProf.results ?? {});
        setStabilityMap(activeProf.stability ?? {});
        setSnapshots(snapList);
        setNetworkContext(netCtx);
        setNetworkRules(ruleList);
        setAutomationLogs(autoLogs);
        setHostsState(hostsWb);
        setProxyStatus(pStatus);
        setProxyLogs(pLogs);
        setAppProfiles(aProfiles);
        setAntiLeakStatus(alStatus);
        setBypassFindings(bFindings);
        setSecurityEvents(sEvents);
        setHourlyMetrics(hMetrics);
        setTelemetryStats(tStats);
        setAlertHistory(aHistory);
        setCoexistStatus(cStatus);
        if (saState) setSafeApplySession(saState);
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

  // Reload isolated network profile whenever active adapter, network fingerprint, or proxy/TUN state changes
  const netEnvKey = `${selectedAdapter}|${networkContext?.primaryInterface?.adapterGuid ?? ""}|${networkContext?.primaryInterface?.wifiSsid ?? ""}|${networkContext?.primaryInterface?.gatewayIp ?? ""}|${networkContext?.vpnActive ? "vpn" : ""}|${networkContext?.systemProxy ?? ""}|${coexistStatus?.mode ?? ""}`;
  useEffect(() => {
    if (!selectedAdapter) return;
    setInspectingProfileId(null);
    void refreshActiveNetworkProfile(selectedAdapter, null);
  }, [netEnvKey, selectedAdapter, refreshActiveNetworkProfile]);

  useEffect(() => {
    let unlisten: (() => void) | null = null;
    api
      .onBenchmarkProgress((evt) => {
        setProgress({ done: evt.done, total: evt.total });
        // Drop late streaming results if the user switched networks or is inspecting another archive
        if (inspectingProfileIdRef.current) return;
        const evtPid = evt.result.networkProfileId;
        if (evtPid && activeProfileIdRef.current && evtPid !== activeProfileIdRef.current) {
          return;
        }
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

  // Sync active adapter selection to the Windows System Tray Quick Console
  useEffect(() => {
    if (selectedAdapter) {
      void api.setActiveAdapter(selectedAdapter);
    }
  }, [selectedAdapter]);

  const handleJumpToRule = useCallback(
    (tab: string, subTab?: string | null) => {
      if (simple) changeMode(false);
      if (tab === "proxy") {
        if (
          subTab === "local" ||
          subTab === "logs" ||
          subTab === "cache" ||
          subTab === "routing" ||
          subTab === "blocklist"
        ) {
          setProxyFocusSubTab(subTab);
        }
        setActiveTab("proxy");
      } else if (
        tab === "security" ||
        tab === "hosts" ||
        tab === "apps" ||
        tab === "links" ||
        tab === "trace"
      ) {
        setActiveTab(tab);
      }
    },
    [simple]
  );

  const handleRetestDomain = useCallback(
    (domain: string) => {
      if (simple) changeMode(false);
      setTraceFocusDomain(domain);
      setActiveTab("trace");
    },
    [simple]
  );

  const handleElevate = useCallback(async () => {
    try {
      const outcome = await api.relaunchAsAdmin();
      pushToast(outcome.ok ? "info" : "err", outcome.message);
    } catch (e) {
      pushToast("err", `提权失败：${String(e)}`);
    }
  }, [pushToast]);

  // Listen to System Tray quick switches & Auto-Profile OS network events
  useEffect(() => {
    let disposed = false;
    const unlisteners: Array<() => void> = [];
    const track = (p: Promise<() => void>) => {
      void p.then((fn) => {
        if (disposed) {
          fn();
        } else {
          unlisteners.push(fn);
        }
      });
    };

    track(
      api.onAdapterUpdated((payload) => {
        void api.getLocalProxyStatus().then(setProxyStatus);
        void loadAdapters();
        void api.listSnapshots().then(setSnapshots);
        pushToast(payload.ok ? "ok" : "err", payload.message);
      })
    );

    track(
      api.onTrayActionResult((payload) => {
        if (payload.needsAdmin) {
          pushToast("info", payload.message, {
            label: "立即提权重启",
            onClick: () => void handleElevate(),
          });
        } else {
          pushToast(payload.ok ? "ok" : "err", payload.message);
        }
      })
    );

    track(
      api.onNetworkContextUpdated((ctx) => {
        setNetworkContext(ctx);
      })
    );

    track(
      api.onAutomationTriggered((entry) => {
        void api.listAutomationLogs().then(setAutomationLogs);
        if (entry.status === "needs_admin") {
          pushToast("info", entry.message, {
            label: "立即提权重启",
            onClick: () => void handleElevate(),
          });
        } else if (entry.status === "skipped_vpn") {
          pushToast("info", entry.message);
        } else if (entry.status === "error") {
          pushToast("err", entry.message);
        }
      })
    );

    track(
      api.onHostsUpdated((outcome) => {
        void api.getHostsWorkbench().then(setHostsState);
        if (outcome.ok) {
          pushToast("ok", outcome.message);
        }
      })
    );

    track(
      api.onProxyLogBatch((batch) => {
        setProxyStatus((prev) =>
          prev
            ? {
                ...prev,
                stats: batch.stats,
                etw: batch.etw ?? prev.etw,
                upstreamHealth: batch.upstreamHealth ?? prev.upstreamHealth,
              }
            : prev
        );
        if (batch.entries.length > 0) {
          setProxyLogs((prev) => {
            const incoming = [...batch.entries].reverse();
            const merged = [...incoming, ...prev];
            return merged.length > 2000 ? merged.slice(0, 2000) : merged;
          });
        }
        if (batch.entries.length > 0 || batch.appsUpdated) {
          void api.getAppProfiles().then(setAppProfiles);
        }
      })
    );

    track(
      api.onSecurityAlert((alert) => {
        pushToast("err", `${alert.title}：${alert.body}`);
        void api.getAlertHistory().then(setAlertHistory);
        void api.getSecurityEvents().then(setSecurityEvents);
      })
    );

    track(
      api.onProxyCoexistUpdated((st) => {
        setCoexistStatus(st);
        void api.getHostsWorkbench().then(setHostsState);
        void api.getLocalProxyStatus().then(setProxyStatus);
      })
    );

    track(
      api.onSafeApplyState((evt) => {
        if (evt.phase === "kept" || evt.phase === "rolled_back") {
          setSafeApplySession(null);
          void loadAdapters();
          void api.listSnapshots().then(setSnapshots);
          void api.getLocalProxyStatus().then(setProxyStatus);
        } else {
          setSafeApplySession(evt);
        }
      })
    );

    return () => {
      disposed = true;
      for (const fn of unlisteners) {
        fn();
      }
    };
  }, [loadAdapters, pushToast, handleElevate]);

  const handleRollbackSnapshot = useCallback(
    async (id: string) => {
      if (env && !env.isAdmin) {
        pushToast("info", "回滚网卡 DNS 需要管理员权限", {
          label: "立即提权重启",
          onClick: () => void handleElevate(),
        });
        return;
      }
      try {
        const outcome = await api.rollbackSnapshot(id);
        pushToast(outcome.ok ? "ok" : "err", outcome.message);
        if (outcome.ok) await loadAdapters();
      } catch (e) {
        pushToast("err", String(e));
      }
    },
    [env, handleElevate, loadAdapters, pushToast]
  );

  const runSingleBenchmarkPass = useCallback(
    async (presetIds: string[], silent = false) => {
      if (presetIds.length === 0) return;
      setInspectingProfileId(null);
      setBenchmarking(true);
      setProgress({ done: 0, total: presetIds.length });
      const startedProfileId = activeProfileIdRef.current;
      try {
        const list = await api.startBenchmark(
          presetIds,
          settings.benchmark,
          selectedAdapter || null
        );
        const latestActive = await api.getActiveNetworkProfile(
          selectedAdapter || null
        );
        const profList = await api.listNetworkProfiles();
        setActiveNetworkProfile(latestActive);
        setSavedNetworkProfiles(profList);

        // Guard against mid-benchmark network switch: only paint results if still on the SAME network
        const resultPid = list[0]?.networkProfileId ?? startedProfileId;
        if (!resultPid || resultPid === latestActive.profileId) {
          setResults(latestActive.results ?? {});
          setStabilityMap(latestActive.stability ?? {});
        } else {
          setResults(latestActive.results ?? {});
          setStabilityMap(latestActive.stability ?? {});
          pushToast(
            "info",
            "测速期间网络已切换：旧网络成绩已独立归档，当前新网络未受污染"
          );
          return;
        }

        if (!silent) {
          const okCount = list.filter((r) => r.avgMs !== null).length;
          pushToast(
            "ok",
            list.length === 1
              ? `单节点重测完成：${
                  list[0].avgMs !== null
                    ? `${list[0].avgMs.toFixed(1)} ms`
                    : "超时"
                }`
              : `测速完成：${okCount}/${list.length} 组 DNS 可达`
          );
        }
      } catch (e) {
        if (!silent) pushToast("err", `测速失败：${String(e)}`);
      } finally {
        setBenchmarking(false);
        setProgress(null);
      }
    },
    [settings.benchmark, selectedAdapter, pushToast]
  );

  const handleStartBenchmark = useCallback(
    async (presetIds: string[]) => {
      if (benchmarking || presetIds.length === 0) return;
      if (continuousTimerRef.current !== null) {
        window.clearInterval(continuousTimerRef.current);
        continuousTimerRef.current = null;
      }
      const isContinuous =
        settings.benchmark.precisionMode === "continuous" && presetIds.length > 1;
      if (isContinuous) {
        continuousPresetIdsRef.current = presetIds;
        setContinuousActive(true);
      }
      await runSingleBenchmarkPass(presetIds, false);
      if (isContinuous) {
        const secs = Math.max(
          15,
          Math.min(600, settings.benchmark.continuousIntervalSecs ?? 60)
        );
        continuousTimerRef.current = window.setInterval(() => {
          void runSingleBenchmarkPass(continuousPresetIdsRef.current, true);
        }, secs * 1000);
      }
    },
    [benchmarking, settings.benchmark, runSingleBenchmarkPass]
  );

  const handleCancelBenchmark = useCallback(async () => {
    if (continuousTimerRef.current !== null) {
      window.clearInterval(continuousTimerRef.current);
      continuousTimerRef.current = null;
    }
    setContinuousActive(false);
    await api.cancelBenchmark();
    setBenchmarking(false);
    setProgress(null);
    pushToast("info", "已停止当前测速任务");
  }, [pushToast]);

  useEffect(() => {
    return () => {
      if (continuousTimerRef.current !== null) {
        window.clearInterval(continuousTimerRef.current);
      }
    };
  }, []);

  const handleInspectProfile = useCallback(
    async (profileId: string | null) => {
      if (!profileId || profileId === activeNetworkProfile?.profileId) {
        setInspectingProfileId(null);
        await refreshActiveNetworkProfile(selectedAdapter || null, null);
        return;
      }
      try {
        const prof = await api.getNetworkProfileById(profileId);
        setInspectingProfileId(profileId);
        setResults(prof.results ?? {});
        setStabilityMap(prof.stability ?? {});
      } catch (e) {
        pushToast("err", `加载网络档案失败：${String(e)}`);
      }
    },
    [activeNetworkProfile?.profileId, refreshActiveNetworkProfile, selectedAdapter, pushToast]
  );

  const handleDeleteNetworkProfile = useCallback(
    async (profileId: string) => {
      try {
        const nextList = await api.deleteNetworkProfile(profileId);
        setSavedNetworkProfiles(nextList);
        if (inspectingProfileId === profileId || activeNetworkProfile?.profileId === profileId) {
          setInspectingProfileId(null);
          await refreshActiveNetworkProfile(selectedAdapter || null, null);
        }
        pushToast("info", "已删除该网络环境的测速档案");
      } catch (e) {
        pushToast("err", `删除档案失败：${String(e)}`);
      }
    },
    [inspectingProfileId, activeNetworkProfile?.profileId, refreshActiveNetworkProfile, selectedAdapter, pushToast]
  );

  const handleApplyRequest = useCallback(
    async (req: ApplyDnsRequest) => {
      if (env && !env.isAdmin) {
        pushToast("info", "当前为只读模式，修改网卡 DNS 需管理员权限", {
          label: "立即提权重启",
          onClick: () => void handleElevate(),
        });
        return;
      }
      setApplying(true);
      try {
        const outcome = await api.applyDns(req);
        if (outcome.ok) {
          await loadAdapters();
          const snaps = await api.listSnapshots();
          setSnapshots(snaps);
          void api.getLocalProxyStatus().then(setProxyStatus);
          // Strictly bind undo to THIS operation's snapshot (never fall back to unrelated snaps[0])
          const undoId = outcome.snapshotId ?? null;

          if (!settings.safeApplyEnabled) {
            pushToast(
              "ok",
              outcome.message,
              undoId
                ? {
                    label: "撤销回滚",
                    onClick: () => void handleRollbackSnapshot(undoId),
                  }
                : undefined
            );
          }
        } else {
          pushToast("err", outcome.message);
        }
      } catch (e) {
        pushToast("err", `应用 DNS 失败：${String(e)}`);
      } finally {
        setApplying(false);
      }
    },
    [
      env,
      handleElevate,
      handleRollbackSnapshot,
      loadAdapters,
      pushToast,
      settings.safeApplyEnabled,
    ]
  );

  const handleKeepSafeApply = useCallback(
    async (sessionId: string) => {
      try {
        const out = await api.confirmSafeApply(sessionId);
        setSafeApplySession(null);
        pushToast(out.ok ? "ok" : "err", out.message);
        void api.getLocalProxyStatus().then(setProxyStatus);
      } catch (e) {
        pushToast("err", `确认保留失败：${String(e)}`);
      }
    },
    [pushToast]
  );

  const handleRollbackSafeApply = useCallback(
    async (sessionId: string) => {
      try {
        const out = await api.rollbackSafeApply(
          sessionId,
          "已手动回滚至切换前配置"
        );
        setSafeApplySession(null);
        if (out.ok) {
          await loadAdapters();
          void api.getLocalProxyStatus().then(setProxyStatus);
        }
        pushToast(out.ok ? "info" : "err", out.message);
      } catch (e) {
        pushToast("err", `回滚失败：${String(e)}`);
      }
    },
    [loadAdapters, pushToast]
  );

  const handleToggleFavorite = useCallback(
    (presetId: string) => {
      const exists = settings.favoriteIds.includes(presetId);
      const nextFavs = exists
        ? settings.favoriteIds.filter((id) => id !== presetId)
        : [presetId, ...settings.favoriteIds].slice(0, 5);
      const next: AppSettings = { ...settings, favoriteIds: nextFavs };
      setSettings(next);
      void api.saveSettings(next);
      pushToast(
        "info",
        exists
          ? "已从系统托盘快捷菜单移除"
          : "已收藏至系统托盘快捷菜单（最多 5 组）"
      );
    },
    [settings, pushToast]
  );

  const handleUpdateBenchmarkConfig = useCallback(
    (patch: Partial<BenchmarkConfig>) => {
      const next: AppSettings = {
        ...settings,
        benchmark: { ...settings.benchmark, ...patch },
      };
      setSettings(next);
      void api.saveSettings(next);
    },
    [settings]
  );

  const handleApplyPreset = useCallback(
    async (preset: DnsPreset) => {
      if (!currentAdapter) return;
      if (env && !env.isAdmin) {
        pushToast("info", "修改网卡 DNS 需要管理员权限", {
          label: "立即提权重启",
          onClick: () => void handleElevate(),
        });
        return;
      }

      {
        setApplying(true);
        try {
          const outcome = await api.applyPresetSmart(
            currentAdapter.name,
            preset.id
          );
          if (outcome.ok) {
            await loadAdapters();
            setProxyStatus(await api.getLocalProxyStatus());
            setSnapshots(await api.listSnapshots());
            pushToast("ok", outcome.message);
          } else {
            pushToast("err", outcome.message);
          }
        } catch (e) {
          pushToast("err", `应用预设失败：${String(e)}`);
        } finally {
          setApplying(false);
        }
        return;
      }

    },[currentAdapter,env,handleElevate,loadAdapters,pushToast]
  );
  useEffect(()=>{
    if(!("__TAURI_INTERNALS__" in window))return;
    const off=import("@tauri-apps/api/event").then(({listen})=>listen("tray-session-ended",async()=>{
      setSafeApplySession(await api.getSafeApplyState());
      setProxyStatus(await api.getLocalProxyStatus());
    }));
    return ()=>{void off.then(f=>f())};
  },[]);

  const [ranking,setRanking] = useState<PresetScore[]>([]);
  useEffect(() => {
    let current=true;
    setRanking([]);
    if(!Object.keys(results).length || !("__TAURI_INTERNALS__" in window)) return;
    const timer=window.setTimeout(()=>{
      void invoke<PresetScore[]>("rank_benchmark_presets",{
        results,
        mode:recommendMode,
        adapterName: selectedAdapter || null,
        profileId: inspectingProfileId,
      })
        .then(rows=>{if(current)setRanking(rows)})
        .catch(err=>{if(current)pushToast("err",String(err))});
    },90);
    return ()=>{current=false;window.clearTimeout(timer)};
  },[results, recommendMode, presets, stabilityMap, selectedAdapter, inspectingProfileId, pushToast]);
  const best=presets.find(p=>p.id===ranking.find(s=>s.eligible)?.presetId);
  const handleApplyFastest = useCallback(()=>{
    if (best) {
      handleApplyPreset(best);
    } else {
      pushToast("info", "请先运行测速，再应用智能推荐 DNS");
    }
  }, [best, handleApplyPreset, pushToast]);

  const handleResetDhcp = useCallback(async () => {
    if (!currentAdapter) return;
    if (env && !env.isAdmin) {
      pushToast("info", "恢复 DHCP 需要管理员权限", {
        label: "立即提权重启",
        onClick: () => void handleElevate(),
      });
      return;
    }
    setApplying(true);
    try {
      const outcome = await api.resetDns(currentAdapter.name);
      if (outcome.ok) {
        await loadAdapters();
        const snaps = await api.listSnapshots();
        setSnapshots(snaps);
        const undoId = outcome.snapshotId ?? snaps[0]?.id ?? null;
        pushToast(
          "ok",
          outcome.message,
          undoId
            ? {
                label: "撤销回滚",
                onClick: () => void handleRollbackSnapshot(undoId),
              }
            : undefined
        );
      } else {
        pushToast("err", outcome.message);
      }
    } catch (e) {
      pushToast("err", `恢复 DHCP 失败：${String(e)}`);
    } finally {
      setApplying(false);
    }
  }, [
    currentAdapter,
    env,
    handleElevate,
    handleRollbackSnapshot,
    loadAdapters,
    pushToast,
  ]);

  const handleFlushCache = useCallback(async () => {
    try {
      const outcome = await api.flushDnsCache();
      pushToast(outcome.ok ? "ok" : "err", outcome.message);
    } catch (e) {
      pushToast("err", `刷新缓存失败：${String(e)}`);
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

  const handleSetTheme = useCallback(
    (mode: ThemeMode) => {
      const next: AppSettings = { ...settings, theme: mode };
      setSettings(next);
      void api.saveSettings(next);
    },
    [settings]
  );

  const handleCycleTheme = useCallback(() => {
    const order: ThemeMode[] = ["system", "light", "dark"];
    const nextMode = order[(order.indexOf(settings.theme) + 1) % order.length];
    handleSetTheme(nextMode);
  }, [settings.theme, handleSetTheme]);

  const handleSetLanguage = useCallback((lang: "zh" | "en") => {
    setSettings((prev) => {
      if (prev.language === lang) return prev;
      const next: AppSettings = { ...prev, language: lang };
      void api.saveSettings(next);
      return next;
    });
  }, []);

  const handleToggleLanguage = useCallback(() => {
    handleSetLanguage(settings.language === "zh" ? "en" : "zh");
  }, [settings.language, handleSetLanguage]);

  const updateGeneration = useRef(0);
  const settingsRef = useRef(settings);
  settingsRef.current = settings;
  const envRef = useRef(env);
  envRef.current = env;

  const recordUpdate = useCallback((available: boolean) => {
    updateGeneration.current++;
    setHasUpdateBadge(available);
    const ver = envRef.current?.appVersion || "4.3.1";
    const ch = settingsRef.current.updateChannel || "stable";
    const key = `startupUpdate.${ver}.${ch}`;
    localStorage.setItem(key, JSON.stringify({ available, until: Date.now() + 6 * 3600000 }));
  }, []);

  useEffect(() => {
    const generation = updateGeneration.current;
    const timer = window.setTimeout(async () => {
      if (generation !== updateGeneration.current) return;
      const curSettings = settingsRef.current;
      if (curSettings.autoCheckUpdateOnStartup === false) return;

      const ver = envRef.current?.appVersion || "4.3.1";
      const channel: UpdateChannel =
        curSettings.updateChannel === "beta" ? "beta" : "stable";
      const key = `startupUpdate.${ver}.${channel}`;
      const now = Date.now();
      let cachedAvailable: boolean | null = null;
      try {
        const cache = JSON.parse(localStorage.getItem(key) || "null");
        if (cache?.until > now && cache.until <= now + 21600000) {
          if (cache.available === false) {
            setHasUpdateBadge(false);
            return;
          }
          if (cache.available === true) {
            cachedAvailable = true;
          }
        }
      } catch { /* Replace invalid cache below. */ }

      try {
        if (cachedAvailable !== true) {
          // Reserve a cooldown before I/O, even if the app closes mid-request.
          localStorage.setItem(key, JSON.stringify({ until: now + 3600000 }));
          const available = await api.startupUpdate();
          if (generation !== updateGeneration.current) return;
          if (!available) {
            recordUpdate(false);
            return;
          }
          setHasUpdateBadge(true);
        } else {
          setHasUpdateBadge(true);
        }

        const full = await api.checkAppUpdate(
          curSettings.updateRouteMode,
          curSettings.updateMirrorUrl || "https://gh-proxy.gdpicp.top/",
          channel,
        );
        if (generation !== updateGeneration.current) return;
        recordUpdate(full.hasUpdate);
        if (!full.hasUpdate) return;

        const skipped = localStorage.getItem("rustdns.update.skippedVersion");
        if (skipped === full.latestVersion) {
          return;
        }
        setUpdateModalResult(full);
      } catch { /* Background failures are silent. Manual checks remain available. */ }
    }, 6000);
    return () => window.clearTimeout(timer);
  }, [recordUpdate]);

  // Global keyboard shortcuts
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if(setup || document.querySelector("dialog[open]"))return;
      if (!simple && e.ctrlKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
        return;
      }

      if (paletteOpen) return;

      const tag = (e.target as HTMLElement | null)?.tagName;
      const inInput = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";

      if (e.key === "F5") {
        e.preventDefault();
        setActiveTab("benchmark");
        void handleStartBenchmark(presets.map((p) => p.id));
        return;
      }
      if (inInput || simple) return;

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
        handleApplyFastest();
      } else if (e.ctrlKey && e.key === "Enter" && selectedPresetId) {
        const chosen = presets.find((p) => p.id === selectedPresetId);
        if (chosen) handleApplyPreset(chosen);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    paletteOpen, simple, setup,
    presets,
    selectedPresetId,
    handleStartBenchmark,
    loadAdapters,
    handleResetDhcp,
    handleFlushCache,
    handleApplyFastest,
    handleApplyPreset,
  ]);

  return (
    <div className={`shell${maximized ? " maximized" : ""}`}>
      <TitleBar
        dict={dict}
        env={env}
        adapters={adapters}
        selectedAdapter={selectedAdapter}
        onSelectAdapter={setSelectedAdapter}
        onRefreshAdapters={loadAdapters}
        loadingAdapters={loadingAdapters}
        onOpenPalette={simple?undefined:() => setPaletteOpen(true)}
        onElevate={handleElevate}
        themeMode={settings.theme}
        onCycleTheme={handleCycleTheme}
        onOpenMobileNav={() => setMobileNavOpen(true)}
        maximized={maximized}
        onMinimize={() => void api.windowMinimize()}
        onToggleMaximize={() =>
          void api.windowToggleMaximize().then(setMaximized)
        }
        onClose={() => void api.windowClose()}
      />

      <Sidebar
        active={activeTab}
        simple={simple} onMode={changeMode}
        lang={settings.language}
        onChangeLang={handleSetLanguage}
        onSelect={tab=>{setAutoRun(false);setActiveTab(tab)}}
        dict={dict}
        env={env}
        snapshotCount={snapshots.length}
        hostsConflictCount={hostsState?.conflicts.length ?? 0}
        hostsActiveCount={hostsState?.groups.filter((g) => g.enabled).length ?? 0}
        proxyRunning={proxyStatus?.running ?? false}
        appCount={appProfiles.length}
        securityAlertCount={securityEvents.length + bypassFindings.length}
        antiLeakLocked={antiLeakStatus?.locked ?? proxyStatus?.antiLeakLocked ?? false}
        ruleCount={networkRules.filter((r) => r.enabled).length}
        hasUpdateBadge={hasUpdateBadge}
        hasAdapter={Boolean(currentAdapter)}
        onFlushCache={handleFlushCache}
        onResetDhcp={handleResetDhcp}
        mobileOpen={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
      />

      <main className="sheet">
        {proxyStatus && !proxyStatus.running && proxyStatus.staleRecoveryLock && (
          <div className="proxy-recovery-banner" role="alert">
            <div className="proxy-recovery-text">
              <strong>检测到上次本地代理异常退出（可能由于崩溃或断电）</strong>
              <span>
                网卡「{proxyStatus.staleRecoveryLock.adapterName}」可能仍指向
                127.0.0.1，点击右侧按钮可一键恢复切换前的原始 DNS 快照。
              </span>
            </div>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={recoveringProxy}
              onClick={async () => {
                if (env && !env.isAdmin) {
                  pushToast("info", "恢复网卡 DNS 需要管理员权限", {
                    label: "立即提权重启",
                    onClick: () => void handleElevate(),
                  });
                  return;
                }
                setRecoveringProxy(true);
                try {
                  const res = await api.recoverStaleProxyLock();
                  pushToast(res.ok ? "ok" : "err", res.message);
                  setProxyStatus(await api.getLocalProxyStatus());
                  await loadAdapters();
                } catch (e) {
                  pushToast("err", String(e));
                } finally {
                  setRecoveringProxy(false);
                }
              }}
            >
              <span>{recoveringProxy ? "正在恢复…" : "一键恢复原网卡 DNS"}</span>
            </button>
          </div>
        )}

        {setup && <Setup lang={settings.language} adapters={adapters} adapter={currentAdapter} simple={simple} finish={(mode,a)=>{
          changeMode(mode);
          if(a){localStorage.setItem("ui.adapter",a.guid); setSelectedAdapter(a.name)}
          setSetup(false)
        }}/>}
        {(activeTab==="home" || activeTab==="restore" || (simple && activeTab==="benchmark")) &&
          <Home key={activeTab+selectedAdapter} lang={settings.language} page={activeTab} simple={simple} adapter={currentAdapter} proxy={proxyStatus} coexist={coexistStatus}
            networkProfile={activeNetworkProfile}
            report={report?.adapterName===selectedAdapter?report:null} presets={presets} best={best} results={results}
            logs={proxyLogs} events={securityEvents} automation={automationLogs}
            snapshots={snapshots} busy={applying||!!safeApplySession||togglingProxy} onRestore={handleRollbackSnapshot} onDhcp={handleResetDhcp}
            running={benchmarking} progress={progress} onTest={()=>handleStartBenchmark(presets.map(p=>p.id))}
            onCancel={handleCancelBenchmark} onApply={handleApplyFastest}
            onHealth={()=>{setAutoRun(true);setActiveTab("health")}} onSetup={()=>setSetup(true)}
            refresh={async()=>{
              await loadAdapters();
              const [proxy,coexist,snaps]=await Promise.all([api.getLocalProxyStatus(),api.getProxyCoexistStatus(),api.listSnapshots()]);
              setProxyStatus(proxy);setCoexistStatus(coexist);setSnapshots(snaps)
            }}
            stop={async()=>{
              if(env && !env.isAdmin){await handleElevate();return}
              const outcome=await api.stopLocalProxy();
              setProxyStatus(await api.getLocalProxyStatus()); await loadAdapters();
              pushToast(outcome.ok?"ok":"err",outcome.message)
            }}
          />}
        <Platform visible={activeTab==="platform"} lang={settings.language} onToast={pushToast} onReloadAll={async () => {
          const [p, s, r, h, st] = await Promise.all([
            api.listPresets(),
            api.getSettings(),
            api.listNetworkRules(),
            api.getHostsWorkbench(),
            api.getLocalProxyStatus(),
          ]);
          setPresets(p);
          setSettings(s);
          setNetworkRules(r);
          setHostsState(h);
          setProxyStatus(st);
        }}/>
        <Risk visible={activeTab==="risk"} admin={!!env?.isAdmin} elevate={handleElevate} tags={setRiskTags} toast={pushToast}/>
        <Links visible={activeTab==="links"} lang={settings.language} admin={!!env?.isAdmin} elevate={handleElevate} presets={presets} adapter={currentAdapter} alert={msg=>pushToast("err",msg)} request={mtr}/>
        <Firewall visible={activeTab==="firewall"} admin={env?.isAdmin} elevate={handleElevate}/>
        {activeTab==="trace" && (
          <TraceView
            apps={appProfiles}
            initialDomain={traceFocusDomain}
            onJumpToRule={handleJumpToRule}
          />
        )}
        {activeTab==="quality" && <QualityView adapter={selectedAdapter} key={selectedAdapter}/>}
        {(activeTab === "health" || activeTab==="site") && (
          <HealthDoctorView key={activeTab+selectedAdapter} initial={activeTab} simple={simple} autoRun={autoRun} onReport={setReport}
            adapter={currentAdapter}
            env={env}
            onNavigate={tab=>{if(simple) changeMode(false);setActiveTab(tab)}}
            onTraceRoute={host=>{if(simple) changeMode(false);setMtr({host});setActiveTab("links")}}
            onRollbackSnapshot={handleRollbackSnapshot}
            onRefreshState={async () => {
              await loadAdapters();
              setSnapshots(await api.listSnapshots());
              setProxyStatus(await api.getLocalProxyStatus());
              setHostsState(await api.getHostsWorkbench());
              setCoexistStatus(await api.getProxyCoexistStatus());
            }}
            onToast={(kind, text) => pushToast(kind, text)}
            onElevate={handleElevate}
          />
        )}

        {!simple && activeTab === "benchmark" && (
          <BenchmarkView
            dict={dict}
            env={env}
            adapter={currentAdapter}
            proxyStatus={proxyStatus}
            dohAllowFallback={settings.dohAllowFallback}
            activeNetworkProfile={activeNetworkProfile}
            savedNetworkProfiles={savedNetworkProfiles}
            inspectingProfileId={inspectingProfileId}
            onInspectProfile={handleInspectProfile}
            onDeleteNetworkProfile={handleDeleteNetworkProfile}
            continuousActive={continuousActive}
            presets={presets}
            results={results}
            ranking={ranking}
            recommendMode={recommendMode}
            onChangeRecommendMode={setRecommendMode}
            benchmarkConfig={settings.benchmark}
            favoriteIds={settings.favoriteIds}
            onToggleFavorite={handleToggleFavorite}
            onUpdateBenchmarkConfig={handleUpdateBenchmarkConfig}
            searchQuery={searchQuery}
            onSearchChange={setSearchQuery}
            selectedPresetId={selectedPresetId}
            onSelectPreset={setSelectedPresetId}
            benchmarking={benchmarking}
            progress={progress}
            onStartBenchmark={handleStartBenchmark}
            onCancelBenchmark={handleCancelBenchmark}
            onApplyPreset={handleApplyPreset}
            onApplyCustom={handleApplyRequest}
            onInspectInDiagnostics={(preset) => {
              setDiagServerId(preset.id);
              setActiveTab("diagnostics");
            }}
            onCopied={handleCopied}
            applying={applying}
          />
        )}

        {activeTab === "presets" && (
          <PresetsView
            dict={dict}
            lang={settings.language}
            isAdmin={env?.isAdmin ?? true}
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
            onRollbackSnapshot={handleRollbackSnapshot}
            onDeleteSnapshot={async (id) => {
              try {
                setSnapshots(await api.deleteSnapshot(id));
                pushToast("info", "已删除快照");
              } catch (e) {
                pushToast("err", String(e));
              }
            }}
            onApplyPreset={handleApplyPreset}
            onCopied={handleCopied}
          />
        )}

        {activeTab === "diagnostics" && (
          <DiagnosticsView
            dict={dict}
            adapter={currentAdapter}
            presets={presets}
            initialServerId={diagServerId}
            onRunLookup={(domain, rtype, srv, label, proto, sni, ecs) =>
              api.runDnsLookup(domain, rtype, srv, label, proto, sni, ecs)
            }
            onCompareResolvers={(domain, rtype, ecs) =>
              api.compareDnsResolvers(domain, rtype, selectedAdapter || null, ecs)
            }
            onOpenHostsGroup={(gid) => {
              setHostsFocusGroupId(gid);
              setActiveTab("hosts");
            }}
            onCopied={handleCopied}
          />
        )}

        {activeTab === "hosts" && (
          <HostsView
            dict={dict}
            lang={settings.language}
            env={env}
            state={hostsState}
            initialSelectGroupId={hostsFocusGroupId}
            onRefresh={async () => {
              setHostsState(await api.getHostsWorkbench());
            }}
            onSaveGroup={async (group) => {
              try {
                const updated = await api.saveHostsGroup(group);
                setHostsState(updated);
                pushToast("ok", `已保存 Hosts 分组「${group.name}」`);
                return updated;
              } catch (e) {
                pushToast("err", String(e));
                return null;
              }
            }}
            onDeleteGroup={async (groupId) => {
              try {
                setHostsState(await api.deleteHostsGroup(groupId));
                pushToast("info", "已删除 Hosts 分组");
              } catch (e) {
                pushToast("err", String(e));
              }
            }}
            onReorderGroups={async (orderedIds) => {
              try {
                setHostsState(await api.reorderHostsGroups(orderedIds));
              } catch (e) {
                pushToast("err", String(e));
              }
            }}
            onSyncRemote={async (groupId) => {
              try {
                const res = await api.syncRemoteHostsGroup(groupId);
                setHostsState(await api.getHostsWorkbench());
                pushToast(res.ok ? "ok" : "err", res.message);
              } catch (e) {
                pushToast("err", String(e));
              }
            }}
            onApplySystem={async () => {
              if (env && !env.isAdmin) {
                pushToast("info", "写入系统 Hosts 需要管理员权限", {
                  label: "立即提权重启",
                  onClick: () => void handleElevate(),
                });
                return;
              }
              try {
                const outcome = await api.applyHostsWorkbench();
                setHostsState(await api.getHostsWorkbench());
                pushToast(outcome.ok ? "ok" : "err", outcome.message);
              } catch (e) {
                pushToast("err", String(e));
              }
            }}
            onRestoreOriginal={async () => {
              if (env && !env.isAdmin) {
                pushToast("info", "还原系统 Hosts 需要管理员权限", {
                  label: "立即提权重启",
                  onClick: () => void handleElevate(),
                });
                return;
              }
              try {
                const outcome = await api.restoreOriginalHostsFile();
                setHostsState(await api.getHostsWorkbench());
                pushToast(outcome.ok ? "ok" : "err", outcome.message);
              } catch (e) {
                pushToast("err", String(e));
              }
            }}
            onResumeHostsAfterProxy={async () => {
              if (env && !env.isAdmin) {
                pushToast("info", "恢复受管 Hosts 需要管理员权限", {
                  label: "立即提权重启",
                  onClick: () => void handleElevate(),
                });
                return;
              }
              try {
                const out = await api.resumeHostsAfterProxy();
                setHostsState(await api.getHostsWorkbench());
                setCoexistStatus(await api.getProxyCoexistStatus());
                pushToast(out.ok ? "ok" : "err", out.message);
              } catch (e) {
                pushToast("err", String(e));
              }
            }}
            onCopied={handleCopied}
          />
        )}

        {activeTab === "proxy" && (
          <ProxyView riskTags={riskTags} onTraceRoute={host=>{setMtr({host});setActiveTab("links")}}
            initialSubTab={proxyFocusSubTab}
            onRetestDomain={handleRetestDomain}
            onToast={(kind, text) => pushToast(kind, text)}
            dict={dict}
            env={env}
            adapter={currentAdapter}
            presets={presets}
            status={proxyStatus}
            coexistStatus={coexistStatus}
            logs={proxyLogs}
            portCheck={proxyPortCheck}
            checkingPort={checkingProxyPort}
            toggling={togglingProxy}
            onCheckPort={async () => {
              setCheckingProxyPort(true);
              try {
                const res = await api.checkProxyPort();
                setProxyPortCheck(res);
                pushToast(res.available ? "ok" : "err", res.message);
              } catch (e) {
                pushToast("err", `端口检测失败：${String(e)}`);
              } finally {
                setCheckingProxyPort(false);
              }
            }}
            onStartProxy={async () => {
              if (!currentAdapter) {
                pushToast("info", "请先在顶部选择目标网卡");
                return;
              }
              if (env && !env.isAdmin) {
                pushToast("info", "启动代理并切换网卡 DNS 需要管理员权限", {
                  label: "立即提权重启",
                  onClick: () => void handleElevate(),
                });
                return;
              }
              setTogglingProxy(true);
              try {
                const check = await api.checkProxyPort();
                setProxyPortCheck(check);
                if (!check.available) {
                  pushToast("err", check.message);
                  return;
                }
                const outcome = await api.startLocalProxy(currentAdapter.name);
                setProxyStatus(await api.getLocalProxyStatus());
                if (outcome.ok) {
                  await loadAdapters();
                  setSnapshots(await api.listSnapshots());
                  pushToast("ok", outcome.message);
                } else {
                  pushToast("err", outcome.message);
                }
              } catch (e) {
                pushToast("err", String(e));
              } finally {
                setTogglingProxy(false);
              }
            }}
            onStopProxy={async () => {
              setTogglingProxy(true);
              try {
                const outcome = await api.stopLocalProxy();
                setProxyStatus(await api.getLocalProxyStatus());
                await loadAdapters();
                pushToast(outcome.ok ? "ok" : "err", outcome.message);
              } catch (e) {
                pushToast("err", String(e));
              } finally {
                setTogglingProxy(false);
              }
            }}
            onSaveConfig={async (cfg: LocalProxyConfig) => {
              try {
                const updated = await api.updateLocalProxyConfig(cfg);
                setProxyStatus(updated);
                pushToast("ok", "本地代理配置已保存并热更新");
              } catch (e) {
                pushToast("err", `保存代理配置失败：${String(e)}`);
              }
            }}
            onClearLogs={async () => {
              await api.clearProxyLogs();
              setProxyLogs([]);
              pushToast("info", "已清空查询日志");
            }}
            onClearCache={async () => {
              await api.clearProxyCache();
              setProxyStatus(await api.getLocalProxyStatus());
              pushToast("info", "已清空代理内存缓存");
            }}
            onQuickBlockDomain={async (domain: string) => {
              if (!proxyStatus) return;
              const rule = `||${domain.toLowerCase().replace(/\.$/, "")}^`;
              if (proxyStatus.config.blockRules.includes(rule)) {
                pushToast("info", `${domain} 已在屏蔽规则中`);
                return;
              }
              const nextCfg: LocalProxyConfig = {
                ...proxyStatus.config,
                blockRules: [rule, ...proxyStatus.config.blockRules],
              };
              const updated = await api.updateLocalProxyConfig(nextCfg);
              setProxyStatus(updated);
              pushToast("ok", `已立即屏蔽域名 ${domain}`);
            }}
            onQuickAllowDomain={async (domain: string) => {
              if (!proxyStatus) return;
              const clean = domain.toLowerCase().replace(/\.$/, "");
              const filtered = proxyStatus.config.blockRules.filter((r) => {
                const low = r.trim().toLowerCase();
                return (
                  low !== clean &&
                  low !== `||${clean}^` &&
                  low !== `*.${clean}`
                );
              });
              const updated = await api.updateLocalProxyConfig({
                ...proxyStatus.config,
                blockRules: filtered,
              });
              setProxyStatus(updated);
              pushToast("ok", `已从屏蔽列表放行 ${domain}`);
            }}
            onQuickDropAaaaDomain={async (domain: string) => {
              if (!proxyStatus) return;
              const rule = `||${domain.toLowerCase().replace(/\.$/, "")}^`;
              const current = proxyStatus.config.dropAaaaRules ?? [];
              if (current.includes(rule)) {
                pushToast("info", `${domain} 已在禁用 IPv6 名单中`);
                return;
              }
              const updated = await api.updateLocalProxyConfig({
                ...proxyStatus.config,
                dropAaaaRules: [rule, ...current],
              });
              setProxyStatus(updated);
              pushToast(
                "ok",
                `已对 ${domain} 禁用 IPv6 并同步清理 Type 65 ipv6hint`
              );
            }}
            onResetUpstreamHealth={async () => {
              await api.resetUpstreamHealth();
              setProxyStatus(await api.getLocalProxyStatus());
              pushToast("info", "已重置上游健康评分与熔断器");
            }}
            onInspectApp={(processKey) => {
              setAppsFocusKey(processKey);
              setActiveTab("apps");
              void api.getAppProfiles().then(setAppProfiles);
            }}
            onAddDomainToHosts={(domain, ip) => {
              const target =
                hostsState?.groups.find((g) => g.kind === "local") ??
                hostsState?.groups[0];
              if (target) {
                const entryLine = `${ip} ${domain}`;
                const nextContent = target.content.includes(domain)
                  ? target.content
                  : `${target.content.trimEnd()}\n${entryLine}\n`;
                void api
                  .saveHostsGroup({ ...target, content: nextContent })
                  .then((wb) => {
                    setHostsState(wb);
                    setHostsFocusGroupId(target.id);
                    setActiveTab("hosts");
                    pushToast("ok", `已添加「${entryLine}」至分组「${target.name}」`);
                  });
              } else {
                setActiveTab("hosts");
              }
            }}
            onOpenExternal={(url) => void api.openExternalUrl(url)}
            appIconMap={Object.fromEntries(
              appProfiles.map((a) => [a.processKey.toLowerCase(), a.iconDataUrl])
            )}
            onCopied={handleCopied}
          />
        )}

        {activeTab === "apps" && (
          <AppsView
            onFirewall={() => setActiveTab("firewall")}
            dict={dict}
            lang={settings.language}
            presets={presets}
            proxyStatus={proxyStatus}
            apps={appProfiles}
            initialSelectedKey={appsFocusKey}
            onRefresh={async () => {
              const [st, profiles] = await Promise.all([
                api.getLocalProxyStatus(),
                api.getAppProfiles(),
              ]);
              setProxyStatus(st);
              setAppProfiles(profiles);
            }}
            onSavePolicy={async (policy: AppProcessPolicy) => {
              try {
                const next = await api.saveAppProcessPolicy(policy);
                setAppProfiles(next);
                pushToast("ok", `已更新「${policy.displayName}」进程策略并热生效`);
              } catch (e) {
                pushToast("err", `保存进程策略失败：${String(e)}`);
              }
            }}
            onResetStats={async () => {
              await api.resetAppProfiles();
              setAppProfiles(await api.getAppProfiles());
              pushToast("info", "已清空进程统计（已保存策略保持不变）");
            }}
            onQuickBlockDomain={async (domain: string) => {
              if (!proxyStatus) return;
              const rule = `||${domain.toLowerCase().replace(/\.$/, "")}^`;
              if (proxyStatus.config.blockRules.includes(rule)) {
                pushToast("info", `${domain} 已在屏蔽规则中`);
                return;
              }
              const updated = await api.updateLocalProxyConfig({
                ...proxyStatus.config,
                blockRules: [rule, ...proxyStatus.config.blockRules],
              });
              setProxyStatus(updated);
              pushToast("ok", `已立即屏蔽域名 ${domain}`);
            }}
            onQuickAllowDomain={async (domain: string) => {
              if (!proxyStatus) return;
              const clean = domain.toLowerCase().replace(/\.$/, "");
              const filtered = proxyStatus.config.blockRules.filter((r) => {
                const low = r.trim().toLowerCase();
                return (
                  low !== clean &&
                  low !== `||${clean}^` &&
                  low !== `*.${clean}`
                );
              });
              const updated = await api.updateLocalProxyConfig({
                ...proxyStatus.config,
                blockRules: filtered,
              });
              setProxyStatus(updated);
              pushToast("ok", `已从屏蔽列表放行 ${domain}`);
            }}
            onOpenProxyTab={() => setActiveTab("proxy")}
            onOpenExternal={(url) => void api.openExternalUrl(url)}
            onCopied={handleCopied}
          />
        )}

        {activeTab === "security" && (
          <SecurityView simple={simple}
            dict={dict}
            lang={settings.language}
            env={env}
            proxyStatus={proxyStatus}
            antiLeak={antiLeakStatus}
            bypassFindings={bypassFindings}
            securityEvents={securityEvents}
            scanningBypass={scanningBypass}
            togglingLock={togglingAntiLeak}
            syncingSubId={syncingRuleSubId}
            onScanBypass={async () => {
              setScanningBypass(true);
              try {
                const [findings, events, al] = await Promise.all([
                  api.scanDnsBypass(),
                  api.getSecurityEvents(),
                  api.getAntiLeakStatus(),
                ]);
                setBypassFindings(findings);
                setSecurityEvents(events);
                setAntiLeakStatus(al);
                pushToast(
                  findings.length > 0 ? "info" : "ok",
                  findings.length > 0
                    ? `扫描完成：发现 ${findings.length} 条疑似绕过本地代理的连接`
                    : "扫描完成：未发现外部 DNS 绕过连接"
                );
              } catch (e) {
                pushToast("err", `绕过扫描失败：${String(e)}`);
              } finally {
                setScanningBypass(false);
              }
            }}
            onToggleAntiLeak={async (enabled) => {
              if (enabled && env && !env.isAdmin) {
                pushToast("info", "开启防泄漏严格锁需要管理员权限", {
                  label: "立即提权重启",
                  onClick: () => void handleElevate(),
                });
                return;
              }
              setTogglingAntiLeak(true);
              try {
                const out = await api.setAntiLeakLock(enabled);
                setAntiLeakStatus(await api.getAntiLeakStatus());
                setProxyStatus(await api.getLocalProxyStatus());
                pushToast(out.ok ? "ok" : "err", out.message);
              } catch (e) {
                pushToast("err", String(e));
              } finally {
                setTogglingAntiLeak(false);
              }
            }}
            onSaveConfig={async (cfg) => {
              try {
                const updated = await api.updateLocalProxyConfig(cfg);
                setProxyStatus(updated);
                pushToast("ok", "安防与规则配置已保存并无锁热更新");
              } catch (e) {
                pushToast("err", String(e));
              }
            }}
            refreshFilters={()=>void api.getLocalProxyStatus().then(setProxyStatus)}
            onSyncRuleSub={async (subId) => {
              setSyncingRuleSubId(subId);
              try {
                const updated = await api.syncRuleSubscription(subId);
                setProxyStatus(updated);
                pushToast(
                  "ok",
                  `规则订阅同步完成，当前规则树共 ${(
                    updated.ruleEngine?.totalRules ?? 0
                  ).toLocaleString()} 条（已无锁热切换）`
                );
              } catch (e) {
                pushToast("err", `拉取规则订阅失败：${String(e)}`);
              } finally {
                setSyncingRuleSubId(null);
              }
            }}
            onClearSecurityEvents={async () => {
              await api.clearSecurityEvents();
              setSecurityEvents([]);
              pushToast("info", "已清空安全预警事件");
            }}
            onInspectApp={(processKey) => {
              setAppsFocusKey(processKey);
              setActiveTab("apps");
            }}
            onJumpToRule={handleJumpToRule}
            onRetestDomain={handleRetestDomain}
            onCopied={handleCopied}
          />
        )}

        {activeTab === "telemetry" && (
          <TelemetryView
            dict={dict}
            lang={settings.language}
            proxyStatus={proxyStatus}
            hourlyMetrics={hourlyMetrics}
            dbStats={telemetryStats}
            alertHistory={alertHistory}
            historyResults={historyResults}
            hoursRange={telemetryHours}
            loading={loadingTelemetry}
            searchingHistory={searchingHistory}
            testingAlert={testingAlert}
            onChangeHours={async (hours) => {
              setTelemetryHours(hours);
              setLoadingTelemetry(true);
              try {
                setHourlyMetrics(await api.getHourlyMetrics(hours));
              } catch (e) {
                pushToast("err", String(e));
              } finally {
                setLoadingTelemetry(false);
              }
            }}
            onRefresh={async () => {
              setLoadingTelemetry(true);
              try {
                const [metrics, stats, alerts] = await Promise.all([
                  api.getHourlyMetrics(telemetryHours),
                  api.getTelemetryDbStats(),
                  api.getAlertHistory(),
                ]);
                setHourlyMetrics(metrics);
                setTelemetryStats(stats);
                setAlertHistory(alerts);
              } catch (e) {
                pushToast("err", String(e));
              } finally {
                setLoadingTelemetry(false);
              }
            }}
            onSearchHistory={async (filter: HistoryQueryFilter) => {
              setSearchingHistory(true);
              try {
                setHistoryResults(await api.searchQueryHistory(filter));
              } catch (e) {
                pushToast("err", `历史检索失败：${String(e)}`);
              } finally {
                setSearchingHistory(false);
              }
            }}
            onSaveConfig={async (cfg) => {
              try {
                const updated = await api.updateLocalProxyConfig(cfg);
                setProxyStatus(updated);
                pushToast("ok", "主动告警配置已保存并生效");
              } catch (e) {
                pushToast("err", String(e));
              }
            }}
            onSendTestAlert={async () => {
              setTestingAlert(true);
              try {
                const rec = await api.sendTestAlert();
                setAlertHistory(await api.getAlertHistory());
                pushToast(
                  rec.delivered ? "ok" : "err",
                  rec.delivered
                    ? `测试告警已送达：${rec.channels.join(" / ") || "本地记录"}`
                    : `测试告警失败：${rec.error ?? "未配置可用推送通道"}`
                );
              } catch (e) {
                pushToast("err", String(e));
              } finally {
                setTestingAlert(false);
              }
            }}
            onClearAlertHistory={async () => {
              await api.clearAlertHistory();
              setAlertHistory([]);
              pushToast("info", "已清空告警推送记录");
            }}
            onCopied={handleCopied}
          />
        )}

        {activeTab === "automation" && (
          <AutomationView
            dict={dict}
            lang={settings.language}
            env={env}
            adapters={adapters}
            presets={presets}
            automationEnabled={settings.automationEnabled}
            onToggleAutomationEnabled={(enabled) => {
              const next: AppSettings = {
                ...settings,
                automationEnabled: enabled,
              };
              setSettings(next);
              void api.saveSettings(next);
              pushToast(
                "info",
                enabled ? "已开启网络环境自动切换" : "已暂停网络环境自动切换"
              );
            }}
            context={networkContext}
            rules={networkRules}
            logs={automationLogs}
            onRefreshContext={async () => {
              setNetworkContext(await api.getNetworkContext());
            }}
            onEvaluateNow={async () => {
              const [ctx, evt] = await api.evaluateNetworkRulesNow();
              setNetworkContext(ctx);
              setAutomationLogs(await api.listAutomationLogs());
              if (evt) {
                if (evt.status === "applied") {
                  await loadAdapters();
                  setSnapshots(await api.listSnapshots());
                  pushToast("ok", evt.message);
                } else if (evt.status === "needs_admin") {
                  pushToast("info", evt.message, {
                    label: "立即提权重启",
                    onClick: () => void handleElevate(),
                  });
                } else {
                  pushToast("info", evt.message);
                }
              } else {
                pushToast("info", "当前网络未命中任何启用的场景规则");
              }
            }}
            onSaveRule={async (rule) => {
              try {
                const updated = await api.saveNetworkRule(rule);
                setNetworkRules(updated);
                setNetworkContext(await api.getNetworkContext());
                pushToast("ok", `已保存场景规则「${rule.name}」`);
              } catch (e) {
                pushToast("err", String(e));
              }
            }}
            onDeleteRule={async (ruleId) => {
              try {
                setNetworkRules(await api.deleteNetworkRule(ruleId));
                setNetworkContext(await api.getNetworkContext());
                pushToast("info", "已删除场景规则");
              } catch (e) {
                pushToast("err", String(e));
              }
            }}
            onClearLogs={async () => {
              await api.clearAutomationLogs();
              setAutomationLogs([]);
            }}
            coexistStatus={coexistStatus}
            onUpdateCoexistConfig={async (nextCfg: ProxyCoexistConfig) => {
              const nextSettings: AppSettings = {
                ...settings,
                proxyCoexist: nextCfg,
              };
              setSettings(nextSettings);
              await api.saveSettings(nextSettings);
              const st = await api.syncProxyCoexistence();
              setCoexistStatus(st);
              setHostsState(await api.getHostsWorkbench());
              setProxyStatus(await api.getLocalProxyStatus());
              pushToast("ok", "代理共存策略已更新并同步");
            }}
            onSyncCoexistNow={async () => {
              const st = await api.syncProxyCoexistence();
              setCoexistStatus(st);
              setHostsState(await api.getHostsWorkbench());
              setProxyStatus(await api.getLocalProxyStatus());
              pushToast(
                "ok",
                st.lastActionMessage ?? "代理共存策略已按当前网络环境完成同步"
              );
            }}
            onSuspendHostsForProxy={async () => {
              if (env && !env.isAdmin) {
                pushToast("info", "暂停受管 Hosts 需要管理员权限", {
                  label: "立即提权重启",
                  onClick: () => void handleElevate(),
                });
                return;
              }
              const out = await api.suspendHostsForProxy();
              setHostsState(await api.getHostsWorkbench());
              setCoexistStatus(await api.getProxyCoexistStatus());
              pushToast(out.ok ? "ok" : "err", out.message);
            }}
            onResumeHostsAfterProxy={async () => {
              if (env && !env.isAdmin) {
                pushToast("info", "恢复受管 Hosts 需要管理员权限", {
                  label: "立即提权重启",
                  onClick: () => void handleElevate(),
                });
                return;
              }
              const out = await api.resumeHostsAfterProxy();
              setHostsState(await api.getHostsWorkbench());
              setCoexistStatus(await api.getProxyCoexistStatus());
              pushToast(out.ok ? "ok" : "err", out.message);
            }}
            onElevate={handleElevate}
            onCopied={handleCopied}
          />
        )}

        {activeTab === "settings" && (
          <SettingsView
            dict={dict}
            settings={settings}
            env={env}
            onChangeLang={handleSetLanguage}
            onSaveSettings={handleSaveSettings}
            onClearCache={async () => {
              await api.clearBenchmarkCache(
                selectedAdapter || null,
                inspectingProfileId
              );
              await refreshActiveNetworkProfile(selectedAdapter || null, null);
              pushToast("info", "已清空当前网络环境的测速缓存");
            }}
            onElevate={handleElevate}
          />
        )}

        {(aboutOpened || activeTab === "about") && (
          <div hidden={activeTab !== "about"}><AboutView
            dict={dict}
            env={env}
            settings={settings}
            onUpdateSettings={(patch) => {
              const next: AppSettings = { ...settings, ...patch };
              setSettings(next);
              void api.saveSettings(next);
            }}
            onUpdateFound={recordUpdate}
            onToast={(kind, text) => pushToast(kind, text)}
            onCopied={handleCopied}
          /></div>
        )}
      </main>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        dict={dict}
        isAdmin={env?.isAdmin ?? true}
        adapters={adapters}
        selectedAdapter={selectedAdapter}
        presets={presets}
        results={results}
        onSelectAdapter={setSelectedAdapter}
        onNavigate={setActiveTab}
        onStartBenchmark={() =>
          void handleStartBenchmark(presets.map((p) => p.id))
        }
        onApplyBest={handleApplyFastest}
        onApplyPreset={handleApplyPreset}
        onFlushCache={handleFlushCache}
        onResetDhcp={handleResetDhcp}
        onRefreshAdapters={loadAdapters}
        onSetTheme={handleSetTheme}
        onToggleLanguage={handleToggleLanguage}
        onElevate={handleElevate}
      />

      <SafeApplyBar
        session={safeApplySession}
        onKeep={handleKeepSafeApply}
        onRollback={handleRollbackSafeApply}
      />

      <ToastStack toasts={toasts} onDismiss={dismissToast} />

      <UpdateModal
        checkResult={setup ? null : updateModalResult}
        lang={settings.language}
        settings={settings}
        onClose={() => setUpdateModalResult(null)}
        onSkipVersion={(ver) => {
          localStorage.setItem("rustdns.update.skippedVersion", ver);
          setUpdateModalResult(null);
          pushToast(
            "info",
            settings.language === "en"
              ? `Skipped update prompt for v${ver}`
              : `已跳过 v${ver} 自动更新提醒（仍可在「关于与更新」手动更新）`,
          );
        }}
        onOpenSettings={() => setActiveTab("about")}
        onToast={(kind, text) => pushToast(kind, text)}
      />
    </div>
  );
}

export default App;
