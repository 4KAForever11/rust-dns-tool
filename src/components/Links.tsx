import { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Gamepad2,
  Gauge,
  Headphones,
  History,
  Info,
  Play,
  Radio,
  RotateCcw,
  Route,
  Save,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  Square,
  Trash2,
  Video,
  Zap,
} from "lucide-react";
import { api } from "../lib/api";
import type { Lang } from "../lib/i18n";
import type {
  AdapterInfo,
  DnsPreset,
  MtrAnalysis,
  MtrHistorySnapshot,
  MtrHopSnapshot,
} from "../types/dns";
import "./links.css";

type Props = {
  visible: boolean;
  lang?: Lang;
  adapter: AdapterInfo | null;
  admin: boolean;
  elevate: () => void;
  presets: DnsPreset[];
  alert: (s: string) => void;
  request: { host: string } | null;
};

type Echo = {
  ip: string | null;
  org: string;
  asn?: number | null;
  country?: string | null;
  ms: number | null;
  ttl: number;
  status: number;
};

type Hop = {
  ttl: number;
  ip: string;
  org: string;
  country: string | null;
  n: number;
  ok: number;
  min: number;
  max: number;
  sum: number;
  diff: number;
  last: number;
  historyMs: number[];
  routeChanges: number;
  prevIps: string[];
  reachedDest: boolean;
};

type MtrTrackKey = string; // `${host}|${family}`

type MtrTrackState = {
  key: MtrTrackKey;
  host: string;
  family: "ipv4" | "ipv6";
  resolved: string;
  round: number;
  hops: Hop[];
  analysis: MtrAnalysis | null;
  error: string | null;
};

type FocusSceneConfig = {
  presetId: string;
  apps: string[];
  domains: string[];
  background: string[];
  suppressTelemetry: boolean;
  suppressedDomains: string[];
  upstream: string;
};

type FocusPreset = {
  id: string;
  nameZh: string;
  nameEn: string;
  subtitleZh: string;
  subtitleEn: string;
  scene: FocusSceneConfig;
};

type FocusSessionReport = {
  id: string;
  presetId: string;
  presetName: string;
  matchedProcess: string;
  startedAt: string;
  endedAt: string;
  durationSecs: number;
  matchedHits: number;
  probeStartedHits: number;
  pickSucceededHits: number;
  orderChangedHits: number;
  suppressedHits: number;
  deferredHits: number;
  baselineDnsAvgMs: number | null;
  focusDnsAvgMs: number | null;
  dnsLatencySamples: number;
  activeUpstream: string | null;
  endReason: string;
  honestNote: string;
};

type FocusStatus = {
  listening: boolean;
  active: boolean;
  presetId: string;
  presetName?: string;
  matchedProcess: string | null;
  proxyRunning: boolean;
  activeUpstream: string | null;
  strictRaceActive: boolean;
  suppressedDomainCount: number;
  acceleratedHits: number;
  matchedHits?: number;
  probeStartedHits?: number;
  pickSucceededHits?: number;
  orderChangedHits?: number;
  suppressedHits: number;
  deferredHits: number;
  baselineDnsAvgMs?: number | null;
  focusDnsAvgMs?: number | null;
  dnsLatencySamples?: number;
  durationSecs?: number;
  activatedAt: string | null;
  lastReport?: FocusSessionReport | null;
  summary: string;
};

type Inspection = {
  items: {
    key: string;
    display: string;
    label: string;
    value: string;
    tunable: boolean;
  }[];
  routes: { name: string; gateway: string; metric: number }[];
  snapshot: boolean;
  mtu: number;
};

type LoadReport = {
  node: string;
  ip: string;
  idle: number;
  idleP95: number;
  loaded: number;
  loadedP95: number;
  inflationMs: number;
  grade: string;
  bytes: number;
  throughputMbps: number;
  verdict: string;
};

type PmtuReport = {
  ip: string;
  verdict: string;
  small: number;
  large: number | null;
  safe: number | null;
  estimatedMtu: number | null;
};

type ArpChangeEvent = {
  timestamp: string;
  adapterGuid: string;
  ssid: string;
  gatewayIp: string;
  previousMac: string;
  currentMac: string;
};

type ArpProbeResult = {
  adapterGuid: string;
  ssid: string;
  gatewayIp: string;
  currentMac: string | null;
  baselineMac: string | null;
  changed: boolean;
  alertMessage: string | null;
  history: ArpChangeEvent[];
};

type DraftScene = {
  presetId: string;
  apps: string;
  domains: string;
  background: string;
  suppressTelemetry: boolean;
  suppressedDomains: string;
  upstream: string;
};

const splitApps = (s: string) =>
  s
    .toLowerCase()
    .split(/[,，;；\r\n]+/)
    .map((v) => v.trim())
    .filter(Boolean);

const splitDomains = (s: string) =>
  s
    .toLowerCase()
    .split(/[\s,，;；\r\n]+/)
    .map((v) => v.trim())
    .filter(Boolean);

const ms = (v: number) => v.toFixed(1);

const DEFAULT_DRAFT: DraftScene = {
  presetId: "gaming",
  apps: "valorant-win64-shipping.exe, cs2.exe, dota2.exe, league of legends.exe, r5apex.exe, tslgame.exe",
  domains: "*.steampowered.com, *.steamserver.net, *.riotgames.com, *.battle.net, *.ea.com, *.epicgames.com",
  background: "tiworker.exe, usoclient.exe, wuauclt.exe, googleupdate.exe, microsoftedgeupdate.exe, onedrive.exe",
  suppressTelemetry: true,
  suppressedDomains:
    "update.googleapis.com, edgedl.me.gvt1.com, telemetry.microsoft.com, vortex.data.microsoft.com, watson.telemetry.microsoft.com, settings-win.data.microsoft.com, download.windowsupdate.com, ctldl.windowsupdate.com, telemetry.nvidia.com, events.gfe.nvidia.com",
  upstream: "auto",
};

function readInitialDraft(): DraftScene {
  try {
    const raw = JSON.parse(localStorage.getItem("link.scene.v2") || "null");
    if (raw && typeof raw.apps === "string") {
      return { ...DEFAULT_DRAFT, ...raw };
    }
    const legacy = JSON.parse(localStorage.getItem("link.scene") || "null");
    if (legacy && typeof legacy.apps === "string" && legacy.apps.trim()) {
      return {
        ...DEFAULT_DRAFT,
        presetId: "custom",
        apps: legacy.apps,
        domains: legacy.domains || "",
        background: legacy.background || "",
        upstream: legacy.upstream || "auto",
      };
    }
  } catch {
    // ignore storage errors
  }
  return DEFAULT_DRAFT;
}

function gradeTone(grade: string): string {
  if (grade === "A+" || grade === "A") return "good";
  if (grade === "B" || grade === "C") return "warn";
  return "bad";
}

function formatDurationZh(secs: number): string {
  const s = Math.max(0, Math.floor(secs));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  if (h > 0) return `${h} 小时 ${m} 分`;
  if (m > 0) return `${m} 分 ${r} 秒`;
  return `${r} 秒`;
}

function formatClock(iso: string): string {
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleTimeString("zh-CN", { hour12: false });
  } catch {
    return iso;
  }
}

function toHopSnapshots(hops: Hop[]): MtrHopSnapshot[] {
  return hops.map((h) => ({
    ttl: h.ttl,
    ip: h.ip || null,
    org: h.org,
    sent: h.n,
    received: h.ok,
    lossPercent: h.n > 0 ? Number(((100 * (h.n - h.ok)) / h.n).toFixed(1)) : 0,
    avgMs: h.ok > 0 ? Number((h.sum / h.ok).toFixed(1)) : null,
    minMs: h.ok > 0 ? Number(h.min.toFixed(1)) : null,
    maxMs: h.ok > 0 ? Number(h.max.toFixed(1)) : null,
    jitterMs: h.ok > 1 ? Number((h.diff / (h.ok - 1)).toFixed(1)) : null,
    reachedDestination: h.reachedDest,
    routeChanges: h.routeChanges,
  }));
}

function downloadMtrFile(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function HopSparkline({ values }: { values: number[] }) {
  if (values.length < 2) {
    return <span className="panel-sub mono">—</span>;
  }
  const w = 64;
  const h = 16;
  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = Math.max(max - min, 1);
  const pts = values
    .map((v, i) => {
      const x = (i / (values.length - 1)) * (w - 2) + 1;
      const y = h - 2 - ((v - min) / span) * (h - 4);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
  return (
    <svg width={w} height={h} viewBox={`0 0 ${w} ${h}`} aria-hidden="true" style={{ display: "block" }}>
      <polyline
        fill="none"
        stroke="var(--accent, #2563eb)"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
        points={pts}
      />
    </svg>
  );
}

export function Links({
  visible,
  lang = "zh",
  adapter,
  admin,
  elevate,
  presets,
  alert,
  request,
}: Props) {
  const isEn = lang === "en";
  const [tab, select] = useState(0);

  // Focus Mode 2.0 state
  const [focusPresets, setFocusPresets] = useState<FocusPreset[]>([]);
  const [cfg, setCfg] = useState<DraftScene>(readInitialDraft);
  const [focusStatus, setFocusStatus] = useState<FocusStatus | null>(null);
  const [focusReports, setFocusReports] = useState<FocusSessionReport[]>([]);
  const [showAdvancedScene, setShowAdvancedScene] = useState(false);

  // Driverless MTR Pro state (IPv4 / IPv6 / Dual-Stack, Multi-Target, Round/Duration Limit, History Diff)
  const [host, setHost] = useState("1.1.1.1");
  const [mtrMode, setMtrMode] = useState<"ipv4" | "ipv6" | "dual">("ipv4");
  const [mtrLimit, setMtrLimit] = useState<number>(0); // 0 = continuous, >0 = rounds, <0 = duration secs
  const [tracks, setTracks] = useState<Record<MtrTrackKey, MtrTrackState>>({});
  const [activeTrackKey, setActiveTrackKey] = useState<MtrTrackKey>("");
  const [running, setRunning] = useState(false);
  const [copiedMtr, setCopiedMtr] = useState(false);
  const [mtrHistory, setMtrHistory] = useState<MtrHistorySnapshot[]>([]);
  const [showHistoryCompare, setShowHistoryCompare] = useState(false);
  const [compareSnapId, setCompareSnapId] = useState<string>("");
  const [savingSnap, setSavingSnap] = useState(false);
  const token = useRef(0);

  const activeTrack = activeTrackKey ? tracks[activeTrackKey] ?? null : null;
  const hops = activeTrack?.hops ?? [];
  const round = activeTrack?.round ?? 0;
  const resolved = activeTrack?.resolved ?? "";

  // Network Stack Health state (Bufferbloat, ARP Guard, PMTU, NIC Tuning)
  const [task, setTask] = useState("");
  const [error, setError] = useState("");
  const [inspection, setInspection] = useState<Inspection | null>(null);
  const [pmtuReport, setPmtuReport] = useState<PmtuReport | null>(null);
  const [load, setLoad] = useState<LoadReport | null>(null);
  const [testingLoad, setTestingLoad] = useState(false);
  const [domestic, setDomestic] = useState(true);
  const [watchArp, setWatchArp] = useState(false);
  const [arpProbe, setArpProbe] = useState<ArpProbeResult | null>(null);
  const [notice, setNotice] = useState("");
  const [showNicTuning, setShowNicTuning] = useState(false);

  const adapterRef = useRef(adapter?.guid);
  adapterRef.current = adapter?.guid;
  const notify = useRef(alert);
  notify.current = alert;
  const lastAlertedJump = useRef<string>("");

  // Load built-in Focus presets & past reports lazily when tab becomes visible
  useEffect(() => {
    if (!visible) return;
    if (focusPresets.length === 0) {
      void invoke<FocusPreset[]>("netdiag_focus_presets")
        .then((list) => {
          if (Array.isArray(list) && list.length > 0) {
            setFocusPresets(list);
          }
        })
        .catch(() => {});
    }
    void invoke<FocusSessionReport[]>("netdiag_focus_reports")
      .then((list) => {
        if (Array.isArray(list)) setFocusReports(list);
      })
      .catch(() => {});
  }, [visible, focusPresets.length, focusStatus?.lastReport?.id]);

  // Reset per-adapter state when adapter changes
  useEffect(() => {
    setInspection(null);
    setPmtuReport(null);
    setNotice("");
    setArpProbe(null);
    lastAlertedJump.current = "";
  }, [adapter?.guid]);

  // On-demand Win32 SendARP gateway MAC jump watcher (zero background threads when off)
  useEffect(() => {
    void invoke("arp_set_watching", { watching: watchArp && !!adapter }).catch(
      () => {},
    );
    if (!watchArp || !adapter) return;

    let live = true;
    let timer: number | undefined;
    async function check() {
      try {
        const res = await invoke<ArpProbeResult>("arp_check", {
          index: adapter!.ifIndex,
        });
        if (!live) return;
        setArpProbe(res);
        if (res.changed && res.alertMessage) {
          const sig = `${res.gatewayIp}|${res.baselineMac}|${res.currentMac}`;
          if (lastAlertedJump.current !== sig) {
            lastAlertedJump.current = sig;
            notify.current(res.alertMessage);
          }
        }
      } catch (e) {
        if (live) setError(String(e));
      } finally {
        if (live) timer = window.setTimeout(check, 10000);
      }
    }
    void check();
    return () => {
      live = false;
      if (timer !== undefined) window.clearTimeout(timer);
      void invoke("arp_set_watching", { watching: false }).catch(() => {});
    };
  }, [watchArp, adapter?.guid, adapter?.ifIndex]);

  // Poll Focus Mode live telemetry while Links page is open
  useEffect(() => {
    if (!visible) return;
    let live = true;
    const read = () =>
      void invoke<FocusStatus>("netdiag_focus_status")
        .then((v) => {
          if (live) setFocusStatus(v);
        })
        .catch(() => {});
    read();
    const timer = window.setInterval(read, 2000);
    return () => {
      live = false;
      window.clearInterval(timer);
    };
  }, [visible]);

  function stopMtr() {
    token.current++;
    setRunning(false);
  }

  useEffect(() => {
    if (!visible) stopMtr();
  }, [visible]);

  // Handle jump from ProxyView live log "右键慢域名 → 一键路由追踪"
  useEffect(() => {
    if (request) {
      select(1);
      setHost(request.host);
      setPmtuReport(null);
      void trace(request.host);
    }
  }, [request]);

  async function trace(rawTarget: string) {
    const targets = rawTarget
      .split(/[,，;\r\n]+/)
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 3);
    if (targets.length === 0) return;

    const families: ("ipv4" | "ipv6")[] =
      mtrMode === "dual" ? ["ipv4", "ipv6"] : [mtrMode];
    const id = ++token.current;
    setRunning(true);
    setError("");

    const initialTracks: Record<MtrTrackKey, MtrTrackState> = {};
    const trackMaps = new Map<MtrTrackKey, Map<number, Hop>>();
    const resolvedCache = new Map<MtrTrackKey, string>();

    for (const t of targets) {
      for (const fam of families) {
        const key = `${t}|${fam}`;
        initialTracks[key] = {
          key,
          host: t,
          family: fam,
          resolved: "",
          round: 0,
          hops: [],
          analysis: null,
          error: null,
        };
        trackMaps.set(key, new Map());
        resolvedCache.set(key, t);
      }
    }
    const keys = Object.keys(initialTracks);
    setTracks(initialTracks);
    setActiveTrackKey(keys[0] ?? "");

    const maxRounds = mtrLimit > 0 ? mtrLimit : Number.MAX_SAFE_INTEGER;
    const deadlineMs = mtrLimit < 0 ? Date.now() + Math.abs(mtrLimit) * 1000 : Infinity;

    try {
      for (let i = 1; i <= maxRounds && id === token.current && Date.now() < deadlineMs; i++) {
        for (const key of keys) {
          if (id !== token.current || Date.now() >= deadlineMs) return;
          const [tHost, fam] = key.split("|") as [string, "ipv4" | "ipv6"];
          const map = trackMaps.get(key)!;
          let dest = resolvedCache.get(key) || tHost;
          let trailingTimeouts = 0;

          setTracks((prev) => ({
            ...prev,
            [key]: { ...prev[key], round: i },
          }));

          try {
            for (let start = 1; start <= 30; start += 4) {
              if (id !== token.current || Date.now() >= deadlineMs) return;
              const [ip, batch] =
                fam === "ipv6"
                  ? await api.hopBatchV6(dest, start)
                  : await invoke<[string, Echo[]]>("hop_batch", {
                      host: dest,
                      start,
                    });
              if (id !== token.current) return;
              dest = ip;
              resolvedCache.set(key, ip);

              let batchHasReply = false;
              for (const e of batch) {
                let h = map.get(e.ttl);
                if (!h) {
                  h = {
                    ttl: e.ttl,
                    ip: "",
                    org: "",
                    country: null,
                    n: 0,
                    ok: 0,
                    min: Infinity,
                    max: 0,
                    sum: 0,
                    diff: 0,
                    last: 0,
                    historyMs: [],
                    routeChanges: 0,
                    prevIps: [],
                    reachedDest: false,
                  };
                } else if (e.ip && h.ip && e.ip !== h.ip) {
                  const prevIps = h.prevIps.includes(h.ip)
                    ? h.prevIps
                    : [...h.prevIps.slice(-4), h.ip];
                  h = {
                    ttl: e.ttl,
                    ip: e.ip,
                    org: e.org,
                    country: e.country ?? null,
                    n: 0,
                    ok: 0,
                    min: Infinity,
                    max: 0,
                    sum: 0,
                    diff: 0,
                    last: 0,
                    historyMs: [],
                    routeChanges: h.routeChanges + 1,
                    prevIps,
                    reachedDest: false,
                  };
                }
                h.n++;
                if (e.ms !== null && e.ip) {
                  batchHasReply = true;
                  h.ip = e.ip;
                  if (e.org) h.org = e.org;
                  if (e.country) h.country = e.country;
                  if (h.ok) h.diff += Math.abs(e.ms - h.last);
                  h.ok++;
                  h.min = Math.min(h.min, e.ms);
                  h.max = Math.max(h.max, e.ms);
                  h.sum += e.ms;
                  h.last = e.ms;
                  h.historyMs = [...h.historyMs.slice(-15), Number(e.ms.toFixed(1))];
                  if (e.status === 0) h.reachedDest = true;
                }
                map.set(e.ttl, h);
              }
              const end = batch.find((r) => r.status === 0);
              if (end) {
                for (const k of map.keys()) if (k > end.ttl) map.delete(k);
              }
              const ordered = [...map.values()].sort((a, b) => a.ttl - b.ttl);
              setTracks((prev) => ({
                ...prev,
                [key]: {
                  ...prev[key],
                  resolved: ip,
                  hops: ordered.map((v) => ({ ...v })),
                  error: null,
                },
              }));
              if (end) break;

              if (batchHasReply) {
                trailingTimeouts = 0;
              } else {
                trailingTimeouts += batch.length;
                if (start >= 13 && trailingTimeouts >= 8) break;
              }
              await new Promise((r) => setTimeout(r, 80));
            }

            // Compute live route anomaly & intermediate ICMP rate-limit diagnosis
            const finalHops = [...map.values()].sort((a, b) => a.ttl - b.ttl);
            const analysis = await api.analyzeMtr(toHopSnapshots(finalHops));
            if (id === token.current) {
              setTracks((prev) => ({
                ...prev,
                [key]: { ...prev[key], analysis },
              }));
            }
          } catch (trackErr) {
            if (id === token.current) {
              setTracks((prev) => ({
                ...prev,
                [key]: { ...prev[key], error: String(trackErr) },
              }));
            }
          }
        }
        if (i < maxRounds && Date.now() < deadlineMs) {
          await new Promise((r) => setTimeout(r, 1100));
        }
      }
    } catch (e) {
      if (id === token.current) setError(String(e));
    } finally {
      if (id === token.current) setRunning(false);
    }
  }

  async function saveCurrentMtrSnapshot() {
    if (!activeTrack || activeTrack.hops.length === 0) return;
    setSavingSnap(true);
    try {
      const saved = await api.saveMtrSnapshot(
        activeTrack.host,
        activeTrack.resolved || activeTrack.host,
        activeTrack.family,
        activeTrack.round,
        toHopSnapshots(activeTrack.hops)
      );
      const list = await api.listMtrHistory(activeTrack.host, 15);
      setMtrHistory(list);
      setCompareSnapId(saved.id);
      setNotice(`已保存 ${activeTrack.host} (${activeTrack.family.toUpperCase()}) 路由快照`);
    } catch (e) {
      setError(String(e));
    } finally {
      setSavingSnap(false);
    }
  }

  async function loadMtrHistoryForHost(targetHost?: string) {
    try {
      const list = await api.listMtrHistory(targetHost ?? (activeTrack?.host || host.trim() || null), 15);
      setMtrHistory(list);
      if (list.length > 0 && !compareSnapId) {
        setCompareSnapId(list[0].id);
      }
    } catch (e) {
      setError(String(e));
    }
  }

  function exportMtrReport(fmt: "csv" | "json" | "html") {
    if (!activeTrack || activeTrack.hops.length === 0) return;
    const snaps = toHopSnapshots(activeTrack.hops);
    const ts = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
    const safeHost = activeTrack.host.replace(/[^a-zA-Z0-9.-]/g, "_");
    const filename = `RustDNS-MTR-${safeHost}-${activeTrack.family}-${ts}.${fmt}`;

    if (fmt === "csv") {
      const header = "ttl,ip,org,sent,received,loss_pct,min_ms,avg_ms,max_ms,jitter_ms,route_changes\n";
      const body = snaps
        .map(
          (s) =>
            `${s.ttl},"${s.ip ?? "*"}","${(s.org || "").replace(/"/g, '""')}",${s.sent},${s.received},${s.lossPercent},${s.minMs ?? ""},${s.avgMs ?? ""},${s.maxMs ?? ""},${s.jitterMs ?? ""},${s.routeChanges}`
        )
        .join("\n");
      downloadMtrFile(filename, header + body, "text/csv;charset=utf-8");
    } else if (fmt === "json") {
      const payload = JSON.stringify(
        {
          generatedAt: new Date().toISOString(),
          host: activeTrack.host,
          resolvedIp: activeTrack.resolved,
          family: activeTrack.family,
          rounds: activeTrack.round,
          analysis: activeTrack.analysis,
          hops: snaps,
        },
        null,
        2
      );
      downloadMtrFile(filename, payload, "application/json;charset=utf-8");
    } else {
      const rowsHtml = snaps
        .map(
          (s) =>
            `<tr><td>${s.ttl}</td><td>${s.ip ?? "*"}</td><td>${s.org || "—"}</td><td>${s.sent}</td><td>${s.lossPercent}%</td><td>${s.minMs ?? "—"}</td><td>${s.avgMs ?? "—"}</td><td>${s.maxMs ?? "—"}</td><td>${s.jitterMs ?? "—"}</td><td>${s.routeChanges}</td></tr>`
        )
        .join("");
      const html = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>RustDNS WinMTR Pro 报告</title><style>body{font-family:Segoe UI,Microsoft YaHei,sans-serif;padding:24px;color:#0f172a;background:#f8fafc}table{width:100%;border-collapse:collapse;background:#fff;font-size:12px}th,td{padding:8px;border-bottom:1px solid #e2e8f0;text-align:left}th{background:#f1f5f9}.note{padding:10px 12px;background:#e0f2fe;border-radius:8px;margin:12px 0;font-size:13px}</style></head><body><h1>RustDNS WinMTR Pro 路由追踪报告</h1><p>目标：${activeTrack.host} → ${activeTrack.resolved} (${activeTrack.family.toUpperCase()}) · 轮次：${activeTrack.round}</p>${activeTrack.analysis ? `<div class="note"><strong>自动诊断：</strong>${activeTrack.analysis.summary}<br/>${activeTrack.analysis.hints.join("<br/>")}</div>` : ""}<table><thead><tr><th>跳</th><th>IP</th><th>运营商/ASN</th><th>发送</th><th>丢包</th><th>最小</th><th>均值</th><th>最大</th><th>抖动</th><th>路由变更</th></tr></thead><tbody>${rowsHtml}</tbody></table></body></html>`;
      downloadMtrFile(filename, html, "text/html;charset=utf-8");
    }
  }

  async function run(label: string, f: () => Promise<void>) {
    setTask(label);
    setError("");
    try {
      await f();
    } catch (e) {
      setError(String(e));
    } finally {
      setTask("");
    }
  }

  function applyFocusPreset(preset: FocusPreset) {
    if (focusStatus?.listening) return;
    const next: DraftScene = {
      presetId: preset.id,
      apps: preset.scene.apps.join(", "),
      domains: preset.scene.domains.join(", "),
      background: preset.scene.background.join(", "),
      suppressTelemetry: preset.scene.suppressTelemetry,
      suppressedDomains: preset.scene.suppressedDomains.join(", "),
      upstream: preset.scene.upstream || "auto",
    };
    setCfg(next);
    localStorage.setItem("link.scene.v2", JSON.stringify(next));
  }

  function toggleFocusMode() {
    const isListening = !!focusStatus?.listening;
    void run(isListening ? "停止并还原专注模式" : "启动进程监听", async () => {
      if (isListening) {
        const res = await invoke<FocusStatus>("netdiag_focus_stop");
        setFocusStatus(res);
        const list = await invoke<FocusSessionReport[]>("netdiag_focus_reports").catch(() => []);
        if (Array.isArray(list)) setFocusReports(list);
        return;
      }
      const scene: FocusSceneConfig = {
        presetId: cfg.presetId || "custom",
        apps: splitApps(cfg.apps),
        domains: splitDomains(cfg.domains),
        background: splitApps(cfg.background),
        suppressTelemetry: cfg.suppressTelemetry,
        suppressedDomains: splitDomains(cfg.suppressedDomains),
        upstream: cfg.upstream,
      };
      const res = await invoke<FocusStatus>("netdiag_focus_start", { scene });
      setFocusStatus(res);
      localStorage.setItem("link.scene.v2", JSON.stringify(cfg));
    });
  }

  function copyMtrReport() {
    if (!hops.length) return;
    const lines = [
      `# RustDNS Driverless MTR Report (${host} -> ${resolved || "?"})`,
      `Rounds: ${round} | Hops: ${hops.length} | Engine: Win32 IcmpSendEcho2 (No Driver)`,
      "",
      "| Hop | IP | Country / ASN | Sent | Loss | Min (ms) | Avg (ms) | Max (ms) | Jitter (ms) |",
      "|---:|---|---|---:|---:|---:|---:|---:|---:|",
      ...hops.map((h) => {
        const loss = ms((100 * (h.n - h.ok)) / h.n);
        const carrier = [h.country, h.org].filter(Boolean).join(" ") || "—";
        return `| ${h.ttl} | ${h.ip || "*"} | ${carrier} | ${h.n} | ${loss}% | ${
          h.ok ? ms(h.min) : "—"
        } | ${h.ok ? ms(h.sum / h.ok) : "—"} | ${
          h.ok ? ms(h.max) : "—"
        } | ${h.ok > 1 ? ms(h.diff / (h.ok - 1)) : "—"} |`;
      }),
    ];
    void navigator.clipboard?.writeText(lines.join("\n"));
    setCopiedMtr(true);
    window.setTimeout(() => setCopiedMtr(false), 1800);
  }

  function inspectNic(action: string) {
    if (!adapter) return;
    if (
      action !== "inspect" &&
      !confirm(
        (action === "tune"
          ? "保存快照并关闭以下已启用选项 · " +
            inspection?.items
              .filter((i) => i.tunable)
              .map((i) => i.label)
              .join("、")
          : "从快照恢复高级选项") +
          " · " +
          adapter.name +
          "？驱动设置可能需重启生效。",
      )
    )
      return;
    void run("读取网卡栈参数", async () => {
      const res = await invoke<Inspection>("stack", {
        action,
        index: adapter.ifIndex,
        guid: adapter.guid,
      });
      if (adapterRef.current === adapter.guid) {
        setInspection(res);
        setNotice(
          action === "inspect"
            ? ""
            : action === "restore"
              ? "网卡高级参数快照已恢复"
              : "已写入并校验，原始快照已保存",
        );
      }
    });
  }

  function startBufferbloat() {
    setTestingLoad(true);
    setLoad(null);
    setError("");
    void invoke<LoadReport>("load_test", { domestic })
      .then((res) => setLoad(res))
      .catch((e) => setError(String(e)))
      .finally(() => setTestingLoad(false));
  }

  function cancelBufferbloat() {
    void invoke("cancel_load_test").catch(() => {});
  }

  function trustCurrentGatewayMac() {
    if (!arpProbe?.currentMac) return;
    void invoke("arp_trust", {
      adapterGuid: arpProbe.adapterGuid,
      ssid: arpProbe.ssid,
      gatewayIp: arpProbe.gatewayIp,
      mac: arpProbe.currentMac,
    })
      .then(async () => {
        lastAlertedJump.current = "";
        if (adapter) {
          const fresh = await invoke<ArpProbeResult>("arp_check", {
            index: adapter.ifIndex,
          });
          setArpProbe(fresh);
        }
      })
      .catch((e) => setError(String(e)));
  }

  function resetArpBaseline() {
    void invoke("arp_reset")
      .then(() => {
        setWatchArp(false);
        setArpProbe(null);
        lastAlertedJump.current = "";
      })
      .catch((e) => setError(String(e)));
  }

  const mtrSummary = useMemo(() => {
    if (!hops.length) return { maxAvg: 1, destAvg: null as number | null, worstLoss: 0 };
    let maxAvg = 1;
    let worstLoss = 0;
    for (const h of hops) {
      if (h.ok > 0) {
        maxAvg = Math.max(maxAvg, h.sum / h.ok);
      }
      if (h.ip) {
        worstLoss = Math.max(worstLoss, (100 * (h.n - h.ok)) / h.n);
      }
    }
    const lastReached = [...hops].reverse().find((h) => h.ok > 0);
    return {
      maxAvg,
      destAvg: lastReached ? lastReached.sum / lastReached.ok : null,
      worstLoss,
    };
  }, [hops]);

  if (!visible) return null;

  const blocked = !!task || testingLoad;
  const listening = !!focusStatus?.listening;
  const focusActive = !!focusStatus?.active;

  const tabItems = isEn
    ? ["Focus Mode", "Driverless MTR", "Stack Health & ARP"]
    : ["游戏与专注模式", "无驱动路由追踪 (MTR)", "网络栈体检与守护"];

  return (
    <div className="sheet-inner links">
      <header className="line links-header">
        <div>
          <h1>{isEn ? "Link & Acceleration Tools" : "链路加速与排障工作台"}</h1>
          <small>
            {isEn
              ? "Powered by rustdns-netdiag · Zero kernel drivers · Mounted strictly on demand"
              : "由独立 rustdns-netdiag 引擎驱动 · 零驱动免 Npcap · 全部模块按需挂载，未开启零开销"}
          </small>
        </div>
        <div className="tabs" role="tablist">
          {tabItems.map((label, i) => (
            <button
              key={label}
              type="button"
              role="tab"
              aria-selected={tab === i}
              className={"tab-btn" + (tab === i ? " active" : "")}
              onClick={() => {
                if (i !== tab) stopMtr();
                select(i);
                setError("");
              }}
            >
              {label}
            </button>
          ))}
        </div>
      </header>

      {task && <div className="links-status-note">{task}…</div>}
      {error && (
        <div className="links-alert" role="alert">
          <AlertTriangle size={15} />
          <span>{error}</span>
        </div>
      )}

      {/* TAB 0: Process-Aware Game / Meeting Focus Mode */}
      {tab === 0 && (
        <section className="panel">
          <div className="line">
            <div className="links-title-wrap">
              <Gamepad2 size={18} />
              <div>
                <h2>{isEn ? "Game & Meeting Focus Mode" : "进程感知游戏 / 会议专注模式"}</h2>
                <small>
                  {isEn
                    ? "Automatically switches whitelisted domains to StrictRace fastest-IP selection and suppresses background updaters/telemetry when target processes run; auto-reverts on exit."
                    : "检测到白名单游戏或会议进程启动后，自动开启 StrictRace 最速 IP 优选并压制后台更新/遥测域名；进程退出即无痕自动还原。"}
                </small>
              </div>
            </div>
            <button
              type="button"
              className={listening ? "btn btn-danger" : "btn btn-primary"}
              onClick={toggleFocusMode}
              disabled={blocked}
            >
              {listening ? <Square size={14} /> : <Play size={14} />}
              <span>
                {listening
                  ? isEn
                    ? "Stop & Revert"
                    : "停止并自动还原"
                  : isEn
                    ? "Start Process Watch"
                    : "开启进程监听"}
              </span>
            </button>
          </div>

          {/* Live Status Banner */}
          <div
            className={`band links-focus-band${
              focusActive ? " is-active" : listening ? " is-armed" : ""
            }`}
          >
            <div className="line">
              <div className="links-focus-state">
                <span
                  className={`pill ${
                    focusActive
                      ? "pill-positive"
                      : listening
                        ? "pill-accent"
                        : "pill-neutral"
                  }`}
                >
                  {focusActive
                    ? isEn
                      ? "StrictRace Active"
                      : "加速生效中"
                    : listening
                      ? isEn
                        ? "Watching"
                        : "监听待命"
                      : isEn
                        ? "Idle (0 Threads)"
                        : "未开启（0 后台线程）"}
                </span>
                <strong>
                  {focusStatus?.summary ||
                    (isEn
                      ? "Listener is off — zero background CPU/memory usage."
                      : "进程监听未开启 · 需配合本地 DNS 代理工作，退出目标进程或程序后 100% 自动恢复原策略。")}
                </strong>
              </div>
              {focusStatus?.matchedProcess && (
                <span className="pill pill-accent mono">
                  {focusStatus.matchedProcess}
                </span>
              )}
            </div>

            {listening && (
              <>
                <div className="links-metric-strip">
                  <div className="links-metric-cell">
                    <span>{isEn ? "1. Matched" : "1. 域名匹配"}</span>
                    <strong className="mono num">
                      {focusStatus?.matchedHits ?? focusStatus?.acceleratedHits ?? 0}
                    </strong>
                  </div>
                  <div className="links-metric-cell">
                    <span>{isEn ? "2. Probed" : "2. 发起探测"}</span>
                    <strong className="mono num">
                      {focusStatus?.probeStartedHits ?? 0}
                    </strong>
                  </div>
                  <div className="links-metric-cell">
                    <span>{isEn ? "3. Picked" : "3. 成功优选"}</span>
                    <strong className="mono num">
                      {focusStatus?.pickSucceededHits ?? 0}
                    </strong>
                  </div>
                  <div className="links-metric-cell">
                    <span>{isEn ? "4. Reordered" : "4. 改变 IP 顺序"}</span>
                    <strong className="mono num">
                      {focusStatus?.orderChangedHits ?? 0}
                    </strong>
                  </div>
                </div>
                <div className="links-metric-strip" style={{ marginTop: 6 }}>
                  <div className="links-metric-cell">
                    <span>{isEn ? "Duration" : "专注持续时间"}</span>
                    <strong className="mono num">
                      {focusActive ? formatDurationZh(focusStatus?.durationSecs ?? 0) : "等待进程"}
                    </strong>
                  </div>
                  <div className="links-metric-cell">
                    <span>{isEn ? "Telemetry Suppressed" : "遥测/更新已压制"}</span>
                    <strong className="mono num">
                      {focusStatus?.suppressedHits ?? 0}
                    </strong>
                  </div>
                  <div className="links-metric-cell">
                    <span>{isEn ? "Background Deferred" : "后台查询延后"}</span>
                    <strong className="mono num">
                      {focusStatus?.deferredHits ?? 0}
                    </strong>
                  </div>
                  <div className="links-metric-cell">
                    <span>{isEn ? "Local DNS Avg" : "本机 DNS 延迟变化"}</span>
                    <strong className="mono num">
                      {focusStatus?.baselineDnsAvgMs != null || focusStatus?.focusDnsAvgMs != null
                        ? `${focusStatus?.baselineDnsAvgMs != null ? `${ms(focusStatus.baselineDnsAvgMs)}ms` : "—"} → ${focusStatus?.focusDnsAvgMs != null ? `${ms(focusStatus.focusDnsAvgMs)}ms` : "—"}`
                        : focusStatus?.activeUpstream || "—"}
                    </strong>
                  </div>
                </div>
                <small style={{ display: "block", marginTop: 6 }}>
                  以上四阶段严格区分「规则命中 / 发起 IP 探测 / 成功优选 / 实际改序」；延迟仅统计本机 DNS 解析耗时，游戏或语音服务器真实网络延迟需使用 WinMTR 或游戏内延迟单独测量。
                </small>
              </>
            )}
          </div>

          {/* Curated One-Click Presets (6 dedicated v4.7.0 profiles + Custom) */}
          <div className="links-preset-row">
            {focusPresets.map((p) => {
              const selected = cfg.presetId === p.id;
              return (
                <button
                  key={p.id}
                  type="button"
                  disabled={listening}
                  className={`links-preset-card${selected ? " selected" : ""}`}
                  onClick={() => applyFocusPreset(p)}
                >
                  <div className="links-preset-head">
                    {p.id === "discord" ? (
                      <Headphones size={15} />
                    ) : p.id === "streaming" ? (
                      <Radio size={15} />
                    ) : p.id === "tencent_meeting" || p.id === "zoom" || p.id === "meeting" ? (
                      <Video size={15} />
                    ) : (
                      <Gamepad2 size={15} />
                    )}
                    <strong>{isEn ? p.nameEn : p.nameZh}</strong>
                    <span className="pill pill-neutral mono">
                      {p.scene.apps.length} {isEn ? "apps" : "进程"}
                    </span>
                  </div>
                  <small>{isEn ? p.subtitleEn : p.subtitleZh}</small>
                </button>
              );
            })}
            <button
              type="button"
              disabled={listening}
              className={`links-preset-card${cfg.presetId === "custom" ? " selected" : ""}`}
              onClick={() => {
                setCfg({ ...cfg, presetId: "custom" });
                setShowAdvancedScene(true);
              }}
            >
              <div className="links-preset-head">
                <SlidersHorizontal size={15} />
                <strong>{isEn ? "Custom Scene" : "自定义场景"}</strong>
              </div>
              <small>
                {isEn
                  ? "Manually edit trigger processes, accelerated domains, and suppressed telemetry hosts."
                  : "按需自由定制触发进程、加速域名清单与后台遥测压制规则。"}
              </small>
            </button>
          </div>

          {/* Key High-Level Controls (Simple First) */}
          <div className="links-controls-grid">
            <label className="links-toggle-row">
              <div>
                <strong>
                  {isEn
                    ? "Suppress Background Updater & Telemetry Domains"
                    : "自动压制后台更新器与遥测域名"}
                </strong>
                <small>
                  {isEn
                    ? `Fast local block for ${splitDomains(cfg.suppressedDomains).length} updater/telemetry hosts while focused (intranet & game whitelist are always immune).`
                    : `专注期间即时屏蔽 ${splitDomains(cfg.suppressedDomains).length} 个系统更新/遥测域名（游戏白名单与内网域名永久豁免）。`}
                </small>
              </div>
              <input
                type="checkbox"
                disabled={listening}
                checked={cfg.suppressTelemetry}
                onChange={(e) =>
                  setCfg({ ...cfg, suppressTelemetry: e.target.checked })
                }
              />
            </label>

            <label>
              <span>{isEn ? "Acceleration Upstream" : "加速上游策略"}</span>
              <select
                disabled={listening}
                value={cfg.upstream}
                onChange={(e) => setCfg({ ...cfg, upstream: e.target.value })}
              >
                <option value="auto">
                  {isEn
                    ? "Auto · Lowest Jitter & Latency (from Benchmark)"
                    : "自动 · 优先低抖动、低延迟且零丢包节点"}
                </option>
                <option value="default">
                  {isEn ? "Keep Proxy Default Upstream" : "沿用本地代理原上游"}
                </option>
                {presets.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </label>
          </div>

          {/* Progressive Disclosure: Advanced Process / Domain Lists */}
          <button
            type="button"
            className="links-collapse-btn"
            onClick={() => setShowAdvancedScene((v) => !v)}
          >
            {showAdvancedScene ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
            <span>
              {showAdvancedScene
                ? isEn
                  ? "Hide Process & Domain Lists"
                  : "收起进程与域名明细"
                : isEn
                  ? `Edit Process & Domain Lists (${splitApps(cfg.apps).length} apps · ${splitDomains(cfg.domains).length} domains)`
                  : `展开编辑触发进程与域名规则（${splitApps(cfg.apps).length} 进程 · ${splitDomains(cfg.domains).length} 加速域 · ${splitDomains(cfg.suppressedDomains).length} 压制域）`}
            </span>
          </button>

          {showAdvancedScene && (
            <div className="links-advanced-box">
              <label>
                {isEn ? "Trigger Processes (.exe)" : "触发进程（逗号分隔完整 .exe 名称）"}
                <input
                  disabled={listening}
                  value={cfg.apps}
                  placeholder="cs2.exe, valorant-win64-shipping.exe, zoom.exe"
                  onChange={(e) =>
                    setCfg({ ...cfg, presetId: "custom", apps: e.target.value })
                  }
                />
              </label>
              <label>
                {isEn ? "Accelerated Domains (StrictRace)" : "StrictRace 加速域名（支持 *.example.com）"}
                <input
                  disabled={listening}
                  value={cfg.domains}
                  placeholder="*.steampowered.com, *.riotgames.com"
                  onChange={(e) =>
                    setCfg({ ...cfg, presetId: "custom", domains: e.target.value })
                  }
                />
              </label>
              <label>
                {isEn ? "Suppressed Updater / Telemetry Domains" : "专注期压制的更新/遥测域名"}
                <input
                  disabled={listening || !cfg.suppressTelemetry}
                  value={cfg.suppressedDomains}
                  placeholder="telemetry.microsoft.com, download.windowsupdate.com"
                  onChange={(e) =>
                    setCfg({
                      ...cfg,
                      presetId: "custom",
                      suppressedDomains: e.target.value,
                    })
                  }
                />
              </label>
              <label>
                {isEn ? "Deferred Background Updater Processes (250ms)" : "延后解析的后台更新进程（250ms 限让，可选）"}
                <input
                  disabled={listening}
                  value={cfg.background}
                  placeholder="tiworker.exe, usoclient.exe, onedrive.exe"
                  onChange={(e) =>
                    setCfg({
                      ...cfg,
                      presetId: "custom",
                      background: e.target.value,
                    })
                  }
                />
              </label>
            </div>
          )}

          <small>
            {isEn
              ? "Polls every 2 seconds only while enabled. Ephemeral overlay never rewrites your saved proxy settings — exiting the target app or RustDNS instantly restores defaults."
              : "开启监听后每 2 秒检查一次目标进程；运行期策略完全驻留无锁内存（ArcSwapOption），不修改持久化配置，进程退出或软件崩溃后自动彻底还原。"}
          </small>

          {/* Focus Session End Report & History */}
          {focusReports.length > 0 && (() => {
            const latest = focusReports[0];
            const reasonLabel = (r: string) =>
              r === "process_exited"
                ? "目标进程退出"
                : r === "shutdown"
                  ? "程序退出保存"
                  : "手动停止";
            return (
              <div
                style={{
                  marginTop: 14,
                  padding: 12,
                  borderRadius: 8,
                  border: "1px solid var(--border-subtle)",
                  background: "var(--surface-2)",
                }}
              >
                <div className="line" style={{ marginBottom: 8 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <strong>最近一次专注结束报告 · {latest.presetName}</strong>
                    <span className="pill pill-accent mono">{latest.matchedProcess}</span>
                    <span className="pill pill-neutral">{reasonLabel(latest.endReason)}</span>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      void invoke("netdiag_focus_reports_clear")
                        .then(() => setFocusReports([]))
                        .catch((e) => setError(String(e)));
                    }}
                  >
                    <Trash2 size={12} />
                    <span>清空历史报告</span>
                  </button>
                </div>

                <div className="links-metric-strip">
                  <div className="links-metric-cell">
                    <span>专注持续时间</span>
                    <strong className="mono num">{formatDurationZh(latest.durationSecs)}</strong>
                  </div>
                  <div className="links-metric-cell">
                    <span>匹配 / 探测 / 优选 / 改序</span>
                    <strong className="mono num">
                      {latest.matchedHits} / {latest.probeStartedHits} / {latest.pickSucceededHits} / {latest.orderChangedHits}
                    </strong>
                  </div>
                  <div className="links-metric-cell">
                    <span>后台延后 / 遥测压制</span>
                    <strong className="mono num">
                      {latest.deferredHits} / {latest.suppressedHits}
                    </strong>
                  </div>
                  <div className="links-metric-cell">
                    <span>本机 DNS 延迟变化</span>
                    <strong className="mono num">
                      {latest.baselineDnsAvgMs != null ? `${ms(latest.baselineDnsAvgMs)}ms` : "—"} →{" "}
                      {latest.focusDnsAvgMs != null ? `${ms(latest.focusDnsAvgMs)}ms` : "—"}
                    </strong>
                  </div>
                </div>
                <small style={{ display: "block", marginTop: 6 }}>{latest.honestNote}</small>

                {focusReports.length > 1 && (
                  <details style={{ marginTop: 8 }}>
                    <summary style={{ cursor: "pointer", fontSize: 12 }}>
                      查看更早的历史专注报告（共 {focusReports.length} 条）
                    </summary>
                    <div className="scroll" style={{ marginTop: 6 }}>
                      <table>
                        <thead>
                          <tr>
                            <th>结束时间</th>
                            <th>场景档案</th>
                            <th>进程</th>
                            <th className="num-col">持续</th>
                            <th className="num-col">匹配/探测/优选/改序</th>
                            <th className="num-col">延后/压制</th>
                            <th className="num-col">本机 DNS 变化</th>
                          </tr>
                        </thead>
                        <tbody>
                          {focusReports.slice(1, 10).map((rep) => (
                            <tr key={rep.id}>
                              <td className="mono">{formatClock(rep.endedAt)}</td>
                              <td>{rep.presetName}</td>
                              <td className="mono">{rep.matchedProcess}</td>
                              <td className="mono num">{formatDurationZh(rep.durationSecs)}</td>
                              <td className="mono num">
                                {rep.matchedHits}/{rep.probeStartedHits}/{rep.pickSucceededHits}/{rep.orderChangedHits}
                              </td>
                              <td className="mono num">
                                {rep.deferredHits}/{rep.suppressedHits}
                              </td>
                              <td className="mono num">
                                {rep.baselineDnsAvgMs != null ? `${ms(rep.baselineDnsAvgMs)}` : "—"}→
                                {rep.focusDnsAvgMs != null ? `${ms(rep.focusDnsAvgMs)}ms` : "—"}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </details>
                )}
              </div>
            );
          })()}
        </section>
      )}

      {/* TAB 1: Pure Rust Driverless WinMTR Pro (v4.6.0) */}
      {tab === 1 && (
        <section className="panel">
          <div className="line">
            <div className="links-title-wrap">
              <Route size={18} />
              <div>
                <h2>
                  {isEn
                    ? "Driverless WinMTR Pro (IPv4 / IPv6 Dual-Stack)"
                    : "纯 Rust 无驱动路由追踪 Pro (WinMTR IPv4 / IPv6)"}
                </h2>
                <small>
                  {isEn
                    ? "Win32 IcmpSendEcho2 + Icmp6SendEcho2 · Zero Npcap · Intermediate ICMP rate-limit awareness · Route diff & export"
                    : "原生 Win32 IcmpSendEcho2 & Icmp6SendEcho2 零驱动免 Npcap · 支持双栈对比、中间跳 ICMP 限速识别、逐跳折线与历史路由对比"}
                </small>
              </div>
            </div>
            <div className="links-inline-actions" style={{ flexWrap: "wrap" }}>
              {hops.length > 0 && (
                <>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={savingSnap}
                    onClick={() => void saveCurrentMtrSnapshot()}
                  >
                    <Save size={13} />
                    <span>{savingSnap ? "保存中…" : "保存快照"}</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={copyMtrReport}
                  >
                    {copiedMtr ? <CheckCircle2 size={13} /> : <Copy size={13} />}
                    <span>{copiedMtr ? "已复制" : "Markdown"}</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => exportMtrReport("csv")}
                  >
                    <Download size={13} />
                    <span>CSV</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => exportMtrReport("json")}
                  >
                    <span>JSON</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => exportMtrReport("html")}
                  >
                    <span>HTML</span>
                  </button>
                </>
              )}
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  const next = !showHistoryCompare;
                  setShowHistoryCompare(next);
                  if (next) void loadMtrHistoryForHost();
                }}
              >
                <History size={13} />
                <span>{showHistoryCompare ? "收起历史对比" : "历史路由对比"}</span>
              </button>
            </div>
          </div>

          <div className="line" style={{ flexWrap: "wrap", gap: 8 }}>
            <input
              className="mono"
              style={{ flex: 1, minWidth: 220 }}
              value={host}
              disabled={running}
              onChange={(e) => {
                setHost(e.target.value);
                setPmtuReport(null);
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !running && host.trim()) {
                  void trace(host);
                }
              }}
              placeholder={
                isEn
                  ? "1 to 3 targets separated by commas (e.g. 1.1.1.1, 223.5.5.5)"
                  : "输入目标域名/IP（支持逗号分隔最多 3 个多目标，例如 1.1.1.1, 223.5.5.5）"
              }
              aria-label="路由目标"
            />
            <select
              value={mtrMode}
              disabled={running}
              onChange={(e) => setMtrMode(e.target.value as "ipv4" | "ipv6" | "dual")}
              aria-label="协议栈模式"
            >
              <option value="ipv4">IPv4 (IcmpSendEcho2)</option>
              <option value="ipv6">IPv6 (Icmp6SendEcho2)</option>
              <option value="dual">IPv4 + IPv6 双栈对比</option>
            </select>
            <select
              value={mtrLimit}
              disabled={running}
              onChange={(e) => setMtrLimit(Number(e.target.value))}
              aria-label="轮次与时长限制"
            >
              <option value={0}>持续追踪</option>
              <option value={5}>限定 5 轮</option>
              <option value={10}>限定 10 轮</option>
              <option value={20}>限定 20 轮</option>
              <option value={-30}>限时 30 秒</option>
            </select>
            <button
              type="button"
              className={running ? "btn btn-danger" : "btn btn-primary"}
              disabled={!host.trim()}
              onClick={() => (running ? stopMtr() : void trace(host))}
            >
              {running ? <Square size={14} /> : <Play size={14} />}
              <span>{running ? "停止追踪" : "开始追踪"}</span>
            </button>
          </div>

          <div className="links-quick-chips">
            {[
              "1.1.1.1",
              "223.5.5.5",
              "2400:3200::1",
              "github.com",
              "1.1.1.1, 223.5.5.5",
            ].map((t) => (
              <button
                key={t}
                type="button"
                disabled={running}
                className={`proxy-chip mono${host === t ? " active" : ""}`}
                onClick={() => {
                  setHost(t);
                  setPmtuReport(null);
                  if (t.includes(":")) setMtrMode("ipv6");
                }}
              >
                {t}
              </button>
            ))}
          </div>

          {/* Multi-target & Dual-stack selector strip */}
          {Object.keys(tracks).length > 1 && (
            <div
              style={{
                display: "grid",
                gridTemplateColumns: `repeat(${Math.min(3, Object.keys(tracks).length)}, minmax(0, 1fr))`,
                gap: 8,
                marginTop: 10,
              }}
            >
              {Object.values(tracks).map((tr) => {
                const dest = [...tr.hops].reverse().find((h) => h.ok > 0);
                const destAvg = dest ? dest.sum / dest.ok : null;
                const destLoss = dest && dest.n > 0 ? (100 * (dest.n - dest.ok)) / dest.n : null;
                const selected = tr.key === activeTrackKey;
                return (
                  <button
                    key={tr.key}
                    type="button"
                    className={`links-preset-card${selected ? " selected" : ""}`}
                    onClick={() => setActiveTrackKey(tr.key)}
                    style={{ textAlign: "left" }}
                  >
                    <div className="links-preset-head">
                      <span className="pill pill-accent mono">{tr.family.toUpperCase()}</span>
                      <strong className="mono">{tr.host}</strong>
                      <span className="panel-sub mono" style={{ marginLeft: "auto" }}>
                        {tr.hops.length} 跳
                      </span>
                    </div>
                    <small className="mono">
                      {tr.error
                        ? tr.error
                        : destAvg !== null
                          ? `终点 ${ms(destAvg)} ms · 丢包 ${ms(destLoss ?? 0)}% · 第 ${tr.round} 轮`
                          : `探测中 (${tr.resolved || "解析中"})`}
                    </small>
                  </button>
                );
              })}
            </div>
          )}

          {/* Live Route Anomaly & Intermediate ICMP Rate-Limit Diagnostic Banner */}
          {activeTrack?.analysis && hops.length > 0 && (
            <div
              className={`band${
                activeTrack.analysis.realDestLoss
                  ? " is-danger"
                  : activeTrack.analysis.hasIcmpRateLimitHint
                    ? " is-armed"
                    : ""
              }`}
              style={{ marginTop: 10 }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                {activeTrack.analysis.realDestLoss ? (
                  <AlertTriangle size={15} />
                ) : (
                  <Info size={15} />
                )}
                <strong>路由智能分析：{activeTrack.analysis.summary}</strong>
                {activeTrack.analysis.hasIcmpRateLimitHint && (
                  <span className="pill pill-accent">中间节点 ICMP 限速提示</span>
                )}
                {activeTrack.analysis.routeChangedHops.length > 0 && (
                  <span className="pill pill-warning">
                    路由路径跳变 #{activeTrack.analysis.routeChangedHops.join(", #")}
                  </span>
                )}
              </div>
              {activeTrack.analysis.hints.length > 0 && (
                <div style={{ marginTop: 6, fontSize: 12.5, lineHeight: 1.55 }}>
                  {activeTrack.analysis.hints.map((hint, idx) => (
                    <div key={idx}>• {hint}</div>
                  ))}
                </div>
              )}
            </div>
          )}

          {activeTrack?.error && (
            <div className="links-alert" role="alert" style={{ marginTop: 8 }}>
              <AlertTriangle size={15} />
              <span>
                {activeTrack.host} ({activeTrack.family.toUpperCase()}): {activeTrack.error}
              </span>
            </div>
          )}

          <div className="band links-mtr-kpi">
            <span>
              目标 <strong className="mono">{resolved || "等待探测"}</strong>
            </span>
            <span className="mono num">第 {round} 轮</span>
            <span className="mono num">{hops.length} 跳</span>
            <span className="mono num">
              末跳均值{" "}
              <strong>
                {mtrSummary.destAvg !== null ? `${ms(mtrSummary.destAvg)} ms` : "—"}
              </strong>
            </span>
            <span className="mono num">
              最大单跳丢包 <strong>{ms(mtrSummary.worstLoss)}%</strong>
            </span>
            <span className="pill pill-neutral">
              {activeTrack?.family === "ipv6" ? "Win32 Icmp6SendEcho2" : "Win32 IcmpSendEcho2"}
            </span>
          </div>

          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th>跳</th>
                  <th>地址 / 国家与 ASN 运营商</th>
                  <th className="num-col">发送</th>
                  <th className="num-col">丢包</th>
                  <th className="num-col">最小</th>
                  <th className="num-col">平均</th>
                  <th className="num-col">最差</th>
                  <th className="num-col">抖动</th>
                  <th>延迟趋势</th>
                </tr>
              </thead>
              <tbody>
                {hops.length === 0 ? (
                  <tr>
                    <td colSpan={9} className="links-empty-cell">
                      点击「开始追踪」（支持 IPv4 / IPv6 / 双栈对比与多目标），或在「本地代理 → 实时查询日志」右键慢域名一键跳转追踪。
                    </td>
                  </tr>
                ) : (
                  hops.map((h) => {
                    const lossPct = (100 * (h.n - h.ok)) / h.n;
                    const avgVal = h.ok ? h.sum / h.ok : null;
                    const barPct =
                      avgVal !== null
                        ? Math.max(4, Math.min(100, (avgVal / mtrSummary.maxAvg) * 100))
                        : 0;
                    const isRateLimited =
                      activeTrack?.analysis?.icmpRateLimitedHops.includes(h.ttl) ?? false;
                    const lossCls = isRateLimited
                      ? "muted"
                      : !h.ip
                        ? "muted"
                        : lossPct >= 15
                          ? "bad"
                          : lossPct > 0
                            ? "warn"
                            : "good";
                    return (
                      <tr key={h.ttl}>
                        <td className="mono num">{h.ttl}</td>
                        <td>
                          <div className="links-hop-host">
                            <span className="mono">{h.ip || "*（请求超时）"}</span>
                            {h.country && (
                              <span className="links-country-pill">{h.country}</span>
                            )}
                            {isRateLimited && (
                              <span
                                className="pill pill-accent"
                                style={{ fontSize: 10 }}
                                title="下游节点与终点正常，此跳丢包通常源于控制平面 ICMP 限速"
                              >
                                ICMP限速
                              </span>
                            )}
                            {h.routeChanges > 0 && (
                              <span
                                className="pill pill-warning"
                                style={{ fontSize: 10 }}
                                title={`历史路由节点：${h.prevIps.join(" → ")}`}
                              >
                                路径变更×{h.routeChanges}
                              </span>
                            )}
                          </div>
                          {h.org && <small className="links-hop-org">{h.org}</small>}
                        </td>
                        <td className="mono num">{h.n}</td>
                        <td className={`mono num links-tone-${lossCls}`}>
                          {ms(lossPct)}%
                        </td>
                        <td className="mono num">{h.ok ? ms(h.min) : "—"}</td>
                        <td className="mono num">
                          {avgVal !== null ? (
                            <div className="links-avg-cell">
                              <span>{ms(avgVal)}</span>
                              <span className="links-mini-bar">
                                <span style={{ width: `${barPct}%` }} />
                              </span>
                            </div>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td className="mono num">{h.ok ? ms(h.max) : "—"}</td>
                        <td className="mono num">
                          {h.ok > 1 ? ms(h.diff / (h.ok - 1)) : "—"}
                        </td>
                        <td>
                          <HopSparkline values={h.historyMs} />
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {/* Historical Route Snapshot Comparison Drawer */}
          {showHistoryCompare && (
            <div
              style={{
                marginTop: 14,
                padding: 12,
                borderRadius: 8,
                border: "1px solid var(--border-subtle)",
                background: "var(--surface-2)",
              }}
            >
              <div className="line" style={{ marginBottom: 8 }}>
                <strong>历史路由快照对比（SQLite 本地持久化）</strong>
                <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                  {mtrHistory.length > 0 && (
                    <select
                      value={compareSnapId}
                      onChange={(e) => setCompareSnapId(e.target.value)}
                    >
                      {mtrHistory.map((s) => (
                        <option key={s.id} value={s.id}>
                          {formatClock(s.timestamp)} · {s.host} ({s.family.toUpperCase()}) · {s.hops.length} 跳
                        </option>
                      ))}
                    </select>
                  )}
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => void loadMtrHistoryForHost()}
                  >
                    刷新快照
                  </button>
                </div>
              </div>
              {mtrHistory.length === 0 ? (
                <small>暂无已保存的路由快照。追踪完成后点击右上角「保存快照」即可进行历史对比。</small>
              ) : (() => {
                const base = mtrHistory.find((s) => s.id === compareSnapId) ?? mtrHistory[0];
                const curByTtl = new Map(hops.map((h) => [h.ttl, h]));
                const baseByTtl = new Map(base.hops.map((h) => [h.ttl, h]));
                const maxTtl = Math.max(
                  ...hops.map((h) => h.ttl),
                  ...base.hops.map((h) => h.ttl),
                  0
                );
                return (
                  <div className="scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>跳</th>
                          <th>历史快照 IP ({base.family.toUpperCase()})</th>
                          <th>当前 IP</th>
                          <th>路径变化</th>
                          <th className="num-col">均值延迟差</th>
                        </tr>
                      </thead>
                      <tbody>
                        {Array.from({ length: maxTtl }, (_, idx) => idx + 1).map((ttl) => {
                          const b = baseByTtl.get(ttl);
                          const c = curByTtl.get(ttl);
                          const bIp = b?.ip || "*";
                          const cIp = c?.ip || "*";
                          const changed = bIp !== cIp;
                          const cAvg = c && c.ok > 0 ? c.sum / c.ok : null;
                          const bAvg = b?.avgMs ?? null;
                          const delta = cAvg !== null && bAvg !== null ? cAvg - bAvg : null;
                          return (
                            <tr key={ttl}>
                              <td className="mono num">{ttl}</td>
                              <td className="mono">{bIp}</td>
                              <td className="mono">{cIp}</td>
                              <td>
                                {changed ? (
                                  <span className="pill pill-warning">节点变化</span>
                                ) : (
                                  <span className="panel-sub">一致</span>
                                )}
                              </td>
                              <td className="mono num">
                                {delta !== null
                                  ? `${delta >= 0 ? "+" : ""}${delta.toFixed(1)} ms`
                                  : "—"}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                );
              })()}
            </div>
          )}

          <small style={{ display: "block", marginTop: 8 }}>
            单位 ms，抖动取相邻回包延迟差均值。中间路由若限制 ICMP 应答且终点保持正常，系统会自动标注「ICMP限速」以避免误判业务丢包；离开此页面自动停止探测。
          </small>
        </section>
      )}

      {/* TAB 2: Network Stack Health (Bufferbloat, ARP Guard, PMTU, NIC Tuning) */}
      {tab === 2 && (
        <>
          {/* 1. Bufferbloat Unloaded vs Loaded Test */}
          <section className="panel">
            <div className="line">
              <div className="links-title-wrap">
                <Gauge size={18} />
                <div>
                  <h2>{isEn ? "Bufferbloat Latency Inflation Test" : "Bufferbloat 缓冲膨胀测试（空载 vs 满载）"}</h2>
                  <small>
                    {isEn
                      ? "Compares unloaded baseline TCP latency against 4-stream concurrent downlink load (A+ to F)."
                      : "对比空载基线与 4 路并发满载下载下的延迟膨胀（中位数 & P95），评估路由器队列调度与游戏抗下载干扰能力。"}
                  </small>
                </div>
              </div>
              <div className="links-inline-actions">
                <select
                  value={String(domestic)}
                  disabled={blocked}
                  onChange={(e) => {
                    setDomestic(e.target.value === "true");
                    setLoad(null);
                  }}
                >
                  <option value="true">国内节点 · 阿里云镜像</option>
                  <option value="false">海外节点 · Cloudflare</option>
                </select>
                {testingLoad ? (
                  <button
                    type="button"
                    className="btn btn-danger"
                    onClick={cancelBufferbloat}
                  >
                    <Square size={14} />
                    <span>取消测试</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={blocked}
                    onClick={startBufferbloat}
                  >
                    <Zap size={14} />
                    <span>开始负载测试</span>
                  </button>
                )}
              </div>
            </div>

            {testingLoad && (
              <div className="band">
                正在依次采集空载基准延迟与 4 路并发下行满载延迟（最多约 64 MiB）…
              </div>
            )}

            {load && (
              <div className="links-bb-card">
                <div className={`links-bb-grade links-tone-${gradeTone(load.grade)}`}>
                  <span>评级</span>
                  <strong>{load.grade}</strong>
                </div>
                <div className="links-bb-body">
                  <div className="links-metric-strip">
                    <div className="links-metric-cell">
                      <span>空载延迟 (中位 / P95)</span>
                      <strong className="mono num">
                        {ms(load.idle)} / {ms(load.idleP95)} ms
                      </strong>
                    </div>
                    <div className="links-metric-cell">
                      <span>满载延迟 (中位 / P95)</span>
                      <strong className="mono num">
                        {ms(load.loaded)} / {ms(load.loadedP95)} ms
                      </strong>
                    </div>
                    <div className="links-metric-cell">
                      <span>延迟膨胀增幅</span>
                      <strong
                        className={`mono num links-tone-${gradeTone(load.grade)}`}
                      >
                        +{ms(load.inflationMs)} ms
                      </strong>
                    </div>
                    <div className="links-metric-cell">
                      <span>实测下行吞吐</span>
                      <strong className="mono num">
                        {ms(load.throughputMbps)} Mbps ({ms(load.bytes / 1048576)} MiB)
                      </strong>
                    </div>
                  </div>
                  <small>
                    {load.verdict} · 测试节点 <span className="mono">{load.node} ({load.ip})</span>
                  </small>
                </div>
              </div>
            )}
          </section>

          {/* 2. LAN ARP Gateway MAC Jump Monitor */}
          <section className="panel">
            <div className="line">
              <div className="links-title-wrap">
                <ShieldCheck size={18} />
                <div>
                  <h2>{isEn ? "LAN ARP Gateway MAC Jump Guard" : "局域网 ARP 网关 MAC 跳变监测"}</h2>
                  <small>
                    {isEn
                      ? "Directly probes the active gateway MAC via Win32 SendARP every 10s when enabled (0 overhead when off)."
                      : "开启后每 10 秒通过原生 Win32 SendARP 核验当前网关 MAC 基线，及时发现局域网 ARP 欺骗或异常网关切换。"}
                  </small>
                </div>
              </div>
              <div className="links-inline-actions">
                {arpProbe && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={resetArpBaseline}
                  >
                    <RotateCcw size={13} />
                    <span>重置基线</span>
                  </button>
                )}
                <button
                  type="button"
                  className={watchArp ? "btn btn-danger" : "btn btn-primary"}
                  disabled={!adapter}
                  onClick={() => setWatchArp((v) => !v)}
                >
                  {watchArp ? <Square size={14} /> : <Activity size={14} />}
                  <span>{watchArp ? "停止监测" : "开启网关监测"}</span>
                </button>
              </div>
            </div>

            {watchArp && (
              <div className={`band${arpProbe?.changed ? " is-danger" : ""}`}>
                {arpProbe ? (
                  <div className="links-arp-grid">
                    <div>
                      <small>网关 IPv4</small>
                      <strong className="mono">{arpProbe.gatewayIp || "未检测到默认网关"}</strong>
                    </div>
                    <div>
                      <small>当前实时 MAC</small>
                      <strong className="mono">{arpProbe.currentMac || "等待 ARP 响应"}</strong>
                    </div>
                    <div>
                      <small>已信任基线 MAC</small>
                      <strong className="mono">{arpProbe.baselineMac || "—"}</strong>
                    </div>
                    <div>
                      <small>状态</small>
                      <span
                        className={`pill ${
                          arpProbe.changed ? "pill-negative" : "pill-positive"
                        }`}
                      >
                        {arpProbe.changed ? "检测到 MAC 跳变" : "与基线一致"}
                      </span>
                    </div>
                  </div>
                ) : (
                  <span>正在通过 Win32 SendARP 采集网关 MAC 基线…</span>
                )}
              </div>
            )}

            {arpProbe?.changed && arpProbe.alertMessage && (
              <div className="links-alert" role="alert">
                <AlertTriangle size={15} />
                <span style={{ flex: 1 }}>{arpProbe.alertMessage}</span>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={trustCurrentGatewayMac}
                >
                  确认并信任新 MAC
                </button>
              </div>
            )}

            {arpProbe && arpProbe.history.length > 0 && (
              <div className="links-arp-history">
                <small>最近跳变记录（{arpProbe.history.length} 条）</small>
                {arpProbe.history.slice(0, 5).map((ev, idx) => (
                  <div key={`${ev.timestamp}-${idx}`} className="links-arp-event mono">
                    <span>{formatClock(ev.timestamp)}</span>
                    <span>{ev.gatewayIp}</span>
                    <span>
                      {ev.previousMac} → {ev.currentMac}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* 3. Path MTU Discovery */}
          <section className="panel">
            <h2>路径 MTU（PMTU）与黑洞检测</h2>
            <div className="line">
              <input
                className="mono"
                aria-label="PMTU 目标"
                value={host}
                onChange={(e) => {
                  setHost(e.target.value);
                  setPmtuReport(null);
                }}
                disabled={blocked}
              />
              <button
                type="button"
                className="btn"
                disabled={blocked || !host.trim()}
                onClick={() =>
                  void run("探测路径 MTU", async () => {
                    setPmtuReport(null);
                    const r = await invoke<PmtuReport>("link_check", { host });
                    setPmtuReport(r);
                  })
                }
              >
                检测 PMTU
              </button>
            </div>
            <small>
              发送禁止分片（DF）的 IPv4 ICMP 探测包，遇分片要求时自动二分定位路径有效 MTU；仅探测，不修改本机网卡 MTU。
            </small>
            {pmtuReport && (
              <div className="band">
                <strong className="mono">{pmtuReport.ip}</strong>
                {pmtuReport.estimatedMtu ? (
                  <span className="pill pill-accent mono" style={{ marginLeft: 8 }}>
                    MTU ≈ {pmtuReport.estimatedMtu} B
                  </span>
                ) : null}
                <div style={{ marginTop: 6 }}>{pmtuReport.verdict}</div>
              </div>
            )}
          </section>

          {/* 4. NIC Advanced Stack Inspection & Snapshot Tuning (Collapsible for Visual Restraint) */}
          <section className="panel">
            <div className="line">
              <div className="links-title-wrap">
                <Shield size={18} />
                <div>
                  <h2>{adapter?.name || "未选择网卡"} · 网卡底层栈体检与调优</h2>
                  <small>
                    检查 IPv4 默认路由跃点冲突、网卡 MTU、节能以太网（EEE）与中断调节；修改前自动落盘恢复快照。
                  </small>
                </div>
              </div>
              <div className="links-inline-actions">
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setShowNicTuning((v) => !v)}
                >
                  {showNicTuning ? "收起" : "展开"}
                </button>
                <button
                  type="button"
                  disabled={!adapter || blocked}
                  className="btn btn-primary"
                  onClick={() => {
                    setShowNicTuning(true);
                    inspectNic("inspect");
                  }}
                >
                  检测网卡配置
                </button>
              </div>
            </div>

            {showNicTuning && inspection && (
              <>
                <div className="band">
                  MTU <strong className="mono">{inspection.mtu}</strong> ·{" "}
                  {inspection.routes.some((a, i, all) =>
                    all.some(
                      (b, j) =>
                        i !== j && a.metric === b.metric && a.name !== b.name,
                    ),
                  )
                    ? "发现等价默认路由（多网卡总跃点相同）"
                    : "未发现默认路由跃点冲突"}
                  {inspection.snapshot ? " · 已有恢复快照" : ""}
                </div>
                {inspection.routes.map((r, i) => (
                  <div key={i} className="line">
                    <span>
                      {r.name} · <span className="mono">{r.gateway}</span>
                    </span>
                    <strong className="mono num">总跃点 {r.metric}</strong>
                  </div>
                ))}
                {inspection.items.length ? (
                  inspection.items.map((r) => (
                    <div className="line" key={r.key}>
                      <span>{r.label || r.key}</span>
                      <span>
                        {r.display || r.value} ·{" "}
                        {r.tunable ? "可调优关闭" : "仅查看"}
                      </span>
                    </div>
                  ))
                ) : (
                  <small>当前网卡驱动未暴露可调优的 EEE / 中断调节高级属性。</small>
                )}
                <small>
                  关闭节能与中断调节可能增加功耗与 CPU 占用。修改前自动保存快照至{" "}
                  <code>%APPDATA%\RustDNS\adapter-*.json</code>，支持随时一键还原。
                </small>
                <div className="line">
                  <span className="links-status-note">{notice}</span>
                  <button
                    type="button"
                    className="btn"
                    disabled={
                      blocked ||
                      (!inspection.snapshot &&
                        !inspection.items.some((r) => r.tunable))
                    }
                    onClick={() =>
                      admin
                        ? inspectNic(inspection.snapshot ? "restore" : "tune")
                        : elevate()
                    }
                  >
                    {!admin
                      ? "以管理员身份重启"
                      : inspection.snapshot
                        ? "从快照恢复原参数"
                        : "保存快照并调优"}
                  </button>
                </div>
              </>
            )}
          </section>
        </>
      )}
    </div>
  );
}
