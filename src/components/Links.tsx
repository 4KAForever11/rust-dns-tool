import { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Gamepad2,
  Gauge,
  Play,
  RotateCcw,
  Route,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  Square,
  Video,
  Zap,
} from "lucide-react";
import type { Lang } from "../lib/i18n";
import type { AdapterInfo, DnsPreset } from "../types/dns";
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

type FocusStatus = {
  listening: boolean;
  active: boolean;
  presetId: string;
  matchedProcess: string | null;
  proxyRunning: boolean;
  activeUpstream: string | null;
  strictRaceActive: boolean;
  suppressedDomainCount: number;
  acceleratedHits: number;
  suppressedHits: number;
  deferredHits: number;
  activatedAt: string | null;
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

const split = (s: string) =>
  s
    .toLowerCase()
    .split(/[\s,，\r\n]+/)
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

function formatClock(iso: string): string {
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleTimeString("zh-CN", { hour12: false });
  } catch {
    return iso;
  }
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

  // Focus Mode state
  const [focusPresets, setFocusPresets] = useState<FocusPreset[]>([]);
  const [cfg, setCfg] = useState<DraftScene>(readInitialDraft);
  const [focusStatus, setFocusStatus] = useState<FocusStatus | null>(null);
  const [showAdvancedScene, setShowAdvancedScene] = useState(false);

  // Driverless MTR state
  const [host, setHost] = useState("1.1.1.1");
  const [hops, setHops] = useState<Hop[]>([]);
  const [round, setRound] = useState(0);
  const [resolved, setResolved] = useState("");
  const [running, setRunning] = useState(false);
  const [copiedMtr, setCopiedMtr] = useState(false);
  const token = useRef(0);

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

  // Load built-in Focus presets once when tab becomes visible
  useEffect(() => {
    if (!visible || focusPresets.length > 0) return;
    void invoke<FocusPreset[]>("netdiag_focus_presets")
      .then((list) => {
        if (Array.isArray(list) && list.length > 0) {
          setFocusPresets(list);
        }
      })
      .catch(() => {});
  }, [visible, focusPresets.length]);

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

  async function trace(target: string) {
    const id = ++token.current;
    setRunning(true);
    setResolved("");
    setError("");
    setHops([]);
    setRound(0);
    let dest = target.trim();
    const map = new Map<number, Hop>();
    try {
      for (let i = 1; id === token.current; i++) {
        setRound(i);
        let trailingTimeouts = 0;
        for (let start = 1; start <= 30; start += 4) {
          const [ip, batch] = await invoke<[string, Echo[]]>("hop_batch", {
            host: dest,
            start,
          });
          if (id !== token.current) return;
          dest = ip;
          setResolved(ip);
          let batchHasReply = false;
          for (const e of batch) {
            let h = map.get(e.ttl);
            if (!h || (e.ip && h.ip && e.ip !== h.ip)) {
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
              };
            }
            h.n++;
            if (e.ms !== null && e.ip) {
              batchHasReply = true;
              h.ip = e.ip;
              h.org = e.org;
              h.country = e.country ?? null;
              if (h.ok) h.diff += Math.abs(e.ms - h.last);
              h.ok++;
              h.min = Math.min(h.min, e.ms);
              h.max = Math.max(h.max, e.ms);
              h.sum += e.ms;
              h.last = e.ms;
            }
            map.set(e.ttl, h);
          }
          const end = batch.find((r) => r.status === 0);
          if (end) {
            for (const k of map.keys()) if (k > end.ttl) map.delete(k);
          }
          const ordered = [...map.values()].sort((a, b) => a.ttl - b.ttl);
          setHops(ordered.map((v) => ({ ...v })));
          if (end) break;

          if (batchHasReply) {
            trailingTimeouts = 0;
          } else {
            trailingTimeouts += batch.length;
            // Stop probing beyond 8 consecutive dead hops once at least 12 hops were checked
            if (start >= 13 && trailingTimeouts >= 8) break;
          }
          await new Promise((r) => setTimeout(r, 90));
          if (id !== token.current) return;
        }
        await new Promise((r) => setTimeout(r, 1200));
      }
    } catch (e) {
      if (id === token.current) setError(String(e));
    } finally {
      if (id === token.current) setRunning(false);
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
        return;
      }
      const scene: FocusSceneConfig = {
        presetId: cfg.presetId || "custom",
        apps: split(cfg.apps),
        domains: split(cfg.domains),
        background: split(cfg.background),
        suppressTelemetry: cfg.suppressTelemetry,
        suppressedDomains: split(cfg.suppressedDomains),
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
              <div className="links-metric-strip">
                <div className="links-metric-cell">
                  <span>{isEn ? "StrictRace Hits" : "优选加速命中"}</span>
                  <strong className="mono num">
                    {focusStatus?.acceleratedHits ?? 0}
                  </strong>
                </div>
                <div className="links-metric-cell">
                  <span>{isEn ? "Telemetry Suppressed" : "遥测/更新已压制"}</span>
                  <strong className="mono num">
                    {focusStatus?.suppressedHits ?? 0}
                  </strong>
                </div>
                <div className="links-metric-cell">
                  <span>{isEn ? "Background Deferred" : "后台进程延后"}</span>
                  <strong className="mono num">
                    {focusStatus?.deferredHits ?? 0}
                  </strong>
                </div>
                <div className="links-metric-cell">
                  <span>{isEn ? "Active Upstream" : "当前加速上游"}</span>
                  <strong className="mono">
                    {focusStatus?.activeUpstream || "—"}
                  </strong>
                </div>
              </div>
            )}
          </div>

          {/* Curated One-Click Presets */}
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
                    {p.id === "meeting" ? (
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
                    ? `Fast local block for ${split(cfg.suppressedDomains).length} updater/telemetry hosts while focused (intranet & game whitelist are always immune).`
                    : `专注期间即时屏蔽 ${split(cfg.suppressedDomains).length} 个系统更新/遥测域名（游戏白名单与内网域名永久豁免）。`}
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
                  ? `Edit Process & Domain Lists (${split(cfg.apps).length} apps · ${split(cfg.domains).length} domains)`
                  : `展开编辑触发进程与域名规则（${split(cfg.apps).length} 进程 · ${split(cfg.domains).length} 加速域 · ${split(cfg.suppressedDomains).length} 压制域）`}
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
        </section>
      )}

      {/* TAB 1: Pure Rust Driverless WinMTR */}
      {tab === 1 && (
        <section className="panel">
          <div className="line">
            <div className="links-title-wrap">
              <Route size={18} />
              <div>
                <h2>{isEn ? "Driverless Continuous Traceroute (MTR)" : "纯 Rust 无驱动实时路由追踪 (WinMTR)"}</h2>
                <small>
                  {isEn
                    ? "Win32 IcmpSendEcho2 incrementing TTL · Zero Npcap · Shared lazy offline ASN lookup"
                    : "基于 Win32 IcmpSendEcho2 循环递增 TTL，免 Npcap 零驱动；支持在「本地代理」实时日志右键慢域名一键跳转追踪。"}
                </small>
              </div>
            </div>
            {hops.length > 0 && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={copyMtrReport}
              >
                {copiedMtr ? <CheckCircle2 size={13} /> : <Copy size={13} />}
                <span>{copiedMtr ? "已复制 Markdown" : "复制追踪报告"}</span>
              </button>
            )}
          </div>

          <div className="line">
            <input
              className="mono"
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
              placeholder={isEn ? "Domain or IPv4 (e.g. 1.1.1.1)" : "输入域名或 IPv4（例如 1.1.1.1 / github.com）"}
              aria-label="路由目标"
            />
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
            {["1.1.1.1", "223.5.5.5", "119.29.29.29", "github.com"].map((t) => (
              <button
                key={t}
                type="button"
                disabled={running}
                className={`proxy-chip mono${host === t ? " active" : ""}`}
                onClick={() => {
                  setHost(t);
                  setPmtuReport(null);
                }}
              >
                {t}
              </button>
            ))}
          </div>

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
            <span className="pill pill-neutral">Win32 IcmpSendEcho2</span>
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
                </tr>
              </thead>
              <tbody>
                {hops.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="links-empty-cell">
                      点击「开始追踪」，或在「本地代理 → 实时查询日志」右键任意慢查询域名一键发起路由追踪。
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
                    const lossCls =
                      !h.ip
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
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
          <small>
            单位 ms，抖动取相邻回包延迟差均值。中间路由可能限速 ICMP，单跳星号或丢包不代表端到端丢包（以末跳为准）。离开此页面自动停止探测，共享的离线 GeoIP/ASN 内存可在资源监控中一键释放。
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
