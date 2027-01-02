import { useEffect, useState, useRef } from "react";
import {
  Activity,
  Gauge,
  RotateCcw,
  Network,
  RefreshCw,
  ShieldCheck,
  ArrowRight,
  Stethoscope,
} from "lucide-react";
import type {
  AdapterInfo,
  AutomationEventLog,
  BenchmarkResult,
  DnsPreset,
  DnsSnapshot,
  HourlyMetricPoint,
  LocalProxyStatus,
  NetworkBenchmarkProfile,
  NetworkHealthReport,
  ProxyCoexistStatus,
  ProxyQueryLogEntry,
  SecurityEvent,
} from "../types/dns";
import { api } from "../lib/api";
import "./home.css";

export function Setup({
  lang = "zh",
  adapters,
  adapter,
  simple,
  finish,
}: {
  lang?: "zh" | "en";
  adapters: AdapterInfo[];
  adapter: AdapterInfo | null;
  simple: boolean;
  finish: (mode: boolean, a: AdapterInfo | null) => void;
}) {
  const isEn = lang === "en";
  const ref = useRef<HTMLDialogElement>(null);
  const [mode, setMode] = useState(simple);
  const [guid, setGuid] = useState("");
  const selected = adapters.find((a) => a.guid === guid) ?? adapter;
  useEffect(() => {
    const el = ref.current!;
    el.showModal();
    return () => el.close();
  }, []);
  return (
    <dialog
      className="setup-ui"
      aria-label={isEn ? "Initial Setup" : "首次配置"}
      ref={ref}
      onCancel={() => finish(simple, null)}
    >
      <Network size={32} color="var(--accent)" />
      <h1>{isEn ? "Set up RustDNS" : "设置 RustDNS"}</h1>
      <p>
        {isEn
          ? "Choose your workspace mode and preferred network adapter. You can switch modes anytime; system DNS remains untouched."
          : "选择常用功能和启动时优先显示的网卡。随时可以切换模式，系统 DNS 保持不变。"}
      </p>
      {[true, false].map((m) => (
        <button
          key={String(m)}
          className="setup-choice"
          aria-pressed={mode === m}
          onClick={() => setMode(m)}
        >
          <strong>{m ? (isEn ? "Simple Mode" : "简洁模式") : isEn ? "Pro Mode" : "专业模式"}</strong>
          <small>
            {m
              ? isEn
                ? "Speed test, health check, site doctor, ad filter & restore"
                : "测速、体检、网站诊断、广告过滤与恢复"
              : isEn
                ? "All tools including DNS trace, WFP firewall, WinMTR, Rhai hooks & E2EE sync"
                : "全部工具，包括解析追踪、防火墙、脚本钩子与加密同步"}
          </small>
        </button>
      ))}
      <label>
        {isEn ? "Preferred Adapter" : "首选网卡"}
        <select
          value={selected?.guid ?? ""}
          onChange={(e) => setGuid(e.target.value)}
        >
          {!adapters.length && <option>{isEn ? "Auto-select" : "自动选择"}</option>}
          {adapters.map((a) => (
            <option key={a.guid} value={a.guid}>
              {a.name} · {a.connected ? (isEn ? "Connected" : "已连接") : isEn ? "Disconnected" : "未连接"}
            </option>
          ))}
        </select>
      </label>
      <div className="home-row">
        <button className="btn" onClick={() => finish(simple, null)}>
          {isEn ? "Skip" : "跳过"}
        </button>
        <button
          className="btn btn-primary"
          onClick={() => finish(mode, selected)}
        >
          {isEn ? "Open Home" : "进入首页"} <ArrowRight size={14} />
        </button>
      </div>
    </dialog>
  );
}

interface Props {
  lang?: "zh" | "en";
  page: "home" | "restore" | "benchmark";
  simple: boolean;
  adapter: AdapterInfo | null;
  proxy: LocalProxyStatus | null;
  coexist: ProxyCoexistStatus | null;
  networkProfile?: NetworkBenchmarkProfile | null;
  report: NetworkHealthReport | null;
  presets: DnsPreset[];
  best?: DnsPreset;
  results: Record<string, BenchmarkResult>;
  logs: ProxyQueryLogEntry[];
  events: SecurityEvent[];
  automation: AutomationEventLog[];
  snapshots: DnsSnapshot[];
  busy: boolean;
  running: boolean;
  progress: { done: number; total: number } | null;
  onRestore: (id: string) => Promise<void>;
  onDhcp: () => void;
  onTest: () => void;
  onCancel: () => void;
  onApply: () => void;
  onHealth: () => void;
  onSetup: () => void;
  refresh: () => Promise<void>;
  stop: () => Promise<void>;
}

const hour = 3600000;
function bucket(ts: string) {
  return Math.floor(Date.parse(ts.length === 16 ? ts + "Z" : ts) / hour);
}
function time(ts: string) {
  return new Date(ts).toLocaleString("zh-CN", {
    month: "numeric",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}
function usePreference(key: string, choices: number[]) {
  const [value, set] = useState(() => {
    const v = Number(localStorage.getItem(key));
    return choices.includes(v) ? v : choices[0];
  });
  return [
    value,
    (v: number) => {
      localStorage.setItem(key, String(v));
      set(v);
    },
  ] as const;
}
function formatTick(v: number): string {
  if (v === 0) return "0";
  if (v < 2) return v.toFixed(1);
  if (v < 10 && !Number.isInteger(v)) return v.toFixed(1);
  return String(Math.round(v));
}

function niceLatencyMax(rawMax: number): number {
  if (rawMax <= 1) return 1;
  if (rawMax <= 2) return 2;
  if (rawMax <= 5) return 5;
  if (rawMax <= 10) return 10;
  if (rawMax <= 20) return 20;
  if (rawMax <= 50) return Math.ceil(rawMax / 10) * 10;
  if (rawMax <= 100) return Math.ceil(rawMax / 20) * 20;
  return Math.ceil(rawMax / 50) * 50;
}

function Trend({
  lang = "zh",
  rows,
  percent,
  onPercent,
  now,
}: {
  lang?: "zh" | "en";
  rows: HourlyMetricPoint[];
  percent: number;
  onPercent: (v: number) => void;
  now: number;
}) {
  const isEn = lang === "en";
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const points = Array.from({ length: 24 }, (_, i) => {
    const t = Math.floor(now / hour) - 23 + i;
    const row = rows.find(
      (r) => bucket(r.hourBucket) === t && r.totalQueries > 0,
    );
    const val =
      row == null
        ? null
        : percent === 95
          ? row.p95Ms
          : percent === 99
            ? row.p99Ms
            : row.p50Ms;
    return { t, v: val, row };
  });

  const validVals = points.map((p) => p.v).filter((v): v is number => v != null);
  const hasData = validVals.length > 0;
  const maxVal = hasData ? Math.max(...validVals) : 1;
  const max = niceLatencyMax(maxVal);
  const latestPoint = [...points].reverse().find((p) => p.v != null) ?? null;
  const activePoint =
    hoverIdx != null && points[hoverIdx]?.v != null
      ? points[hoverIdx]
      : latestPoint;

  // Plot geometry inside 480x112 viewBox (clean aspect ratio, crisp round dots)
  const padL = 8;
  const padR = 8;
  const padT = 10;
  const padB = 10;
  const plotW = 480 - padL - padR;
  const plotH = 112 - padT - padB;
  const x = (i: number) => padL + (i / 23) * plotW;
  const y = (v: number) => padT + (1 - Math.min(v, max) / max) * plotH;

  // Build contiguous polyline + area segments so gaps render cleanly without false bridges
  const segments: Array<Array<{ i: number; x: number; y: number }>> = [];
  let cur: Array<{ i: number; x: number; y: number }> = [];
  for (let i = 0; i < points.length; i++) {
    const v = points[i].v;
    if (v != null) {
      cur.push({ i, x: x(i), y: y(v) });
    } else if (cur.length > 0) {
      segments.push(cur);
      cur = [];
    }
  }
  if (cur.length > 0) segments.push(cur);

  return (
    <section className="panel">
      <div className="home-row">
        <h2>
          <Activity />
          {isEn ? "Resolution Latency" : "解析延迟"}
        </h2>
        <div className="home-chart-tools">
          <div className="home-pct-seg" role="group" aria-label={isEn ? "Latency percentile" : "延迟分位数"}>
            {[50, 95, 99].map((pct) => (
              <button
                key={pct}
                type="button"
                className={percent === pct ? "active" : ""}
                onClick={() => onPercent(pct)}
              >
                P{pct}
              </button>
            ))}
          </div>
          <small>24h · ms</small>
        </div>
      </div>
      {hasData ? (
        <>
          <div className="home-chart-wrap">
            <div className="home-chart-yaxis" aria-hidden="true">
              <span>{formatTick(max)}</span>
              <span>{formatTick(max / 2)}</span>
              <span>0</span>
            </div>
            <div
              className="home-chart-plot"
              onMouseLeave={() => setHoverIdx(null)}
            >
              <svg
                role="img"
                aria-label="逐小时解析延迟，断点代表无数据"
                viewBox="0 0 480 112"
              >
                <defs>
                  <linearGradient id="home-lat-grad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.22" />
                    <stop offset="100%" stopColor="var(--accent)" stopOpacity="0.01" />
                  </linearGradient>
                </defs>
                {[padT, padT + plotH / 2, padT + plotH].map((gy) => (
                  <line
                    key={gy}
                    x1={padL}
                    x2={480 - padR}
                    y1={gy}
                    y2={gy}
                    stroke="var(--border)"
                    strokeWidth="1"
                    strokeDasharray="3 3"
                  />
                ))}
                {segments.map((seg, sIdx) => {
                  if (seg.length < 2) return null;
                  const linePath = seg
                    .map((pt, k) => `${k === 0 ? "M" : "L"}${pt.x.toFixed(1)},${pt.y.toFixed(1)}`)
                    .join(" ");
                  const areaPath = `${linePath} L${seg[seg.length - 1].x.toFixed(1)},${(padT + plotH).toFixed(1)} L${seg[0].x.toFixed(1)},${(padT + plotH).toFixed(1)} Z`;
                  return (
                    <g key={sIdx}>
                      <path d={areaPath} fill="url(#home-lat-grad)" />
                      <path
                        d={linePath}
                        fill="none"
                        stroke="var(--accent)"
                        strokeWidth="2"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                      />
                    </g>
                  );
                })}
                {hoverIdx != null && points[hoverIdx]?.v != null && (
                  <line
                    x1={x(hoverIdx)}
                    x2={x(hoverIdx)}
                    y1={padT}
                    y2={padT + plotH}
                    stroke="var(--accent)"
                    strokeOpacity="0.4"
                    strokeWidth="1"
                    strokeDasharray="2 2"
                  />
                )}
                {points.map(({ t, v }, i) => {
                  const isHover = hoverIdx === i;
                  const cx = x(i);
                  return (
                    <g key={t}>
                      {v != null && (
                        <circle
                          cx={cx}
                          cy={y(v)}
                          r={isHover ? 4.5 : 2.8}
                          fill={isHover ? "var(--surface)" : "var(--accent)"}
                          stroke="var(--accent)"
                          strokeWidth={isHover ? 2.2 : 0}
                        />
                      )}
                      <rect
                        x={cx - plotW / 46}
                        y={0}
                        width={plotW / 23}
                        height={112}
                        fill="transparent"
                        onMouseEnter={() => setHoverIdx(i)}
                      />
                    </g>
                  );
                })}
              </svg>
              <div className="home-chart-xaxis">
                {[0, 6, 12, 18, 23].map((i) => (
                  <small key={i}>
                    {new Date(points[i].t * hour).getHours()}{isEn ? ":00" : " 时"}
                  </small>
                ))}
              </div>
            </div>
          </div>
          <div className="home-chart-foot">
            {activePoint && activePoint.v != null ? (
              <small>
                <strong>
                  {hoverIdx != null ? (isEn ? "Hour" : "悬停时段") : isEn ? "Latest active" : "最近有效时段"}{" "}
                  {new Date(activePoint.t * hour).getHours().toString().padStart(2, "0")}:00
                </strong>
                {" · "}P{percent} <code>{activePoint.v.toFixed(1)} ms</code>
                {activePoint.row && (
                  <>
                    {" · "}P95 <code>{activePoint.row.p95Ms.toFixed(1)} ms</code>
                    {" · "}{isEn ? "Queries" : "查询"} <code>{activePoint.row.totalQueries.toLocaleString()}</code>
                  </>
                )}
                {percent === 50 && maxVal <= 1.0 && (
                  <span style={{ opacity: 0.85 }}>
                    {isEn
                      ? " (High cache/block ratio — switch to P95 to view upstream latency)"
                      : "（缓存与拦截占比高，可切 P95 查看上游真实延迟）"}
                  </span>
                )}
              </small>
            ) : null}
          </div>
        </>
      ) : (
        <p className="home-empty">
          {isEn
            ? "No hourly metrics yet. Start the Local DNS Proxy to collect latency trends."
            : "尚无小时记录，启用本地代理并采集查询后显示曲线。"}
        </p>
      )}
    </section>
  );
}

export function Home(p: Props) {
  const isEn = p.lang === "en";
  const { adapter: a, proxy, coexist: c, report, best, running } = p;
  const [seconds, setSeconds] = usePreference("ui.refresh", [60, 30, 120, 300]);
  const [percent, setPercent] = usePreference("ui.percent", [50, 95, 99]);
  const [data, setData] = useState<{ rows: HourlyMetricPoint[]; now: number }>({
    rows: [],
    now: Date.now(),
  });
  const [error, setError] = useState("");
  const [working, setWorking] = useState(false);
  const [choice, setChoice] = useState("");
  const [reload, setReload] = useState(0);
  const refresh = useRef(p.refresh);
  refresh.current = p.refresh;
  useEffect(() => {
    if (p.page !== "home") return;
    let live = true,
      timer: number;
    async function update() {
      try {
        if (!document.hidden) {
          const rows = await api.getHourlyMetrics(24);
          if (!live) return;
          setData({ rows, now: Date.now() });
          if (reload) await refresh.current();
          if (live) setError("");
        }
      } catch (e) {
        if (live) setError("刷新失败，保留上次数据 · " + String(e));
      } finally {
        if (live)
          timer = window.setTimeout(
            () => setReload((v) => v + 1),
            seconds * 1000,
          );
      }
    }
    void update();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [seconds, reload, p.page]);
  const { rows, now } = data;
  const today = rows.filter(
    (r) => bucket(r.hourBucket) * hour >= new Date(now).setHours(0, 0, 0, 0),
  );
  const sum = (key: "totalQueries" | "blockedQueries" | "cacheHits") =>
    today.reduce((n, r) => n + r[key], 0);
  const queries = sum("totalQueries");
  const bound = !!(proxy?.running && a && proxy.boundAdapter === a.name);
  const dns = a?.ipv4Dns[0] ?? a?.ipv6Dns[0];
  const preset = p.presets.find((d) =>
    bound
      ? d.id === proxy?.config.primaryPresetId
      : !!dns &&
        (d.primary === dns || d.ipv6Primary === dns) &&
        d.protocol === (a?.dohEnabled ? "doh" : "udp"),
  );
  const last =
    bound && proxy?.startedAt
      ? p.logs.find(
          (l) =>
            l.action === "proxy" &&
            Date.parse(l.timestamp) >= Date.parse(proxy.startedAt!),
        )
      : undefined;
  const observed = last?.upstream.match(/\((UDP|TCP|DoH|DoT|DoQ)\)/)?.[1];
  const protocol = bound
    ? (observed ??
      (preset
        ? { udp: "UDP", tcp: "TCP", doh: "DoH", dot: "DoT", doq: "DoQ" }[
            preset.protocol
          ]
        : "动态上游"))
    : c?.tunActive
      ? "TUN · 待确认"
      : a?.dohEnabled
        ? "DoH 已配置"
        : dns
          ? "系统 DNS"
          : "—";
  const snaps = p.snapshots
    .filter(
      (s) =>
        a &&
        (s.adapterGuid ? s.adapterGuid === a.guid : s.adapterName === a.name),
    )
    .sort((a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt));
  const snap = snaps.find((s) => s.id === choice) ?? snaps[0];
  const disabled =
    !a || p.busy || working || !proxy || !!proxy.staleRecoveryLock;
  async function recover() {
    if (disabled) return;
    setWorking(true);
    try {
      if (bound) await p.stop();
      else if (snap) await p.onRestore(snap.id);
      else p.onDhcp();
    } catch (e) {
      setError(String(e));
    } finally {
      setWorking(false);
    }
  }
  const recovery = (
    <section className="panel">
      <h2>
        <RotateCcw />
        {isEn ? "Restore Original DNS" : "恢复原始配置"}
      </h2>
      {bound ? (
        <p>
          {isEn
            ? `Stop RustDNS Local Proxy and restore ${a?.name}'s DNS prior to takeover.`
            : `停止 RustDNS 本地代理并恢复 ${a?.name} 接管前的 DNS。`}
        </p>
      ) : snap ? (
        <>
          <p>
            {isEn
              ? `${a?.name} · Earliest snapshot selected by default. Verify before restoring.`
              : `${a?.name} · 默认选择最早保留的快照，请核对原始配置。`}
          </p>
          <select
            aria-label={isEn ? "Restore snapshot" : "恢复快照"}
            value={snap.id}
            onChange={(e) => setChoice(e.target.value)}
          >
            {snaps.map((s) => (
              <option key={s.id} value={s.id}>
                {time(s.createdAt)} · {s.reason}
              </option>
            ))}
          </select>
          <p>
            IPv4 ·{" "}
            {snap.ipv4Mode === "dhcp"
              ? isEn ? "Automatic (DHCP)" : "自动获取"
              : snap.ipv4Dns.join(", ") || "—"}
            <br />
            IPv6 ·{" "}
            {snap.ipv6Mode === "dhcp"
              ? isEn ? "Automatic (DHCP)" : "自动获取"
              : snap.ipv6Dns.join(", ") || "—"}
          </p>
        </>
      ) : (
        <p>
          {isEn
            ? "No snapshot saved for this adapter. Switching to automatic DNS (DHCP) will overwrite static addresses."
            : "当前网卡没有保存的快照。自动获取 DNS 会替换静态设置，无法还原原有地址。"}
        </p>
      )}
      <button
        className="btn"
        disabled={disabled}
        onClick={() => {
          if (
            window.confirm(
              isEn
                ? `Update DNS on ${a?.name}? ` +
                  (bound
                    ? "This will stop the Local Proxy."
                    : snap
                      ? "This will restore the selected snapshot."
                      : "This will switch to Automatic (DHCP).")
                : "确认更改 " +
                  a?.name +
                  " 的 DNS 设置？" +
                  (bound
                    ? "将停止本地代理。"
                    : snap
                      ? "将恢复选中的快照。"
                      : "将替换为自动获取 DNS。"),
            )
          )
            void recover();
        }}
      >
        {bound || snap
          ? isEn ? "One-Click Restore" : "一键恢复网络"
          : isEn ? "Switch to DHCP" : "改为自动获取 DNS"}
      </button>
    </section>
  );

  const result = best ? p.results[best.id] : null;
  const prof = p.networkProfile;
  const recommendation = (
    <section className="panel">
      <h2>
        <Gauge />
        {isEn ? "Recommended DNS" : "DNS 推荐"}
      </h2>
      {prof && (
        <small style={{ display: "block", marginBottom: 6, opacity: 0.85 }}>
          {prof.label} · {prof.routeLabel}
          {prof.stale && (
            <span style={{ color: "var(--warning)", marginLeft: 6, fontWeight: 600 }}>
              {isEn ? "· >24h stale, re-test suggested" : "· 超过 24 小时，建议复测"}
            </span>
          )}
        </small>
      )}
      {running ? (
        <p>
          {isEn ? "Benchmarking" : "正在测速"} · {p.progress?.done ?? 0} /{" "}
          {p.progress?.total ?? p.presets.length}
        </p>
      ) : best && result ? (
        <p>
          <strong>{best.name}</strong> · {result.avgMs?.toFixed(1)} ms
          <br />
          {best.protocol.toUpperCase()} · {time(result.testedAt)} {isEn ? "measured" : "测速"}
        </p>
      ) : (
        <p>
          {isEn
            ? "No fresh benchmark recorded for this network yet. Run a speed test to rank resolvers for this environment."
            : "当前网络环境暂无测速档案。一键测速后将独立保存本网络的最优推荐，不与其他网络混用。"}
        </p>
      )}
      <div className="home-actions">
        <button
          className="btn btn-primary"
          disabled={!running && !p.presets.length}
          onClick={running ? p.onCancel : p.onTest}
        >
          {running
            ? isEn ? "Cancel" : "取消测速"
            : isEn ? "Run Speed Test" : "一键测速优选"}
        </button>
        {best && !running && (
          <button
            className="btn"
            disabled={disabled}
            onClick={() => {
              if (
                window.confirm(
                  isEn
                    ? `Apply ${best.name} to ${a?.name}? This may start the Local Proxy.`
                    : "将 " +
                      best.name +
                      " 应用到 " +
                      a?.name +
                      "？可能启动本地代理。",
                )
              )
                p.onApply();
            }}
          >
            {isEn ? "Apply Best" : "应用推荐"}
          </button>
        )}
      </div>
    </section>
  );
  if (p.page !== "home")
    return (
      <div className="sheet-inner home-ui">
        {error}
        {p.page === "restore" ? recovery : recommendation}
      </div>
    );
  const notices = [
    ...p.logs
      .filter((l) => l.action === "error" || l.rcode === "SERVFAIL")
      .slice(0, 5)
      .map((l) => [l.timestamp, l.domain + " · " + l.rcode]),
    ...p.events.slice(0, 5).map((e) => [e.timestamp, e.detail]),
    ...p.automation
      .filter((e) => e.status === "error")
      .map((e) => [e.timestamp, e.message]),
    ...(report?.items
      .filter((i) => ["error", "warn"].includes(i.status))
      .map((i) => [report.checkedAt, i.name + " · " + i.summary]) ?? []),
  ]
    .sort(([a], [b]) => Date.parse(b) - Date.parse(a))
    .slice(0, 5);
  const metrics = [
    [
      isEn ? "Avg Latency" : "平均解析延迟",
      proxy?.running && proxy.stats.totalQueries
        ? proxy.stats.avgLatencyMs.toFixed(1) + " ms"
        : "—",
    ],
    [isEn ? "Queries Today" : "今日查询", today.length ? queries.toLocaleString() : "—"],
    [
      isEn ? "Ads Blocked" : "今日广告拦截",
      today.some((r) => r.filterBlocks != null)
        ? today.reduce((n, r) => n + (r.filterBlocks ?? 0), 0).toLocaleString()
        : "—",
    ],
    [
      isEn ? "Cache Hit Rate" : "今日缓存命中率",
      queries ? ((100 * sum("cacheHits")) / queries).toFixed(1) + "%" : "—",
    ],
  ];
  return (
    <div className="sheet-inner home-ui">
      <header className="home-row">
        <h1>{isEn ? "Network Overview" : "网络概览"}</h1>
        <div className="home-actions">
          <button className="btn" onClick={() => setReload((v) => v + 1)}>
            <RefreshCw size={14} />
            {isEn ? "Refresh" : "刷新"}
          </button>
          <button
            className="btn btn-primary"
            onClick={p.onHealth}
            disabled={!a}
          >
            <Stethoscope size={15} />
            {isEn ? "Health Check" : "一键网络体检"}
          </button>
        </div>
      </header>
      {error && <p role="alert">{error}</p>}
      <section className="panel home-overview">
        <div className="home-route">
          <div>
            <small>{isEn ? `Network · ${a?.connected ? "Connected" : "Offline"}` : `当前网络 · ${a?.connected ? "已连接" : "未连接"}`}</small>
            <strong>{a?.wifiSsid || a?.name || (isEn ? "No Adapter" : "未选择网卡")}</strong>
          </div>
          <div>
            <small>{isEn ? "Active DNS" : "当前 DNS"}</small>
            <strong>{preset?.name ?? dns ?? "—"}</strong>
            {preset && <small>{bound ? preset.primary : dns}</small>}
          </div>
          <div>
            <small>
              {isEn
                ? observed ? "Recent Protocol" : bound ? "Primary Upstream" : "Protocol"
                : observed ? "最近解析协议" : bound ? "主上游配置" : "解析协议"}
            </small>
            <strong title={last?.upstream}>{protocol}</strong>
            {observed && last && <small>{time(last.timestamp)}</small>}
          </div>
          <div>
            <small>{isEn ? "Health Score" : "网络健康度"}</small>
            <strong>{report ? report.score + (isEn ? " pts" : " 分") : isEn ? "Pending" : "待体检"}</strong>
            {report && <small>{time(report.checkedAt)}</small>}
          </div>
        </div>
        <div className="home-metrics">
          {metrics.map(([label, value]) => (
            <div key={label}>
              <small>{label}</small>
              <strong>{value}</strong>
            </div>
          ))}
        </div>
        <small>
          {isEn
            ? "Local Proxy telemetry · Avg latency is session average; ads blocked reflects filter rule hits."
            : "本地代理统计 · 延迟为本次运行均值，拦截仅计新版过滤规则命中，未采集显示 —"}
        </small>
      </section>
      <div className="home-grid">
        <Trend lang={p.lang} rows={rows} now={now} percent={percent} onPercent={setPercent} />
        {recommendation}
        <section className="panel">
          <h2>
            <Activity />
            {isEn ? "Recent Alerts" : "最近网络异常"}
          </h2>
          {notices.length ? (
            notices.map(([ts, msg], i) => (
              <div className="home-event" key={i}>
                <small>{time(ts)}</small>
                {msg}
              </div>
            ))
          ) : (
            <p>{isEn ? "No network anomalies detected." : "目前没有可显示的异常记录。"}</p>
          )}
        </section>
        <section className="panel">
          <h2>
            <ShieldCheck />
            {isEn ? "Proxy Coexistence" : "代理共存"}
          </h2>
          <p>
            {isEn ? "Local Proxy" : "本地代理"} ·{" "}
            {c?.localProxyPausedForTun
              ? isEn ? "Paused (TUN)" : "已暂停"
              : proxy?.running
                ? isEn ? "Running" : "运行中"
                : proxy
                  ? isEn ? "Stopped" : "已停止"
                  : isEn ? "Checking" : "检测中"}
            <br />
            {isEn ? "System Proxy" : "系统代理"} ·{" "}
            {c ? (c.systemProxy || c.pacUrl ? (isEn ? "Active" : "已启用") : isEn ? "None" : "未检测到") : isEn ? "Checking" : "检测中"}
            <br />
            TUN ·{" "}
            {c
              ? c.tunActive
                ? c.tunAdapters.join(", ") || (isEn ? "Active" : "已启用")
                : isEn ? "None" : "未检测到"
              : isEn ? "Checking" : "检测中"}
          </p>
          <small>{c?.recommendedSummary}</small>
        </section>
        {recovery}
        {!p.simple && (
          <section className="panel">
            <h2>{isEn ? "Home Preferences" : "高级配置"}</h2>
            <label>
              {isEn ? "Auto-refresh interval" : "首页刷新间隔"}
              <select
                value={seconds}
                onChange={(e) => setSeconds(+e.target.value)}
              >
                {[30, 60, 120, 300].map((v) => (
                  <option key={v} value={v}>
                    {v} {isEn ? "sec" : "秒"}
                  </option>
                ))}
              </select>
            </label>
            <label>
              {isEn ? "Latency percentile" : "延迟曲线分位数"}
              <select
                value={percent}
                onChange={(e) => setPercent(+e.target.value)}
              >
                {[50, 95, 99].map((v) => (
                  <option key={v} value={v}>
                    P{v}
                  </option>
                ))}
              </select>
            </label>
            <button className="btn" onClick={p.onSetup}>
              {isEn ? "Re-run Setup Wizard" : "重新配置启动向导"}
            </button>
          </section>
        )}
      </div>
    </div>
  );
}
