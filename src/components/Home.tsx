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
  NetworkHealthReport,
  ProxyCoexistStatus,
  ProxyQueryLogEntry,
  SecurityEvent,
} from "../types/dns";
import { api } from "../lib/api";
import "./home.css";

export function Setup({
  adapters,
  adapter,
  simple,
  finish,
}: {
  adapters: AdapterInfo[];
  adapter: AdapterInfo | null;
  simple: boolean;
  finish: (mode: boolean, a: AdapterInfo | null) => void;
}) {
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
      aria-label="首次配置"
      ref={ref}
      onCancel={() => finish(simple, null)}
    >
      <Network size={32} color="var(--accent)" />
      <h1>设置 RustDNS</h1>
      <p>
        选择常用功能和启动时优先显示的网卡。随时可以切换模式，系统 DNS
        保持不变。
      </p>
      {[true, false].map((m) => (
        <button
          key={String(m)}
          className="setup-choice"
          aria-pressed={mode === m}
          onClick={() => setMode(m)}
        >
          <strong>{m ? "简洁模式" : "专业模式"}</strong>
          <small>
            {m
              ? "测速、体检、网站诊断、广告过滤与恢复"
              : "全部工具，包括解析追踪、分流规则与高级配置"}
          </small>
        </button>
      ))}
      <label>
        首选网卡
        <select
          value={selected?.guid ?? ""}
          onChange={(e) => setGuid(e.target.value)}
        >
          {!adapters.length && <option>自动选择</option>}
          {adapters.map((a) => (
            <option key={a.guid} value={a.guid}>
              {a.name} · {a.connected ? "已连接" : "未连接"}
            </option>
          ))}
        </select>
      </label>
      <div className="home-row">
        <button className="btn" onClick={() => finish(simple, null)}>
          跳过
        </button>
        <button
          className="btn btn-primary"
          onClick={() => finish(mode, selected)}
        >
          进入首页 <ArrowRight size={14} />
        </button>
      </div>
    </dialog>
  );
}

interface Props {
  page: "home" | "restore" | "benchmark";
  simple: boolean;
  adapter: AdapterInfo | null;
  proxy: LocalProxyStatus | null;
  coexist: ProxyCoexistStatus | null;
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
function Trend({
  rows,
  percent,
  now,
}: {
  rows: HourlyMetricPoint[];
  percent: number;
  now: number;
}) {
  const points = Array.from({ length: 24 }, (_, i) => {
    const t = Math.floor(now / hour) - 23 + i;
    const row = rows.find(
      (r) => bucket(r.hourBucket) === t && r.totalQueries > 0,
    );
    return {
      t,
      v: row?.[percent === 95 ? "p95Ms" : percent === 99 ? "p99Ms" : "p50Ms"],
    };
  });
  const max = Math.max(1, ...points.map((p) => Math.ceil(p.v ?? 0)));
  const x = (i: number) => 6 + i * 20,
    y = (v: number) => 96 - (v / max) * 84;
  return (
    <section className="panel">
      <div className="home-row">
        <h2>
          <Activity />
          解析延迟
        </h2>
        <small>最近 24 小时 · P{percent} · ms</small>
      </div>
      {points.some((p) => p.v != null) ? (
        <>
          <div className="home-chart">
            <small>{max}</small>
            <svg
              role="img"
              aria-label="逐小时解析延迟，断点代表无数据"
              viewBox="0 0 472 108"
              preserveAspectRatio="none"
            >
              {[12, 54, 96].map((n) => (
                <line
                  key={n}
                  x1="0"
                  x2="472"
                  y1={n}
                  y2={n}
                  stroke="var(--border)"
                  strokeDasharray="4 4"
                />
              ))}
              {points.map(({ t, v }, i) => {
                const prev = points[i - 1]?.v;
                return v == null ? null : (
                  <g key={t}>
                    {prev != null && (
                      <line
                        x1={x(i - 1)}
                        y1={y(prev)}
                        x2={x(i)}
                        y2={y(v)}
                        stroke="var(--accent)"
                        strokeWidth="2"
                      />
                    )}
                    <circle cx={x(i)} cy={y(v)} r="3" fill="var(--accent)">
                      <title>
                        {time(new Date(t * hour).toISOString())} ·{" "}
                        {v.toFixed(1)} ms
                      </title>
                    </circle>
                  </g>
                );
              })}
            </svg>
          </div>
          <div className="home-row">
            {[0, 6, 12, 18, 23].map((i) => (
              <small key={i}>
                {new Date(points[i].t * hour).getHours()} 时
              </small>
            ))}
          </div>
        </>
      ) : (
        <p className="home-empty">
          尚无小时记录，启用本地代理并采集查询后显示曲线。
        </p>
      )}
    </section>
  );
}

export function Home(p: Props) {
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
        恢复原始配置
      </h2>
      {bound ? (
        <p>停止 RustDNS 本地代理并恢复 {a?.name} 接管前的 DNS。</p>
      ) : snap ? (
        <>
          <p>{a?.name} · 默认选择最早保留的快照，请核对原始配置。</p>
          <select
            aria-label="恢复快照"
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
              ? "自动获取"
              : snap.ipv4Dns.join(", ") || "—"}
            <br />
            IPv6 ·{" "}
            {snap.ipv6Mode === "dhcp"
              ? "自动获取"
              : snap.ipv6Dns.join(", ") || "—"}
          </p>
        </>
      ) : (
        <p>
          当前网卡没有保存的快照。自动获取 DNS
          会替换静态设置，无法还原原有地址。
        </p>
      )}
      <button
        className="btn"
        disabled={disabled}
        onClick={() => {
          if (
            window.confirm(
              "确认更改 " +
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
        {bound || snap ? "一键恢复网络" : "改为自动获取 DNS"}
      </button>
    </section>
  );

  const result = best ? p.results[best.id] : null;
  const recommendation = (
    <section className="panel">
      <h2>
        <Gauge />
        DNS 推荐
      </h2>
      {running ? (
        <p>
          正在测速 · {p.progress?.done ?? 0} /{" "}
          {p.progress?.total ?? p.presets.length}
        </p>
      ) : best && result ? (
        <p>
          <strong>{best.name}</strong> · {result.avgMs?.toFixed(1)} ms
          <br />
          {best.protocol.toUpperCase()} · {time(result.testedAt)} 测速
        </p>
      ) : (
        <p>测试候选 DNS 的速度与稳定性，确认后再应用到当前网卡。</p>
      )}
      <div className="home-actions">
        <button
          className="btn btn-primary"
          disabled={!running && !p.presets.length}
          onClick={running ? p.onCancel : p.onTest}
        >
          {running ? "取消测速" : "一键测速优选"}
        </button>
        {best && !running && (
          <button
            className="btn"
            disabled={disabled}
            onClick={() => {
              if (
                window.confirm(
                  "将 " +
                    best.name +
                    " 应用到 " +
                    a?.name +
                    "？可能启动本地代理。",
                )
              )
                p.onApply();
            }}
          >
            应用推荐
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
      "平均解析延迟",
      proxy?.running && proxy.stats.totalQueries
        ? proxy.stats.avgLatencyMs.toFixed(1) + " ms"
        : "—",
    ],
    ["今日查询", today.length ? queries.toLocaleString() : "—"],
    [
      "今日广告拦截",
      today.some((r) => r.filterBlocks != null)
        ? today.reduce((n, r) => n + (r.filterBlocks ?? 0), 0).toLocaleString()
        : "—",
    ],
    [
      "今日缓存命中率",
      queries ? ((100 * sum("cacheHits")) / queries).toFixed(1) + "%" : "—",
    ],
  ];
  return (
    <div className="sheet-inner home-ui">
      <header className="home-row">
        <h1>网络概览</h1>
        <div className="home-actions">
          <button className="btn" onClick={() => setReload((v) => v + 1)}>
            <RefreshCw size={14} />
            刷新
          </button>
          <button
            className="btn btn-primary"
            onClick={p.onHealth}
            disabled={!a}
          >
            <Stethoscope size={15} />
            一键网络体检
          </button>
        </div>
      </header>
      {error && <p role="alert">{error}</p>}
      <section className="panel home-overview">
        <div className="home-route">
          <div>
            <small>当前网络 · {a?.connected ? "已连接" : "未连接"}</small>
            <strong>{a?.wifiSsid || a?.name || "未选择网卡"}</strong>
          </div>
          <div>
            <small>当前 DNS</small>
            <strong>{preset?.name ?? dns ?? "—"}</strong>
            {preset && <small>{bound ? preset.primary : dns}</small>}
          </div>
          <div>
            <small>
              {observed ? "最近解析协议" : bound ? "主上游配置" : "解析协议"}
            </small>
            <strong title={last?.upstream}>{protocol}</strong>
            {observed && last && <small>{time(last.timestamp)}</small>}
          </div>
          <div>
            <small>网络健康度</small>
            <strong>{report ? report.score + " 分" : "待体检"}</strong>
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
          本地代理统计 ·
          延迟为本次运行均值，拦截仅计新版过滤规则命中，未采集显示 —
        </small>
      </section>
      <div className="home-grid">
        <Trend rows={rows} now={now} percent={percent} />
        {recommendation}
        <section className="panel">
          <h2>
            <Activity />
            最近网络异常
          </h2>
          {notices.length ? (
            notices.map(([ts, msg], i) => (
              <div className="home-event" key={i}>
                <small>{time(ts)}</small>
                {msg}
              </div>
            ))
          ) : (
            <p>目前没有可显示的异常记录。</p>
          )}
        </section>
        <section className="panel">
          <h2>
            <ShieldCheck />
            代理共存
          </h2>
          <p>
            本地代理 ·{" "}
            {c?.localProxyPausedForTun
              ? "已暂停"
              : proxy?.running
                ? "运行中"
                : proxy
                  ? "已停止"
                  : "检测中"}
            <br />
            系统代理 ·{" "}
            {c ? (c.systemProxy || c.pacUrl ? "已启用" : "未检测到") : "检测中"}
            <br />
            TUN ·{" "}
            {c
              ? c.tunActive
                ? c.tunAdapters.join("、") || "已启用"
                : "未检测到"
              : "检测中"}
          </p>
          <small>{c?.recommendedSummary}</small>
        </section>
        {recovery}
        {!p.simple && (
          <section className="panel">
            <h2>高级配置</h2>
            <label>
              首页刷新间隔
              <select
                value={seconds}
                onChange={(e) => setSeconds(+e.target.value)}
              >
                {[30, 60, 120, 300].map((v) => (
                  <option key={v} value={v}>
                    {v} 秒
                  </option>
                ))}
              </select>
            </label>
            <label>
              延迟曲线分位数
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
              重新配置启动向导
            </button>
          </section>
        )}
      </div>
    </div>
  );
}
