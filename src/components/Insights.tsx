import { useState, useEffect } from "react";
import { api } from "../lib/api";
async function invoke<T>(cmd: string, args: Record<string, unknown>) {
  return (await import("@tauri-apps/api/core")).invoke<T>(cmd, args);
}
import type { AppProcessSummary, BatchSiteTestRow } from "../types/dns";
import "./insights.css";

type TraceStep = {
  name: string;
  source: string;
  result: string;
  ms: number;
  jumpTab?: string | null;
  jumpSubTab?: string | null;
};

type Trace = {
  route: string;
  timings?: { name: string; ms: number; result?: string }[];
  actual: string | null;
  steps: TraceStep[];
};

export function TraceView({
  apps,
  initialDomain,
  onJumpToRule,
}: {
  apps: AppProcessSummary[];
  initialDomain?: string | null;
  onJumpToRule?: (tab: string, subTab?: string | null) => void;
}) {
  const [domain, D] = useState(initialDomain || "github.com");
  const [v6, V] = useState(false);
  const [draft, F] = useState("");
  const [process, P] = useState("");
  const [mode, setMode] = useState<"live" | "sim" | "batch">("live");
  const [data, R] = useState<Trace>();
  const [batchText, setBatchText] = useState("");
  const [batchRows, setBatchRows] = useState<BatchSiteTestRow[]>([]);
  const [error, E] = useState("");
  const [busy, B] = useState(false);

  useEffect(() => {
    if (initialDomain) {
      D(initialDomain);
      setMode("live");
    }
  }, [initialDomain]);

  async function query() {
    B(true);
    E("");
    R(undefined);
    try {
      if (mode === "batch") {
        const list = batchText
          .split(/[\s,，;；\r\n]+/)
          .map((s) => s.trim())
          .filter(Boolean);
        setBatchRows(await api.batchTestFilterSites(list, process || null));
        return;
      }
      R(
        await invoke<Trace>("trace_path", {
          domain,
          v6,
          draft,
          process: mode === "sim" ? process : "",
          live: mode === "live",
        })
      );
    } catch (e) {
      E(String(e));
    } finally {
      B(false);
    }
  }

  return (
    <div className="sheet-inner insights">
      <div className="panel-head">
        <h1 className="page-title">解析追踪与规则模拟</h1>
        <div className="route-seg">
          {(
            [
              ["live", "实测查询"],
              ["sim", "规则模拟器"],
              ["batch", "批量测试常用站"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              disabled={busy}
              className={mode === id ? "active" : ""}
              onClick={() => {
                setMode(id);
                R(undefined);
                E("");
              }}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      <form
        className="panel"
        onSubmit={(e) => {
          e.preventDefault();
          void query();
        }}
      >
        {mode !== "batch" ? (
          <div className="ins-row">
            <input
              aria-label="查询域名"
              required
              placeholder="输入域名"
              value={domain}
              onChange={(e) => {
                D(e.target.value);
                R(undefined);
              }}
              disabled={busy}
            />
            <select
              aria-label="记录类型"
              disabled={busy}
              value={v6 ? "AAAA" : "A"}
              onChange={(e) => {
                V(e.target.value === "AAAA");
                R(undefined);
              }}
            >
              <option>A</option>
              <option>AAAA</option>
            </select>
            <button className="btn btn-primary" disabled={busy}>
              {busy ? "分析中…" : mode === "sim" ? "模拟规则" : "开始追踪"}
            </button>
          </div>
        ) : (
          <>
            <textarea
              disabled={busy}
              rows={3}
              placeholder="留空自动测试 18 个内置常用网站（百度/微信/B站/淘宝/GitHub/npm/Docker/Steam/Discord 等）；也可输入自定义域名，每行或逗号分隔"
              value={batchText}
              onChange={(e) => setBatchText(e.target.value)}
            />
            <div className="ins-row">
              <select
                aria-label="按应用策略测试"
                disabled={busy}
                value={process}
                onChange={(e) => P(e.target.value)}
              >
                <option value="">默认应用策略</option>
                {apps.map((a) => (
                  <option value={a.processKey} key={a.processKey}>
                    {a.name}
                  </option>
                ))}
              </select>
              <button className="btn btn-primary" disabled={busy}>
                {busy ? "批量检测中…" : "一键批量测试"}
              </button>
            </div>
          </>
        )}

        {mode === "sim" && (
          <>
            <select
              aria-label="应用策略"
              disabled={busy}
              value={process}
              onChange={(e) => {
                P(e.target.value);
                R(undefined);
              }}
            >
              <option value="">默认应用策略</option>
              {apps.map((a) => (
                <option value={a.processKey} key={a.processKey}>
                  {a.name}
                </option>
              ))}
            </select>
            <textarea
              disabled={busy}
              rows={4}
              placeholder="追加临时过滤规则，每行一条。例如 ||github.com^ 或 @@||github.com^"
              value={draft}
              onChange={(e) => {
                F(e.target.value);
                R(undefined);
              }}
            />
          </>
        )}
        <div className="panel-sub">
          {mode === "batch"
            ? "零网络请求批量模拟所有启用规则、临时放行、Acrylic 本地覆写与 Hosts；点击任意命中项可一键跳转到对应规则编辑器。"
            : mode === "sim"
              ? "只读取当前配置、临时放行和缓存。草稿不会保存，也不会发出 DNS 查询。点击命中阶段可直接跳转编辑对应规则。"
              : "优先使用 RustDNS 本地代理。检测到系统代理、TUN 或网卡直查失败时，公网域名使用阿里或 Google DoH。规则推演单独计时。"}
        </div>
      </form>

      {error && <div role="alert">{error}</div>}

      {mode === "batch" && batchRows.length > 0 && (
        <section className="panel">
          <div className="panel-head">
            <h2 className="panel-title">
              批量规则测试结果 · 共 {batchRows.length} 站（拦截{" "}
              {batchRows.filter((r) => r.blocked).length} 站）
            </h2>
          </div>
          <div className="ins-table-wrap">
            <table className="ins-quality-table">
              <thead>
                <tr>
                  <th>域名</th>
                  <th>决策状态</th>
                  <th>命中阶段</th>
                  <th>命中规则来源</th>
                  <th className="num">耗时</th>
                  <th className="num">快捷操作</th>
                </tr>
              </thead>
              <tbody>
                {batchRows.map((row) => (
                  <tr key={row.domain}>
                    <td className="mono">{row.domain}</td>
                    <td>
                      <span
                        className={`pill ${
                          row.blocked ? "pill-negative" : "pill-positive"
                        }`}
                      >
                        {row.blocked ? "已拦截" : row.action}
                      </span>
                    </td>
                    <td>{row.stage}</td>
                    <td style={{ fontSize: 12, color: "var(--muted)" }}>
                      {row.source}
                    </td>
                    <td className="num mono">{row.ms.toFixed(2)} ms</td>
                    <td className="num">
                      {row.jumpTab && onJumpToRule && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => onJumpToRule(row.jumpTab!, row.jumpSubTab)}
                        >
                          跳转规则 →
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {data && (
        <section className="panel">
          <h2 className="panel-title">
            {data.actual ? "实测结果" : "模拟路径"}
          </h2>
          <div className="panel-sub">{data.route}</div>
          {data.actual && (
            <>
              <strong className="ins-answer">{data.actual}</strong>
              {data.timings && (
                <>
                  <h2 className="panel-title">实际执行耗时</h2>
                  {data.timings.map((t) => (
                    <div className="ins-step" key={t.name}>
                      <div>
                        {t.name}　{t.result}
                      </div>
                      <span className="mono">{t.ms.toFixed(3)} ms</span>
                    </div>
                  ))}
                </>
              )}
              <h2 className="panel-title">代理规则推演（点击命中阶段可直达规则）</h2>
            </>
          )}
          {data.steps.map((s, i) => (
            <div className="ins-step" key={i}>
              <b>{i + 1}</b>
              <div>
                <strong>
                  {s.name}　{s.result}
                </strong>
                <div className="panel-sub">{s.source}</div>
              </div>
              {s.jumpTab && s.result !== "未执行" && onJumpToRule && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => onJumpToRule(s.jumpTab!, s.jumpSubTab)}
                >
                  前往编辑 →
                </button>
              )}
              <span className="mono">{s.ms.toFixed(3)} ms</span>
            </div>
          ))}
        </section>
      )}
    </div>
  );
}
type Plan = {
  mode: string;
  primary: string;
  backup: string;
  candidates: string[];
  minutes: number;
  count: number;
  cooldown: number;
  gain: number;
  min_success_rate: number;
  max_latency_ms: number;
  max_switches_per_day: number;
  auto_recover_primary: boolean;
};

type SwitchRecord = {
  time: number;
  fromIp: string;
  toIp: string;
  fromMs: number | null;
  toMs: number | null;
  reason: string;
  automatic: boolean;
  recoveredPrimary: boolean;
};

type TimeSlotQuality = {
  id: string;
  label: string;
  hoursRange: string;
  samples: number;
  okSamples: number;
  successRate: number;
  avgMs: number | null;
  p95Ms: number | null;
};

type CandidateQualityStats = {
  ip: string;
  rank: number;
  samples: number;
  okSamples: number;
  failSamples: number;
  successRate: number;
  avgMs: number | null;
  p50Ms: number | null;
  p95Ms: number | null;
  outageMinutes: number;
  healthScore: number;
  peakDegraded: boolean;
  slots: TimeSlotQuality[];
};

type LongTermAnalytics = {
  windowHours: number;
  totalSamples: number;
  switchesLast24h: number;
  maxSwitchesPerDay: number;
  candidates: CandidateQualityStats[];
  congestionAlerts: string[];
  summary: string;
  recommendedIp: string | null;
};

type QualityRow = {
  skipped?: boolean;
  details?: string;
  time: number;
  primary?: number | null;
  backup?: number | null;
  latencies?: Record<string, number | null>;
};

type Quality = {
  route: string;
  network: string;
  key: string;
  current: string;
  profile: {
    plan: Plan;
    message: string;
    rows: QualityRow[];
    switches?: SwitchRecord[];
  };
  analytics?: LongTermAnalytics;
};

const QUICK_CANDIDATES: Array<{ ip: string; label: string }> = [
  { ip: "223.5.5.5", label: "阿里 223.5.5.5" },
  { ip: "119.29.29.29", label: "腾讯 119.29.29.29" },
  { ip: "180.76.76.76", label: "百度 180.76.76.76" },
  { ip: "180.184.1.1", label: "字节 180.184.1.1" },
  { ip: "114.114.114.114", label: "114 DNS" },
  { ip: "1.1.1.1", label: "CF 1.1.1.1" },
  { ip: "8.8.8.8", label: "Google 8.8.8.8" },
];

const KNOWN_DNS_NAMES: Record<string, string> = {
  "223.5.5.5": "阿里 AliDNS",
  "223.6.6.6": "阿里备",
  "119.29.29.29": "腾讯 DNSPod",
  "180.76.76.76": "百度 DNS",
  "180.184.1.1": "字节 TrafficRoute",
  "114.114.114.114": "114 DNS",
  "1.1.1.1": "Cloudflare",
  "8.8.8.8": "Google DNS",
  "9.9.9.9": "Quad9",
};

const latency = (n: number | null | undefined) =>
  n == null ? "无应答" : `${n} ms`;

function rowLatency(row: QualityRow, ip: string, plan: Plan): number | null {
  if (row.latencies && ip in row.latencies) {
    return row.latencies[ip] ?? null;
  }
  if (ip === plan.primary) return row.primary ?? null;
  if (ip === plan.backup) return row.backup ?? null;
  return null;
}

export function QualityView({ adapter }: { adapter: string }) {
  const [data, R] = useState<Quality>();
  const [plan, P] = useState<Plan>();
  const [windowHours, setWindowHours] = useState<number>(168);
  const [newCandidate, setNewCandidate] = useState("");
  const [busy, B] = useState(false);
  const [err, E] = useState("");

  async function run(save = false, probe = false, win = windowHours) {
    B(true);
    E("");
    try {
      const x = await invoke<Quality>("quality", {
        adapter,
        key: data?.key ?? "",
        plan: save ? plan : null,
        probe,
        windowHours: win,
      });
      const normalizedCandidates =
        x.profile.plan.candidates && x.profile.plan.candidates.length >= 2
          ? x.profile.plan.candidates
          : [x.profile.plan.primary, x.profile.plan.backup].filter(Boolean);
      const nextPlan: Plan = {
        ...x.profile.plan,
        candidates: normalizedCandidates,
        min_success_rate: x.profile.plan.min_success_rate ?? 90,
        max_latency_ms: x.profile.plan.max_latency_ms ?? 120,
        max_switches_per_day: x.profile.plan.max_switches_per_day ?? 6,
        auto_recover_primary: x.profile.plan.auto_recover_primary ?? true,
      };
      x.profile.plan = nextPlan;
      R(x);
      P(nextPlan);
    } catch (e) {
      E(String(e));
    } finally {
      B(false);
    }
  }

  useEffect(() => {
    void run(false, false, windowHours);
  }, [windowHours]);

  const dirty = JSON.stringify(plan) !== JSON.stringify(data?.profile.plan);
  const analytics = data?.analytics;
  const switches = data?.profile.switches ?? [];

  const addCandidate = (rawIp: string) => {
    if (!plan) return;
    const ip = rawIp.trim();
    if (!ip) return;
    if (plan.candidates.includes(ip)) {
      E(`候选地址 ${ip} 已存在`);
      return;
    }
    if (plan.candidates.length >= 10) {
      E("最多支持 10 个候选 DNS");
      return;
    }
    E("");
    const next = [...plan.candidates, ip];
    P({
      ...plan,
      candidates: next,
      primary: next[0] ?? plan.primary,
      backup: next[1] ?? plan.backup,
    });
    setNewCandidate("");
  };

  const removeCandidate = (ip: string) => {
    if (!plan || plan.candidates.length <= 2) return;
    const next = plan.candidates.filter((c) => c !== ip);
    P({
      ...plan,
      candidates: next,
      primary: next[0] ?? plan.primary,
      backup: next[1] ?? plan.backup,
    });
  };

  const makePrimaryCandidate = (ip: string) => {
    if (!plan) return;
    const next = [ip, ...plan.candidates.filter((c) => c !== ip)];
    P({
      ...plan,
      candidates: next,
      primary: next[0] ?? plan.primary,
      backup: next[1] ?? plan.backup,
    });
  };

  return (
    <div className="sheet-inner insights">
      <div className="panel-head">
        <div>
          <h1 className="page-title">长期智能质量分析</h1>
          <div className="panel-sub">
            支持 3–10 候选 DNS 持续观测 · 按凌晨/早晨/白天/晚高峰四时段识别周期性拥堵与故障时长
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <div className="route-seg" role="group" aria-label="统计时间窗口">
            {[
              { h: 24, label: "24 小时" },
              { h: 168, label: "7 天" },
              { h: 720, label: "30 天" },
            ].map((w) => (
              <button
                key={w.h}
                type="button"
                disabled={busy}
                className={windowHours === w.h ? "active" : ""}
                onClick={() => setWindowHours(w.h)}
              >
                {w.label}
              </button>
            ))}
          </div>
          <button
            className="btn"
            disabled={busy}
            onClick={() => void run(false, false, windowHours)}
          >
            刷新网络
          </button>
        </div>
      </div>

      {err && <div role="alert">{err}</div>}

      {data && plan && (
        <>
          {/* Live Network Header + Natural-Language Insight Banner */}
          <section className="panel">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">
                  {data.network === adapter
                    ? adapter
                    : `${data.network} · ${adapter}`}
                </h2>
                <div className="panel-sub">
                  当前 IPv4 DNS：{data.current || "未知"} · {data.route}
                  {analytics && (
                    <>
                      {" "}
                      · 窗口采样 {analytics.totalSamples} 次 · 今日自动切换{" "}
                      {analytics.switchesLast24h}/{analytics.maxSwitchesPerDay} 次
                    </>
                  )}
                </div>
              </div>
              <button
                disabled={busy || dirty}
                onClick={() => void run(false, true, windowHours)}
                className="btn btn-primary"
              >
                {busy ? "探测中…" : "立即探测全部候选"}
              </button>
            </div>

            <strong className="ins-answer">
              {analytics?.summary ||
                data.profile.message ||
                "保存候选 DNS 后开始采样，手动探测不会修改网卡。"}
            </strong>

            {analytics && analytics.congestionAlerts.length > 0 && (
              <div className="ins-alerts">
                {analytics.congestionAlerts.map((msg, idx) => (
                  <div key={idx} className="ins-alert-pill">
                    晚高峰拥堵预警：{msg}
                  </div>
                ))}
              </div>
            )}

            {data.profile.message && (
              <div className="panel-sub">
                最新决策状态：{data.profile.message}
              </div>
            )}
          </section>

          {/* Local DNS Provider Health Ranking & 4 Time-of-Day Slot Matrix */}
          {analytics && analytics.candidates.length > 0 && (
            <section className="panel">
              <div className="panel-head">
                <div>
                  <h2 className="panel-title">
                    本机候选 DNS 健康排名与分时段质量（
                    {windowHours === 24
                      ? "最近 24 小时"
                      : windowHours === 720
                        ? "最近 30 天"
                        : "最近 7 天"}
                    ）
                  </h2>
                  <div className="panel-sub">
                    仅在有效样本 ≥ 5 次时计算 P95 长尾延迟；故障时长按失败样本估算。
                  </div>
                </div>
              </div>
              <div className="ins-table-wrap">
                <table className="ins-quality-table">
                  <thead>
                    <tr>
                      <th>排名</th>
                      <th>DNS 地址</th>
                      <th className="num">健康分</th>
                      <th className="num">成功率</th>
                      <th className="num">故障时长</th>
                      <th className="num">均值 / P50 / P95</th>
                      <th className="num">凌晨 00-06</th>
                      <th className="num">早晨 06-12</th>
                      <th className="num">白天 12-18</th>
                      <th className="num">晚高峰 18-24</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analytics.candidates.map((c) => {
                      const slotById = Object.fromEntries(
                        c.slots.map((s) => [s.id, s])
                      );
                      const isCurrent = c.ip === data.current;
                      const isRec = c.ip === analytics.recommendedIp;
                      return (
                        <tr key={c.ip}>
                          <td className="mono">#{c.rank}</td>
                          <td>
                            <div className="ins-dns-cell">
                              <strong className="mono">{c.ip}</strong>
                              {KNOWN_DNS_NAMES[c.ip] && (
                                <span className="panel-sub">
                                  {KNOWN_DNS_NAMES[c.ip]}
                                </span>
                              )}
                              {isCurrent && (
                                <span className="pill pill-positive">使用中</span>
                              )}
                              {isRec && !isCurrent && (
                                <span className="pill pill-accent">建议优先</span>
                              )}
                              {c.peakDegraded && (
                                <span className="pill pill-warning">晚高峰拥堵</span>
                              )}
                            </div>
                          </td>
                          <td className="num mono">
                            {c.samples > 0 ? c.healthScore.toFixed(1) : "—"}
                          </td>
                          <td className="num mono">
                            {c.samples > 0 ? `${c.successRate.toFixed(1)}%` : "—"}
                          </td>
                          <td className="num mono">
                            {c.samples > 0
                              ? c.outageMinutes > 0
                                ? `${c.outageMinutes} 分钟`
                                : "0 分钟"
                              : "—"}
                          </td>
                          <td className="num mono">
                            {c.avgMs != null
                              ? `${c.avgMs.toFixed(1)} / ${c.p50Ms?.toFixed(0) ?? "—"} / ${
                                  c.p95Ms != null ? `${c.p95Ms.toFixed(0)} ms` : "样本不足"
                                }`
                              : "—"}
                          </td>
                          {(["dawn", "morning", "daytime", "peak"] as const).map(
                            (sid) => {
                              const sl = slotById[sid];
                              return (
                                <td
                                  key={sid}
                                  className={`num mono${
                                    sid === "peak" && c.peakDegraded
                                      ? " ins-slot-warn"
                                      : ""
                                  }`}
                                  title={
                                    sl
                                      ? `${sl.label} (${sl.hoursRange}) · 样本 ${sl.okSamples}/${sl.samples} · 成功率 ${sl.successRate}%`
                                      : ""
                                  }
                                >
                                  {sl && sl.avgMs != null
                                    ? `${sl.avgMs.toFixed(1)} ms`
                                    : sl && sl.samples > 0
                                      ? "超时"
                                      : "—"}
                                </td>
                              );
                            }
                          )}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          <div className="overview-grid">
            {/* Multi-Candidate Strategy & Guardrails */}
            <section className="panel">
              <h2 className="panel-title">本网络长期监测策略与安全边界</h2>
              <div className="route-seg">
                {["manual", "recommend", "auto"].map((m, i) => (
                  <button
                    key={m}
                    type="button"
                    disabled={busy}
                    className={plan.mode === m ? "active" : ""}
                    onClick={() => P({ ...plan, mode: m })}
                  >
                    {["手动观察", "智能推荐（默认）", "自动切换"][i]}
                  </button>
                ))}
              </div>

              <div>
                <div className="panel-sub" style={{ marginBottom: 8 }}>
                  候选 DNS 池（{plan.candidates.length}/10，首位为默认主 DNS，点击可设为主 DNS）
                </div>
                <div className="ins-chips">
                  {plan.candidates.map((ip, idx) => (
                    <span
                      key={ip}
                      className={`ins-chip${idx === 0 ? " primary" : ""}`}
                    >
                      <button
                        type="button"
                        className="ins-chip-label mono"
                        title={idx === 0 ? "当前默认主 DNS" : "点击设为默认主 DNS"}
                        onClick={() => makePrimaryCandidate(ip)}
                      >
                        {idx === 0 ? "主 · " : ""}
                        {ip}
                        {KNOWN_DNS_NAMES[ip] ? ` (${KNOWN_DNS_NAMES[ip]})` : ""}
                      </button>
                      {plan.candidates.length > 2 && (
                        <button
                          type="button"
                          className="ins-chip-del"
                          aria-label={`移除 ${ip}`}
                          onClick={() => removeCandidate(ip)}
                        >
                          ×
                        </button>
                      )}
                    </span>
                  ))}
                </div>
                <div className="ins-add-row">
                  <input
                    placeholder="添加外部 IPv4 DNS，如 180.184.1.1"
                    value={newCandidate}
                    disabled={busy || plan.candidates.length >= 10}
                    onChange={(e) => setNewCandidate(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        addCandidate(newCandidate);
                      }
                    }}
                  />
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busy || plan.candidates.length >= 10 || !newCandidate.trim()}
                    onClick={() => addCandidate(newCandidate)}
                  >
                    添加候选
                  </button>
                </div>
                <div className="ins-quick-adds">
                  {QUICK_CANDIDATES.filter(
                    (q) => !plan.candidates.includes(q.ip)
                  ).map((q) => (
                    <button
                      key={q.ip}
                      type="button"
                      className="btn btn-sm"
                      disabled={busy || plan.candidates.length >= 10}
                      onClick={() => addCandidate(q.ip)}
                    >
                      + {q.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="ins-fields">
                <label>
                  采样间隔（分钟）
                  <input
                    disabled={busy}
                    type="number"
                    min={1}
                    max={1440}
                    value={plan.minutes}
                    onChange={(e) =>
                      P({ ...plan, minutes: Number(e.target.value) })
                    }
                  />
                </label>
                <label>
                  连续劣化次数（2–10）
                  <input
                    disabled={busy}
                    type="number"
                    min={2}
                    max={10}
                    value={plan.count}
                    onChange={(e) =>
                      P({ ...plan, count: Number(e.target.value) })
                    }
                  />
                </label>
                <label>
                  最小延迟优势（ms）
                  <input
                    disabled={busy}
                    type="number"
                    min={1}
                    max={1000}
                    value={plan.gain}
                    onChange={(e) =>
                      P({ ...plan, gain: Number(e.target.value) })
                    }
                  />
                </label>
                <label>
                  切换冷却（分钟）
                  <input
                    disabled={busy}
                    type="number"
                    min={1}
                    max={1440}
                    value={plan.cooldown}
                    onChange={(e) =>
                      P({ ...plan, cooldown: Number(e.target.value) })
                    }
                  />
                </label>
                <label>
                  最低成功率阈值（%）
                  <input
                    disabled={busy}
                    type="number"
                    min={50}
                    max={100}
                    value={plan.min_success_rate}
                    onChange={(e) =>
                      P({ ...plan, min_success_rate: Number(e.target.value) })
                    }
                  />
                </label>
                <label>
                  最大延迟上限（ms）
                  <input
                    disabled={busy}
                    type="number"
                    min={20}
                    max={2000}
                    value={plan.max_latency_ms}
                    onChange={(e) =>
                      P({ ...plan, max_latency_ms: Number(e.target.value) })
                    }
                  />
                </label>
                <label>
                  每日自动切换上限（次）
                  <input
                    disabled={busy}
                    type="number"
                    min={1}
                    max={50}
                    value={plan.max_switches_per_day}
                    onChange={(e) =>
                      P({
                        ...plan,
                        max_switches_per_day: Number(e.target.value),
                      })
                    }
                  />
                </label>
                <label className="ins-check-row">
                  <input
                    type="checkbox"
                    disabled={busy}
                    checked={plan.auto_recover_primary}
                    onChange={(e) =>
                      P({ ...plan, auto_recover_primary: e.target.checked })
                    }
                  />
                  <span>原主 DNS 恢复后逐步切回</span>
                </label>
              </div>

              <div className="panel-sub">
                {plan.mode === "auto"
                  ? "管理员模式下自动调整静态 DNS 顺序，切换前保存快照，并严格受冷却时间与每日切换次数上限保护；检测到代理/TUN/DoH 时暂停自动修改。"
                  : plan.mode === "recommend"
                    ? "默认只通过通知和面板给出最优建议，绝不私自修改系统网卡设置。"
                    : "仅在手动点击「立即探测全部候选」时记录数据，不启用后台周期监测。"}
              </div>
              <button
                className="btn btn-primary"
                disabled={busy || !dirty}
                onClick={() => void run(true, false, windowHours)}
              >
                保存本网络策略
              </button>
            </section>

            {/* Switch Before/After Ledger + Multi-Candidate Recent Samples */}
            <section className="panel">
              <h2 className="panel-title">
                切换记录与效果对比 · {switches.length}
              </h2>
              {switches.length > 0 ? (
                <div className="ins-switch-list">
                  {switches.slice(0, 12).map((sw, idx) => (
                    <div key={idx} className="ins-switch-item">
                      <div className="ins-switch-top">
                        <span className="mono">
                          {sw.fromIp} ({latency(sw.fromMs)}) →{" "}
                          <strong>
                            {sw.toIp} ({latency(sw.toMs)})
                          </strong>
                        </span>
                        <span
                          className={`pill ${
                            sw.recoveredPrimary ? "pill-positive" : "pill-accent"
                          }`}
                        >
                          {sw.recoveredPrimary ? "原主恢复" : "自动切换"}
                        </span>
                      </div>
                      <div className="panel-sub">
                        {new Date(sw.time * 1000).toLocaleString("zh-CN", {
                          month: "numeric",
                          day: "numeric",
                          hour: "2-digit",
                          minute: "2-digit",
                        })}{" "}
                        · {sw.reason}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="panel-sub">
                  尚未发生自动切换事件。开启「自动切换」且满足连续劣化阈值后，将在此记录切换前后延迟对比与恢复原因。
                </p>
              )}

              <h2 className="panel-title" style={{ marginTop: 8 }}>
                最近采样记录 · {data.profile.rows.length}
              </h2>
              <div className="ins-history">
                {data.profile.rows.slice(0, 40).map((x, i) => (
                  <div key={i} className="ins-sample-row" title={x.details}>
                    <span className="mono">
                      {new Date(x.time * 1000).toLocaleString("zh-CN", {
                        month: "numeric",
                        day: "numeric",
                        hour: "2-digit",
                        minute: "2-digit",
                      })}
                    </span>
                    <span className="ins-sample-vals mono">
                      {x.skipped
                        ? "已跳过（加密/防泄漏锁）"
                        : plan.candidates
                            .map((ip) => `${ip}: ${latency(rowLatency(x, ip, plan))}`)
                            .join(" · ")}
                    </span>
                  </div>
                ))}
              </div>
              {!data.profile.rows.length && (
                <p className="panel-sub">
                  还没有样本，点击「立即探测全部候选」开始累积本网络质量基线。
                </p>
              )}
            </section>
          </div>
        </>
      )}
    </div>
  );
}
