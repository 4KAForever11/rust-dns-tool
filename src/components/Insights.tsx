import { useState, useEffect } from "react";
async function invoke<T>(cmd: string, args: Record<string, unknown>) {
  return (await import("@tauri-apps/api/core")).invoke<T>(cmd, args);
}
import type { AppProcessSummary } from "../types/dns";
import "./insights.css";

type Trace = {
  route: string;
  timings?: { name: string; ms: number; result?: string }[];
  actual: string | null;
  steps: { name: string; source: string; result: string; ms: number }[];
};
export function TraceView({ apps }: { apps: AppProcessSummary[] }) {
  const [domain, D] = useState("github.com"),
    [v6, V] = useState(false),
    [draft, F] = useState(""),
    [process, P] = useState(""),
    [sim, S] = useState(false);
  const [data, R] = useState<Trace>(),
    [error, E] = useState(""),
    [busy, B] = useState(false);
  async function query() {
    B(true);
    E("");
    R(undefined);
    try {
      R(
        await invoke<Trace>("trace_path", {
          domain,
          v6,
          draft,
          process: sim ? process : "",
          live: !sim,
        }),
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
        <h1 className="page-title">解析追踪</h1>
        <div className="route-seg">
          {["实测查询", "规则模拟器"].map((x, i) => (
            <button
              key={x}
              disabled={busy}
              className={sim === !!i ? "active" : ""}
              onClick={() => {
                S(!!i);
                R(undefined);
                E("");
              }}
            >
              {x}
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
            {busy ? "分析中…" : sim ? "模拟规则" : "开始追踪"}
          </button>
        </div>
        {sim && (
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
          {sim
            ? "只读取当前配置和缓存。草稿不会保存，也不会发出 DNS 查询。"
            : "优先使用 RustDNS 本地代理。检测到系统代理、TUN 或网卡直查失败时，公网域名使用阿里或 Google DoH。规则推演单独计时。"}
        </div>
      </form>
      {error && <div role="alert">{error}</div>}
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
              <h2 className="panel-title">代理规则推演</h2>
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
  minutes: number;
  count: number;
  cooldown: number;
  gain: number;
};
type Quality = {
  route: string;
  network: string;
  key: string;
  current: string;
  profile: {
    plan: Plan;
    message: string;
    rows: {
      skipped?:boolean; details?: string;
      time: number;
      primary: number | null;
      backup: number | null;
    }[];
  };
};
const latency = (n: number | null) => (n === null ? "无有效应答" : n + " ms");
export function QualityView({ adapter }: { adapter: string }) {
  const [data, R] = useState<Quality>(),
    [plan, P] = useState<Plan>(),
    [busy, B] = useState(false),
    [err, E] = useState("");
  async function run(save = false, probe = false) {
    B(true);
    E("");
    try {
      const x = await invoke<Quality>("quality", {
        adapter,
        key: data?.key ?? "",
        plan: save ? plan : null,
        probe,
      });
      R(x);
      P(x.profile.plan);
    } catch (e) {
      E(String(e));
    } finally {
      B(false);
    }
  }
  useEffect(() => {
    void run();
  }, []);
  const dirty = JSON.stringify(plan) !== JSON.stringify(data?.profile.plan);
  return (
    <div className="sheet-inner insights">
      <div className="panel-head">
        <h1 className="page-title">智能优选</h1>
        <button className="btn" disabled={busy} onClick={() => void run()}>
          刷新网络
        </button>
      </div>
      {err && <div role="alert">{err}</div>}
      {data && plan && (
        <>
          <section className="panel">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">
                  {data.network === adapter
                    ? adapter
                    : data.network + " · " + adapter}
                </h2>
                <div className="panel-sub">
                  当前 IPv4 DNS　{data.current || "未知"}
                  <br />
                  {data.route}
                </div>
              </div>
              <button
                disabled={busy || dirty}
                onClick={() => void run(false, true)}
                className="btn btn-primary"
              >
                {busy ? "处理中…" : "立即测速"}
              </button>
            </div>
            <strong className="ins-answer">
              {data.profile.message ||
                "保存主备地址后开始测速，手动测速不会修改网卡。"}
            </strong>
            {data.profile.rows[0]?.details && (
              <div className="panel-sub" style={{ lineHeight: 1.8 }}>
                {data.profile.rows[0].details}
              </div>
            )}
          </section>
          <div className="overview-grid">
            <section className="panel">
              <h2 className="panel-title">本网络策略</h2>
              <div className="route-seg">
                {["manual", "recommend", "auto"].map((m, i) => (
                  <button
                    key={m}
                    disabled={busy}
                    className={plan.mode === m ? "active" : ""}
                    onClick={() => P({ ...plan, mode: m })}
                  >
                    {["手动", "智能推荐", "全自动"][i]}
                  </button>
                ))}
              </div>
              <div className="ins-fields">
                {(
                  [
                    "primary",
                    "backup",
                    "minutes",
                    "count",
                    "gain",
                    "cooldown",
                  ] as const
                ).map((k, i) => (
                  <label key={k}>
                    {
                      [
                        "主 DNS",
                        "备用 DNS",
                        "间隔（分钟）",
                        "连续次数（2–10）",
                        "最小优势（ms）",
                        "冷却（分钟）",
                      ][i]
                    }
                    <input
                      disabled={busy}
                      type={i < 2 ? "text" : "number"}
                      value={plan[k]}
                      onChange={(e) =>
                        P({
                          ...plan,
                          [k]: i < 2 ? e.target.value : Number(e.target.value),
                        })
                      }
                    />
                  </label>
                ))}
              </div>
              <div className="panel-sub">
                通过系统路由向主备 DNS 查询 example.com，必要时重试
                www.baidu.com 和 TCP。代理活跃或两台均无应答时另测阿里和 Google
                DoH，不参与切换。更换地址会清空采样。
              </div>
              <div className="panel-sub">
                {plan.mode === "auto"
                  ? "管理员模式下自动调整静态主备顺序，切换前保存快照。遇到代理、DoH、VPN 或场景冲突时暂停。"
                  : plan.mode === "recommend"
                    ? "运行期间定期检测，通过 Windows 通知建议，不改网卡。"
                    : "仅手动测速，需要切换时请使用测速页。"}
              </div>
              <button
                className="btn btn-primary"
                disabled={busy || !dirty}
                onClick={() => void run(true)}
              >
                保存本网络策略
              </button>
            </section>
            <section className="panel">
              <h2 className="panel-title">
                质量记录 · {data.profile.rows.length}
              </h2>
              <div className="ins-history">
                <div>
                  <b>本地时间</b>
                  <b>主 DNS</b>
                  <b>备用</b>
                </div>
                {data.profile.rows.map((x, i) => (
                  <div key={i} title={x.details}>
                    <span>
                      {new Date(x.time * 1000).toLocaleString("zh-CN", {
                        month: "numeric",
                        day: "numeric",
                        hour: "2-digit",
                        minute: "2-digit",
                      })}
                    </span>
                    <span>{x.skipped?"已跳过":latency(x.primary)}</span>
                    <span>{x.skipped?"已跳过":latency(x.backup)}</span>
                  </div>
                ))}
              </div>
              {!data.profile.rows.length && (
                <p className="panel-sub">
                  还没有样本，点击「立即测速」开始比较。
                </p>
              )}
            </section>
          </div>
        </>
      )}
    </div>
  );
}
