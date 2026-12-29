import { useEffect, useState, useCallback } from "react";
import { invoke } from "@tauri-apps/api/core";
import { ShieldAlert, ShieldCheck, RefreshCw } from "lucide-react";
import "./links.css";
import "./risk.css";
type Snapshot = {
  enabled: boolean;
  armed: boolean;
  days: number;
  syncing: boolean;
  rules: number;
  problem: string;
  privacy: string;
  tags: Record<string, string>;
  feeds: { name: string; updated: number; count: number; error: string }[];
  alerts: {
    app: string;
    time: number;
    reason: string;
    action: string;
    high: boolean;
  }[];
  profiles: {
    app: string;
    domains: number;
    hourly: number;
    recent: number;
    connections: number;
    countries: string[];
    ports: number[];
    asns: number[];
  }[];
};
const clock = (n: number) =>
  new Date(n * 1000).toLocaleString("zh-CN", { hour12: false });
const name = (s: string) => s.split(/[\\/]/).pop();
export function Risk({
  visible,
  admin,
  elevate,
  tags,
  toast,
}: {
  visible: boolean;
  admin: boolean;
  elevate: () => void;
  tags: (v: Record<string, string>) => void;
  toast: (kind: "err", s: string) => void;
}) {
  const [view, set] = useState<Snapshot>(),
    [error, fail] = useState(""),
    [busy, lock] = useState(false),
    [filter, search] = useState(""),
    [days, choose] = useState(Number(localStorage.getItem("risk.days")) || 14);
  const enabled = !!view?.enabled;
  const refresh = useCallback(async () => {
    const v = await invoke<Snapshot>("risk_view");
    if (v) {
      set(v);
      tags(v.tags);
      if (v.enabled) choose(v.days);
    }
  }, [tags]);
  useEffect(() => {
    const sub = import("@tauri-apps/api/event")
      .then(({ listen }) =>
        listen<string>("risk-notice", (e) => toast("err", e.payload)),
      )
      .catch(() => undefined);
    return () => {
      void sub.then((f) => f?.());
    };
  }, [toast]);
  useEffect(() => {
    let live = true;
    async function init() {
      try {
        if (localStorage.getItem("risk.monitor") === "on" && live)
          await invoke("risk_set", {
            enabled: true,
            armed: false,
            days: Number(localStorage.getItem("risk.days")) || 14,
          });
        if (live) await refresh();
      } catch (e) {
        if (live && localStorage.getItem("risk.monitor") === "on")
          fail(String(e));
      }
    }
    void init();
    return () => {
      live = false;
    };
  }, [refresh]);
  useEffect(() => {
    if (!visible && !enabled) return;
    const tick = () => void refresh().catch((e) => fail(String(e)));
    tick();
    const timer = setInterval(tick, 3000);
    return () => clearInterval(timer);
  }, [enabled, visible, refresh]);
  async function run(cmd: string, args?: Record<string, unknown>) {
    lock(true);
    fail("");
    try {
      await invoke(cmd, args);
      if (args) {
        localStorage.setItem("risk.monitor", args.enabled ? "on" : "off");
        localStorage.setItem("risk.days", String(args.days));
        choose(Number(args.days));
      }
      await refresh();
    } catch (e) {
      fail(String(e));
    } finally {
      lock(false);
    }
  }
  if (!visible) return null;
  const toggle = (enabled: boolean, armed = false, d = days) =>
    void run("risk_set", { enabled, armed, days: d });
  const list =
    view?.profiles.filter((p) =>
      p.app.toLowerCase().includes(filter.toLowerCase()),
    ) ?? [];
  return (
    <div className="sheet-inner links risk">
      <header className="line">
        <h1>威胁与行为</h1>
        <button
          className={enabled ? "btn" : "btn btn-primary"}
          disabled={busy}
          onClick={() => toggle(!enabled)}
        >
          {enabled ? "关闭监测" : "开启监测"}
        </button>
      </header>
      {error && <p role="alert">{error}</p>}
      <section className="panel">
        <div className="line">
          <h2>
            {enabled ? <ShieldCheck /> : <ShieldAlert />}
            {view?.armed
              ? "自动拦截已开启"
              : enabled
                ? "监测中 · 仅告警"
                : "监测未开启"}
          </h2>
          {enabled &&
            (admin ? (
              <button
                className="btn"
                disabled={busy}
                onClick={() => toggle(true, !view?.armed)}
              >
                {view?.armed ? "停止拦截并释放规则" : "开启本次自动拦截"}
              </button>
            ) : (
              <button className="btn" onClick={elevate}>
                以管理员身份重启
              </button>
            ))}
        </div>
        <small>
          监测会定期下载三份公开情报，在本机匹配 DNS 日志和出站 TCP
          连接。仅完整历史模式保存连接统计。监测随软件启动恢复，自动拦截每次需手动开启。
        </small>
        {enabled && (
          <div className="band">
            未验证签名的进程命中恶意域名、IP 或首次访问高风险 ASN
            时告警。自动拦截限于可归属的代理域名查询及程序访问指定 IP
            的新连接。已建立的连接不会断开。当前有 {view?.rules} 条临时规则。
          </div>
        )}
        <div className="line">
          <h2>情报源</h2>
          <button
            className="btn"
            disabled={!enabled || busy || view?.syncing}
            onClick={() => void run("risk_sync")}
          >
            <RefreshCw size={14} />
            {view?.syncing ? "正在同步" : "立即同步"}
          </button>
        </div>
        <div className="sources">
          {view?.feeds.map((f) => (
            <div key={f.name}>
              <small>{f.name}</small>
              <b>{f.count.toLocaleString()}</b>
              <small>{f.updated ? clock(f.updated) : "尚未同步"}</small>
              {f.error && <small role="alert">{f.error}</small>}
            </div>
          ))}
        </div>
        <small>
          每 8
          小时更新，失败后每小时重试。关闭监测会清除本次告警并释放自动规则。
        </small>
        {view?.problem && <small role="alert">{view.problem}</small>}
      </section>
      <section className="panel">
        <h2>本次告警 · {view?.alerts.length || 0}</h2>
        {view?.alerts.length ? (
          <div className="risk-alerts">
            {view.alerts.map((a, i) => (
              <div key={i} className={"band" + (a.high ? " high" : "")}>
                <div className="line">
                  <strong title={a.app}>
                    {a.action} · {name(a.app)}
                  </strong>
                  <small>{clock(a.time)}</small>
                </div>
                {a.reason}
              </div>
            ))}
          </div>
        ) : (
          <small>
            {enabled
              ? "暂未发现情报命中或行为漂移。"
              : "开启监测后在这里查看告警和拦截结果。"}
          </small>
        )}
      </section>
      <section className="panel">
        <div className="line">
          <h2>进程画像 · {list.length}</h2>
          <input
            placeholder="筛选进程或路径"
            value={filter}
            onChange={(e) => search(e.target.value)}
          />
          <select
            aria-label="基线周期"
            value={days}
            disabled={busy}
            onChange={(e) =>
              toggle(enabled, !!view?.armed, Number(e.target.value))
            }
          >
            {[7, 14, 30].map((d) => (
              <option key={d} value={d}>
                近 {d} 天
              </option>
            ))}
          </select>
        </div>
        <small>
          基线不计当前小时，受历史保留天数限制。积累至少 10
          个连接样本后，短时高频访问新国家、ASN 或端口会触发漂移告警。
        </small>
        {list.length ? (
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  {[
                    "进程",
                    "域名数",
                    "查询/小时",
                    "近 5 分钟查询",
                    "连接样本",
                    "ASN",
                    "国家/地区",
                    "端口",
                  ].map((s) => (
                    <th key={s}>{s}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {list.map((p) => (
                  <tr key={p.app}>
                    <td title={p.app}>{name(p.app)}</td>
                    <td>{p.domains}</td>
                    <td>{p.hourly}</td>
                    <td>{p.recent}</td>
                    <td>{p.connections}</td>
                    {[p.asns, p.countries, p.ports].map((vs, i) => (
                      <td key={i} title={vs.join(", ")}>
                        {vs.slice(0, 3).join(", ") || "—"}
                        {vs.length > 3 ? " …" : ""}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <small>
            {!enabled
              ? "开启监测后载入本机历史。"
              : view?.privacy && view.privacy !== "full"
                ? "隐私设置已关闭明细记录，暂停建立画像。"
                : filter
                  ? "没有匹配的进程。"
                  : "正在等待可归属的 DNS 查询或历史连接样本。"}
          </small>
        )}
      </section>
      <section className="panel">
        <h2>本地 MCP 工具</h2>
        <small>
          在可信客户端中选择命令行版程序，参数填 <code>mcp</code>
          。通过标准输入输出读取最新入库日志和进程画像，或主动发起 DNS
          对比和路由追踪。客户端可以看到所请求的本机数据。
        </small>
      </section>
    </div>
  );
}
