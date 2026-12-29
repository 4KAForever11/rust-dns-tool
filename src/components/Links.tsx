import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { AdapterInfo, DnsPreset } from "../types/dns";
import "./links.css";

type Props = {
  visible: boolean;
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
  ms: number | null;
  ttl: number;
  status: number;
};
type Hop = {
  ip: string;
  org: string;
  n: number;
  ok: number;
  min: number;
  max: number;
  sum: number;
  diff: number;
  last: number;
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
type Load = { idle: number; loaded: number; grade: string; bytes: number };
type Gateway = { guid: string; ip: string; mac: string; ssid: string };
const split = (s: string) =>
  s
    .toLowerCase()
    .split(/[\s,，]+/)
    .filter(Boolean);
const tabs = ["场景加速", "连续路由追踪", "网络体检与调优"];
const ms = (v: number) => v.toFixed(1);
function initial() {
  try {
    return JSON.parse(localStorage.getItem("link.scene") || "null") as Record<
      string,
      string
    > | null;
  } catch {
    return null;
  }
}
export function Links({
  visible,
  adapter,
  admin,
  elevate,
  presets,
  alert,
  request,
}: Props) {
  const [tab, select] = useState(0);
  const [cfg, setCfg] = useState(
    () =>
      initial() ?? { apps: "", domains: "", background: "", upstream: "auto" },
  );
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [host, setHost] = useState("1.1.1.1");
  const [hops, setHops] = useState<Hop[]>([]);
  const [round, setRound] = useState(0);
  const [resolved, setResolved] = useState("");
  const [running, setRunning] = useState(false);
  const token = useRef(0);
  const [task, setTask] = useState("");
  const [inspection, setInspection] = useState<Inspection | null>(null);
  const [mtu, setMtu] = useState("");
  const [load, setLoad] = useState<Load | null>(null);
  const [domestic, setDomestic] = useState(true);
  const [watch, setWatch] = useState(false);
  const [arp, setArp] = useState("");
  const [warning, setWarning] = useState("");
  const [notice, setNotice] = useState("");
  const ref = useRef(adapter?.guid);
  ref.current = adapter?.guid;
  const notify = useRef(alert);
  notify.current = alert;
  useEffect(() => {
    setInspection(null);
    setMtu("");
    setNotice("");
    setArp("");
    setWarning("");
  }, [adapter?.guid]);
  useEffect(() => {
    if (!watch || !adapter) return;
    let live = true,
      timer: number;
    async function check() {
      try {
        const g = await invoke<Gateway>("gateway", { index: adapter!.ifIndex });
        if (!live) return;
        if (!g.mac || !g.ip || g.guid !== adapter!.guid) {
          setArp("等待网关邻居记录");
          return;
        }
        const key = ["gateway", g.guid, g.ssid, g.ip].join("/");
        const prev = localStorage.getItem(key);
        setArp(g.ip + " · " + g.mac);
        if (prev && prev !== g.mac) {
          const msg =
            "网关 MAC 变化 · " +
            prev +
            " → " +
            g.mac +
            "，请核实路由器或 ARP 异常";
          setWarning(msg);
          notify.current(msg);
        }
        localStorage.setItem(key, g.mac);
      } catch (e) {
        if (live) setArp(String(e));
      } finally {
        if (live) timer = window.setTimeout(check, 10000);
      }
    }
    void check();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [watch, adapter?.guid, adapter?.ifIndex]);
  useEffect(() => {
    if (!visible) return;
    let live = true;
    const read = () =>
      void invoke<string>("boost", { action: "status" })
        .then((v) => {
          if (live) setStatus(v);
        })
        .catch(() => {});
    read();
    const timer = setInterval(read, 2000);
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, [visible]);
  function stop() {
    token.current++;
    setRunning(false);
  }
  useEffect(() => {
    if (!visible) stop();
  }, [visible]);
  useEffect(() => {
    if (request) {
      select(1);
      setHost(request.host); setMtu('');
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
        for (let start = 1; start <= 30; start += 4) {
          const [ip, batch] = await invoke<[string, Echo[]]>("hop_batch", {
            host: dest,
            start,
          });
          if (id !== token.current) return;
          dest = ip;
          setResolved(ip);
          for (const e of batch) {
            let h = map.get(e.ttl);
            if (!h || (e.ip && h.ip && e.ip !== h.ip))
              h = {
                ip: "",
                org: "",
                n: 0,
                ok: 0,
                min: Infinity,
                max: 0,
                sum: 0,
                diff: 0,
                last: 0,
              };
            h.n++;
            if (e.ms !== null && e.ip) {
              h.ip = e.ip;
              h.org = e.org;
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
          if (end) for (const k of map.keys()) if (k > end.ttl) map.delete(k);
          setHops([...map.values()].map((v) => ({ ...v })));
          if (end) break;
          await new Promise((r) => setTimeout(r, 100));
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
  function scene() {
    void run("更新场景", async () => {
      const obj = {
        apps: split(cfg.apps),
        domains: split(cfg.domains),
        background: split(cfg.background),
        upstream: cfg.upstream,
      };
      if (
        !status &&
        [...obj.apps, ...obj.background].some((a) => !a.endsWith(".exe"))
      )
        throw Error("请使用完整的 .exe 进程名");
      const result = await invoke<string>("boost", {
        action: status ? "stop" : "start",
        scene: obj,
      });
      setStatus(result);
      localStorage.setItem("link.scene", JSON.stringify(cfg));
    });
  }
  function inspect(action: string) {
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
    void run("读取网卡", async () => {
      const res = await invoke<Inspection>("stack", {
        action,
        index: adapter.ifIndex,
        guid: adapter.guid,
      });
      if (ref.current === adapter.guid) {
        setInspection(res);
        setNotice(
          action === "inspect"
            ? ""
            : action === "restore"
              ? "快照已恢复"
              : "已写入并核对，快照已保存",
        );
      }
    });
  }
  if (!visible) return null;
  const blocked = !!task;
  return (
    <div className="sheet-inner links">
      <header className="line">
        <h1>链路工具</h1>
        <div className="tabs">
          {tabs.map((v, i) => (
            <button
              key={v}
              className={"tab-btn" + (tab === i ? " active" : "")}
              onClick={() => {
                if (i !== tab) stop();
                select(i);
                setError("");
              }}
            >
              {v}
            </button>
          ))}
        </div>
      </header>
      {task && <small>{task}…</small>}
      {error && <p role="alert">{error}</p>}
      {tab === 0 && (
        <section className="panel">
          <div className="line">
            <h2>游戏与专注模式</h2>
            <button
              className="btn btn-primary"
              onClick={scene}
              disabled={blocked}
            >
              {status ? "停止并还原" : "开启进程监听"}
            </button>
          </div>
          <div className="band">
            {status || "监听未开启 · 需要本地代理运行才会调整解析策略"}
          </div>
          {(
            [
              ["apps", "触发进程", "game.exe, meeting.exe"],
              ["domains", "加速域名", "game.example.com, *.example.net"],
              ["background", "延后解析的后台进程（可选）", "updater.exe"],
            ] as const
          ).map(([k, label, placeholder]) => (
            <label key={k}>
              {label}
              <input
                disabled={!!status}
                value={cfg[k]}
                placeholder={placeholder}
                onChange={(e) => setCfg({ ...cfg, [k]: e.target.value })}
              />
            </label>
          ))}
          <label>
            加速上游
            <select
              disabled={!!status}
              value={cfg.upstream}
              onChange={(e) => setCfg({ ...cfg, upstream: e.target.value })}
            >
              <option value="auto">自动 · 优先低抖动、低延迟</option>
              <option value="default">沿用原上游</option>
              {presets.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>
          <small>
            用逗号分隔多个值。每 2
            秒检查一次，任一触发进程运行时，白名单域名启用
            StrictRace。自动模式参考既有测速，无合格样本时沿用原上游。已指定的应用上游优先。
          </small>
          <small>
            仅对能识别来源的后台 DNS 查询延后 250
            ms。全部触发进程退出后自动恢复，关闭 RustDNS 后停止监听。
          </small>
        </section>
      )}
      {tab === 1 && (
        <section className="panel">
          <div className="line">
            <input
              value={host}
              disabled={running}
              onChange={(e) => {setHost(e.target.value);setMtu('')}}
              placeholder="域名或 IPv4"
              aria-label="路由目标"
            />
            <button
              className="btn btn-primary"
              disabled={!host.trim()}
              onClick={() => (running ? stop() : void trace(host))}
            >
              {running ? "停止追踪" : "开始追踪"}
            </button>
          </div>
          <div className="band">
            {resolved || "等待目标"} · 第 {round} 轮 · IPv4 ICMP · 最多 30 跳
          </div>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  {[
                    "跳",
                    "地址 / 运营商",
                    "发送",
                    "丢包",
                    "最小",
                    "平均",
                    "最差",
                    "抖动",
                  ].map((s) => (
                    <th key={s}>{s}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {hops.map((h, i) => (
                  <tr key={i}>
                    <td>{i + 1}</td>
                    <td>
                      {h.ip || "*"}
                      <small>{h.org}</small>
                    </td>
                    <td>{h.n}</td>
                    <td>{ms((100 * (h.n - h.ok)) / h.n)}%</td>
                    <td>{h.ok ? ms(h.min) : "—"}</td>
                    <td>{h.ok ? ms(h.sum / h.ok) : "—"}</td>
                    <td>{h.ok ? ms(h.max) : "—"}</td>
                    <td>{h.ok > 1 ? ms(h.diff / (h.ok - 1)) : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <small>
            单位 ms，抖动取相邻回包延迟差的平均绝对值。中间跳可能限制 ICMP
            回显，单跳超时不能证明端到端丢包。地址改变时重置该跳，离开页面自动停止。
          </small>
        </section>
      )}

      {tab === 2 && (
        <>
          <section className="panel">
            <div className="line">
              <h2>{adapter?.name || "未选择网卡"} · 网卡体检</h2>
              <button
                disabled={!adapter || blocked}
                className="btn btn-primary"
                onClick={() => inspect("inspect")}
              >
                检测配置
              </button>
            </div>
            <small>
              检查 IPv4
              默认路由、节能以太网与中断调节。多个默认路由总跃点相同可能影响选路。
            </small>
            {inspection && (
              <>
                <div className="band">
                  MTU {inspection.mtu} ·{" "}
                  {inspection.routes.some((a, i, all) =>
                    all.some(
                      (b, j) =>
                        i !== j && a.metric === b.metric && a.name !== b.name,
                    ),
                  )
                    ? "发现等价默认路由"
                    : "未发现默认路由跃点冲突"}
                  {inspection.snapshot ? " · 已有恢复快照" : ""}
                </div>
                {inspection.routes.map((r, i) => (
                  <div key={i} className="line">
                    {r.name} · {r.gateway}
                    <strong>总跃点 {r.metric}</strong>
                  </div>
                ))}
                {inspection.items.length ? (
                  inspection.items.map((r) => (
                    <div className="line" key={r.key}>
                      {r.label || r.key}
                      <span>
                        {r.display || r.value} ·{" "}
                        {r.tunable ? "可关闭" : "仅查看"}
                      </span>
                    </div>
                  ))
                ) : (
                  <small>驱动未报告支持的高级选项。</small>
                )}
                <small>
                  关闭节能与中断调节可能增加功耗和 CPU
                  占用。修改前自动保存快照，不重启网卡，驱动可能需要重启后才生效。
                </small>
                <div className="line">
                  {notice}
                  <button
                    className="btn"
                    disabled={
                      blocked ||
                      (!inspection.snapshot &&
                        !inspection.items.some((r) => r.tunable))
                    }
                    onClick={() =>
                      admin
                        ? inspect(inspection.snapshot ? "restore" : "tune")
                        : elevate()
                    }
                  >
                    {!admin
                      ? "以管理员身份重启"
                      : inspection.snapshot
                        ? "恢复快照"
                        : "保存快照并调优"}
                  </button>
                </div>
              </>
            )}
          </section>
          <section className="panel">
            <div className="line">
              <h2>网关 MAC 监测</h2>
              <button
                className="btn"
                disabled={!adapter}
                onClick={() => setWatch(!watch)}
              >
                {watch ? "停止监测" : "开启监测"}
              </button>
            </div>
            <small>
              每 10 秒检查所选网卡。网关 MAC
              变化也可能来自路由器更换或切换网络。
            </small>
            {watch && <div className="band">{arp || "等待网关数据"}</div>}
            {warning && <div role="alert">{warning}</div>}
          </section>
          <section className="panel">
            <h2>路径 MTU 检测</h2>
            <div className="line">
              <input
                aria-label="PMTU 目标"
                value={host}
                onChange={(e) => {
                  setHost(e.target.value);
                  setMtu("");
                }}
                disabled={blocked}
              />
              <button
                className="btn"
                disabled={blocked || !host.trim()}
                onClick={() =>
                  void run("探测路径", async () => {
                    setMtu("");
                    const r = await invoke<{ ip: string; verdict: string }>(
                      "link_check",
                      { host },
                    );
                    setMtu(r.ip + " · " + r.verdict);
                  })
                }
              >
                检测 PMTU
              </button>
            </div>
            <small>
              按系统路由发送禁止分片的 IPv4 探测包，不修改网卡 MTU。
            </small>
            {mtu && <div className="band">{mtu}</div>}
          </section>
          <section className="panel">
            <h2>缓冲膨胀 · 下行</h2>
            <small>
              通过系统路由直连测试节点，4 路并发下载，最多约 64 MiB。按 TCP
              建连延迟中位数的增幅评估 A+ 至 F，未必能跑满带宽。
            </small>
            <div className="line">
              <select
                value={String(domestic)}
                disabled={blocked}
                onChange={(e) => {
                  setDomestic(e.target.value === "true");
                  setLoad(null);
                }}
              >
                <option value="true">阿里云镜像站</option>
                <option value="false">Cloudflare</option>
              </select>
              <button
                className="btn"
                disabled={blocked}
                onClick={() =>
                  void run("先测空载，再测下载负载", async () => {
                    setLoad(null);
                    setLoad(await invoke<Load>("load_test", { domestic }));
                  })
                }
              >
                开始负载测试
              </button>
            </div>
            {load && (
              <div className="band">
                <strong>{load.grade}</strong> · 空载 {ms(load.idle)} ms · 负载{" "}
                {ms(load.loaded)} ms · 变化 {ms(load.loaded - load.idle)} ms ·{" "}
                {ms(load.bytes / 1048576)} MiB
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
