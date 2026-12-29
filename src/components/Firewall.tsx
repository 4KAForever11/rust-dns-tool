import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { ShieldCheck, ShieldOff, Radio } from "lucide-react";
import { createPortal } from "react-dom";
import "./firewall.css";

type Row = {
  path: string;
  pid: number;
  instance: string;
  ip: string;
  port: number;
  signed: boolean;
  country: string | null;
  asn: number | null;
  org: string;
  domain: string | null;
};
type Rule = { path: string; target: string };
type Options = {
  enabled: boolean;
  ask: boolean;
  rules: Rule[];
  allowed: string[];
};
const empty: Options = { enabled: false, ask: true, rules: [], allowed: [] };
const key = "firewall-v1";
const id = (r: Rule) => r.path.toLowerCase() + "|" + r.target;
const name = (path: string) => path.split("\\").pop();
const targetName = (v: string) => (v === "*" ? "所有出站连接" : v);
function read(): Options {
  try {
    const data = JSON.parse(localStorage.getItem(key) || "null");
    if (Array.isArray(data?.rules) && Array.isArray(data?.allowed)) return data;
  } catch {}
  return empty;
}
const countryNames = new Intl.DisplayNames(["zh-CN"], { type: "region" });
const country = (v: string | null) =>
  v && /^[A-Z]{2}$/.test(v) ? countryNames.of(v) + " · " + v : "未知地区";
export function Firewall({
  visible,
  admin,
  elevate,
}: {
  visible: boolean;
  admin: boolean | undefined;
  elevate: () => void;
}) {
  const [options, setOptions] = useState(read);
  const [active, setActive] = useState<Record<string, number>>({});
  const [rows, setRows] = useState<Row[]>([]);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [scanError, setScanError] = useState("");
  const [search, setSearch] = useState("");
  const [direct, setDirect] = useState(false);
  const [onlyUnsigned, setOnlyUnsigned] = useState(false);
  const [path, setPath] = useState("");
  const [target, setTarget] = useState("*");
  const [once, setOnce] = useState<string[]>([]);
  const [pending, setPending] = useState<Row[]>([]);
  const [stamp, setStamp] = useState("");
  const [limit, setLimit] = useState(50);
  const restored = useRef(false);
  const scanning = useRef<Promise<Row[]> | null>(null);
  const { enabled, ask, rules, allowed } = options;
  function save(change: Partial<Options>) {
    const next = { ...options, ...change };
    localStorage.setItem(key, JSON.stringify(next));
    setOptions(next);
  }
  async function run(fn: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    setMessage("");
    try {
      await fn();
    } catch (e) {
      setMessage(String(e));
    } finally {
      setBusy(false);
    }
  }
  async function restore() {
    const applied: Record<string, number> = {};
    const failures: string[] = [];
    for (const r of rules) {
      try {
        applied[id(r)] = await invoke<number>("fw_rule", { ...r, add: true });
      } catch (e) {
        failures.push(name(r.path) + " · " + String(e));
      }
    }
    setActive(applied);
    setMessage(failures.join(" / "));
  }
  useEffect(() => {
    if (!admin || !enabled || restored.current) return;
    restored.current = true;
    if (rules.length) void run(restore);
  }, [admin, enabled]);
  useEffect(() => {
    if (!enabled) return;
    let live = true,
      timer: number;
    async function scan() {
      try {
        const job = invoke<Row[]>("fw_scan");
        scanning.current = job;
        const results = await job;
        if (!live) return;
        setRows(results);
        setStamp(new Date().toLocaleTimeString());
        setScanError("");
        setPending((prev) => {
          const current = new Set(results.map((r) => r.instance));
          const unseen = results.filter(
            (r) => !r.signed && !prev.some((p) => p.instance === r.instance),
          );
          return [
            ...new Map(
              [...prev.filter((r) => current.has(r.instance)), ...unseen].map(
                (r) => [r.instance, r],
              ),
            ).values(),
          ].slice(-100);
        });
      } catch (e) {
        if (live) setScanError(String(e));
      } finally {
        if (live) timer = window.setTimeout(scan, 2500);
      }
    }
    const first = window.setTimeout(scan, 10);
    return () => {
      live = false;
      window.clearTimeout(first);
      window.clearTimeout(timer);
    };
  }, [enabled]);
  async function stop() {
    save({ enabled: false });
    restored.current = false;
    await scanning.current?.catch(() => {});
    await invoke("fw_reset");
    setRows([]);
    setPending([]);
    setOnce([]);
    setActive({});
    setStamp("");
    setScanError("");
  }
  function apply(r: Rule) {
    if (!admin || !enabled || busy) return;
    if (
      !window.confirm(
        "禁止 " +
          r.path +
          " 访问 " +
          targetName(r.target) +
          "？规则将保存，下次启用防火墙时自动恢复。",
      )
    )
      return;
    void run(async () => {
      const count = await invoke<number>("fw_rule", { ...r, add: true });
      setActive((old) => ({ ...old, [id(r)]: count }));
      save({
        rules: [r, ...rules.filter((t) => id(t) !== id(r))],
        allowed:
          r.target === "*" ? allowed.filter((x) => x !== r.path) : allowed,
      });
    });
  }
  function remove(r: Rule) {
    void run(async () => {
      await invoke("fw_rule", { ...r, add: false });
      setActive((old) => {
        const next = { ...old };
        delete next[id(r)];
        return next;
      });
      save({ rules: rules.filter((t) => id(t) !== id(r)) });
      setPending((prev) => prev.filter((x) => x.path !== r.path));
    });
  }
  const prompt =
    enabled &&
    ask &&
    pending.find(
      (r) =>
        !allowed.includes(r.path) &&
        !once.includes(r.instance) &&
        !rules.some(
          (t) =>
            t.target === "*" && t.path.toLowerCase() === r.path.toLowerCase(),
        ),
    );
  const matches = rows.filter(
    (r) =>
      (!onlyUnsigned || !r.signed) &&
      (!direct || !r.domain) &&
      [r.path, r.pid, r.ip, r.domain, country(r.country), r.org, "AS" + r.asn]
        .join(" ")
        .toLowerCase()
        .includes(search.toLowerCase().trim()),
  );
  function decision(r: Row, always: boolean) {
    if (always) save({ allowed: [...allowed, r.path] });
    else setOnce((v) => [...v, r.instance]);
    setPending((v) => v.filter((p) => p.instance !== r.instance));
  }
  return (
    <>
      {prompt &&
        createPortal(
          <aside role="status" className="fw-prompt">
            <strong>首次发现联网 · 未验证签名</strong>
            <div>{prompt.path}</div>
            <small>
              PID {prompt.pid} → {prompt.ip} · {country(prompt.country)}
              <br />
              已观察到连接，禁止后限制后续出站。
            </small>
            <div className="fw-line">
              <button
                disabled={busy}
                className="btn"
                onClick={() => decision(prompt, false)}
              >
                仅本次进程
              </button>
              <button
                className="btn"
                disabled={busy}
                onClick={() => decision(prompt, true)}
              >
                始终允许
              </button>
              <button
                className="btn btn-danger"
                disabled={busy}
                onClick={() =>
                  admin ? apply({ path: prompt.path, target: "*" }) : elevate()
                }
              >
                {admin ? "永久禁止" : "提权后管理"}
              </button>
            </div>
            {message && <small>{message}</small>}
          </aside>,
          document.body,
        )}
      {visible && (
        <div className="sheet-inner fw">
          <header className="fw-line">
            <h1>进程防火墙</h1>
            <button
              className="btn btn-primary"
              disabled={busy || admin === undefined}
              onClick={() =>
                enabled ? void run(stop) : save({ enabled: true })
              }
            >
              {enabled ? <ShieldOff size={16} /> : <ShieldCheck size={16} />}
              {enabled ? "关闭并释放规则" : "开启监测"}
            </button>
          </header>
          <section className="panel">
            <div className="fw-line">
              <strong>
                <Radio size={15} />{" "}
                {enabled ? (admin ? "防火墙已开启" : "只读监测") : "未开启"}
              </strong>
              <span>
                {rows.length} 个 TCP 端点　·　{Object.keys(active).length}{" "}
                条生效规则 {enabled && stamp && " · " + stamp}
              </span>
              <label>
                <input
                  type="checkbox"
                  checked={ask}
                  disabled={busy}
                  onChange={() => save({ ask: !ask })}
                />{" "}
                新程序未验证签名时提示
              </label>
            </div>
            <small>
              按完整 EXE 路径限制 IPv4 / IPv6
              出站。退出程序或关闭防火墙会释放动态规则，已保存规则在管理员模式开启时重新应用。
            </small>
            {!admin && (
              <div className="fw-line">
                <span>普通权限可查看连接，拦截需要管理员权限。</span>
                <button className="btn" onClick={elevate}>
                  以管理员身份重启
                </button>
              </div>
            )}
            {busy && <small>正在更新规则，请稍候…</small>}
            {(scanError || message) && (
              <div role="alert">{scanError || message}</div>
            )}
          </section>
          <section className="panel">
            <div className="fw-line">
              <h2>出站规则 · {rules.length}</h2>
              {admin &&
                enabled &&
                rules.length > Object.keys(active).length && (
                  <button
                    className="btn"
                    disabled={busy}
                    onClick={() => void run(restore)}
                  >
                    重试未生效规则
                  </button>
                )}
            </div>
            <form
              className="fw-line"
              onSubmit={(e) => {
                e.preventDefault();
                apply({
                  path: path.trim().replace(/^"|"$/g, ""),
                  target: target.trim().toUpperCase(),
                });
              }}
            >
              <input
                required
                value={path}
                onChange={(e) => setPath(e.target.value)}
                placeholder="输入 EXE 完整路径，或从连接列表选择"
                aria-label="程序路径"
              />
              <input
                required
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="IP、CN 或 AS15169"
                aria-label="限制目标"
              />
              <button disabled={!admin || !enabled || busy} className="btn">
                添加禁止规则
              </button>
            </form>
            <small>
              * 表示整程序断网，也可填单个 IP、两位国家代码或 AS 编号。单条最多
              4096 个网段，超过时整条不生效。
            </small>
            {rules.map((r) => (
              <div className="fw-line fw-item" key={id(r)}>
                <div>
                  <strong>
                    {name(r.path)} → {targetName(r.target)}
                  </strong>
                  <small>{r.path}</small>
                </div>
                <span>{id(r) in active ? "已生效" : "未生效"}</span>
                <button
                  className="btn"
                  disabled={busy}
                  onClick={() => remove(r)}
                >
                  移除
                </button>
              </div>
            ))}
            {allowed.length > 0 && (
              <details>
                <summary>始终允许 · {allowed.length}</summary>
                {allowed.map((v) => (
                  <div className="fw-line" key={v}>
                    {v}
                    <button
                      disabled={busy}
                      className="btn"
                      onClick={() =>
                        save({ allowed: allowed.filter((x) => x !== v) })
                      }
                    >
                      撤销
                    </button>
                  </div>
                ))}
              </details>
            )}
          </section>
          <section className="panel">
            <div className="fw-line">
              <h2>近期连接 · {matches.length}</h2>
              <input
                type="search"
                placeholder="进程、IP、地区或 ASN"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
              <label>
                <input
                  type="checkbox"
                  checked={direct}
                  onChange={() => setDirect(!direct)}
                />{" "}
                疑似直连
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={onlyUnsigned}
                  onChange={() => setOnlyUnsigned(!onlyUnsigned)}
                />{" "}
                签名未验证
              </label>
            </div>
            <small>
              每 2.5 秒读取 TCP 连接快照，短连接和 UDP
              可能不可见。疑似直连表示近 10 分钟未匹配到本地 DNS
              代理记录，缓存、TUN
              和其他解析器都可能影响判断。首次提示在发现连接后出现。
            </small>
            {!matches.length && (
              <p>
                {enabled
                  ? stamp
                    ? "暂无匹配的 TCP 连接"
                    : "正在读取本地连接…"
                  : "开启监测后显示程序、远端地址与运营商。"}
              </p>
            )}
            {matches.slice(0, limit).map((r) => (
              <div
                className="fw-item fw-grid"
                key={[r.instance, r.ip, r.port].join("/")}
              >
                <div title={r.path}>
                  <strong>{name(r.path)}</strong>
                  <small>
                    PID {r.pid} · {r.signed ? "签名有效" : "未验证签名"}
                  </small>
                </div>
                <div>
                  {r.ip} · {r.port}
                  <small>{r.domain || "疑似直连"}</small>
                </div>
                <div>
                  {country(r.country)}
                  <small>
                    {r.asn ? "AS" + r.asn + " " + r.org : "未知运营商"}
                  </small>
                </div>
                <div className="fw-line">
                  <button
                    className="btn"
                    disabled={
                      busy ||
                      !admin ||
                      !enabled ||
                      id({ path: r.path, target: "*" }) in active
                    }
                    onClick={() => apply({ path: r.path, target: "*" })}
                  >
                    断网
                  </button>
                  {!r.domain && (
                    <button
                      className="btn"
                      disabled={
                        busy ||
                        !admin ||
                        !enabled ||
                        id({ path: r.path, target: r.ip.toUpperCase() }) in
                          active
                      }
                      onClick={() =>
                        apply({ path: r.path, target: r.ip.toUpperCase() })
                      }
                    >
                      拦此 IP
                    </button>
                  )}
                  <select
                    aria-label="选择限制范围"
                    value=""
                    onChange={(e) => {
                      setPath(r.path);
                      setTarget(e.target.value);
                      document
                        .querySelector<HTMLInputElement>(".fw form input")
                        ?.focus();
                    }}
                  >
                    <option disabled value="">
                      选入规则
                    </option>
                    <option value={r.ip}>此 IP</option>
                    {r.country && <option value={r.country}>此地区</option>}
                    {r.asn && <option value={"AS" + r.asn}>此 ASN</option>}
                  </select>
                </div>
              </div>
            ))}
            {matches.length > limit && (
              <button className="btn" onClick={() => setLimit((n) => n + 50)}>
                显示更多
              </button>
            )}
            <small>
              IP Geolocation by{" "}
              <a href="https://db-ip.com/" target="_blank" rel="noreferrer">
                DB-IP
              </a>{" "}
              · Country Lite / ASN Lite 2026-12 · CC BY 4.0 · 本地离线查询
            </small>
          </section>
        </div>
      )}
    </>
  );
}
