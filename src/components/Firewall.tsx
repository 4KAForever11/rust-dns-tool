import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  Clock,
  Eye,
  History,
  Info,
  Radio,
  RotateCcw,
  ShieldCheck,
  ShieldOff,
  Trash2,
  X,
} from "lucide-react";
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
  evidenceStatus?: "confirmed_rule_hit" | "dns_verified" | "dns_evidence_missing" | string;
  evidenceLabel?: string;
  matchedRules?: string[];
};

type FwRuleView = {
  id: string;
  path: string;
  appName: string;
  target: string;
  targetLabel: string;
  enabled: boolean;
  activeInWfp: boolean;
  filterCount: number;
  mode: "permanent" | "timed" | "until_exit" | string;
  createdAt: string;
  expiresAt: string | null;
  remainingSecs: number | null;
  durationMins: number | null;
  releaseOnExit: boolean;
  effectiveSummary: string;
  note: string;
};

type FwRulesState = {
  rules: FwRuleView[];
  activeWfpCount: number;
  canUndo: boolean;
  undoDepth: number;
  notice: string;
};

type FwRulePreview = {
  valid: boolean;
  error: string | null;
  path: string;
  appName: string;
  target: string;
  targetLabel: string;
  rangeCount: number;
  totalAppConnections: number;
  affectedConnections: number;
  sampleAffectedEndpoints: string[];
  impactSummary: string;
  observationNote: string;
};

type AppTimelineEntry = {
  timestamp: string;
  kind: "dns_query" | "tcp_endpoint" | "rule_event" | string;
  title: string;
  detail: string;
  evidenceStatus: string;
  evidenceLabel: string;
  latencyMs: number | null;
};

type FwAppTimeline = {
  path: string;
  appName: string;
  proxyRunning: boolean;
  activeRules: FwRuleView[];
  entries: AppTimelineEntry[];
  observationNote: string;
};

type LegacyRule = { path: string; target: string };
type Options = {
  enabled: boolean;
  ask: boolean;
  rules: LegacyRule[];
  allowed: string[];
};
const empty: Options = { enabled: false, ask: true, rules: [], allowed: [] };
const key = "firewall-v1";
const name = (path: string) => path.split("\\").pop() || path;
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

type Snapshot = {
  rows: Row[];
  strict: string[];
  proxyRunning: boolean;
  warning: string;
  rulesState?: FwRulesState;
  observationNote?: string;
};
type Audit = { rows: Row[]; proxyRunning: boolean; error: string };
let audit: Audit | null = null;
const listeners = new Set<() => void>();
function subscribe(fn: () => void) {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}
function endpoint(row: Row) {
  return row.ip.includes(":")
    ? "[" + row.ip + "]:" + row.port
    : row.ip + ":" + row.port;
}

function formatRemaining(secs: number | null): string {
  if (secs == null) return "";
  const m = Math.floor(secs / 60);
  const s = secs % 60;
  return `${m}分${String(s).padStart(2, "0")}秒`;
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

function EvidenceBadge({ row, proxyRunning }: { row: Row; proxyRunning: boolean }) {
  const status = row.evidenceStatus || (row.domain ? "dns_verified" : "dns_evidence_missing");
  if (status === "confirmed_rule_hit") {
    return (
      <span className="pill pill-negative" title={row.evidenceLabel || "已确认命中生效规则"}>
        已确认规则命中
      </span>
    );
  }
  if (status === "dns_verified") {
    return (
      <span className="pill pill-positive" title={row.evidenceLabel || "已匹配本地 DNS 代理记录"}>
        DNS 证据已确认
      </span>
    );
  }
  return (
    <span
      className="pill pill-warning"
      title={
        row.evidenceLabel ||
        (proxyRunning
          ? "缺少 DNS 证据（可能为裸 IP、缓存、自带 DoH 或开启代理前的连接）"
          : "本地 DNS 代理未启动，缺少 DNS 关联证据")
      }
    >
      缺少 DNS 证据
    </span>
  );
}

export function AuditPanel({ manage }: { manage: () => void }) {
  const data = useSyncExternalStore(subscribe, () => audit);
  const [filter, setFilter] = useState("");
  const rows =
    data?.rows.filter((r) =>
      [r.path, r.pid, r.domain, r.ip, r.org, r.asn, country(r.country)]
        .join(" ")
        .toLowerCase()
        .includes(filter.trim().toLowerCase()),
    ) || [];
  return (
    <section className="fw panel fw-audit" aria-label="外联审计">
      <div className="fw-line">
        <h2>外联审计 {data ? "· " + rows.length + " 个 TCP 端点" : ""}</h2>
        {data && (
          <input
            type="search"
            aria-label="筛选外联审计"
            placeholder="按程序、地址或运营商筛选"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
        )}
        <button className="btn" onClick={manage}>
          {data ? "管理防火墙" : "前往开启只读审计"}
        </button>
      </div>
      {!data ? (
        <small>
          无需启动 DNS 代理。开启后可在本机查看各程序连接的国家、ASN 和运营商（基于 TCP 连接快照，短连接和 UDP 可能不可见）。
        </small>
      ) : data.error ? (
        <small role="alert">{data.error}</small>
      ) : !rows.length ? (
        <small>暂无匹配的 TCP 连接</small>
      ) : (
        <div className="fw-endpoints">
          {rows.map((r) => (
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
                {endpoint(r)}
                <small>
                  {r.domain ||
                    (data.proxyRunning ? "缺少 DNS 证据" : "DNS 代理未启动")}
                </small>
              </div>
              <div>
                {country(r.country)}
                <small>
                  {r.asn ? "AS" + r.asn + " " + r.org : "未知运营商"}
                </small>
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

type RuleDurationMode = "permanent" | "5" | "30" | "60" | "until_exit";

export function Firewall({
  visible,
  admin: elevated,
  elevate,
}: {
  visible: boolean;
  admin: boolean | undefined;
  elevate: () => void;
}) {
  const [enforce, setEnforce] = useState(false);
  const admin = !!elevated && enforce;
  const [strict, setStrict] = useState<string[]>([]);
  const [proxyRunning, setProxyRunning] = useState(false);
  const [warning, setWarning] = useState("");
  const [options, setOptions] = useState(read);
  const [rulesState, setRulesState] = useState<FwRulesState>({
    rules: [],
    activeWfpCount: 0,
    canUndo: false,
    undoDepth: 0,
    notice: "",
  });
  const [selectedRuleIds, setSelectedRuleIds] = useState<string[]>([]);
  const [rulePreview, setRulePreview] = useState<FwRulePreview | null>(null);
  const [appTimeline, setAppTimeline] = useState<FwAppTimeline | null>(null);
  const [loadingTimeline, setLoadingTimeline] = useState(false);
  const [observationNote, setObservationNote] = useState("");

  const [rows, setRows] = useState<Row[]>([]);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [scanError, setScanError] = useState("");
  const [search, setSearch] = useState("");
  const [missingDnsOnly, setMissingDnsOnly] = useState(false);
  const [onlyUnsigned, setOnlyUnsigned] = useState(false);

  // Rule composer inputs
  const [path, setPath] = useState("");
  const [target, setTarget] = useState("*");
  const [durationMode, setDurationMode] = useState<RuleDurationMode>("permanent");

  const [once, setOnce] = useState<string[]>([]);
  const [pending, setPending] = useState<Row[]>([]);
  const [stamp, setStamp] = useState("");
  const [limit, setLimit] = useState(50);
  const restored = useRef(false);
  const scanning = useRef<Promise<Snapshot> | null>(null);
  const { enabled, ask, rules: legacySavedRules, allowed } = options;

  useEffect(() => {
    audit = enabled ? { rows, proxyRunning, error: scanError } : null;
    listeners.forEach((fn) => fn());
  }, [enabled, rows, proxyRunning, scanError]);

  function save(change: Partial<Options>) {
    const next = { ...options, ...change };
    localStorage.setItem(key, JSON.stringify(next));
    setOptions(next);
  }

  function syncLegacyStorageFromState(state: FwRulesState) {
    const persisted = state.rules
      .filter((r) => r.mode === "permanent")
      .map((r) => ({ path: r.path, target: r.target }));
    save({ rules: persisted });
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

  async function refreshRulesList() {
    const st = await invoke<FwRulesState>("fw_rules_list");
    setRulesState(st);
  }

  async function restoreLegacyRules(enforceWfp: boolean) {
    const failures: string[] = [];
    for (const r of legacySavedRules) {
      try {
        await invoke<FwRulesState>("fw_rule_upsert", {
          path: r.path,
          target: r.target,
          enabled: true,
          durationMins: null,
          releaseOnExit: false,
          note: "",
          enforceWfp,
        });
      } catch (e) {
        failures.push(name(r.path) + " · " + String(e));
      }
    }
    await refreshRulesList();
    if (failures.length) setMessage(failures.join(" / "));
  }

  useEffect(() => {
    if (!visible) return;
    void refreshRulesList().catch(() => {});
  }, [visible]);

  useEffect(() => {
    if (!admin || !enabled || restored.current) return;
    restored.current = true;
    void run(async () => {
      if (rulesState.rules.length > 0) {
        const enableIds = rulesState.rules.filter((r) => r.enabled).map((r) => r.id);
        if (enableIds.length > 0) {
          const next = await invoke<FwRulesState>("fw_rules_batch", {
            action: "enable",
            ruleIds: enableIds,
            enforceWfp: true,
          });
          setRulesState(next);
          return;
        }
      }
      if (legacySavedRules.length) {
        await restoreLegacyRules(true);
      }
    });
  }, [admin, enabled]);

  useEffect(() => {
    if (!enabled) return;
    let live = true;
    let timer: number;
    async function scan() {
      try {
        const job = invoke<Snapshot>("fw_scan");
        scanning.current = job;
        const snapshot = await job;
        if (!live) return;
        const results = snapshot.rows;
        setStrict(snapshot.strict);
        setProxyRunning(snapshot.proxyRunning);
        if (!snapshot.proxyRunning) setMissingDnsOnly(false);
        setWarning(snapshot.warning);
        if (snapshot.rulesState) setRulesState(snapshot.rulesState);
        if (snapshot.observationNote) setObservationNote(snapshot.observationNote);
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

  function changeMode() {
    if (admin) {
      void run(release);
      return;
    }
    const count = rulesState.rules.length || legacySavedRules.length;
    if (
      count > 0 &&
      !window.confirm(
        `启用本次拦截将激活 ${count} 条已保存规则（含限时/退出解除规则），是否继续？`,
      )
    )
      return;
    setEnforce(true);
  }

  function toggleStrict(targetPath: string, add: boolean) {
    if (
      add &&
      (!admin ||
        !proxyRunning ||
        !window.confirm(
          "对 " +
            targetPath +
            " 开启本次裸 IP 拦截？仅放行该路径近 10 分钟在本地代理解析的目标与 127.0.0.1、::1。未能归因、缓存及自带解析器的连接可能全部被拦截。新解析约 2 秒后生效，可能需要重试。",
        ))
    )
      return;
    void run(async () => {
      await scanning.current?.catch(() => {});
      setStrict(await invoke<string[]>("fw_strict", { path: targetPath, add }));
    });
  }

  async function release() {
    await scanning.current?.catch(() => {});
    await invoke("fw_reset");
    restored.current = false;
    setEnforce(false);
    setStrict([]);
    setWarning("");
    await refreshRulesList();
  }

  async function stop() {
    await release();
    save({ enabled: false });
    setRows([]);
    setPending([]);
    setOnce([]);
    setStamp("");
    setScanError("");
    setRulePreview(null);
    setAppTimeline(null);
  }

  async function previewImpact(p: string, t: string) {
    const cleanP = p.trim().replace(/^"|"$/g, "");
    const cleanT = t.trim().toUpperCase() || "*";
    if (!cleanP) return;
    await run(async () => {
      const prev = await invoke<FwRulePreview>("fw_preview_rule", {
        path: cleanP,
        target: cleanT,
      });
      setRulePreview(prev);
    });
  }

  function upsertRule(
    rulePath: string,
    ruleTarget: string,
    mode: RuleDurationMode = durationMode,
    skipConfirm = false,
  ) {
    const cleanPath = rulePath.trim().replace(/^"|"$/g, "");
    const cleanTarget = ruleTarget.trim().toUpperCase() || "*";
    const durMins =
      mode === "5" ? 5 : mode === "30" ? 30 : mode === "60" ? 60 : null;
    const releaseOnExit = mode === "until_exit";
    const modeLabel = durMins
      ? `限时 ${durMins} 分钟`
      : releaseOnExit
        ? "进程退出后自动解除"
        : "持久生效";

    if (
      !skipConfirm &&
      admin &&
      !window.confirm(
        `禁止 ${cleanPath} 访问 ${targetName(cleanTarget)}（${modeLabel}）？操作后可随时一键撤销。`,
      )
    ) {
      return;
    }

    void run(async () => {
      const st = await invoke<FwRulesState>("fw_rule_upsert", {
        path: cleanPath,
        target: cleanTarget,
        enabled: true,
        durationMins: durMins,
        releaseOnExit,
        note: "",
        enforceWfp: admin,
      });
      setRulesState(st);
      setRulePreview(null);
      syncLegacyStorageFromState(st);
      if (cleanTarget === "*") {
        save({ allowed: allowed.filter((x) => x !== cleanPath) });
      }
      if (!admin) {
        setMessage("当前为只读观察模式：规则已暂存并可预览效果，点击顶部「启用本次拦截」后正式挂载至 WFP。");
      }
    });
  }

  function batchRules(action: "enable" | "disable" | "delete", ids: string[]) {
    if (ids.length === 0) return;
    void run(async () => {
      const st = await invoke<FwRulesState>("fw_rules_batch", {
        action,
        ruleIds: ids,
        enforceWfp: admin,
      });
      setRulesState(st);
      syncLegacyStorageFromState(st);
      if (action === "delete") {
        setSelectedRuleIds((prev) => prev.filter((x) => !ids.includes(x)));
      }
    });
  }

  function undoLastRuleMutation() {
    void run(async () => {
      const st = await invoke<FwRulesState>("fw_undo_last", {
        enforceWfp: admin,
      });
      setRulesState(st);
      syncLegacyStorageFromState(st);
      setMessage("已一键恢复最近一次规则修改");
    });
  }

  async function openAppTimeline(targetPath: string) {
    setLoadingTimeline(true);
    try {
      const res = await invoke<FwAppTimeline>("fw_app_timeline", {
        path: targetPath,
      });
      setAppTimeline(res);
    } catch (e) {
      setMessage(String(e));
    } finally {
      setLoadingTimeline(false);
    }
  }

  // Group rules by application path
  const groupedRules = useMemo(() => {
    const map = new Map<string, { path: string; appName: string; items: FwRuleView[] }>();
    for (const r of rulesState.rules) {
      const k = r.path.toLowerCase();
      const existing = map.get(k);
      if (existing) {
        existing.items.push(r);
      } else {
        map.set(k, { path: r.path, appName: r.appName, items: [r] });
      }
    }
    return [...map.values()];
  }, [rulesState.rules]);

  const prompt =
    enabled &&
    ask &&
    pending.find(
      (r) =>
        !allowed.includes(r.path) &&
        !once.includes(r.instance) &&
        !rulesState.rules.some(
          (t) =>
            t.activeInWfp &&
            t.target === "*" &&
            t.path.toLowerCase() === r.path.toLowerCase(),
        ),
    );

  const matches = rows.filter(
    (r) =>
      (!onlyUnsigned || !r.signed) &&
      (!missingDnsOnly || r.evidenceStatus === "dns_evidence_missing" || !r.domain) &&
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

  const allSelected =
    rulesState.rules.length > 0 &&
    rulesState.rules.every((r) => selectedRuleIds.includes(r.id));

  return (
    <>
      {prompt &&
        createPortal(
          <aside role="status" className="fw-prompt">
            <strong>首次发现联网 · 未验证签名</strong>
            <div>{prompt.path}</div>
            <small>
              PID {prompt.pid} → {endpoint(prompt)} · {country(prompt.country)}{" "}
              {prompt.asn ? "AS" + prompt.asn + " " + prompt.org : ""}
              <br />
              已观察到连接。允许会关闭相应提醒，断网会限制该路径的后续出站。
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
                  admin
                    ? upsertRule(prompt.path, "*", "until_exit")
                    : elevated
                      ? changeMode()
                      : elevate()
                }
              >
                {admin ? "退出前禁网" : elevated ? "启用本次拦截" : "提权后管理"}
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
            {enabled && elevated && (
              <button className="btn" disabled={busy} onClick={changeMode}>
                {admin ? "切回只读观察" : "启用本次拦截"}
              </button>
            )}
            <button
              className="btn btn-primary"
              disabled={busy || elevated === undefined}
              onClick={() =>
                enabled ? void run(stop) : save({ enabled: true })
              }
            >
              {enabled ? <ShieldOff size={16} /> : <ShieldCheck size={16} />}
              {enabled ? "关闭并释放规则" : "开启只读审计"}
            </button>
          </header>

          {/* Status & Observation Limitations Banner */}
          <section className="panel">
            <div className="fw-line">
              <strong>
                <Radio size={15} />{" "}
                {enabled
                  ? admin
                    ? "WFP 拦截已激活"
                    : "只读观察模式（支持规则影响预览）"
                  : "未开启（0 内存 / 0 WFP 钩子）"}
              </strong>
              <span className="mono num">
                {rows.length} 个 TCP 端点 · {rulesState.activeWfpCount + strict.length} 条 WFP 生效 / {rulesState.rules.length} 条管理规则
                {enabled && stamp && " · " + stamp}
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
              <Info size={12} style={{ verticalAlign: "-2px", marginRight: 4 }} />
              {observationNote ||
                "外联监测基于 Windows TCP 连接表快照（约 2.5 秒轮询）：极短生命周期 TCP 连接与无状态 UDP 流量可能未被快照捕获；未匹配本地 DNS 记录仅代表缺少 DNS 证据，不等同于确认拦截或绕过。"}
            </small>
            {!elevated && (
              <div className="fw-line">
                <span>普通权限可在只读观察模式下预览规则影响范围与时间轴；挂载 WFP 拦截需要管理员权限。</span>
                <button className="btn" onClick={elevate}>
                  以管理员身份重启
                </button>
              </div>
            )}
            {warning && <div role="alert">{warning}</div>}
            {busy && <small>正在更新规则，请稍候…</small>}
            {(scanError || message) && (
              <div role="alert">{scanError || message}</div>
            )}
          </section>

          {/* Rule Builder + Pre-Apply Impact Preview + Grouped Rules + Batch & Undo */}
          <section className="panel">
            <div className="fw-line" style={{ flexWrap: "wrap", gap: 8 }}>
              <h2>
                出站规则管理（按应用分组 · {rulesState.rules.length} 条 / {rulesState.activeWfpCount} 条 WFP 生效）
              </h2>
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginLeft: "auto" }}>
                {rulesState.canUndo && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busy}
                    onClick={undoLastRuleMutation}
                  >
                    <RotateCcw size={13} />
                    <span>撤销最近修改 ({rulesState.undoDepth})</span>
                  </button>
                )}
              </div>
            </div>

            <form
              className="fw-line"
              style={{ flexWrap: "wrap", gap: 8 }}
              onSubmit={(e) => {
                e.preventDefault();
                upsertRule(path, target, durationMode);
              }}
            >
              <input
                required
                style={{ flex: 2, minWidth: 220 }}
                value={path}
                onChange={(e) => {
                  setPath(e.target.value);
                  setRulePreview(null);
                }}
                placeholder="输入 EXE 完整路径，或从下方连接列表选入"
                aria-label="程序路径"
              />
              <input
                required
                style={{ width: 150 }}
                value={target}
                onChange={(e) => {
                  setTarget(e.target.value);
                  setRulePreview(null);
                }}
                placeholder="* / IP / CN / AS15169"
                aria-label="限制目标"
              />
              <select
                value={durationMode}
                onChange={(e) => setDurationMode(e.target.value as RuleDurationMode)}
                aria-label="规则时效"
              >
                <option value="permanent">持久（本次拦截期）</option>
                <option value="5">临时禁止 5 分钟</option>
                <option value="30">临时禁止 30 分钟</option>
                <option value="60">临时禁止 60 分钟</option>
                <option value="until_exit">进程退出后自动解除</option>
              </select>
              <button
                type="button"
                className="btn"
                disabled={busy || !path.trim()}
                onClick={() => void previewImpact(path, target)}
              >
                <Eye size={14} />
                <span>只读预览影响</span>
              </button>
              <button
                type="submit"
                disabled={busy || !path.trim()}
                className="btn btn-primary"
              >
                {admin ? "应用禁止规则" : "暂存预览规则"}
              </button>
            </form>

            {/* Pre-Apply Read-Only Impact Preview Box */}
            {rulePreview && (
              <div
                style={{
                  marginTop: 10,
                  padding: "10px 12px",
                  borderRadius: 8,
                  border: `1px solid ${rulePreview.valid ? "var(--border-subtle)" : "var(--color-negative)"}`,
                  background: "var(--surface-2)",
                  fontSize: 12.5,
                }}
              >
                <div className="fw-line">
                  <strong>
                    规则影响范围预览（只读模拟 · 未修改 WFP）：{rulePreview.appName} → {rulePreview.targetLabel}
                  </strong>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setRulePreview(null)}
                  >
                    <X size={12} />
                  </button>
                </div>
                <div style={{ marginTop: 4 }}>
                  {rulePreview.valid ? rulePreview.impactSummary : rulePreview.error}
                </div>
                {rulePreview.valid && rulePreview.sampleAffectedEndpoints.length > 0 && (
                  <div className="mono" style={{ marginTop: 6, fontSize: 11.5 }}>
                    将受影响的活跃连接样本：{rulePreview.sampleAffectedEndpoints.join(" · ")}
                  </div>
                )}
                <small style={{ display: "block", marginTop: 4 }}>
                  {rulePreview.observationNote}
                </small>
              </div>
            )}

            {/* Batch Toolbar */}
            {rulesState.rules.length > 0 && (
              <div
                className="fw-line"
                style={{
                  marginTop: 10,
                  padding: "6px 10px",
                  borderRadius: 8,
                  background: "var(--surface-2)",
                  flexWrap: "wrap",
                  gap: 8,
                }}
              >
                <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12.5 }}>
                  <input
                    type="checkbox"
                    checked={allSelected}
                    onChange={(e) =>
                      setSelectedRuleIds(
                        e.target.checked ? rulesState.rules.map((r) => r.id) : [],
                      )
                    }
                  />
                  <span>全选（已选 {selectedRuleIds.length}/{rulesState.rules.length}）</span>
                </label>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={busy || selectedRuleIds.length === 0}
                  onClick={() => batchRules("enable", selectedRuleIds)}
                >
                  批量启用
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={busy || selectedRuleIds.length === 0}
                  onClick={() => batchRules("disable", selectedRuleIds)}
                >
                  批量停用
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-danger"
                  disabled={busy || selectedRuleIds.length === 0}
                  onClick={() => batchRules("delete", selectedRuleIds)}
                >
                  <Trash2 size={12} />
                  <span>批量删除</span>
                </button>
              </div>
            )}

            {/* Strict Bare-IP active rules */}
            {strict.map((strictPath) => (
              <div className="fw-line fw-item" key={strictPath}>
                <div>
                  <strong>{name(strictPath)} · 本次拦截裸 IP (WFP 已生效)</strong>
                  <small>{strictPath}</small>
                </div>
                <button
                  className="btn btn-sm"
                  disabled={busy}
                  onClick={() => toggleStrict(strictPath, false)}
                >
                  解除裸 IP 拦截
                </button>
              </div>
            ))}

            {/* Rules Grouped by App */}
            {groupedRules.map((group) => (
              <div
                key={group.path}
                style={{
                  marginTop: 10,
                  border: "1px solid var(--border-subtle)",
                  borderRadius: 8,
                  padding: "8px 10px",
                }}
              >
                <div className="fw-line" style={{ marginBottom: 6 }}>
                  <div>
                    <strong>{group.appName}</strong>
                    <span className="pill pill-neutral mono" style={{ marginLeft: 8 }}>
                      {group.items.filter((i) => i.activeInWfp).length}/{group.items.length} 条生效
                    </span>
                    <small style={{ display: "block" }}>{group.path}</small>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={loadingTimeline}
                    onClick={() => void openAppTimeline(group.path)}
                  >
                    <History size={12} />
                    <span>联网时间轴</span>
                  </button>
                </div>

                {group.items.map((r) => {
                  const checked = selectedRuleIds.includes(r.id);
                  return (
                    <div
                      className="fw-line fw-item"
                      key={r.id}
                      style={{ opacity: r.enabled ? 1 : 0.6 }}
                    >
                      <label style={{ display: "flex", alignItems: "center", gap: 8, flex: 1 }}>
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={(e) =>
                            setSelectedRuleIds((prev) =>
                              e.target.checked
                                ? [...prev, r.id]
                                : prev.filter((x) => x !== r.id),
                            )
                          }
                        />
                        <div>
                          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                            <strong>{r.targetLabel}</strong>
                            <span
                              className={`pill ${
                                r.activeInWfp
                                  ? "pill-positive"
                                  : r.enabled
                                    ? "pill-warning"
                                    : "pill-neutral"
                              }`}
                            >
                              {r.activeInWfp ? "WFP 已生效" : r.enabled ? "仅暂存(未挂载)" : "已停用"}
                            </span>
                            {r.mode === "timed" && (
                              <span className="pill pill-accent mono">
                                <Clock size={10} style={{ marginRight: 3, verticalAlign: "-1px" }} />
                                {formatRemaining(r.remainingSecs)}
                              </span>
                            )}
                            {r.mode === "until_exit" && (
                              <span className="pill pill-accent">退出自动解除</span>
                            )}
                          </div>
                          <small>{r.effectiveSummary}</small>
                        </div>
                      </label>
                      <div style={{ display: "flex", gap: 6 }}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy}
                          onClick={() => batchRules(r.enabled ? "disable" : "enable", [r.id])}
                        >
                          {r.enabled ? "停用" : "启用"}
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy}
                          onClick={() => batchRules("delete", [r.id])}
                        >
                          移除
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            ))}

            {allowed.length > 0 && (
              <details style={{ marginTop: 10 }}>
                <summary>始终允许 · {allowed.length}</summary>
                {allowed.map((v) => (
                  <div className="fw-line" key={v}>
                    {v}
                    <button
                      disabled={busy}
                      className="btn btn-sm"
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

          {/* App Networking History Timeline Drawer/Panel */}
          {appTimeline && (
            <section
              className="panel"
              style={{ borderLeft: "4px solid var(--accent, #2563eb)" }}
            >
              <div className="fw-line">
                <div>
                  <h2>
                    <History size={15} style={{ marginRight: 6, verticalAlign: "-2px" }} />
                    应用联网历史时间轴 · {appTimeline.appName}
                  </h2>
                  <small>{appTimeline.path}</small>
                </div>
                <div style={{ display: "flex", gap: 6 }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={loadingTimeline}
                    onClick={() => void openAppTimeline(appTimeline.path)}
                  >
                    刷新时间轴
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setAppTimeline(null)}
                  >
                    <X size={13} />
                    <span>关闭</span>
                  </button>
                </div>
              </div>
              <small>{appTimeline.observationNote}</small>

              {appTimeline.activeRules.length > 0 && (
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 8 }}>
                  {appTimeline.activeRules.map((r) => (
                    <span
                      key={r.id}
                      className={`pill ${r.activeInWfp ? "pill-negative" : "pill-neutral"}`}
                    >
                      {r.effectiveSummary}
                    </span>
                  ))}
                </div>
              )}

              {appTimeline.entries.length === 0 ? (
                <small style={{ display: "block", marginTop: 8 }}>
                  暂未观测到该应用的活跃 TCP 端点或近期本地 DNS 代理查询记录。
                </small>
              ) : (
                <div style={{ maxHeight: 260, overflowY: "auto", marginTop: 8 }}>
                  {appTimeline.entries.map((ev, idx) => (
                    <div
                      key={`${ev.timestamp}-${idx}`}
                      className="fw-line fw-item"
                      style={{ fontSize: 12.5 }}
                    >
                      <div style={{ flex: 1 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                          <span className="mono">{formatClock(ev.timestamp)}</span>
                          <span className="pill pill-neutral">
                            {ev.kind === "dns_query" ? "DNS 查询" : "TCP 快照"}
                          </span>
                          <strong>{ev.title}</strong>
                          <span
                            className={`pill ${
                              ev.evidenceStatus === "confirmed_rule_hit"
                                ? "pill-negative"
                                : ev.evidenceStatus === "dns_verified"
                                  ? "pill-positive"
                                  : "pill-warning"
                            }`}
                          >
                            {ev.evidenceLabel}
                          </span>
                        </div>
                        <small>{ev.detail}</small>
                      </div>
                      {ev.latencyMs != null && (
                        <span className="mono num">{ev.latencyMs.toFixed(1)} ms</span>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}

          {/* Live Connections Table with Explicit Evidence Badges & Quick Temp Restrictions */}
          <section className="panel">
            <div className="fw-line">
              <h2>近期外联端点（TCP 快照）· {matches.length}</h2>
              <input
                type="search"
                placeholder="进程、IP、地区或 ASN"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
              <label>
                <input
                  type="checkbox"
                  checked={missingDnsOnly}
                  disabled={!proxyRunning}
                  onChange={() => setMissingDnsOnly(!missingDnsOnly)}
                />{" "}
                仅看缺少 DNS 证据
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
              区分「缺少 DNS 证据」与「已确认命中规则」；右键或下拉可一键临时禁网 5/30/60 分钟、进程退出后自动解除，或只读预览影响范围。
            </small>
            {!matches.length && (
              <p>
                {enabled
                  ? stamp
                    ? "暂无匹配的 TCP 连接"
                    : "正在读取本地连接…"
                  : "开启监测后显示程序、远端地址、证据状态与运营商。"}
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
                  <div className="mono">
                    {r.ip} · {r.port}
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap", marginTop: 2 }}>
                    <EvidenceBadge row={r} proxyRunning={proxyRunning} />
                    {r.domain && <small className="mono">{r.domain}</small>}
                  </div>
                </div>
                <div>
                  {country(r.country)}
                  <small>
                    {r.asn ? "AS" + r.asn + " " + r.org : "未知运营商"}
                  </small>
                </div>
                <div className="fw-line" style={{ flexWrap: "wrap", gap: 4 }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={loadingTimeline}
                    onClick={() => void openAppTimeline(r.path)}
                  >
                    时间轴
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busy}
                    onClick={() => {
                      setPath(r.path);
                      setTarget("*");
                      void previewImpact(r.path, "*");
                    }}
                  >
                    预览
                  </button>
                  <select
                    aria-label="快捷限制操作"
                    value=""
                    disabled={busy}
                    onChange={(e) => {
                      const val = e.target.value;
                      if (!val) return;
                      if (val === "block_5") upsertRule(r.path, "*", "5");
                      else if (val === "block_30") upsertRule(r.path, "*", "30");
                      else if (val === "block_60") upsertRule(r.path, "*", "60");
                      else if (val === "block_exit") upsertRule(r.path, "*", "until_exit");
                      else if (val === "block_perm") upsertRule(r.path, "*", "permanent");
                      else if (val === "strict") toggleStrict(r.path, true);
                      else {
                        setPath(r.path);
                        setTarget(val);
                        void previewImpact(r.path, val);
                      }
                    }}
                  >
                    <option disabled value="">
                      限制 / 选入
                    </option>
                    <option value="block_5">临时禁网 5 分钟</option>
                    <option value="block_30">临时禁网 30 分钟</option>
                    <option value="block_60">临时禁网 60 分钟</option>
                    <option value="block_exit">退出进程后自动解除</option>
                    <option value="block_perm">持久禁止整程序联网</option>
                    {admin && proxyRunning && !strict.some((p) => p.toLowerCase() === r.path.toLowerCase()) && (
                      <option value="strict">拦截该程序裸 IP</option>
                    )}
                    <option value={r.ip}>预览并限制此 IP ({r.ip})</option>
                    {r.country && <option value={r.country}>预览并限制此地区 ({r.country})</option>}
                    {r.asn && <option value={"AS" + r.asn}>预览并限制此 ASN (AS{r.asn})</option>}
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
