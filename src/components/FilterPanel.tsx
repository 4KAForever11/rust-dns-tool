import { useState, useEffect } from "react";
import type { RuleSubscription } from "../types/dns";
import "./filters.css";
type Summary = {
  hours: number;
  until: number;
  total: number;
  apps: [string, number][];
  domains: [string, number][];
  diffs: Record<
    string,
    {
      error?: string;
      backup: boolean;
      delta?: {
        added: number;
        removed: number;
        plus: string[];
        minus: string[];
      };
    }
  >;
};
export function FilterPanel({
  subs,
  refresh,
}: {
  subs: RuleSubscription[];
  refresh: () => void;
}) {
  const [report, setReport] = useState<Summary>(),
    [draft, setDraft] = useState(""),
    [info, setInfo] = useState(""),
    [busy, setBusy] = useState(false),
    [now, setNow] = useState(Date.now());
  async function run(action = "read", value = "") {
    setBusy(true);
    setInfo("");
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      const x = await invoke<
        Summary & {
          source?: { source: string; result: string };
          count: number;
          added: number;
          removed: number;
          examples: string[];
        }
      >("filter_tools", { action, value });
      if (action === "simulate")
        setInfo(
          "回放 " +
            x.count +
            " 次查询，新增拦截 " +
            x.added +
            " 次，解除 " +
            x.removed +
            " 次。" +
            x.examples.join(" · "),
        );
      else if (action === "source")
        setInfo(
          value + " 当前匹配 · " + x.source?.source + " · " + x.source?.result,
        );
      else {
        setReport(x);
        setNow(Date.now());
        if (action === "allow" || action === "restore") {
          refresh();
          setInfo(
            action === "allow"
              ? "已放行 " + value + " 及其子域名"
              : "已恢复上个版本",
          );
        }
      }
    } catch (e) {
      setInfo(String(e));
    } finally {
      setBusy(false);
    }
  }
  const revision = JSON.stringify(subs);
  useEffect(() => {
    void run();
  }, [revision]);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  const left = Math.max(0, Math.ceil((report?.until ?? 0) - now / 1000));
  return (
    <div className="filter-dashboard">
      <div className="panel-head">
        <h2 className="panel-title">广告过滤</h2>
        <button
          disabled={busy}
          className="btn btn-sm"
          onClick={() => void run()}
        >
          刷新统计
        </button>
      </div>
      <div className="filter-controls">
        <strong>
          {left ? "暂停中 · " + Math.ceil(left / 60) + " 分钟" : "临时暂停"}
        </strong>
        {[5, 30, 60, 0].map((n) => (
          <button
            className="btn btn-sm"
            key={n}
            disabled={busy || (!left && !n)}
            onClick={() => void run("pause", String(n))}
          >
            {n ? n + " 分钟" : "恢复过滤"}
          </button>
        ))}
        <label>
          订阅更新　
          <select
            disabled={busy}
            value={report?.hours ?? 0}
            onChange={(e) => void run("hours", e.target.value)}
          >
            {[0, 6, 12, 24, 48].map((n) => (
              <option key={n} value={n}>
                {n ? "每 " + n + " 小时" : "仅手动"}
              </option>
            ))}
          </select>
        </label>
      </div>
      <div className="panel-sub">
        定时更新仅处理已启用的订阅。以下统计来自最近 {report?.total ?? 0}{" "}
        次可用查询，最多显示前 15 名。
      </div>
      <div className="filter-columns">
        {(["domains", "apps"] as const).map((k) => (
          <div key={k}>
            <strong>{k === "domains" ? "拦截域名" : "应用拦截量"}</strong>
            {report?.[k].map(([name, count]) => (
              <div className="filter-line" key={name}>
                <span title={name}>{name}</span>
                <b>{count}</b>
                {k === "domains" && (
                  <>
                    <button
                      disabled={busy}
                      className="btn btn-sm"
                      onClick={() => void run("source", name)}
                    >
                      来源
                    </button>
                    <button
                      title="放行该域名和子域名"
                      disabled={busy}
                      className="btn btn-sm"
                      onClick={() => void run("allow", name)}
                    >
                      放行
                    </button>
                  </>
                )}
              </div>
            ))}
            {!report?.[k].length && <p className="panel-sub">暂无拦截记录</p>}
          </div>
        ))}
      </div>
      <div className="filter-controls">
        <textarea
          rows={2}
          placeholder="每行一条临时规则，按当前配置回放历史，不写入设置"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
        />
        <button
          className="btn"
          disabled={busy || !draft.trim()}
          onClick={() => void run("simulate", draft)}
        >
          模拟历史影响
        </button>
      </div>
      {info && (
        <div role="status" className="ins-answer">
          {info}
        </div>
      )}
      {subs.map((sub) => {
        const x = report?.diffs[sub.id],
          d = x?.delta;
        return x && (d || x.error || x.backup) ? (
          <div key={sub.id}>
            <div className="filter-controls">
              <strong>{sub.name}</strong>
              {d && (
                <span>
                  新增 {d.added} · 移除 {d.removed}
                </span>
              )}
              {x.backup && (
                <button
                  className="btn btn-sm"
                  disabled={busy}
                  onClick={() => void run("restore", sub.id)}
                >
                  恢复上一版
                </button>
              )}
            </div>
            {x.error && <p role="alert">{x.error}</p>}
            {d && (
              <details>
                <summary>查看变更示例</summary>
                <pre>
                  {[
                    ...d.plus.map((v) => "+ " + v),
                    ...d.minus.map((v) => "- " + v),
                  ].join("\n") || "无差异"}
                </pre>
              </details>
            )}
          </div>
        ) : null;
      })}
    </div>
  );
}
