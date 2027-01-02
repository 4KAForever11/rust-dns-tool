import { useState, useEffect } from "react";
import { api } from "../lib/api";
import type {
  BatchSiteTestRow,
  RuleSubscription,
  SubscriptionAuditReport,
  SubscriptionUpdatePreview,
  TempAllowEntry,
} from "../types/dns";
import "./filters.css";

type Summary = {
  hours: number;
  until: number;
  total: number;
  apps: [string, number][];
  domains: [string, number][];
  tempAllows?: TempAllowEntry[];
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
  onJumpToRule,
  onRetestDomain,
}: {
  subs: RuleSubscription[];
  refresh: () => void;
  onJumpToRule?: (tab: string, subTab?: string | null) => void;
  onRetestDomain?: (domain: string) => void;
}) {
  const [report, setReport] = useState<Summary>();
  const [audit, setAudit] = useState<SubscriptionAuditReport | null>(null);
  const [tempAllows, setTempAllows] = useState<TempAllowEntry[]>([]);
  const [previewMap, setPreviewMap] = useState<
    Record<string, SubscriptionUpdatePreview>
  >({});
  const [previewingId, setPreviewingId] = useState<string | null>(null);
  const [selectedVer, setSelectedVer] = useState<Record<string, string>>({});
  const [batchInput, setBatchInput] = useState("");
  const [batchRows, setBatchRows] = useState<BatchSiteTestRow[]>([]);
  const [batchRunning, setBatchRunning] = useState(false);

  const [draft, setDraft] = useState("");
  const [info, setInfo] = useState("");
  const [busy, setBusy] = useState(false);
  const [now, setNow] = useState(Date.now());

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
      if (action === "simulate") {
        setInfo(
          "回放 " +
            x.count +
            " 次查询，新增拦截 " +
            x.added +
            " 次，解除 " +
            x.removed +
            " 次。" +
            x.examples.join(" · ")
        );
      } else if (action === "source") {
        setInfo(
          value + " 当前匹配 · " + x.source?.source + " · " + x.source?.result
        );
      } else {
        setReport(x);
        setTempAllows(x.tempAllows ?? (await api.listTempAllows()));
        setNow(Date.now());
        if (action === "allow" || action === "restore") {
          refresh();
          setInfo(
            action === "allow"
              ? "已永久放行 " + value + " 及其子域名"
              : "已恢复上个版本"
          );
        }
        try {
          setAudit(await api.auditFilterSubscriptions());
        } catch {
          // ignore offline audit error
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
    const timer = setInterval(() => {
      setNow(Date.now());
      setTempAllows((prev) =>
        prev
          .map((e) => ({
            ...e,
            remainingSecs: Math.max(0, e.remainingSecs - 1),
          }))
          .filter((e) => e.remainingSecs > 0)
      );
    }, 1000);
    return () => clearInterval(timer);
  }, []);

  const handleTempAllow = async (domain: string, mins: 5 | 30 | 60) => {
    setBusy(true);
    try {
      const list = await api.addTempAllow(domain, mins, null, null);
      setTempAllows(list);
      setInfo(`已临时放行 ${domain}（${mins} 分钟，到期自动恢复拦截）`);
    } catch (e) {
      setInfo(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleRevokeTemp = async (id: string, domain: string) => {
    setBusy(true);
    try {
      setTempAllows(await api.revokeTempAllow(id));
      setInfo(`已撤销 ${domain} 的临时放行`);
    } finally {
      setBusy(false);
    }
  };

  const handlePreviewSub = async (subId: string) => {
    setPreviewingId(subId);
    setInfo("");
    try {
      const pv = await api.previewSubscriptionUpdate(subId);
      setPreviewMap((prev) => ({ ...prev, [subId]: pv }));
    } catch (e) {
      setInfo(`预览更新失败：${String(e)}`);
    } finally {
      setPreviewingId(null);
    }
  };

  const handleRestoreVersion = async (subId: string) => {
    const ver = selectedVer[subId];
    if (!ver) return;
    setBusy(true);
    setInfo("");
    try {
      await api.restoreSubscriptionVersion(subId, ver);
      refresh();
      await run();
      setInfo(`已将订阅回滚至历史版本 ${ver}`);
    } catch (e) {
      setInfo(`回滚失败：${String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleBatchTest = async () => {
    setBatchRunning(true);
    try {
      const domains = batchInput
        .split(/[\s,，;；\r\n]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const rows = await api.batchTestFilterSites(domains, null);
      setBatchRows(rows);
    } catch (e) {
      setInfo(`批量检测失败：${String(e)}`);
    } finally {
      setBatchRunning(false);
    }
  };

  const left = Math.max(0, Math.ceil((report?.until ?? 0) - now / 1000));

  return (
    <div className="filter-dashboard">
      <div className="panel-head">
        <h2 className="panel-title">广告过滤与订阅审计</h2>
        <button
          disabled={busy}
          className="btn btn-sm"
          onClick={() => void run()}
        >
          刷新统计与审计
        </button>
      </div>

      <div className="filter-controls">
        <strong>
          {left ? "全局暂停中 · " + Math.ceil(left / 60) + " 分钟" : "全局临时暂停"}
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
          订阅自动更新　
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

      {/* Active Temporary Allowlist */}
      {tempAllows.length > 0 && (
        <div className="filter-card">
          <strong>生效中的单域名临时放行（{tempAllows.length}）</strong>
          <div className="filter-temp-list">
            {tempAllows.map((ta) => {
              const mm = Math.floor(ta.remainingSecs / 60);
              const ss = String(ta.remainingSecs % 60).padStart(2, "0");
              return (
                <div className="filter-line" key={ta.id}>
                  <span className="mono">
                    {ta.domain}
                    {ta.processName ? ` · 仅 ${ta.processName}` : " · 全局"}
                  </span>
                  <b className="mono">
                    {mm}:{ss}
                  </b>
                  {onRetestDomain && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => onRetestDomain(ta.domain)}
                    >
                      复测
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busy}
                    onClick={() => void handleRevokeTemp(ta.id, ta.domain)}
                  >
                    提前撤销
                  </button>
                </div>
              );
            })}
          </div>
        </div>
      )}

      <div className="panel-sub">
        以下统计来自最近 {report?.total ?? 0} 次可用查询，最多显示前 15 名。可点击「暂放5m」临时放行排查误拦截，或点「永久放行」。
      </div>

      <div className="filter-columns">
        {(["domains", "apps"] as const).map((k) => (
          <div key={k}>
            <strong>{k === "domains" ? "拦截域名 Top 15" : "应用拦截量 Top 15"}</strong>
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
                      title="临时放行 5 分钟排查误拦截，到期自动恢复"
                      disabled={busy}
                      className="btn btn-sm"
                      onClick={() => void handleTempAllow(name, 5)}
                    >
                      暂放5m
                    </button>
                    <button
                      title="永久加入白名单放行该域名和子域名"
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

      {/* Subscription Audit 2.0: Duplicates, Overlaps, Contribution, Stale Warnings, Update Preview & Multi-Version Rollback */}
      {audit && audit.subscriptions.length > 0 && (
        <div className="filter-card">
          <div className="panel-head">
            <div>
              <strong>订阅健康审计、贡献度与多版本回滚</strong>
              <div className="panel-sub">
                总重复规则 {audit.totalDuplicates.toLocaleString()} 条 · 跨订阅重叠{" "}
                {audit.totalOverlaps.toLocaleString()} 条 · 黑白冲突 {audit.conflicts.length} 处（基于最近{" "}
                {audit.sampledBlockedQueries} 次拦截归因）
              </div>
            </div>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {audit.subscriptions.map((item) => {
              const diffInfo = report?.diffs[item.subId];
              const pv = previewMap[item.subId];
              const verVal =
                selectedVer[item.subId] ?? item.versions[0]?.versionId ?? "";
              return (
                <div key={item.subId} className="filter-sub-audit">
                  <div className="filter-controls">
                    <strong>{item.name}</strong>
                    <span className="pill pill-neutral mono">
                      规则 {item.ruleCount.toLocaleString()}
                    </span>
                    <span className="pill pill-neutral mono">
                      重复 {item.duplicateCount} · 重叠 {item.overlapCount}
                    </span>
                    <span className="pill pill-accent mono">
                      拦截贡献 {item.hitCount} 次
                    </span>
                    {item.staleWarning && (
                      <span className="pill pill-warning">{item.staleWarning}</span>
                    )}
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={previewingId === item.subId}
                      onClick={() => void handlePreviewSub(item.subId)}
                    >
                      {previewingId === item.subId ? "预览拉取中…" : "更新影响预览"}
                    </button>
                    {item.versions.length > 0 && (
                      <div style={{ display: "inline-flex", gap: 6, alignItems: "center" }}>
                        <select
                          aria-label={`${item.name} 历史版本`}
                          value={verVal}
                          onChange={(e) =>
                            setSelectedVer((prev) => ({
                              ...prev,
                              [item.subId]: e.target.value,
                            }))
                          }
                          style={{ fontSize: 11.5, padding: "2px 6px" }}
                        >
                          {item.versions.map((v) => (
                            <option key={v.versionId} value={v.versionId}>
                              {new Date(v.savedAt).toLocaleString("zh-CN", {
                                month: "numeric",
                                day: "numeric",
                                hour: "2-digit",
                                minute: "2-digit",
                              })}{" "}
                              ({v.ruleCount} 条)
                            </option>
                          ))}
                        </select>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy || !verVal}
                          onClick={() => void handleRestoreVersion(item.subId)}
                        >
                          回滚此版
                        </button>
                      </div>
                    )}
                    {item.versions.length === 0 && diffInfo?.backup && (
                      <button
                        className="btn btn-sm"
                        disabled={busy}
                        onClick={() => void run("restore", item.subId)}
                      >
                        恢复上一版
                      </button>
                    )}
                  </div>

                  {pv && (
                    <div className="ins-answer" style={{ fontSize: 12, padding: 10 }}>
                      <strong>更新预览：</strong>新增 {pv.added} 条 · 移除 {pv.removed} 条 · 编译后共{" "}
                      {pv.newRuleCount.toLocaleString()} 条。
                      {pv.newlyBlockedCommonSites.length > 0 ? (
                        <div style={{ color: "var(--warning)", marginTop: 4 }}>
                          ⚠ 注意：该更新将新增拦截以下常用网站：
                          {pv.newlyBlockedCommonSites.join("、")}
                        </div>
                      ) : (
                        <span style={{ marginLeft: 8, color: "var(--positive)" }}>
                          ✓ 18 个内置常用网站均无新增误拦截
                        </span>
                      )}
                    </div>
                  )}

                  {diffInfo?.delta && (
                    <details>
                      <summary>
                        上次更新差异（+{diffInfo.delta.added} / -{diffInfo.delta.removed}）
                      </summary>
                      <pre>
                        {[
                          ...diffInfo.delta.plus.map((v) => "+ " + v),
                          ...diffInfo.delta.minus.map((v) => "- " + v),
                        ].join("\n") || "无差异"}
                      </pre>
                    </details>
                  )}
                </div>
              );
            })}
          </div>

          {audit.conflicts.length > 0 && (
            <details style={{ marginTop: 8 }}>
              <summary>
                查看黑白名单冲突明细（{audit.conflicts.length} 处）
              </summary>
              <div className="filter-conflict-list">
                {audit.conflicts.map((c) => (
                  <div key={c.domain} className="filter-line">
                    <span className="mono">{c.domain}</span>
                    <span style={{ fontSize: 11.5, color: "var(--muted)" }}>
                      黑：{c.blockSource} vs 白：{c.allowSource}
                    </span>
                    <span className="pill pill-neutral">{c.effective}</span>
                  </div>
                ))}
              </div>
            </details>
          )}
        </div>
      )}

      {/* Batch Common-Site Misblock Tester */}
      <div className="filter-card">
        <div className="panel-head">
          <div>
            <strong>常用网站批量规则测试（零网络请求）</strong>
            <div className="panel-sub">
              留空直接检测 18 个常见国内/国际/开发站点，或输入自定义域名列表检测是否被误拦截；点击结果可直达命中规则。
            </div>
          </div>
          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={batchRunning}
            onClick={() => void handleBatchTest()}
          >
            {batchRunning ? "检测中…" : "批量检测常用网站"}
          </button>
        </div>
        <div className="filter-controls">
          <input
            type="text"
            className="mono"
            style={{ flex: 1, minWidth: 220 }}
            placeholder="留空测试 18 个内置常用站；或填入逗号分隔域名如 github.com, bilibili.com"
            value={batchInput}
            onChange={(e) => setBatchInput(e.target.value)}
          />
        </div>
        {batchRows.length > 0 && (
          <div className="filter-batch-grid">
            {batchRows.map((row) => (
              <div key={row.domain} className="filter-batch-row">
                <span className="mono">{row.domain}</span>
                <span
                  className={`pill ${
                    row.blocked ? "pill-negative" : "pill-positive"
                  }`}
                >
                  {row.blocked ? "已拦截" : row.action}
                </span>
                <span className="panel-sub" style={{ flex: 1, fontSize: 11.5 }} title={row.source}>
                  {row.stage} · {row.source}
                </span>
                {row.jumpTab && onJumpToRule && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => onJumpToRule(row.jumpTab!, row.jumpSubTab)}
                  >
                    跳至规则 →
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Draft Historical Replay */}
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
    </div>
  );
}
