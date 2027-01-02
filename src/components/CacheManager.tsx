import { Flame, RefreshCw, Search, Trash2, Zap } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { api } from "../lib/api";
import type {
  CacheManagerSnapshot,
  LocalProxyConfig,
} from "../types/dns";

interface CacheManagerProps {
  running: boolean;
  config: LocalProxyConfig | null;
  onSaveConfig: (cfg: LocalProxyConfig) => Promise<void>;
  onToast?: (kind: "ok" | "err" | "info", msg: string) => void;
}

function fmtBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function fmtTtl(sec: number, isStale: boolean): string {
  if (isStale) return "已过期(宽限)";
  if (sec < 60) return `${sec}s`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ${sec % 60}s`;
  return `${Math.floor(sec / 3600)}h ${Math.floor((sec % 3600) / 60)}m`;
}

export function CacheManager({
  running,
  config,
  onSaveConfig,
  onToast,
}: CacheManagerProps) {
  const [snap, setSnap] = useState<CacheManagerSnapshot | null>(null);
  const [loading, setLoading] = useState(false);
  const [query, setQuery] = useState("");
  const [qtypeFilter, setQtypeFilter] = useState("ALL");
  const [onlyNegative, setOnlyNegative] = useState(false);

  const [purgeSuffix, setPurgeSuffix] = useState("");
  const [purgeQtype, setPurgeQtype] = useState("ALL");

  const [warmupText, setWarmupText] = useState("");
  const [warming, setWarming] = useState(false);
  const [warmupReport, setWarmupReport] = useState<string>("");

  const [maxEntries, setMaxEntries] = useState<number>(
    config?.cacheMaxEntries ?? 4096
  );
  const [maxMemMb, setMaxMemMb] = useState<number>(
    Math.round((config?.cacheMaxMemoryKb ?? 8192) / 1024)
  );
  const [savingBudget, setSavingBudget] = useState(false);
  const [busyEntry, setBusyEntry] = useState<string | null>(null);

  useEffect(() => {
    if (config) {
      setMaxEntries(config.cacheMaxEntries ?? 4096);
      setMaxMemMb(Math.max(1, Math.round((config.cacheMaxMemoryKb ?? 8192) / 1024)));
      if (!warmupText && config.cacheWarmupDomains?.length) {
        setWarmupText(config.cacheWarmupDomains.join("\n"));
      }
    }
  }, [config]);

  const loadSnapshot = useCallback(async () => {
    setLoading(true);
    try {
      const data = await api.getProxyCacheSnapshot({
        query: query.trim() || undefined,
        qtype: qtypeFilter === "ALL" ? undefined : qtypeFilter,
        onlyNegative,
        limit: 200,
      });
      setSnap(data);
    } catch (e) {
      onToast?.("err", `加载缓存列表失败：${String(e)}`);
    } finally {
      setLoading(false);
    }
  }, [query, qtypeFilter, onlyNegative, onToast]);

  useEffect(() => {
    void loadSnapshot();
  }, [loadSnapshot]);

  const handleRefreshEntry = async (domain: string, qtype: number) => {
    const k = `${domain}:${qtype}`;
    setBusyEntry(k);
    try {
      const updated = await api.refreshProxyCacheEntry(domain, qtype);
      onToast?.(
        "ok",
        `已重新解析 ${updated.domain} (${updated.qtypeName}) → ${
          updated.answers.join(", ") || updated.rcodeName
        }`
      );
      await loadSnapshot();
    } catch (e) {
      onToast?.("err", `刷新失败：${String(e)}`);
    } finally {
      setBusyEntry(null);
    }
  };

  const handleDeleteEntry = async (domain: string, qtype: number) => {
    const k = `${domain}:${qtype}`;
    setBusyEntry(k);
    try {
      await api.deleteProxyCacheEntry(domain, qtype);
      onToast?.("info", `已清理缓存条目 ${domain}`);
      await loadSnapshot();
    } finally {
      setBusyEntry(null);
    }
  };

  const handleBatchPurge = async (negOnly = false) => {
    try {
      const removed = await api.purgeProxyCacheFiltered({
        suffix: negOnly ? undefined : purgeSuffix.trim() || undefined,
        qtype: negOnly || purgeQtype === "ALL" ? undefined : purgeQtype,
        onlyNegative: negOnly,
      });
      onToast?.(
        "info",
        negOnly
          ? `已清理 ${removed} 条负缓存 (NXDOMAIN/空应答)`
          : `已按条件清理 ${removed} 条缓存`
      );
      await loadSnapshot();
    } catch (e) {
      onToast?.("err", String(e));
    }
  };

  const handleWarmup = async () => {
    const list = warmupText
      .split(/[\s,，;；\r\n]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (list.length === 0) return;
    setWarming(true);
    setWarmupReport("");
    try {
      const res = await api.warmupProxyCache(list);
      setWarmupReport(
        `预热完成：成功 ${res.succeeded}/${res.total} 个域名（已写入本地代理缓存）`
      );
      if (config) {
        await onSaveConfig({ ...config, cacheWarmupDomains: list });
      }
      await loadSnapshot();
    } catch (e) {
      setWarmupReport(`预热失败：${String(e)}`);
    } finally {
      setWarming(false);
    }
  };

  const handleSaveBudget = async () => {
    if (!config) return;
    setSavingBudget(true);
    try {
      await onSaveConfig({
        ...config,
        cacheMaxEntries: Math.max(256, Math.min(32768, maxEntries || 4096)),
        cacheMaxMemoryKb: Math.max(512, Math.min(65536, (maxMemMb || 8) * 1024)),
      });
      await loadSnapshot();
    } finally {
      setSavingBudget(false);
    }
  };

  const memPct =
    snap && snap.maxMemoryBytes > 0
      ? Math.min(100, (snap.estimatedBytes / snap.maxMemoryBytes) * 100)
      : 0;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      {/* Hit-rate & Budget KPI Strip */}
      <section className="kpi-strip kpi-strip-4" aria-label="缓存命中与内存预算">
        <div className="kpi-cell">
          <div className="kpi-label">缓存总命中率</div>
          <div className="kpi-value num">
            {(snap?.hitRatePercent ?? 0).toFixed(1)}
            <span className="kpi-unit">%</span>
          </div>
          <div className="kpi-meta mono">
            新鲜 {snap?.freshHits ?? 0} · 过期宽限 {snap?.staleHits ?? 0}
          </div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">后台刷新 / 上游查询</div>
          <div className="kpi-value num">
            {snap?.bgRefreshes ?? 0}
            <span className="kpi-unit">/ {snap?.upstreamQueries ?? 0}</span>
          </div>
          <div className="kpi-meta">热点主动预取与宽限异步更新</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">当前条目 / 负缓存</div>
          <div className="kpi-value num">
            {snap?.totalEntries ?? 0}
            <span className="kpi-unit">/ {snap?.maxEntries ?? 4096}</span>
          </div>
          <div className="kpi-meta">
            负缓存 {snap?.negativeEntries ?? 0} · 宽限过期 {snap?.staleEntries ?? 0}
          </div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">估算内存占用</div>
          <div className="kpi-value num">
            {fmtBytes(snap?.estimatedBytes ?? 0)}
          </div>
          <div className="kpi-meta mono">
            预算上限 {fmtBytes(snap?.maxMemoryBytes ?? 8 * 1024 * 1024)} ({memPct.toFixed(0)}%)
          </div>
        </div>
      </section>

      {/* Hot Domains + Warmup + Budget Controls */}
      <div className="overview-grid">
        <section className="panel">
          <div className="panel-head">
            <div>
              <h2 className="panel-title">热门域名与缓存预热</h2>
              <div className="panel-sub">
                点击热门域名可快速筛选；可指定常用域名一键提前解析入缓存。
              </div>
            </div>
            <button
              type="button"
              className="btn btn-sm"
              disabled={loading}
              onClick={() => void loadSnapshot()}
            >
              <RefreshCw size={13} className={loading ? "spin" : ""} />
              <span>刷新视图</span>
            </button>
          </div>

          {snap && snap.hotDomains.length > 0 ? (
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 10 }}>
              {snap.hotDomains.map((h) => (
                <button
                  key={`${h.domain}:${h.qtypeName}`}
                  type="button"
                  className="btn btn-sm mono"
                  title={`命中 ${h.hitCount} 次 · 剩余 TTL ${h.remainingTtl}s`}
                  onClick={() => setQuery(h.domain)}
                >
                  <Flame size={11} style={{ color: "var(--accent)" }} />
                  <span>{h.domain}</span>
                  <span style={{ opacity: 0.7 }}>×{h.hitCount}</span>
                </button>
              ))}
            </div>
          ) : (
            <div className="panel-sub" style={{ marginBottom: 10 }}>
              {running
                ? "等待本机查询累积热门域名…"
                : "启动本地 DNS 代理后，高频访问域名将自动汇聚于此。"}
            </div>
          )}

          <textarea
            rows={3}
            className="mono"
            style={{ width: "100%", fontSize: 12 }}
            placeholder="每行或逗号分隔需要提前预热的域名，如 github.com、www.bilibili.com"
            value={warmupText}
            onChange={(e) => setWarmupText(e.target.value)}
          />
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, marginTop: 8 }}>
            <span className="panel-sub" style={{ fontSize: 11.5 }}>
              {warmupReport || "最多同时预热 30 个域名（并发限流 6）"}
            </span>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={!running || warming || !warmupText.trim()}
              onClick={() => void handleWarmup()}
            >
              <Zap size={13} />
              <span>{warming ? "预热中…" : "一键缓存预热"}</span>
            </button>
          </div>
        </section>

        <section className="panel">
          <div className="panel-head">
            <div>
              <h2 className="panel-title">批量清理与内存预算</h2>
              <div className="panel-sub">
                修改预算与无关设置不会清空现有健康缓存（按影响范围选择性失效）。
              </div>
            </div>
          </div>

          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
            <input
              type="text"
              className="mono"
              style={{ flex: 1, minWidth: 160 }}
              placeholder="按域名后缀清理，如 github.com"
              value={purgeSuffix}
              onChange={(e) => setPurgeSuffix(e.target.value)}
            />
            <select
              aria-label="清理记录类型"
              value={purgeQtype}
              onChange={(e) => setPurgeQtype(e.target.value)}
            >
              <option value="ALL">全部类型</option>
              <option value="A">A (IPv4)</option>
              <option value="AAAA">AAAA (IPv6)</option>
              <option value="HTTPS">HTTPS</option>
              <option value="CNAME">CNAME</option>
              <option value="TXT">TXT</option>
            </select>
            <button
              type="button"
              className="btn btn-sm"
              disabled={!running}
              onClick={() => void handleBatchPurge(false)}
            >
              <Trash2 size={13} />
              <span>按条件清理</span>
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={!running || (snap?.negativeEntries ?? 0) === 0}
              onClick={() => void handleBatchPurge(true)}
            >
              清理全部负缓存 ({snap?.negativeEntries ?? 0})
            </button>
          </div>

          <div className="form-grid-2">
            <div className="field">
              <label htmlFor="cache-max-entries">最大缓存条数（256–32768）</label>
              <input
                id="cache-max-entries"
                type="number"
                min={256}
                max={32768}
                className="mono"
                value={maxEntries}
                onChange={(e) => setMaxEntries(Number(e.target.value))}
              />
            </div>
            <div className="field">
              <label htmlFor="cache-max-mem">内存预算上限（MB，1–64）</label>
              <input
                id="cache-max-mem"
                type="number"
                min={1}
                max={64}
                className="mono"
                value={maxMemMb}
                onChange={(e) => setMaxMemMb(Number(e.target.value))}
              />
            </div>
          </div>
          <div style={{ display: "flex", justifyContent: "flex-end", marginTop: 10 }}>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={!config || savingBudget}
              onClick={() => void handleSaveBudget()}
            >
              {savingBudget ? "保存中…" : "保存预算（不清空缓存）"}
            </button>
          </div>
        </section>
      </div>

      {/* Cache Entries Table */}
      <section className="panel" aria-label="DNS 缓存明细表">
        <div className="proxy-filter-bar">
          <div className="proxy-search-wrap">
            <Search size={14} className="proxy-search-icon" />
            <input
              type="text"
              className="proxy-search-input"
              placeholder="搜索域名、解析 IP 或上游…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <select
            aria-label="筛选记录类型"
            value={qtypeFilter}
            onChange={(e) => setQtypeFilter(e.target.value)}
          >
            <option value="ALL">全部类型</option>
            <option value="A">A</option>
            <option value="AAAA">AAAA</option>
            <option value="HTTPS">HTTPS</option>
            <option value="CNAME">CNAME</option>
            <option value="TXT">TXT</option>
          </select>
          <button
            type="button"
            className={`proxy-chip${onlyNegative ? " active" : ""}`}
            onClick={() => setOnlyNegative((v) => !v)}
          >
            仅看负缓存 ({snap?.negativeEntries ?? 0})
          </button>
        </div>

        <div className="table-wrap" style={{ maxHeight: 420, overflow: "auto" }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>域名</th>
                <th>类型</th>
                <th>解析结果 / 状态</th>
                <th className="num">剩余 TTL</th>
                <th className="num">命中</th>
                <th>来源上游</th>
                <th className="num">操作</th>
              </tr>
            </thead>
            <tbody>
              {!snap || snap.entries.length === 0 ? (
                <tr>
                  <td colSpan={7} style={{ textAlign: "center", padding: 24, color: "var(--muted)" }}>
                    {running
                      ? "当前筛选条件下暂无缓存条目"
                      : "本地 DNS 代理未启动，启动后即可实时管理内存缓存条目"}
                  </td>
                </tr>
              ) : (
                snap.entries.map((item) => {
                  const key = `${item.domain}:${item.qtype}`;
                  const isBusy = busyEntry === key;
                  return (
                    <tr key={key}>
                      <td className="mono">{item.domain}</td>
                      <td>
                        <span className="pill pill-neutral mono">{item.qtypeName}</span>
                        {item.isNegative && (
                          <span className="pill pill-warning" style={{ marginLeft: 4 }}>
                            负缓存
                          </span>
                        )}
                      </td>
                      <td className="mono" style={{ maxWidth: 260, overflow: "hidden", textOverflow: "ellipsis" }} title={item.answers.join(", ") || item.rcodeName}>
                        {item.answers.length > 0 ? item.answers.join(", ") : item.rcodeName}
                      </td>
                      <td className="num mono">
                        <span className={item.isStale ? "pill pill-warning" : ""}>
                          {fmtTtl(item.remainingTtl, item.isStale)}
                        </span>
                      </td>
                      <td className="num mono">{item.hitCount}</td>
                      <td style={{ fontSize: 12, color: "var(--muted)" }}>
                        {item.upstreamLabel}
                      </td>
                      <td className="num">
                        <div style={{ display: "inline-flex", gap: 6 }}>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={isBusy}
                            title="立即向上游重新解析并刷新此条缓存"
                            onClick={() => void handleRefreshEntry(item.domain, item.qtype)}
                          >
                            <RefreshCw size={12} className={isBusy ? "spin" : ""} />
                            <span>刷新</span>
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={isBusy}
                            title="仅删除此条缓存"
                            onClick={() => void handleDeleteEntry(item.domain, item.qtype)}
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
