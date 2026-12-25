import { ArrowDown, ArrowUp, Play, Square, Zap } from "lucide-react";
import { useMemo, useState } from "react";
import type { Dict } from "../lib/i18n";
import type {
  AdapterInfo,
  ApplyDnsRequest,
  BenchmarkResult,
  DnsPreset,
} from "../types/dns";
import { LatencyChart } from "./LatencyChart";

type SortKey = "latency" | "jitter" | "name" | "loss";

interface BenchmarkViewProps {
  dict: Dict;
  adapter: AdapterInfo | null;
  presets: DnsPreset[];
  results: Record<string, BenchmarkResult>;
  searchQuery: string;
  selectedPresetId: string | null;
  onSelectPreset: (id: string) => void;
  benchmarking: boolean;
  progress: { done: number; total: number } | null;
  onStartBenchmark: (presetIds: string[]) => void;
  onCancelBenchmark: () => void;
  onApplyPreset: (preset: DnsPreset) => void;
  onApplyCustom: (req: ApplyDnsRequest) => void;
  applying: boolean;
}

export function BenchmarkView({
  dict,
  adapter,
  presets,
  results,
  searchQuery,
  selectedPresetId,
  onSelectPreset,
  benchmarking,
  progress,
  onStartBenchmark,
  onCancelBenchmark,
  onApplyPreset,
  onApplyCustom,
  applying,
}: BenchmarkViewProps) {
  const [activeGroup, setActiveGroup] = useState<string>("ALL");
  const [sortKey, setSortKey] = useState<SortKey>("latency");
  const [sortAsc, setSortAsc] = useState<boolean>(true);
  const [customV4Primary, setCustomV4Primary] = useState("");
  const [customV4Secondary, setCustomV4Secondary] = useState("");
  const [customV6Primary, setCustomV6Primary] = useState("");

  const groups = useMemo(() => {
    const order: string[] = [];
    for (const p of presets) {
      if (!order.includes(p.group)) order.push(p.group);
    }
    return order;
  }, [presets]);

  const filteredPresets = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return presets.filter((p) => {
      if (activeGroup !== "ALL" && p.group !== activeGroup) return false;
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        p.primary.toLowerCase().includes(q) ||
        (p.secondary ?? "").toLowerCase().includes(q) ||
        (p.dohUrl ?? "").toLowerCase().includes(q) ||
        p.group.toLowerCase().includes(q) ||
        p.note.toLowerCase().includes(q) ||
        p.tags.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [presets, activeGroup, searchQuery]);

  const sortedPresets = useMemo(() => {
    const list = [...filteredPresets];
    const dir = sortAsc ? 1 : -1;
    list.sort((a, b) => {
      const ra = results[a.id];
      const rb = results[b.id];
      if (sortKey === "name") {
        return a.name.localeCompare(b.name, "zh-CN") * dir;
      }
      if (sortKey === "jitter") {
        const ja = ra?.jitterMs ?? Number.POSITIVE_INFINITY;
        const jb = rb?.jitterMs ?? Number.POSITIVE_INFINITY;
        return (ja - jb) * dir;
      }
      if (sortKey === "loss") {
        const la = ra ? ra.lossPercent : Number.POSITIVE_INFINITY;
        const lb = rb ? rb.lossPercent : Number.POSITIVE_INFINITY;
        return (la - lb) * dir;
      }
      const ma = ra?.avgMs ?? Number.POSITIVE_INFINITY;
      const mb = rb?.avgMs ?? Number.POSITIVE_INFINITY;
      if (ma === mb) return a.name.localeCompare(b.name, "zh-CN");
      return (ma - mb) * dir;
    });
    return list;
  }, [filteredPresets, results, sortKey, sortAsc]);

  // Reconciled KPI stats computed strictly from the current visible scope
  const scopeStats = useMemo(() => {
    let tested = 0;
    let reachable = 0;
    let fastestPreset: DnsPreset | null = null;
    let fastestMs = Number.POSITIVE_INFINITY;
    let maxBarMs = 30;

    for (const p of filteredPresets) {
      const r = results[p.id];
      if (!r) continue;
      tested += 1;
      if (r.avgMs !== null) {
        reachable += 1;
        if (r.avgMs > maxBarMs) maxBarMs = r.avgMs;
        if (r.avgMs < fastestMs) {
          fastestMs = r.avgMs;
          fastestPreset = p;
        }
      }
    }
    return {
      tested,
      reachable,
      total: filteredPresets.length,
      fastestPreset,
      fastestMs: Number.isFinite(fastestMs) ? fastestMs : null,
      maxBarMs,
    };
  }, [filteredPresets, results]);

  const activePrimaryDns = adapter?.ipv4Dns[0] ?? adapter?.ipv6Dns[0] ?? null;

  const currentDnsLatency = useMemo(() => {
    if (!activePrimaryDns) return null;
    const match = presets.find((p) => p.primary === activePrimaryDns);
    if (!match) return null;
    return results[match.id]?.avgMs ?? null;
  }, [activePrimaryDns, presets, results]);

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortAsc((prev) => !prev);
    } else {
      setSortKey(key);
      setSortAsc(true);
    }
  };

  const renderSortIcon = (key: SortKey) => {
    if (sortKey !== key) return null;
    return sortAsc ? (
      <ArrowUp size={12} style={{ verticalAlign: "-1px", marginLeft: 4 }} />
    ) : (
      <ArrowDown size={12} style={{ verticalAlign: "-1px", marginLeft: 4 }} />
    );
  };

  const modeLabel = (mode: string | undefined) => {
    if (mode === "dhcp") return dict.modeDhcp;
    if (mode === "static") return dict.modeStatic;
    return dict.modeUnknown;
  };

  const handleApplyBest = () => {
    if (scopeStats.fastestPreset) {
      onApplyPreset(scopeStats.fastestPreset);
    }
  };

  const handleCustomSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!adapter) return;
    onApplyCustom({
      adapterName: adapter.name,
      ipv4Primary: customV4Primary.trim() || null,
      ipv4Secondary: customV4Secondary.trim() || null,
      ipv6Primary: customV6Primary.trim() || null,
      ipv6Secondary: null,
      dohUrl: null,
      label: customV4Primary.trim() || customV6Primary.trim() || "自定义 DNS",
    });
  };

  const latencyClass = (ms: number | null | undefined) => {
    if (ms === null || ms === undefined) return "fail";
    if (ms < 30) return "fast";
    if (ms < 80) return "mid";
    return "slow";
  };

  // Build one sharp lead finding line under h1
  const findingText = useMemo(() => {
    if (scopeStats.fastestPreset && scopeStats.fastestMs !== null) {
      if (
        currentDnsLatency !== null &&
        currentDnsLatency > scopeStats.fastestMs + 0.5
      ) {
        const diff = (currentDnsLatency - scopeStats.fastestMs).toFixed(1);
        return `${dict.fastestBanner}：${scopeStats.fastestPreset.name} (${scopeStats.fastestMs.toFixed(1)} ms)，较当前生效 DNS 快 ${diff} ms`;
      }
      return `${dict.fastestBanner}：${scopeStats.fastestPreset.name} (${scopeStats.fastestMs.toFixed(1)} ms) · ${scopeStats.reachable}/${scopeStats.tested} 可达`;
    }
    if (adapter) {
      return `${adapter.name} · ${adapter.description}`;
    }
    return dict.chartEmpty;
  }, [scopeStats, currentDnsLatency, adapter, dict]);

  return (
    <div className="sheet-inner">
      {/* Page Title Row */}
      <div className="page-header">
        <div className="page-title-block">
          <h1 className="page-title">{dict.pageTitleBenchmark}</h1>
          <p className="page-subtitle">{findingText}</p>
        </div>
        <div className="page-actions">
          <button
            type="button"
            className="btn"
            onClick={handleApplyBest}
            disabled={applying || !adapter || !scopeStats.fastestPreset}
            title="Ctrl+B"
          >
            <Zap />
            <span>{dict.applyBest}</span>
          </button>
          {benchmarking ? (
            <button
              type="button"
              className="btn btn-danger"
              onClick={onCancelBenchmark}
            >
              <Square />
              <span>{dict.stopBenchmark}</span>
            </button>
          ) : (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => onStartBenchmark(filteredPresets.map((p) => p.id))}
              disabled={filteredPresets.length === 0}
              title="F5"
            >
              <Play />
              <span>{dict.startBenchmark}</span>
            </button>
          )}
        </div>
      </div>

      {/* Live Progress Bar */}
      {benchmarking && progress && (
        <div className="progress-strip" role="progressbar" aria-valuenow={progress.done} aria-valuemax={progress.total}>
          <span className="progress-text">
            {dict.testingProgress} {progress.done} / {progress.total}
          </span>
          <div className="progress-track">
            <div
              className="progress-fill"
              style={{
                width: `${progress.total > 0 ? (progress.done / progress.total) * 100 : 0}%`,
              }}
            />
          </div>
          <span className="progress-text">
            {progress.total > 0
              ? `${Math.round((progress.done / progress.total) * 100)}%`
              : "0%"}
          </span>
        </div>
      )}

      {/* 4-cell Divided KPI Strip */}
      <section className="kpi-strip" aria-label="Adapter and benchmark summary">
        <div className="kpi-cell">
          <div className="kpi-label">{dict.kpiActiveDns}</div>
          <div className="kpi-value mono-sm">
            {activePrimaryDns ?? <span className="dash">—</span>}
          </div>
          <div className="kpi-meta mono">
            {adapter?.ipv4Dns[1]
              ? `备 ${adapter.ipv4Dns[1]}`
              : adapter?.ipv6Dns[0]
              ? `IPv6 ${adapter.ipv6Dns[0]}`
              : adapter?.name ?? "—"}
          </div>
        </div>

        <div className="kpi-cell">
          <div className="kpi-label">{dict.kpiBestCandidate}</div>
          <div className="kpi-value">
            {scopeStats.fastestMs !== null ? (
              <>
                {scopeStats.fastestMs.toFixed(1)}
                <span className="kpi-unit">ms</span>
              </>
            ) : (
              <span className="dash">—</span>
            )}
          </div>
          <div className="kpi-meta good">
            {scopeStats.fastestPreset?.name ?? dict.notTested}
          </div>
        </div>

        <div className="kpi-cell">
          <div className="kpi-label">{dict.kpiReachable}</div>
          <div className="kpi-value">
            {scopeStats.tested > 0 ? (
              <>
                {scopeStats.reachable}
                <span className="kpi-unit">/ {scopeStats.tested}</span>
              </>
            ) : (
              <>
                0<span className="kpi-unit">/ {scopeStats.total}</span>
              </>
            )}
          </div>
          <div className="kpi-meta">
            {scopeStats.tested > 0
              ? `可用率 ${((scopeStats.reachable / scopeStats.tested) * 100).toFixed(0)}%`
              : `当前列表共 ${scopeStats.total} 组`}
          </div>
        </div>

        <div className="kpi-cell">
          <div className="kpi-label">{dict.kpiProtocolMode}</div>
          <div className="kpi-value" style={{ fontSize: 18, lineHeight: "30px", fontWeight: 500 }}>
            {modeLabel(adapter?.ipv4DnsMode)}
          </div>
          <div className="kpi-meta">
            {adapter?.dohEnabled
              ? "Windows DoH 已启用"
              : adapter?.ipv6Addresses.length
              ? `IPv6 ${modeLabel(adapter.ipv6DnsMode)}`
              : adapter?.ipv4Addresses[0] ?? "—"}
          </div>
        </div>
      </section>

      {/* Balanced 2-column Overview Row: Latency Bar Chart + Quick Custom DNS */}
      <div className="overview-grid">
        <LatencyChart
          dict={dict}
          presets={filteredPresets}
          results={results}
          onSelectPreset={onSelectPreset}
        />

        <section className="panel" aria-label={dict.quickCustom}>
          <div className="panel-head">
            <div>
              <h2 className="panel-title">{dict.quickCustom}</h2>
              <div className="panel-sub">
                {adapter
                  ? `${adapter.name} · ${adapter.ipv4Addresses[0] ?? adapter.macAddress}`
                  : dict.adapterLabel}
              </div>
            </div>
            {adapter && (
              <span
                className={`pill ${adapter.connected ? "pill-positive" : "pill-neutral"}`}
              >
                {adapter.connected ? "已连接" : "未连接"}
              </span>
            )}
          </div>

          <form className="form-stack" onSubmit={handleCustomSubmit} style={{ flex: 1 }}>
            <div className="form-grid-2">
              <div className="field">
                <label htmlFor="custom-v4-1">{dict.customIpv4Primary}</label>
                <input
                  id="custom-v4-1"
                  className="mono"
                  placeholder="223.5.5.5"
                  value={customV4Primary}
                  onChange={(e) => setCustomV4Primary(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="custom-v4-2">{dict.customIpv4Secondary}</label>
                <input
                  id="custom-v4-2"
                  className="mono"
                  placeholder="223.6.6.6"
                  value={customV4Secondary}
                  onChange={(e) => setCustomV4Secondary(e.target.value)}
                />
              </div>
            </div>
            <div className="field">
              <label htmlFor="custom-v6-1">{dict.customIpv6Primary}</label>
              <input
                id="custom-v6-1"
                className="mono"
                placeholder="2400:3200::1"
                value={customV6Primary}
                onChange={(e) => setCustomV6Primary(e.target.value)}
              />
            </div>
            <div className="adapter-meta-foot">
              <span
                style={{
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                }}
                title={adapter?.description}
              >
                {adapter ? `${adapter.description}` : "—"}
              </span>
              <button
                type="submit"
                className="btn"
                disabled={
                  applying ||
                  !adapter ||
                  (!customV4Primary.trim() && !customV6Primary.trim())
                }
              >
                {dict.applyCustomBtn}
              </button>
            </div>
          </form>
        </section>
      </div>

      {/* Group Underline Tabs + Rule-Divided Table directly on the White Sheet */}
      <div>
        <div className="tabs-bar">
          <div className="tabs-list" role="tablist" aria-label="DNS groups">
            <button
              type="button"
              role="tab"
              className="tab-btn"
              aria-selected={activeGroup === "ALL"}
              onClick={() => setActiveGroup("ALL")}
            >
              {dict.groupAll}
              <span className="tab-count">{presets.length}</span>
            </button>
            {groups.map((grp) => {
              const count = presets.filter((p) => p.group === grp).length;
              return (
                <button
                  key={grp}
                  type="button"
                  role="tab"
                  className="tab-btn"
                  aria-selected={activeGroup === grp}
                  onClick={() => setActiveGroup(grp)}
                >
                  {grp}
                  <span className="tab-count">{count}</span>
                </button>
              );
            })}
          </div>
          <div className="toolbar-meta num">
            {sortedPresets.length} 组 DNS
          </div>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <colgroup>
              <col style={{ width: "28%" }} />
              <col style={{ width: "24%" }} />
              <col style={{ width: "9%" }} />
              <col style={{ width: "15%" }} />
              <col style={{ width: "9%" }} />
              <col style={{ width: "8%" }} />
              <col style={{ width: "7%" }} />
            </colgroup>
            <thead>
              <tr>
                <th className="sortable" onClick={() => toggleSort("name")}>
                  {dict.colName}
                  {renderSortIcon("name")}
                </th>
                <th>{dict.colAddress}</th>
                <th>{dict.colProtocol}</th>
                <th className="num sortable" onClick={() => toggleSort("latency")}>
                  {dict.colAvg}
                  {renderSortIcon("latency")}
                </th>
                <th className="num sortable" onClick={() => toggleSort("jitter")}>
                  {dict.colJitter}
                  {renderSortIcon("jitter")}
                </th>
                <th className="num sortable" onClick={() => toggleSort("loss")}>
                  {dict.colLoss}
                  {renderSortIcon("loss")}
                </th>
                <th className="num">{dict.colAction}</th>
              </tr>
            </thead>
            <tbody>
              {sortedPresets.map((preset) => {
                const res = results[preset.id];
                const isSelected = selectedPresetId === preset.id;
                const isActive =
                  adapter !== null &&
                  (adapter.ipv4Dns[0] === preset.primary ||
                    adapter.ipv6Dns[0] === preset.primary);
                const pct =
                  res?.avgMs !== null && res?.avgMs !== undefined
                    ? Math.max(5, Math.min(100, (res.avgMs / scopeStats.maxBarMs) * 100))
                    : 0;

                return (
                  <tr
                    key={preset.id}
                    className={isSelected ? "selected" : undefined}
                    onClick={() => onSelectPreset(preset.id)}
                  >
                    <td>
                      <div className="resolver-name">
                        <span>{preset.name}</span>
                        {isActive && (
                          <span className="pill pill-positive">
                            {dict.statusActive}
                          </span>
                        )}
                      </div>
                      <div className="resolver-sub">
                        {preset.group} · {preset.note || preset.tags.join(" / ")}
                      </div>
                    </td>

                    <td>
                      <div className="addr-primary">
                        {preset.protocol === "doh" && preset.dohUrl
                          ? preset.dohUrl.replace(/^https:\/\//, "")
                          : preset.primary}
                      </div>
                      <div className="addr-secondary">
                        {preset.protocol === "doh"
                          ? preset.primary
                          : preset.secondary ?? preset.ipv6Primary ?? "—"}
                      </div>
                    </td>

                    <td>
                      <span
                        className={`pill ${
                          preset.protocol === "doh"
                            ? "pill-accent"
                            : "pill-neutral"
                        }`}
                      >
                        {preset.protocol.toUpperCase()}
                      </span>
                    </td>

                    <td className="num">
                      {!res ? (
                        <span className="dash">—</span>
                      ) : res.avgMs === null ? (
                        <span className="pill pill-negative">
                          {dict.statusTimeout}
                        </span>
                      ) : (
                        <div className="latency-cell">
                          <div className="mini-bar" aria-hidden="true">
                            <div
                              className="mini-bar-fill"
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                          <span className={`latency-num ${latencyClass(res.avgMs)}`}>
                            {res.avgMs.toFixed(1)} ms
                          </span>
                        </div>
                      )}
                    </td>

                    <td className="num mono">
                      {res?.jitterMs !== null && res?.jitterMs !== undefined ? (
                        `${res.jitterMs.toFixed(1)} ms`
                      ) : (
                        <span className="dash">—</span>
                      )}
                    </td>

                    <td className="num mono">
                      {res ? (
                        <span
                          style={{
                            color:
                              res.successCount === 0
                                ? "var(--negative)"
                                : res.lossPercent > 0
                                ? "var(--warning)"
                                : "var(--muted)",
                          }}
                        >
                          {res.successCount}/{res.totalCount}
                        </span>
                      ) : (
                        <span className="dash">—</span>
                      )}
                    </td>

                    <td className="num">
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={applying || !adapter}
                        onClick={(e) => {
                          e.stopPropagation();
                          onApplyPreset(preset);
                        }}
                      >
                        {dict.applyAction}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
