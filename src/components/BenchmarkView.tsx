import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ChevronRight,
  Clock,
  Flame,
  Globe,
  Layers,
  Lock,
  Play,
  Radar,
  RefreshCw,
  Search,
  Shield,
  Square,
  Star,
  Trash2,
  Zap,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { BENCHMARK_SCENARIOS, protocolBadgeLabel } from "../lib/format";
import type { Dict } from "../lib/i18n";
import { RECOMMEND_MODE_OPTIONS } from "../lib/scoring";
import type {
  AdapterInfo,
  ApplyDnsRequest,
  BenchmarkConfig,
  BenchmarkResult,
  DnsPreset,
  LocalProxyStatus,
  NetworkBenchmarkProfile,
  NetworkProfileSummary,
  PrecisionMode,
  PresetScore,
  RecommendMode,
  SystemEnvInfo,
} from "../types/dns";
import { AdapterHeroStrip } from "./AdapterHeroStrip";
import { Copyable } from "./Copyable";
import { DetailDrawer } from "./DetailDrawer";
import { LatencyChart } from "./LatencyChart";
import { RangeDumbbell } from "./RangeDumbbell";

type SortKey = "score" | "latency" | "jitter" | "name" | "loss";

interface BenchmarkViewProps {
  dict: Dict;
  env: SystemEnvInfo | null;
  adapter: AdapterInfo | null;
  proxyStatus?: LocalProxyStatus | null;
  dohAllowFallback?: boolean;
  activeNetworkProfile?: NetworkBenchmarkProfile | null;
  savedNetworkProfiles?: NetworkProfileSummary[];
  inspectingProfileId?: string | null;
  onInspectProfile?: (profileId: string | null) => void;
  onDeleteNetworkProfile?: (profileId: string) => void;
  continuousActive?: boolean;
  presets: DnsPreset[];
  results: Record<string, BenchmarkResult>;
  ranking: PresetScore[];
  recommendMode: RecommendMode;
  onChangeRecommendMode: (mode: RecommendMode) => void;
  benchmarkConfig: BenchmarkConfig;
  favoriteIds: string[];
  onToggleFavorite: (presetId: string) => void;
  onUpdateBenchmarkConfig: (patch: Partial<BenchmarkConfig>) => void;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  selectedPresetId: string | null;
  onSelectPreset: (id: string) => void;
  benchmarking: boolean;
  progress: { done: number; total: number } | null;
  onStartBenchmark: (presetIds: string[]) => void;
  onCancelBenchmark: () => void;
  onApplyPreset: (preset: DnsPreset) => void;
  onApplyCustom: (req: ApplyDnsRequest) => void;
  onInspectInDiagnostics: (preset: DnsPreset) => void;
  onCopied: (val: string) => void;
  applying: boolean;
}

function getTier(ms: number): "fast" | "mid" | "slow" {
  if (ms < 30) return "fast";
  if (ms < 80) return "mid";
  return "slow";
}

const PRECISION_MODES: Array<{
  id: PrecisionMode;
  label: string;
  rounds: number;
  hint: string;
}> = [
  { id: "fast", label: "快速 · 3轮", rounds: 3, hint: "快速初筛可用节点" },
  { id: "standard", label: "标准 · 10轮", rounds: 10, hint: "日常均衡对比（含 P50/P95）" },
  { id: "precise", label: "精准 · 30轮", rounds: 30, hint: "分批限流探测，准确比较长期稳定性" },
  { id: "deep", label: "深度 · 100轮", rounds: 100, hint: "长尾延迟与异常值深度剖析（可随时取消）" },
  { id: "continuous", label: "持续监测", rounds: 10, hint: "按定时间隔持续追踪高峰/低谷波动" },
];

function formatProfileTime(iso: string | null | undefined): string {
  if (!iso) return "尚未测速";
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return iso;
  const mins = Math.max(0, Math.floor((Date.now() - ts) / 60000));
  if (mins < 1) return "刚刚";
  if (mins < 60) return `${mins} 分钟前`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs} 小时前`;
  return `${Math.floor(hrs / 24)} 天前`;
}

function confidencePillClass(conf?: string): string {
  if (conf === "high") return "pill-positive";
  if (conf === "medium") return "pill-neutral";
  return "pill-warning";
}

export function BenchmarkView({
  dict,
  env,
  adapter,
  proxyStatus,
  dohAllowFallback,
  activeNetworkProfile,
  savedNetworkProfiles = [],
  inspectingProfileId,
  onInspectProfile,
  onDeleteNetworkProfile,
  continuousActive = false,
  presets,
  results,
  ranking,
  recommendMode,
  onChangeRecommendMode,
  benchmarkConfig,
  favoriteIds,
  onToggleFavorite,
  onUpdateBenchmarkConfig,
  searchQuery,
  onSearchChange,
  selectedPresetId,
  onSelectPreset,
  benchmarking,
  progress,
  onStartBenchmark,
  onCancelBenchmark,
  onApplyPreset,
  onApplyCustom,
  onInspectInDiagnostics,
  onCopied,
  applying,
}: BenchmarkViewProps) {
  const [activeGroup, setActiveGroup] = useState<string>("ALL");
  const [sortKey, setSortKey] = useState<SortKey>("score");
  const [sortAsc, setSortAsc] = useState<boolean>(false);
  const [customV4Primary, setCustomV4Primary] = useState("");
  const [customV4Secondary, setCustomV4Secondary] = useState("");
  const [customV6Primary, setCustomV6Primary] = useState("");
  const [drawerPresetId, setDrawerPresetId] = useState<string | null>(null);

  // Anti-jump streaming sort: freeze row order during active benchmark or pointer hover
  const [tableHovered, setTableHovered] = useState(false);
  const [frozenOrder, setFrozenOrder] = useState<string[] | null>(null);
  const prevBenchmarkingRef = useRef(false);
  const latestRenderedIdsRef = useRef<string[]>([]);

  const isAdmin = env?.isAdmin ?? true;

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

  useEffect(() => {
    if (benchmarking && !prevBenchmarkingRef.current) {
      setFrozenOrder([...latestRenderedIdsRef.current]);
    } else if (!benchmarking && prevBenchmarkingRef.current) {
      if (!tableHovered) {
        setFrozenOrder(null);
      }
    }
    prevBenchmarkingRef.current = benchmarking;
  }, [benchmarking, tableHovered]);

  useEffect(() => {
    if (!benchmarking && !tableHovered && frozenOrder !== null) {
      setFrozenOrder(null);
    }
  }, [benchmarking, tableHovered, frozenOrder]);

  const scoreMap = useMemo(()=>Object.fromEntries(ranking.map(s=>[s.presetId,s])),[ranking]);
  const minimum = useMemo(()=>filteredPresets.filter(p=>results[p.id]?.avgMs!=null)
    .sort((a,b)=>results[a.id].avgMs!-results[b.id].avgMs!)[0],[filteredPresets,results]);

  const sortedPresets = useMemo(() => {
    const list = [...filteredPresets];

    if (frozenOrder !== null) {
      const rank = new Map<string, number>();
      frozenOrder.forEach((id, idx) => rank.set(id, idx));
      list.sort((a, b) => {
        const ra = rank.get(a.id) ?? Number.MAX_SAFE_INTEGER;
        const rb = rank.get(b.id) ?? Number.MAX_SAFE_INTEGER;
        if (ra !== rb) return ra - rb;
        return a.name.localeCompare(b.name, "zh-CN");
      });
      return list;
    }

    const dir = sortAsc ? 1 : -1;
    list.sort((a, b) => {
      const ra = results[a.id];
      const rb = results[b.id];
      if (sortKey === "score") {
        const sa = scoreMap[a.id];
        const sb = scoreMap[b.id];
        const ea = sa?.eligible ? 1 : 0;
        const eb = sb?.eligible ? 1 : 0;
        if (ea !== eb) return eb - ea;
        const va = sa ? sa.totalScore : -1;
        const vb = sb ? sb.totalScore : -1;
        if (va !== vb) return (va - vb) * dir;
        return (ra?.avgMs ?? 9999) - (rb?.avgMs ?? 9999);
      }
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
  }, [filteredPresets, results, scoreMap, sortKey, sortAsc, frozenOrder]);

  latestRenderedIdsRef.current = sortedPresets.map((p) => p.id);

  const scopeStats = useMemo(() => {
    let tested = 0;
    let reachable = 0;
    let bestPreset: DnsPreset | null = null;
    let bestResult: BenchmarkResult | null = null;
    let bestScore: PresetScore | null = null;
    const maxSamples: number[] = [];

    for (const p of filteredPresets) {
      const r = results[p.id];
      if (!r) continue;
      tested += 1;
      if (r.avgMs !== null) {
        reachable += 1;
        maxSamples.push(r.maxMs ?? r.avgMs);
      }
      const sc = scoreMap[p.id];
      if (
        sc?.eligible &&
        (bestScore === null || ranking.indexOf(sc)<ranking.indexOf(bestScore))
      ) {
        bestScore = sc;
        bestPreset = p;
        bestResult = r;
      }
    }

    maxSamples.sort((a, b) => a - b);
    const p90 =
      maxSamples.length > 0
        ? maxSamples[Math.min(maxSamples.length - 1, Math.floor(maxSamples.length * 0.9))]
        : 100;
    const rawMax = maxSamples.length > 0 ? maxSamples[maxSamples.length - 1] : 100;
    const scaleMax = Math.max(40, Math.min(rawMax, Math.max(120, p90 * 1.15)));

    return {
      tested,
      reachable,
      total: filteredPresets.length,
      fastestPreset: bestPreset,
      fastestResult: bestResult,
      fastestScore: bestScore,
      fastestMs: bestResult?.avgMs ?? null,
      scaleMax,
    };
  }, [filteredPresets, results, scoreMap, ranking]);

  const isPresetActive = (preset: DnsPreset): boolean => {
    if (!adapter) return false;
    if (
      proxyStatus?.running &&
      (adapter.ipv4Dns[0] === "127.0.0.1" ||
        proxyStatus.boundAdapter === adapter.name)
    ) {
      return proxyStatus.config.primaryPresetId === preset.id;
    }
    if (preset.protocol === "dot" || preset.protocol === "doq") return false;
    if (preset.protocol === "doh" && !adapter.dohEnabled) return false;
    return Boolean(
      (adapter.ipv4Dns[0] && adapter.ipv4Dns[0] === preset.primary) ||
        (adapter.ipv6Dns[0] &&
          (adapter.ipv6Dns[0] === preset.primary ||
            adapter.ipv6Dns[0] === preset.ipv6Primary))
    );
  };

  const activePresetMatch = useMemo(
    () => presets.find((p) => isPresetActive(p)) ?? null,
    [presets, adapter]
  );

  const currentDnsLatency = activePresetMatch
    ? results[activePresetMatch.id]?.avgMs ?? null
    : null;

  const toggleSort = (key: SortKey) => {
    setFrozenOrder(null);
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

  const handleApplyBest = () => {
    if (scopeStats.fastestPreset) {
      onApplyPreset(scopeStats.fastestPreset);
    }
  };

  const handleLocatePreset = (id: string) => {
    onSelectPreset(id);
    setDrawerPresetId(id);
    const el = document.getElementById(`preset-row-${id}`);
    el?.scrollIntoView({ behavior: "smooth", block: "center" });
  };

  const handleCustomSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!adapter) return;
    const hasV6 = Boolean(customV6Primary.trim());
    onApplyCustom({
      adapterName: adapter.name,
      ipv4Primary: customV4Primary.trim() || null,
      ipv4Secondary: customV4Secondary.trim() || null,
      ipv6Primary: customV6Primary.trim() || null,
      ipv6Secondary: null,
      ipv4ResetDhcp: false,
      ipv6ResetDhcp: !hasV6 && adapter.ipv6DnsMode === "static",
      dohUrl: null,
      clearDohIps: adapter.dohEnabled
        ? [...adapter.ipv4Dns, ...adapter.ipv6Dns]
        : [],
      label: customV4Primary.trim() || customV6Primary.trim() || "自定义 DNS",
    });
  };

  const fastestIsAlreadyActive =
    scopeStats.fastestPreset !== null && isPresetActive(scopeStats.fastestPreset);

  const drawerPreset = drawerPresetId
    ? presets.find((p) => p.id === drawerPresetId) ?? null
    : null;
  const drawerResult = drawerPreset ? results[drawerPreset.id] ?? null : null;
  const drawerScore = drawerPreset ? scoreMap[drawerPreset.id] ?? null : null;
  const activePrecision: PrecisionMode =
    (benchmarkConfig.precisionMode as PrecisionMode | undefined) ??
    (benchmarkConfig.rounds >= 80
      ? "deep"
      : benchmarkConfig.rounds >= 25
      ? "precise"
      : benchmarkConfig.rounds >= 8
      ? "standard"
      : "fast");
  const inspectingSummary = inspectingProfileId
    ? savedNetworkProfiles.find((p) => p.profileId === inspectingProfileId) ?? null
    : null;
  const isViewingReadonlyArchive =
    Boolean(inspectingProfileId) &&
    inspectingProfileId !== activeNetworkProfile?.profileId;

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
            {!isAdmin && <Shield size={12} className="uac-shield" />}
            <Zap />
            <span>{dict.applyBest}</span>
          </button>
          {benchmarking || continuousActive ? (
            <button
              type="button"
              className="btn btn-danger"
              onClick={onCancelBenchmark}
            >
              <Square />
              <span>{continuousActive ? "停止持续监测" : dict.stopBenchmark}</span>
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
              <span>
                {activePrecision === "continuous"
                  ? "开始持续监测"
                  : dict.startBenchmark}
              </span>
            </button>
          )}
        </div>
      </div>

      {/* Hero Adapter Status Strip (Effective protocol, upstream, encryption & fallback status) */}
      <AdapterHeroStrip
        dict={dict}
        adapter={adapter}
        env={env}
        proxyStatus={proxyStatus}
        presets={presets}
        dohAllowFallback={dohAllowFallback}
        onCopied={onCopied}
      />

      {/* v4.4.0 Isolated Network Environment Profile Strip */}
      {activeNetworkProfile && (
        <section
          className="scenario-bar"
          role="region"
          aria-label="当前网络测速档案"
          style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 10 }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <Layers size={14} style={{ color: "var(--accent)", flexShrink: 0 }} />
            <strong style={{ fontSize: 12.5 }}>
              {isViewingReadonlyArchive
                ? inspectingSummary?.label ?? "历史档案"
                : activeNetworkProfile.label}
            </strong>
            <span className="pill pill-neutral" title="本次测速实际采用的出网探测路径">
              {isViewingReadonlyArchive
                ? inspectingSummary?.routeLabel ?? "只读归档"
                : activeNetworkProfile.routeLabel}
            </span>
            <span className="pill pill-neutral mono">
              {activeNetworkProfile.ipv4Available ? "IPv4" : "无 IPv4"}
              {activeNetworkProfile.ipv6Available ? " · IPv6" : ""}
            </span>
            {isViewingReadonlyArchive ? (
              <span className="pill pill-warning">只读查看 · 非当前网络</span>
            ) : activeNetworkProfile.stale ? (
              <span
                className="pill pill-warning"
                title="距上次测速已超过 24 小时，网络状态可能已变化"
              >
                <Clock size={10} style={{ marginRight: 3 }} />
                超过 24 小时 · 建议复测
              </span>
            ) : (
              <span className="panel-sub" style={{ fontSize: 11.5 }}>
                最近测速：{formatProfileTime(activeNetworkProfile.lastBenchmarkedAt)}
              </span>
            )}
          </div>

          {onInspectProfile && savedNetworkProfiles.length > 0 && (
            <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
              <select
                aria-label="查看各网络环境独立档案"
                value={inspectingProfileId ?? activeNetworkProfile.profileId}
                onChange={(e) => {
                  const val = e.target.value;
                  onInspectProfile(
                    val === activeNetworkProfile.profileId ? null : val
                  );
                }}
                style={{ fontSize: 12, padding: "4px 8px", maxWidth: 240 }}
              >
                <option value={activeNetworkProfile.profileId}>
                  当前网络 · {activeNetworkProfile.label}
                </option>
                {savedNetworkProfiles
                  .filter((p) => p.profileId !== activeNetworkProfile.profileId)
                  .map((p) => (
                    <option key={p.profileId} value={p.profileId}>
                      {p.isLegacy ? "[历史只读] " : ""}
                      {p.label} ({p.testedCount} 组
                      {p.bestAvgMs != null ? ` · ${p.bestAvgMs.toFixed(0)}ms` : ""}
                      {p.stale ? " · >24h" : ""})
                    </option>
                  ))}
              </select>
              {isViewingReadonlyArchive && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => onInspectProfile(null)}
                >
                  返回当前网络
                </button>
              )}
              {isViewingReadonlyArchive &&
                onDeleteNetworkProfile &&
                inspectingProfileId && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    title="删除此已保存的网络档案"
                    onClick={() => onDeleteNetworkProfile(inspectingProfileId)}
                  >
                    <Trash2 size={12} />
                  </button>
                )}
            </div>
          )}
        </section>
      )}

      {/* Streamlined 3-cell Benchmark Telemetry Strip (zero IP duplication!) */}
      <section className="kpi-strip kpi-strip-3" aria-label="Benchmark telemetry summary">
        <div className="kpi-cell">
          <div className="kpi-label">当前生效 DNS 延迟</div>
          <div className="kpi-value num">
            {currentDnsLatency !== null ? (
              <>
                {currentDnsLatency.toFixed(1)}
                <span className="kpi-unit">ms</span>
              </>
            ) : (
              <span className="dash">—</span>
            )}
          </div>
          <div className="kpi-meta">
            {activePresetMatch?.name ?? adapter?.ipv4Dns[0] ?? dict.notTested}
          </div>
        </div>

        <div className="kpi-cell">
          <div className="kpi-label">{dict.kpiBestCandidate}</div>
          <div className="kpi-value num">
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
          <div className="kpi-value num">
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
          <div className="kpi-meta num">
            {scopeStats.tested > 0
              ? `可用率 ${((scopeStats.reachable / scopeStats.tested) * 100).toFixed(0)}% · ${
                  BENCHMARK_SCENARIOS.find((s) => s.id === benchmarkConfig.scenario)?.label ??
                  benchmarkConfig.testDomain
                }`
              : `当前列表共 ${scopeStats.total} 组`}
          </div>
        </div>
      </section>

      {/* Recommend Mode Selector + Scenario Pack + Anti-Cache + CDN TCP:443 Telemetry Toolbar */}
      <div className="scenario-bar" role="region" aria-label="智能推荐模式">
        <div className="scenario-pills" role="radiogroup" aria-label="DNS 智能推荐模式">
          {RECOMMEND_MODE_OPTIONS.map((m) => (
            <button
              key={m.id}
              type="button"
              role="radio"
              aria-checked={recommendMode === m.id}
              className={`scenario-pill${recommendMode === m.id ? " active" : ""}`}
              title={m.hint}
              onClick={() => {
                setFrozenOrder(null);
                onChangeRecommendMode(m.id);
                if (m.suggestedScenario && m.suggestedScenario !== benchmarkConfig.scenario) {
                  onUpdateBenchmarkConfig({ scenario: m.suggestedScenario });
                }
              }}
            >
              {m.label}
            </button>
          ))}
        </div>
        <div className="panel-sub" style={{ fontSize: 11.5 }}>
          {RECOMMEND_MODE_OPTIONS.find((m) => m.id === recommendMode)?.hint}
        </div>
      </div>

      <div className="scenario-bar" role="region" aria-label="测速场景与校验模式">
        <div className="scenario-pills" role="radiogroup" aria-label="测速场景域名包">
          {BENCHMARK_SCENARIOS.map((sc) => (
            <button
              key={sc.id}
              type="button"
              role="radio"
              aria-checked={benchmarkConfig.scenario === sc.id}
              className={`scenario-pill${benchmarkConfig.scenario === sc.id ? " active" : ""}`}
              title={sc.domainsLabel}
              onClick={() => onUpdateBenchmarkConfig({ scenario: sc.id })}
            >
              {sc.label}
            </button>
          ))}
        </div>

        <div className="scenario-toggles">
          <button
            type="button"
            className={`toggle-chip${benchmarkConfig.antiCache ? " active" : ""}`}
            aria-pressed={benchmarkConfig.antiCache}
            title="查询随机子域名，绕过递归 DNS 内存缓存，测真实冷解析延迟"
            onClick={() =>
              onUpdateBenchmarkConfig({ antiCache: !benchmarkConfig.antiCache })
            }
          >
            <Flame size={12} />
            <span>防缓存冷测</span>
          </button>

          <button
            type="button"
            className={`toggle-chip${benchmarkConfig.checkCdnTcp443 ? " active" : ""}`}
            aria-pressed={benchmarkConfig.checkCdnTcp443}
            title="解析完成后对最多 4 个候选 IP 并发执行真实 TCP:443 建连测速，识别慢 CDN 与污染 IP"
            onClick={() =>
              onUpdateBenchmarkConfig({
                checkCdnTcp443: !benchmarkConfig.checkCdnTcp443,
              })
            }
          >
            <Globe size={12} />
            <span>多 IP CDN 校验</span>
          </button>
        </div>
      </div>

      {/* v4.4.0 Precision Mode Selector (Fast 3 / Standard 10 / Precise 30 / Deep 100 / Continuous) */}
      <div className="scenario-bar" role="region" aria-label="测速精度模式">
        <div className="scenario-pills" role="radiogroup" aria-label="测速精度档位">
          {PRECISION_MODES.map((pm) => (
            <button
              key={pm.id}
              type="button"
              role="radio"
              aria-checked={activePrecision === pm.id}
              className={`scenario-pill${activePrecision === pm.id ? " active" : ""}`}
              title={pm.hint}
              disabled={benchmarking}
              onClick={() =>
                onUpdateBenchmarkConfig({
                  precisionMode: pm.id,
                  rounds: pm.rounds,
                })
              }
            >
              {pm.label}
            </button>
          ))}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          {activePrecision === "continuous" && (
            <select
              aria-label="持续监测间隔"
              disabled={benchmarking || continuousActive}
              value={benchmarkConfig.continuousIntervalSecs ?? 60}
              onChange={(e) =>
                onUpdateBenchmarkConfig({
                  continuousIntervalSecs: Number(e.target.value),
                })
              }
              style={{ fontSize: 12, padding: "3px 8px" }}
            >
              <option value={30}>每 30 秒</option>
              <option value={60}>每 60 秒</option>
              <option value={180}>每 3 分钟</option>
              <option value={300}>每 5 分钟</option>
            </select>
          )}
          <span className="panel-sub" style={{ fontSize: 11.5 }}>
            {PRECISION_MODES.find((m) => m.id === activePrecision)?.hint}
          </span>
        </div>
      </div>

      {/* Balanced 2-column Overview Row */}
      <div className="overview-grid">
        <LatencyChart
          dict={dict}
          presets={filteredPresets}
          results={results}
          isPresetActive={isPresetActive}
          benchmarking={benchmarking}
          progress={progress}
          benchmarkConfig={benchmarkConfig}
          isAdmin={isAdmin}
          canApply={Boolean(adapter) && !applying}
          onStartBenchmark={() =>
            onStartBenchmark(filteredPresets.map((p) => p.id))
          }
          onLocatePreset={handleLocatePreset}
          onApplyPreset={onApplyPreset}
        />

        <section className="panel" aria-label={dict.quickCustom}>
          <div className="panel-head">
            <div>
              <h2 className="panel-title">{dict.quickCustom}</h2>
              <div className="panel-sub">
                {adapter ? (
                  <span
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: 6,
                      flexWrap: "wrap",
                    }}
                  >
                    <span>本机 IP</span>
                    <Copyable
                      value={adapter.ipv4Addresses[0] ?? adapter.macAddress}
                      className="mono"
                      onCopied={onCopied}
                      titlePrefix={dict.clickToCopy}
                    />
                  </span>
                ) : (
                  dict.adapterLabel
                )}
              </div>
            </div>
            {adapter?.macAddress && (
              <Copyable
                value={adapter.macAddress}
                className="mono panel-sub"
                onCopied={onCopied}
                titlePrefix={dict.clickToCopy}
              />
            )}
          </div>

          <form
            className="form-stack"
            onSubmit={handleCustomSubmit}
            style={{ flex: 1 }}
          >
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
                {adapter ? adapter.description : "—"}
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
                {!isAdmin && <Shield size={12} className="uac-shield" />}
                <span>{dict.applyCustomBtn}</span>
              </button>
            </div>
          </form>
        </section>
      </div>

      {/* Pinned Top "当前最优 DNS" Dynamic Capsule Card + Distinct "最低延迟" Callout */}
      {minimum &&
        scopeStats.fastestPreset &&
        minimum.id !== scopeStats.fastestPreset.id && (
          <div
            className="panel-sub"
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 10,
              flexWrap: "wrap",
              padding: "6px 12px",
              borderRadius: 8,
              background: "var(--surface-2)",
              border: "1px solid var(--rule)",
            }}
          >
            <span>
              <strong>最低延迟</strong> · {minimum.name}（
              <span className="mono num">
                {results[minimum.id].avgMs?.toFixed(1)} ms
              </span>
              ）与综合最佳不同：{scopeStats.fastestScore?.summary}
            </span>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => handleLocatePreset(minimum.id)}
            >
              查看最低延迟节点
            </button>
          </div>
        )}
      {scopeStats.fastestPreset &&
        scopeStats.fastestResult &&
        scopeStats.fastestMs !== null && (
          <div className="best-capsule" aria-live="polite">
            <div className="best-capsule-left">
              <span className="pill pill-accent">
                <Zap size={11} style={{ marginRight: 4 }} />
                综合最佳
              </span>
              <strong className="best-capsule-name">
                {scopeStats.fastestPreset.name}
              </strong>
              {scopeStats.fastestScore?.confidenceLabel && (
                <span
                  className={`pill ${confidencePillClass(scopeStats.fastestScore.confidence)}`}
                  title={scopeStats.fastestScore.confidenceReason || ""}
                >
                  {scopeStats.fastestScore.confidenceLabel}
                </span>
              )}
              <Copyable
                value={
                  scopeStats.fastestPreset.protocol === "doh" &&
                  scopeStats.fastestPreset.dohUrl
                    ? scopeStats.fastestPreset.dohUrl
                    : scopeStats.fastestPreset.primary
                }
                className="mono best-capsule-ip"
                onCopied={onCopied}
                titlePrefix={dict.clickToCopy}
              />
            </div>

            <div className="best-capsule-metrics mono num">
              {scopeStats.fastestScore && (
                <span
                  className="pill pill-positive"
                  title={`延迟 ${scopeStats.fastestScore.breakdown.latency} · 成功率 ${scopeStats.fastestScore.breakdown.success} · CDN ${scopeStats.fastestScore.breakdown.cdn} · 抖动 ${scopeStats.fastestScore.breakdown.jitter} · 历史稳定 ${scopeStats.fastestScore.breakdown.stability}`}
                >
                  {scopeStats.fastestScore.totalScore.toFixed(1)} 分
                </span>
              )}
              <span className={`best-capsule-ms ${getTier(scopeStats.fastestMs)}`}>
                {scopeStats.fastestMs.toFixed(1)} ms
              </span>
              {scopeStats.fastestResult.p95Ms !== null &&
              scopeStats.fastestResult.p95Ms !== undefined ? (
                <span
                  className="best-capsule-range"
                  title="P50 中位延迟 / P95 长尾延迟"
                >
                  P50 {(scopeStats.fastestResult.p50Ms ?? scopeStats.fastestMs).toFixed(0)} · P95{" "}
                  {scopeStats.fastestResult.p95Ms.toFixed(0)} ms
                </span>
              ) : (
                scopeStats.fastestResult.minMs !== null &&
                scopeStats.fastestResult.maxMs !== null && (
                  <span className="best-capsule-range">
                    {scopeStats.fastestResult.minMs.toFixed(1)}–
                    {scopeStats.fastestResult.maxMs.toFixed(1)} ms
                  </span>
                )
              )}
              {fastestIsAlreadyActive ? (
                <span className="pill pill-positive">{dict.bestAlreadyActive}</span>
              ) : (
                currentDnsLatency !== null &&
                currentDnsLatency > scopeStats.fastestMs + 0.5 && (
                  <span className="best-capsule-delta">
                    -{(currentDnsLatency - scopeStats.fastestMs).toFixed(1)} ms
                  </span>
                )
              )}
            </div>

            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={handleApplyBest}
              disabled={applying || !adapter || fastestIsAlreadyActive || isViewingReadonlyArchive}
            >
              {!isAdmin && !fastestIsAlreadyActive && (
                <Shield size={11} className="uac-shield-inv" />
              )}
              <span>
                {fastestIsAlreadyActive ? dict.statusActive : dict.applyBest}
              </span>
              {!fastestIsAlreadyActive && (
                <span className="kbd kbd-inv">Ctrl+B</span>
              )}
            </button>
          </div>
        )}

      {/* Group Underline Tabs + Decluttered Table (secondary details move to Detail Drawer!) */}
      <div>
        <div className="tabs-bar">
          <div className="tabs-list" role="tablist" aria-label="DNS groups">
            <button
              type="button"
              role="tab"
              className="tab-btn"
              aria-selected={activeGroup === "ALL"}
              onClick={() => {
                setFrozenOrder(null);
                setActiveGroup("ALL");
              }}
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
                  onClick={() => {
                    setFrozenOrder(null);
                    setActiveGroup(grp);
                  }}
                >
                  {grp}
                  <span className="tab-count">{count}</span>
                </button>
              );
            })}
          </div>
          <div className="toolbar-meta">
            {frozenOrder !== null && (
              <span
                className="pill pill-neutral"
                title="避免测速刷新时误触其他行"
              >
                <Lock size={11} style={{ marginRight: 4 }} />
                {tableHovered ? dict.sortHoverFrozenHint : dict.sortFrozenHint}
              </span>
            )}
            <div className="inline-filter">
              <Search size={13} aria-hidden="true" />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => {
                  setFrozenOrder(null);
                  onSearchChange(e.target.value);
                }}
                placeholder="筛选名称 / IP..."
                aria-label="筛选 DNS 列表"
              />
            </div>
            <span className="num mono">{sortedPresets.length} 组</span>
          </div>
        </div>

        <div
          className="table-wrap"
          onMouseEnter={() => setTableHovered(true)}
          onMouseLeave={() => setTableHovered(false)}
        >
          <table className="data-table">
            <colgroup>
              <col style={{ width: "25%" }} />
              <col style={{ width: "22%" }} />
              <col style={{ width: "7%" }} />
              <col style={{ width: "14%" }} />
              <col style={{ width: "16%" }} />
              <col style={{ width: "7%" }} />
              <col style={{ width: "9%" }} />
            </colgroup>
            <thead>
              <tr>
                <th className="sortable" onClick={() => toggleSort("name")}>
                  {dict.colName}
                  {renderSortIcon("name")}
                </th>
                <th>{dict.colAddress}</th>
                <th>{dict.colProtocol}</th>
                <th
                  className="num sortable"
                  onClick={() => toggleSort("latency")}
                >
                  {dict.colAvg}
                  {renderSortIcon("latency")}
                </th>
                <th
                  className="num sortable"
                  onClick={() => toggleSort("jitter")}
                >
                  {dict.colRange}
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
                const isActive = isPresetActive(preset);
                const proto = protocolBadgeLabel(preset);
                const tier =
                  res?.avgMs !== null && res?.avgMs !== undefined
                    ? getTier(res.avgMs)
                    : null;
                const pct =
                  res?.avgMs !== null && res?.avgMs !== undefined
                    ? Math.max(
                        6,
                        Math.min(100, (res.avgMs / scopeStats.scaleMax) * 100)
                      )
                    : 0;

                const rowClasses = [
                  isSelected ? "selected" : "",
                  isActive ? "active-dns" : "",
                ]
                  .filter(Boolean)
                  .join(" ");

                const score = scoreMap[preset.id];
                return (
                  <tr
                    key={preset.id}
                    id={`preset-row-${preset.id}`}
                    className={rowClasses || undefined}
                    onClick={() => {
                      onSelectPreset(preset.id);
                      setDrawerPresetId(preset.id);
                    }}
                  >
                    <td>
                      <div className="resolver-name">
                        <button
                          type="button"
                          className={`star-btn${favoriteIds.includes(preset.id) ? " starred" : ""}`}
                          title={
                            favoriteIds.includes(preset.id)
                              ? "已收藏到系统托盘快捷菜单（点击取消）"
                              : "收藏到系统托盘快捷菜单"
                          }
                          aria-label={
                            favoriteIds.includes(preset.id) ? "取消收藏" : "收藏到托盘"
                          }
                          onClick={(e) => {
                            e.stopPropagation();
                            onToggleFavorite(preset.id);
                          }}
                        >
                          <Star
                            size={12}
                            fill={favoriteIds.includes(preset.id) ? "currentColor" : "none"}
                          />
                        </button>
                        <span>{preset.name}</span>
                        {score && score.eligible && (
                          <span
                            className="pill pill-neutral mono num"
                            style={{ fontSize: 10.5 }}
                            title={`综合评分 ${score.totalScore.toFixed(1)}（延迟 ${score.breakdown.latency} / 成功率 ${score.breakdown.success} / CDN ${score.breakdown.cdn} / 抖动 ${score.breakdown.jitter} / 历史稳定 ${score.breakdown.stability}）`}
                          >
                            {score.totalScore.toFixed(0)}分
                          </span>
                        )}
                        {score && !score.eligible && (
                          <span
                            className="pill pill-negative"
                            style={{ fontSize: 10.5 }}
                            title={score.disqualifyReason ?? "已排除"}
                          >
                            已排除
                          </span>
                        )}
                        {isActive && (
                          <span className="pill pill-positive">
                            {dict.statusActive}
                          </span>
                        )}
                        {res?.suspectedPollution && (
                          <span
                            className="pill pill-negative"
                            title="解析出环回/保留或疑似污染 IP"
                          >
                            <AlertTriangle size={10} style={{ marginRight: 3 }} />
                            疑似污染
                          </span>
                        )}
                      </div>
                      <div className="resolver-sub">
                        {preset.group}
                        {res?.cdnTcpMs !== null && res?.cdnTcpMs !== undefined
                          ? ` · CDN ${res.cdnTcpMs.toFixed(0)}ms`
                          : preset.tags.length > 0
                          ? ` · ${preset.tags.slice(0, 2).join(" / ")}`
                          : ""}
                      </div>
                    </td>

                    <td>
                      <div className="addr-primary">
                        <Copyable
                          value={
                            preset.protocol === "doh" && preset.dohUrl
                              ? preset.dohUrl
                              : preset.primary
                          }
                          display={
                            preset.protocol === "doh" && preset.dohUrl
                              ? preset.dohUrl.replace(/^https:\/\//, "")
                              : preset.primary
                          }
                          onCopied={onCopied}
                          titlePrefix={dict.clickToCopy}
                        />
                      </div>
                      <div className="addr-secondary">
                        {preset.protocol === "doh" ? (
                          <Copyable
                            value={preset.primary}
                            onCopied={onCopied}
                            titlePrefix={dict.clickToCopy}
                          />
                        ) : (preset.protocol === "dot" || preset.protocol === "doq") &&
                          preset.tlsServerName ? (
                          <Copyable
                            value={preset.tlsServerName}
                            onCopied={onCopied}
                            titlePrefix={dict.clickToCopy}
                          />
                        ) : preset.secondary ? (
                          <Copyable
                            value={preset.secondary}
                            onCopied={onCopied}
                            titlePrefix={dict.clickToCopy}
                          />
                        ) : (
                          "—"
                        )}
                      </div>
                    </td>

                    <td>
                      <span
                        className={`pill ${
                          proto === "DoH" || proto === "DoT" || proto === "DoQ"
                            ? "pill-accent"
                            : "pill-neutral"
                        }`}
                      >
                        {proto}
                      </span>
                    </td>

                    <td className="num">
                      {!res ? (
                        <span className="dash">—</span>
                      ) : res.avgMs === null || tier === null ? (
                        <span className="pill pill-negative">
                          {dict.statusTimeout}
                        </span>
                      ) : (
                        <div className="latency-stack">
                          <span className={`latency-num mono num ${tier}`}>
                            {res.avgMs.toFixed(1)}
                            <span className="latency-unit">ms</span>
                          </span>
                          <div className="tier-bar-track" aria-hidden="true">
                            <div
                              className={`tier-bar-fill ${tier}`}
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                          {(preset.protocol === "doh" ||
                            preset.protocol === "dot" ||
                            preset.protocol === "doq") &&
                            res.warmAvgMs !== null &&
                            res.warmAvgMs !== undefined &&
                            res.firstMs !== null &&
                            res.firstMs !== undefined && (
                              <span
                                className="warm-split mono num"
                                title={`首包冷启动 ${res.firstMs.toFixed(1)} ms · 连接复用稳态 ${res.warmAvgMs.toFixed(1)} ms`}
                              >
                                稳态 {res.warmAvgMs.toFixed(0)}ms
                              </span>
                            )}
                        </div>
                      )}
                    </td>

                    <td className="num">
                      {res &&
                      res.avgMs !== null &&
                      res.minMs !== null &&
                      res.maxMs !== null &&
                      tier !== null ? (
                        <RangeDumbbell
                          minMs={res.minMs}
                          avgMs={res.avgMs}
                          maxMs={res.maxMs}
                          jitterMs={res.jitterMs}
                          scaleMax={scopeStats.scaleMax}
                          tier={tier}
                        />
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
                      <div className="row-actions-inline">
                        <button
                          type="button"
                          className={`btn btn-sm${isActive ? " btn-active-subtle" : ""}`}
                          disabled={applying || !adapter}
                          onClick={(e) => {
                            e.stopPropagation();
                            onApplyPreset(preset);
                          }}
                        >
                          {!isAdmin && !isActive && (
                            <Shield size={11} className="uac-shield" />
                          )}
                          <span>
                            {isActive ? dict.statusActive : dict.applyAction}
                          </span>
                        </button>
                        <ChevronRight
                          size={14}
                          className="row-chevron"
                          aria-hidden="true"
                        />
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Right-Sliding Preset Detail Drawer (Item 5) */}
      <DetailDrawer
        open={Boolean(drawerPreset)}
        title={drawerPreset?.name ?? ""}
        subtitle={drawerPreset?.group}
        badge={
          drawerPreset && (
            <span
              className={`pill ${
                isPresetActive(drawerPreset)
                  ? "pill-positive"
                  : drawerPreset.protocol === "doh"
                  ? "pill-accent"
                  : "pill-neutral"
              }`}
            >
              {isPresetActive(drawerPreset)
                ? dict.statusActive
                : protocolBadgeLabel(drawerPreset)}
            </span>
          )
        }
        onClose={() => setDrawerPresetId(null)}
        footer={
          drawerPreset && (
            <div className="drawer-footer-actions">
              <button
                type="button"
                className="btn"
                disabled={benchmarking}
                onClick={() => onStartBenchmark([drawerPreset.id])}
              >
                <RefreshCw size={13} />
                <span>重测此节点</span>
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => {
                  const target = drawerPreset;
                  setDrawerPresetId(null);
                  onInspectInDiagnostics(target);
                }}
              >
                <Radar size={13} />
                <span>诊断查询</span>
              </button>
              <button
                type="button"
                className="btn btn-primary"
                style={{ marginLeft: "auto" }}
                disabled={applying || !adapter}
                onClick={() => onApplyPreset(drawerPreset)}
              >
                {!isAdmin && <Shield size={12} className="uac-shield-inv" />}
                <span>应用此 DNS</span>
              </button>
            </div>
          )
        }
      >
        {drawerPreset && (
          <div className="drawer-sections">
            {drawerPreset.note && (
              <div className="drawer-note">{drawerPreset.note}</div>
            )}

            {drawerPreset.tags.length > 0 && (
              <div className="drawer-tags">
                {drawerPreset.tags.map((tag) => (
                  <span key={tag} className="pill pill-neutral">
                    {tag}
                  </span>
                ))}
              </div>
            )}

            <div className="drawer-card">
              <div className="drawer-card-title">服务器地址（点击即复制）</div>
              <div className="kv-list">
                <div className="kv-row">
                  <span className="kv-key">主地址</span>
                  <span className="kv-val">
                    <Copyable
                      value={drawerPreset.primary}
                      onCopied={onCopied}
                      titlePrefix={dict.clickToCopy}
                    />
                  </span>
                </div>
                {drawerPreset.secondary && (
                  <div className="kv-row">
                    <span className="kv-key">备用地址</span>
                    <span className="kv-val">
                      <Copyable
                        value={drawerPreset.secondary}
                        onCopied={onCopied}
                        titlePrefix={dict.clickToCopy}
                      />
                    </span>
                  </div>
                )}
                {drawerPreset.ipv6Primary && (
                  <div className="kv-row">
                    <span className="kv-key">IPv6 主地址</span>
                    <span className="kv-val">
                      <Copyable
                        value={drawerPreset.ipv6Primary}
                        onCopied={onCopied}
                        titlePrefix={dict.clickToCopy}
                      />
                    </span>
                  </div>
                )}
                {drawerPreset.ipv6Secondary && (
                  <div className="kv-row">
                    <span className="kv-key">IPv6 备用</span>
                    <span className="kv-val">
                      <Copyable
                        value={drawerPreset.ipv6Secondary}
                        onCopied={onCopied}
                        titlePrefix={dict.clickToCopy}
                      />
                    </span>
                  </div>
                )}
                {drawerPreset.dohUrl && (
                  <div className="kv-row">
                    <span className="kv-key">DoH 模板</span>
                    <span className="kv-val" style={{ maxWidth: 230 }}>
                      <Copyable
                        value={drawerPreset.dohUrl}
                        onCopied={onCopied}
                        titlePrefix={dict.clickToCopy}
                      />
                    </span>
                  </div>
                )}
                {drawerPreset.tlsServerName && (
                  <div className="kv-row">
                    <span className="kv-key">TLS SNI 主机名</span>
                    <span className="kv-val mono">
                      <Copyable
                        value={drawerPreset.tlsServerName}
                        onCopied={onCopied}
                        titlePrefix={dict.clickToCopy}
                      />
                    </span>
                  </div>
                )}
              </div>
            </div>

            <div className="drawer-card">
              <div className="drawer-card-title">最近实测遥测</div>
              {!drawerResult ? (
                <div className="panel-sub">尚未对此节点执行测速。</div>
              ) : drawerResult.avgMs === null ? (
                <div className="notice-bar warning">
                  <span>{drawerResult.error ?? "该节点当前网络不可达或超时"}</span>
                </div>
              ) : (
                <div className="kv-list">
                  <div className="kv-row">
                    <span className="kv-key">延迟分布</span>
                    <RangeDumbbell
                      minMs={drawerResult.minMs ?? drawerResult.avgMs}
                      avgMs={drawerResult.avgMs}
                      maxMs={drawerResult.maxMs ?? drawerResult.avgMs}
                      jitterMs={drawerResult.jitterMs}
                      scaleMax={scopeStats.scaleMax}
                      tier={getTier(drawerResult.avgMs)}
                    />
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">均值 / 最小 / 最大</span>
                    <span className="kv-val mono">
                      {drawerResult.avgMs.toFixed(1)} /{" "}
                      {(drawerResult.minMs ?? drawerResult.avgMs).toFixed(1)} /{" "}
                      {(drawerResult.maxMs ?? drawerResult.avgMs).toFixed(1)} ms
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">P50 / P95 / 异常峰值</span>
                    <span className="kv-val mono">
                      {drawerResult.p50Ms != null
                        ? `${drawerResult.p50Ms.toFixed(1)} ms`
                        : "—"}{" "}
                      /{" "}
                      {drawerResult.p95Ms != null
                        ? `${drawerResult.p95Ms.toFixed(1)} ms`
                        : "样本不足(需≥5轮)"}{" "}
                      · {drawerResult.outlierCount ?? 0} 次尖峰
                    </span>
                  </div>
                  {drawerScore && (
                    <div className="kv-row">
                      <span className="kv-key">评分与推荐可信度</span>
                      <span className="kv-val" style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap", justifyContent: "flex-end" }}>
                        <span className="mono">{drawerScore.totalScore.toFixed(1)} 分</span>
                        {drawerScore.confidenceLabel && (
                          <span
                            className={`pill ${confidencePillClass(drawerScore.confidence)}`}
                            title={drawerScore.confidenceReason || ""}
                          >
                            {drawerScore.confidenceLabel}
                          </span>
                        )}
                      </span>
                    </div>
                  )}
                  {drawerScore?.confidenceReason && (
                    <div className="kv-row">
                      <span className="kv-key">可信度说明</span>
                      <span className="kv-val" style={{ fontSize: 12, color: "var(--muted)" }}>
                        {drawerScore.confidenceReason}
                      </span>
                    </div>
                  )}
                  {drawerResult.routeLabel && (
                    <div className="kv-row">
                      <span className="kv-key">实际探测路径</span>
                      <span className="kv-val">{drawerResult.routeLabel}</span>
                    </div>
                  )}
                  <div className="kv-row">
                    <span className="kv-key">抖动 / 丢包率</span>
                    <span className="kv-val mono">
                      {drawerResult.successCount<2||drawerResult.jitterMs==null?"样本不足":`±${drawerResult.jitterMs.toFixed(1)} ms`} ·{" "}
                      {drawerResult.lossPercent.toFixed(0)}% ({drawerResult.successCount}/
                      {drawerResult.totalCount})
                    </span>
                  </div>
                  {drawerResult.firstMs !== null &&
                    drawerResult.firstMs !== undefined &&
                    drawerResult.warmAvgMs !== null &&
                    drawerResult.warmAvgMs !== undefined && (
                      <div className="kv-row">
                        <span className="kv-key">冷启动 / 连接复用稳态</span>
                        <span className="kv-val mono">
                          首包 {drawerResult.firstMs.toFixed(1)} ms · 复用{" "}
                          {drawerResult.warmAvgMs.toFixed(1)} ms
                        </span>
                      </div>
                    )}
                  <div className="kv-row">
                    <span className="kv-key">多 IP CDN 探测</span>
                    <span className="kv-val mono" style={{ fontSize: 12 }}>
                      {drawerResult.cdnProbes?.length ? (
                        <>
                          <div>
                            可达{" "}
                            {drawerResult.cdnProbes.filter((p) => p.ms != null).length}/
                            {drawerResult.cdnProbes.length}
                            {drawerResult.cdnTcpMs != null
                              ? ` · 中位 ${drawerResult.cdnTcpMs.toFixed(1)} ms`
                              : ""}
                          </div>
                          {drawerResult.cdnProbes.map((p) => (
                            <div key={p.ip}>
                              {p.ip} · {p.error || `${p.ms} ms`}
                            </div>
                          ))}
                        </>
                      ) : drawerResult.cdnTcpMs == null ? (
                        "未检测"
                      ) : (
                        `中位 ${drawerResult.cdnTcpMs.toFixed(1)} ms`
                      )}
                    </span>
                  </div>
                  {drawerResult.domainProbes && drawerResult.domainProbes.length > 0 && (
                    <div className="kv-row">
                      <span className="kv-key">分域名可达性</span>
                      <span className="kv-val mono" style={{ fontSize: 11.5 }}>
                        {drawerResult.domainProbes.map((dp) => (
                          <div key={dp.domain}>
                            {dp.domain} · {dp.okCount}/{dp.totalCount}
                            {dp.avgMs != null ? ` (${dp.avgMs.toFixed(0)}ms)` : " (失败)"}
                          </div>
                        ))}
                      </span>
                    </div>
                  )}
                  {drawerResult.suspectedPollution && (
                    <div className="kv-row">
                      <span className="kv-key">污染检测</span>
                      <span className="pill pill-negative">疑似返回污染 / 保留 IP</span>
                    </div>
                  )}
                  <div className="kv-row">
                    <span className="kv-key">响应码 (RCODE)</span>
                    <span className="kv-val mono">
                      {drawerResult.rcode ?? "NOERROR"}
                    </span>
                  </div>
                  {drawerResult.resolvedIps.length > 0 && (
                    <div className="kv-row">
                      <span className="kv-key">
                        解析结果 ({benchmarkConfig.testDomain})
                      </span>
                      <span className="kv-val">
                        <Copyable
                          value={drawerResult.resolvedIps.join(", ")}
                          onCopied={onCopied}
                          titlePrefix={dict.clickToCopy}
                        />
                      </span>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
