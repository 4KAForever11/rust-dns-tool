import {
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  ClipboardCopy,
  FileCode2,
  GitCompareArrows,
  Search,
  ShieldAlert,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { api } from "../lib/api";
import {
  ECS_PRESETS,
  evaluateConsensus,
  formatTtl,
  generateSanitizedDiagnosticMarkdown,
} from "../lib/format";
import type { Dict } from "../lib/i18n";
import type {
  AdapterInfo,
  DnsPreset,
  DnsProtocol,
  HostsMatchInfo,
  LookupResult,
  RecordType,
} from "../types/dns";
import { Copyable } from "./Copyable";
import { DetailDrawer } from "./DetailDrawer";

interface DiagnosticsViewProps {
  dict: Dict;
  adapter: AdapterInfo | null;
  presets: DnsPreset[];
  initialServerId?: string | null;
  onRunLookup: (
    domain: string,
    recordType: RecordType,
    server: string,
    serverLabel: string,
    protocol: DnsProtocol,
    tlsServerName?: string | null,
    ecs?: string | null
  ) => Promise<LookupResult>;
  onCompareResolvers: (
    domain: string,
    recordType: RecordType,
    ecs?: string | null
  ) => Promise<LookupResult[]>;
  onOpenHostsGroup?: (groupId: string | null) => void;
  onCopied: (val: string) => void;
}

const RECORD_TYPES: RecordType[] = [
  "A",
  "AAAA",
  "CNAME",
  "MX",
  "TXT",
  "NS",
  "PTR",
  "SOA",
  "SRV",
  "CAA",
  "HTTPS",
];

export function DiagnosticsView({
  dict,
  adapter,
  presets,
  initialServerId,
  onRunLookup,
  onCompareResolvers,
  onOpenHostsGroup,
  onCopied,
}: DiagnosticsViewProps) {
  const [domain, setDomain] = useState("www.baidu.com");
  const [recordType, setRecordType] = useState<RecordType>("A");
  const [selectedServer, setSelectedServer] = useState<string>(
    initialServerId || "SYSTEM"
  );
  const [ecsSubnet, setEcsSubnet] = useState<string>("");
  const [loading, setLoading] = useState(false);
  const [singleResult, setSingleResult] = useState<LookupResult | null>(null);
  const [compareResults, setCompareResults] = useState<LookupResult[]>([]);
  const [hostsTakeover, setHostsTakeover] = useState<HostsMatchInfo | null>(null);
  const [drawerLookup, setDrawerLookup] = useState<LookupResult | null>(null);

  useEffect(() => {
    if (initialServerId) {
      setSelectedServer(initialServerId);
    }
  }, [initialServerId]);

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!domain.trim()) return;
    setLoading(true);
    setCompareResults([]);
    setDrawerLookup(null);
    try {
      let srv = adapter?.ipv4Dns[0] ?? "223.5.5.5";
      let label = `${dict.diagSystemDefault} (${srv})`;
      let proto: DnsProtocol = "udp";
      let sni: string | null = null;

      if (selectedServer !== "SYSTEM") {
        const preset = presets.find((p) => p.id === selectedServer);
        if (preset) {
          proto = preset.protocol;
          srv =
            preset.protocol === "doh" && preset.dohUrl
              ? preset.dohUrl
              : preset.primary;
          label = preset.name;
          sni = preset.tlsServerName ?? null;
        }
      }
      const [res, takeover] = await Promise.all([
        onRunLookup(
          domain.trim(),
          recordType,
          srv,
          label,
          proto,
          sni,
          ecsSubnet.trim() || null
        ),
        api.checkHostsTakeover(domain.trim()).catch(() => null),
      ]);
      setSingleResult(res);
      setHostsTakeover(takeover);
    } finally {
      setLoading(false);
    }
  };

  const handleCompare = async () => {
    if (!domain.trim()) return;
    setLoading(true);
    setSingleResult(null);
    setDrawerLookup(null);
    try {
      const [list, takeover] = await Promise.all([
        onCompareResolvers(
          domain.trim(),
          recordType,
          ecsSubnet.trim() || null
        ),
        api.checkHostsTakeover(domain.trim()).catch(() => null),
      ]);
      setCompareResults(list);
      setHostsTakeover(takeover);
    } finally {
      setLoading(false);
    }
  };

  const consensus = useMemo(
    () => evaluateConsensus(compareResults, recordType),
    [compareResults, recordType]
  );

  const handleCopySanitizedReport = async () => {
    const md = generateSanitizedDiagnosticMarkdown({
      domain: domain.trim(),
      recordType,
      ecs: ecsSubnet,
      adapter,
      singleResult,
      compareResults,
      consensus,
      hostsTakeover,
    });
    try {
      await navigator.clipboard.writeText(md);
      onCopied("脱敏 Markdown 诊断报告");
    } catch {
      // Fallback textarea copy
      const ta = document.createElement("textarea");
      ta.value = md;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      onCopied("脱敏 Markdown 诊断报告");
    }
  };

  return (
    <div className="sheet-inner">
      <div className="page-header">
        <div className="page-title-block">
          <h1 className="page-title">{dict.pageTitleDiagnostics}</h1>
          <p className="page-subtitle">
            支持 DoH / DoT / DoQ、EDNS Client Subnet (ECS) 模拟、中文域名 (IDN) 与 PTR 反查
          </p>
        </div>
        {(singleResult || compareResults.length > 0) && (
          <div className="page-actions">
            <button
              type="button"
              className="btn"
              onClick={handleCopySanitizedReport}
              title="自动隐藏本机内网 IP 和 MAC 地址，生成可发群或提 Issue 的 Markdown 报告"
            >
              <ClipboardCopy size={14} />
              <span>复制脱敏诊断报告</span>
            </button>
          </div>
        )}
      </div>

      <form className="panel" onSubmit={handleLookup}>
        <div className="diag-form-grid">
          <div className="field">
            <label htmlFor="diag-domain">
              {recordType === "PTR" ? "反查 IP 或 PTR 域名" : dict.diagDomainLabel}
            </label>
            <input
              id="diag-domain"
              className="mono"
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              placeholder={
                recordType === "PTR"
                  ? "例如 223.5.5.5 或 1.1.1.1"
                  : "例如 github.com 或 中国.cn"
              }
            />
          </div>

          <div className="field">
            <label htmlFor="diag-rtype">{dict.diagRecordLabel}</label>
            <select
              id="diag-rtype"
              value={recordType}
              onChange={(e) => setRecordType(e.target.value as RecordType)}
            >
              {RECORD_TYPES.map((rt) => (
                <option key={rt} value={rt}>
                  {rt}
                </option>
              ))}
            </select>
          </div>

          <div className="field">
            <label htmlFor="diag-server">{dict.diagServerLabel}</label>
            <select
              id="diag-server"
              value={selectedServer}
              onChange={(e) => setSelectedServer(e.target.value)}
            >
              <option value="SYSTEM">
                {dict.diagSystemDefault} ({adapter?.ipv4Dns[0] ?? "223.5.5.5"})
              </option>
              {presets.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} (
                  {p.protocol === "doh"
                    ? "DoH"
                    : p.protocol === "dot"
                    ? "DoT"
                    : p.protocol === "doq"
                    ? "DoQ"
                    : p.primary}
                  )
                </option>
              ))}
            </select>
          </div>

          <button
            type="submit"
            className="btn btn-primary"
            style={{ height: 36 }}
            disabled={loading || !domain.trim()}
          >
            <Search />
            <span>{dict.diagRunQuery}</span>
          </button>

          <button
            type="button"
            className="btn"
            style={{ height: 36 }}
            disabled={loading || !domain.trim()}
            onClick={handleCompare}
          >
            <GitCompareArrows />
            <span>{dict.diagCompareHijack}</span>
          </button>
        </div>

        {/* ECS (RFC 7871) Subnet Simulation Row */}
        <div className="ecs-row">
          <div className="field" style={{ minWidth: 230 }}>
            <label htmlFor="diag-ecs-preset">
              EDNS Client Subnet (ECS 地域模拟)
            </label>
            <select
              id="diag-ecs-preset"
              value={
                ECS_PRESETS.some((p) => p.value === ecsSubnet)
                  ? ecsSubnet
                  : "__custom__"
              }
              onChange={(e) => {
                if (e.target.value !== "__custom__") {
                  setEcsSubnet(e.target.value);
                }
              }}
            >
              {ECS_PRESETS.map((p) => (
                <option key={p.value || "none"} value={p.value}>
                  {p.label}
                </option>
              ))}
              {!ECS_PRESETS.some((p) => p.value === ecsSubnet) && (
                <option value="__custom__">自定义网段 ({ecsSubnet})</option>
              )}
            </select>
          </div>

          <div className="field" style={{ flex: 1 }}>
            <label htmlFor="diag-ecs-input">
              自定义子网 CIDR（可选，如 202.96.128.0/24 或 2400:3200::/56）
            </label>
            <input
              id="diag-ecs-input"
              className="mono"
              value={ecsSubnet}
              onChange={(e) => setEcsSubnet(e.target.value)}
              placeholder="留空不携带 ECS；填入子网以排查 CDN 分省/分运营商调度异常"
            />
          </div>
        </div>
      </form>

      {hostsTakeover && (
        <div className="notice-bar warning hosts-takeover-banner" role="status">
          <div style={{ display: "inline-flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <FileCode2 size={15} style={{ flex: "none" }} />
            <span>
              该域名已被本地 Hosts 规则 <strong>[{hostsTakeover.groupName}]</strong> 接管，指向{" "}
              <Copyable
                value={hostsTakeover.ip}
                className="mono"
                onCopied={onCopied}
                titlePrefix={dict.clickToCopy}
              />
              （第 {hostsTakeover.line} 行；Windows 将优先使用本地 Hosts，跳过上游 DNS）
            </span>
          </div>
          {onOpenHostsGroup && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() =>
                onOpenHostsGroup(
                  hostsTakeover.sourceKind === "system_unmanaged"
                    ? "__system__"
                    : hostsTakeover.groupId
                )
              }
            >
              前往 Hosts 工作台查看
            </button>
          )}
        </div>
      )}

      {!singleResult && compareResults.length === 0 && (
        <div className="empty-box">{dict.diagEmpty}</div>
      )}

      {singleResult && (
        <section className="panel">
          <div className="panel-head">
            <div>
              <h2 className="panel-title">
                {singleResult.serverLabel} · {singleResult.domain} ({singleResult.queryType})
              </h2>
              <div className="panel-sub mono">
                <Copyable
                  value={singleResult.server}
                  onCopied={onCopied}
                  titlePrefix={dict.clickToCopy}
                />
              </div>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <span
                className={`pill ${
                  singleResult.rcode === "NOERROR"
                    ? "pill-positive"
                    : "pill-negative"
                }`}
              >
                {singleResult.rcode}
              </span>
              {singleResult.latencyMs !== null && (
                <span className="pill pill-neutral num mono">
                  {singleResult.latencyMs.toFixed(1)} ms
                </span>
              )}
            </div>
          </div>

          {singleResult.error ? (
            <div className="notice-bar warning">{singleResult.error}</div>
          ) : singleResult.records.length === 0 ? (
            <div className="empty-box">未返回任何 {singleResult.queryType} 记录</div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>名称</th>
                    <th>类型</th>
                    <th className="num">TTL</th>
                    <th>记录值</th>
                  </tr>
                </thead>
                <tbody>
                  {singleResult.records.map((rec, i) => (
                    <tr key={`${rec.name}-${rec.value}-${i}`}>
                      <td className="mono">
                        <Copyable
                          value={rec.name}
                          onCopied={onCopied}
                          titlePrefix={dict.clickToCopy}
                        />
                      </td>
                      <td>
                        <span className="pill pill-neutral">{rec.recordType}</span>
                      </td>
                      <td className="num mono">{formatTtl(rec.ttl)}</td>
                      <td className="mono">
                        <Copyable
                          value={rec.value}
                          onCopied={onCopied}
                          titlePrefix={dict.clickToCopy}
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {compareResults.length > 0 && (
        <>
          {consensus.overall !== "insufficient" && (
            <div
              className={`notice-bar ${
                consensus.overall === "consistent"
                  ? "positive"
                  : consensus.overall === "anomaly"
                  ? "danger"
                  : "warning"
              }`}
            >
              <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                {consensus.overall === "consistent" ? (
                  <CheckCircle2 size={15} />
                ) : consensus.overall === "anomaly" ? (
                  <ShieldAlert size={15} />
                ) : (
                  <AlertTriangle size={15} />
                )}
                <span>
                  {consensus.overall === "consistent"
                    ? "各解析节点结果与加密 DoH 对照一致，未检测到劫持特征。"
                    : consensus.overall === "anomaly"
                    ? "检测到异常返回（环回/保留 IP 或查询失败），疑似存在 DNS 污染或本地拦截。"
                    : "部分节点返回了不同网段 IP（可能为 CDN 就近调度，或存在非加密 DNS 劫持）。"}
                </span>
              </span>
              <span className="panel-sub">点击任意行查看完整记录抽屉</span>
            </div>
          )}

          <div className="consensus-cards">
            {compareResults.map((item) => {
              const key = `${item.server}|${item.protocol}`;
              const verdict = consensus.perServer.get(key) ?? {
                status: "neutral" as const,
                note: item.rcode,
              };
              const primaryRecords = item.records.slice(0, 2);
              const extraCount = Math.max(0, item.records.length - 2);

              return (
                <div
                  key={key}
                  className={`consensus-row status-${verdict.status}`}
                  onClick={() => setDrawerLookup(item)}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      setDrawerLookup(item);
                    }
                  }}
                >
                  <div className="consensus-left">
                    <div className="resolver-name">
                      <span>{item.serverLabel}</span>
                      <span
                        className={`pill ${
                          item.protocol === "doh" ? "pill-accent" : "pill-neutral"
                        }`}
                      >
                        {item.protocol.toUpperCase()}
                      </span>
                    </div>
                    <div className="resolver-sub mono">{item.server}</div>
                  </div>

                  <div className="consensus-mid mono">
                    {item.error ? (
                      <span style={{ color: "var(--negative)" }}>{item.error}</span>
                    ) : primaryRecords.length > 0 ? (
                      <div className="consensus-records">
                        {primaryRecords.map((r, idx) => (
                          <span key={`${r.value}-${idx}`} className="consensus-rec-chip">
                            <Copyable
                              value={r.value}
                              display={`${r.recordType} ${r.value}`}
                              onCopied={onCopied}
                              titlePrefix={dict.clickToCopy}
                            />
                            <span className="consensus-ttl">{formatTtl(r.ttl)}</span>
                          </span>
                        ))}
                        {extraCount > 0 && (
                          <span className="pill pill-neutral">
                            +{extraCount} 条
                          </span>
                        )}
                      </div>
                    ) : (
                      <span className="dash">无记录</span>
                    )}
                  </div>

                  <div className="consensus-right">
                    <span
                      className={`pill ${
                        verdict.status === "consensus"
                          ? "pill-positive"
                          : verdict.status === "anomaly"
                          ? "pill-negative"
                          : verdict.status === "divergent"
                          ? "pill-warning"
                          : "pill-neutral"
                      }`}
                    >
                      {verdict.note}
                    </span>
                    <span className="consensus-latency mono num">
                      {item.latencyMs !== null
                        ? `${item.latencyMs.toFixed(1)} ms`
                        : "—"}
                    </span>
                    <ChevronRight size={14} className="row-chevron" aria-hidden="true" />
                  </div>
                </div>
              );
            })}
          </div>
        </>
      )}

      {/* Right-Sliding Lookup Detail Drawer (Item 5) */}
      <DetailDrawer
        open={Boolean(drawerLookup)}
        title={drawerLookup?.serverLabel ?? ""}
        subtitle={
          drawerLookup
            ? `${drawerLookup.domain} (${drawerLookup.queryType}) · ${drawerLookup.server}`
            : undefined
        }
        badge={
          drawerLookup && (
            <span
              className={`pill ${
                drawerLookup.rcode === "NOERROR" ? "pill-positive" : "pill-negative"
              }`}
            >
              {drawerLookup.rcode}
            </span>
          )
        }
        onClose={() => setDrawerLookup(null)}
      >
        {drawerLookup && (
          <div className="drawer-sections">
            <div className="drawer-card">
              <div className="drawer-card-title">响应摘要</div>
              <div className="kv-list">
                <div className="kv-row">
                  <span className="kv-key">目标服务器</span>
                  <span className="kv-val">
                    <Copyable
                      value={drawerLookup.server}
                      onCopied={onCopied}
                      titlePrefix={dict.clickToCopy}
                    />
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-key">传输协议</span>
                  <span className="kv-val">{drawerLookup.protocol.toUpperCase()}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-key">解析耗时</span>
                  <span className="kv-val mono">
                    {drawerLookup.latencyMs !== null
                      ? `${drawerLookup.latencyMs.toFixed(1)} ms`
                      : "—"}
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-key">返回记录数</span>
                  <span className="kv-val mono">{drawerLookup.records.length} 条</span>
                </div>
              </div>
            </div>

            <div className="drawer-card">
              <div className="drawer-card-title">完整解析记录（点击即复制）</div>
              {drawerLookup.error ? (
                <div className="notice-bar warning">{drawerLookup.error}</div>
              ) : drawerLookup.records.length === 0 ? (
                <div className="panel-sub">未返回任何解析记录。</div>
              ) : (
                <div className="drawer-records-list">
                  {drawerLookup.records.map((rec, idx) => (
                    <div key={`${rec.name}-${rec.value}-${idx}`} className="drawer-record-item">
                      <div className="drawer-record-top">
                        <span className="pill pill-neutral">{rec.recordType}</span>
                        <span className="mono panel-sub">{formatTtl(rec.ttl)}</span>
                      </div>
                      <div className="mono" style={{ fontSize: 13.5, marginTop: 4 }}>
                        <Copyable
                          value={rec.value}
                          onCopied={onCopied}
                          titlePrefix={dict.clickToCopy}
                        />
                      </div>
                      <div className="mono panel-sub" style={{ marginTop: 2 }}>
                        {rec.name}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
