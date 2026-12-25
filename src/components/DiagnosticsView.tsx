import { GitCompareArrows, Search } from "lucide-react";
import { useMemo, useState } from "react";
import type { Dict } from "../lib/i18n";
import type {
  AdapterInfo,
  DnsPreset,
  DnsProtocol,
  LookupResult,
  RecordType,
} from "../types/dns";

interface DiagnosticsViewProps {
  dict: Dict;
  adapter: AdapterInfo | null;
  presets: DnsPreset[];
  onRunLookup: (
    domain: string,
    recordType: RecordType,
    server: string,
    serverLabel: string,
    protocol: DnsProtocol
  ) => Promise<LookupResult>;
  onCompareResolvers: (
    domain: string,
    recordType: RecordType
  ) => Promise<LookupResult[]>;
}

const RECORD_TYPES: RecordType[] = ["A", "AAAA", "CNAME", "MX", "TXT", "NS"];

export function DiagnosticsView({
  dict,
  adapter,
  presets,
  onRunLookup,
  onCompareResolvers,
}: DiagnosticsViewProps) {
  const [domain, setDomain] = useState("www.baidu.com");
  const [recordType, setRecordType] = useState<RecordType>("A");
  const [selectedServer, setSelectedServer] = useState<string>("SYSTEM");
  const [loading, setLoading] = useState(false);
  const [singleResult, setSingleResult] = useState<LookupResult | null>(null);
  const [compareResults, setCompareResults] = useState<LookupResult[]>([]);

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!domain.trim()) return;
    setLoading(true);
    setCompareResults([]);
    try {
      let srv = adapter?.ipv4Dns[0] ?? "223.5.5.5";
      let label = `${dict.diagSystemDefault} (${srv})`;
      let proto: DnsProtocol = "udp";

      if (selectedServer !== "SYSTEM") {
        const preset = presets.find((p) => p.id === selectedServer);
        if (preset) {
          proto = preset.protocol;
          srv =
            preset.protocol === "doh" && preset.dohUrl
              ? preset.dohUrl
              : preset.primary;
          label = preset.name;
        }
      }
      const res = await onRunLookup(domain.trim(), recordType, srv, label, proto);
      setSingleResult(res);
    } finally {
      setLoading(false);
    }
  };

  const handleCompare = async () => {
    if (!domain.trim()) return;
    setLoading(true);
    setSingleResult(null);
    try {
      const list = await onCompareResolvers(domain.trim(), recordType);
      setCompareResults(list);
    } finally {
      setLoading(false);
    }
  };

  const compareConsensus = useMemo(() => {
    if (compareResults.length < 2) return null;
    const ipSets = compareResults
      .filter((r) => !r.error && r.records.length > 0)
      .map((r) =>
        r.records
          .filter((rec) => rec.recordType === recordType)
          .map((rec) => rec.value)
          .sort()
          .join(",")
      )
      .filter(Boolean);
    if (ipSets.length < 2) return null;
    const unique = new Set(ipSets);
    return unique.size === 1 ? "consistent" : "divergent";
  }, [compareResults, recordType]);

  return (
    <div className="sheet-inner">
      <div className="page-header">
        <div className="page-title-block">
          <h1 className="page-title">{dict.pageTitleDiagnostics}</h1>
          <p className="page-subtitle">
            直接构造 RFC 1035 / DoH 报文查询指定节点，验证解析记录、TTL 与劫持差异
          </p>
        </div>
      </div>

      <form className="panel" onSubmit={handleLookup}>
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "minmax(180px, 1.4fr) 120px minmax(180px, 1fr) auto auto",
            gap: 12,
            alignItems: "end",
          }}
        >
          <div className="field">
            <label htmlFor="diag-domain">{dict.diagDomainLabel}</label>
            <input
              id="diag-domain"
              className="mono"
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              placeholder="github.com"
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
                  {p.name} ({p.protocol === "doh" ? "DoH" : p.primary})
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
      </form>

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
              <div className="panel-sub mono">{singleResult.server}</div>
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
                <span className="pill pill-neutral num">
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
                      <td className="mono">{rec.name}</td>
                      <td>
                        <span className="pill pill-neutral">{rec.recordType}</span>
                      </td>
                      <td className="num mono">{rec.ttl} s</td>
                      <td className="mono">{rec.value}</td>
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
          {compareConsensus && (
            <div
              className={`notice-bar ${
                compareConsensus === "consistent" ? "positive" : "warning"
              }`}
            >
              <span>
                {compareConsensus === "consistent"
                  ? dict.diagConsistent
                  : dict.diagDivergent}
              </span>
            </div>
          )}

          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>解析节点</th>
                  <th>协议</th>
                  <th>状态</th>
                  <th className="num">{dict.diagLatency}</th>
                  <th>解析结果</th>
                </tr>
              </thead>
              <tbody>
                {compareResults.map((item) => (
                  <tr key={`${item.server}-${item.protocol}`}>
                    <td>
                      <div className="resolver-name">{item.serverLabel}</div>
                      <div className="resolver-sub mono">{item.server}</div>
                    </td>
                    <td>
                      <span
                        className={`pill ${
                          item.protocol === "doh"
                            ? "pill-accent"
                            : "pill-neutral"
                        }`}
                      >
                        {item.protocol.toUpperCase()}
                      </span>
                    </td>
                    <td>
                      <span
                        className={`pill ${
                          item.rcode === "NOERROR"
                            ? "pill-positive"
                            : "pill-negative"
                        }`}
                      >
                        {item.rcode}
                      </span>
                    </td>
                    <td className="num mono">
                      {item.latencyMs !== null
                        ? `${item.latencyMs.toFixed(1)} ms`
                        : "—"}
                    </td>
                    <td className="mono">
                      {item.error
                        ? item.error
                        : item.records.length > 0
                        ? item.records
                            .map((r) => `${r.recordType}: ${r.value} (${r.ttl}s)`)
                            .join(" · ")
                        : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
