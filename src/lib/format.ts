import type {
  AdapterInfo,
  BenchmarkScenario,
  DnsPreset,
  HostsMatchInfo,
  LookupResult,
  RecordType,
} from "../types/dns";

export interface ScenarioMeta {
  id: BenchmarkScenario;
  label: string;
  domainsLabel: string;
}

export const BENCHMARK_SCENARIOS: ScenarioMeta[] = [
  { id: "cn", label: "日常国内", domainsLabel: "baidu · qq · bilibili" },
  { id: "dev", label: "GitHub / 开发", domainsLabel: "github · npmjs · crates.io" },
  { id: "gaming", label: "Steam / 游戏", domainsLabel: "steam · epic · battle.net" },
  { id: "streaming", label: "流媒体", domainsLabel: "youtube · netflix · bilibili" },
  { id: "pollution", label: "防污染探测", domainsLabel: "github · google · cloudflare" },
  { id: "custom", label: "自定义域名", domainsLabel: "使用设置中的域名" },
];

export interface EcsPresetMeta {
  value: string;
  label: string;
}

export const ECS_PRESETS: EcsPresetMeta[] = [
  { value: "", label: "不携带 ECS (默认)" },
  { value: "202.96.128.0/24", label: "广东电信 (202.96.128.0/24)" },
  { value: "123.123.123.0/24", label: "北京联通 (123.123.123.0/24)" },
  { value: "211.136.112.0/24", label: "上海移动 (211.136.112.0/24)" },
  { value: "203.80.96.0/24", label: "中国香港 (203.80.96.0/24)" },
  { value: "8.8.8.0/24", label: "美国参考网段 (8.8.8.0/24)" },
];

export function formatTtl(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return "—";
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) {
    const m = Math.round(seconds / 60);
    return `${seconds}s (${m}m)`;
  }
  if (seconds < 86400) {
    const h = +(seconds / 3600).toFixed(1);
    return `${seconds}s (${h}h)`;
  }
  const d = +(seconds / 86400).toFixed(1);
  return `${seconds}s (${d}d)`;
}

export function formatRelativeTime(iso: string, lang: "zh" | "en" = "zh"): string {
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return iso;
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));

  if (lang === "en") {
    if (diffSec < 45) return "just now";
    if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
    if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
    if (diffSec < 172800) return "yesterday";
    return `${Math.floor(diffSec / 86400)}d ago`;
  }

  if (diffSec < 45) return "刚刚";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`;
  if (diffSec < 172800) return "昨天";
  return `${Math.floor(diffSec / 86400)} 天前`;
}

export function protocolBadgeLabel(
  preset: DnsPreset
): "DoH" | "DoT" | "DoQ" | "IPv6" | "TCP" | "UDP" {
  if (preset.protocol === "doh") return "DoH";
  if (preset.protocol === "dot") return "DoT";
  if (preset.protocol === "doq") return "DoQ";
  if (preset.primary.includes(":")) return "IPv6";
  if (preset.protocol === "tcp") return "TCP";
  return "UDP";
}

function ipSubnetKey(ip: string): string {
  const trimmed = ip.trim().toLowerCase();
  if (trimmed.includes(":")) {
    return trimmed.split(":").slice(0, 3).join(":");
  }
  const parts = trimmed.split(".");
  if (parts.length === 4) {
    return `${parts[0]}.${parts[1]}.${parts[2]}`;
  }
  return trimmed;
}

export function isSuspiciousBogonIp(ip: string): boolean {
  const s = ip.trim();
  if (s === "0.0.0.0" || s === "::" || s === "::1") return true;
  if (s.startsWith("127.")) return true;
  if (s.startsWith("198.18.") || s.startsWith("198.19.")) return true;
  return false;
}

export type ConsensusStatus = "consensus" | "divergent" | "anomaly" | "neutral";

export interface ConsensusEvaluation {
  overall: "consistent" | "divergent" | "anomaly" | "insufficient";
  perServer: Map<string, { status: ConsensusStatus; note: string }>;
}

export function evaluateConsensus(
  results: LookupResult[],
  recordType: RecordType
): ConsensusEvaluation {
  const perServer = new Map<string, { status: ConsensusStatus; note: string }>();
  if (results.length === 0) {
    return { overall: "insufficient", perServer };
  }

  const getValues = (r: LookupResult) =>
    r.records
      .filter((rec) => rec.recordType === recordType)
      .map((rec) => rec.value.trim())
      .filter(Boolean);

  const trustedRows = results.filter(
    (r) =>
      !r.error &&
      r.rcode === "NOERROR" &&
      (r.protocol === "doh" ||
        r.protocol === "dot" ||
        r.protocol === "doq" ||
        r.server === "223.5.5.5" ||
        r.server === "119.29.29.29")
  );
  const referenceRows =
    trustedRows.length > 0 ? trustedRows : results.filter((r) => !r.error);

  const trustedSubnets = new Set<string>();
  const trustedExact = new Set<string>();
  for (const r of referenceRows) {
    for (const val of getValues(r)) {
      if (!isSuspiciousBogonIp(val)) {
        trustedExact.add(val);
        trustedSubnets.add(ipSubnetKey(val));
      }
    }
  }

  if (trustedExact.size === 0) {
    for (const r of results) {
      const key = `${r.server}|${r.protocol}`;
      perServer.set(key, {
        status: r.error || r.rcode !== "NOERROR" ? "anomaly" : "neutral",
        note: r.error ? "查询失败" : r.rcode,
      });
    }
    return { overall: "insufficient", perServer };
  }

  let anyDivergent = false;
  let anyAnomaly = false;

  for (const r of results) {
    const key = `${r.server}|${r.protocol}`;
    const vals = getValues(r);

    if (r.error || r.rcode !== "NOERROR") {
      anyAnomaly = true;
      perServer.set(key, {
        status: "anomaly",
        note: r.error ? "解析失败 / 超时" : `异常状态 ${r.rcode}`,
      });
      continue;
    }

    if (vals.length === 0) {
      anyDivergent = true;
      perServer.set(key, {
        status: "divergent",
        note: "未返回目标记录",
      });
      continue;
    }

    if (vals.some(isSuspiciousBogonIp)) {
      anyAnomaly = true;
      perServer.set(key, {
        status: "anomaly",
        note: "返回环回或保留地址（疑似污染/拦截）",
      });
      continue;
    }

    const exactMatch = vals.some((v) => trustedExact.has(v));
    const subnetMatch = vals.some((v) => trustedSubnets.has(ipSubnetKey(v)));

    if (exactMatch || subnetMatch) {
      perServer.set(key, {
        status: "consensus",
        note: exactMatch ? "与加密对照完全一致" : "与加密对照同网段一致",
      });
    } else {
      anyDivergent = true;
      perServer.set(key, {
        status: "divergent",
        note: "网段不同（可能为 CDN 就近调度或劫持）",
      });
    }
  }

  const overall = anyAnomaly
    ? "anomaly"
    : anyDivergent
    ? "divergent"
    : "consistent";

  return { overall, perServer };
}

/**
 * Redacts private RFC1918 / link-local IPv4/IPv6 addresses and MAC addresses
 * before sharing diagnostic reports externally.
 */
export function redactSensitiveText(input: string): string {
  return input
    .replace(
      /\b([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g,
      "[REDACTED-MAC]"
    )
    .replace(
      /\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})\b/g,
      "[LAN-IP]"
    )
    .replace(/\bfe80:[0-9a-fA-F:]+\b/gi, "[LINK-LOCAL-V6]");
}

export function generateSanitizedDiagnosticMarkdown(opts: {
  domain: string;
  recordType: RecordType;
  ecs: string;
  adapter: AdapterInfo | null;
  singleResult: LookupResult | null;
  compareResults: LookupResult[];
  consensus: ConsensusEvaluation;
  hostsTakeover?: HostsMatchInfo | null;
}): string {
  const {
    domain,
    recordType,
    ecs,
    adapter,
    singleResult,
    compareResults,
    consensus,
    hostsTakeover,
  } = opts;
  const now = new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC";

  const verdictLabel =
    consensus.overall === "consistent"
      ? "一致（未检测到明显劫持）"
      : consensus.overall === "anomaly"
      ? "异常（疑似污染或查询失败）"
      : consensus.overall === "divergent"
      ? "存在网段差异（可能为 CDN 调度或非加密劫持）"
      : "单节点查询 / 数据不足";

  const lines: string[] = [
    `### RustDNS 脱敏诊断报告`,
    ``,
    `- **查询目标**: \`${domain}\` (${recordType})`,
    `- **EDNS Client Subnet (ECS)**: \`${ecs.trim() || "未指定"}\``,
    `- **诊断时间**: ${now}`,
  ];

  if (hostsTakeover) {
    lines.push(
      `- **本地 Hosts 接管**: 已命中 \`[${hostsTakeover.groupName}]\` -> \`${redactSensitiveText(hostsTakeover.ip)}\` (第 ${hostsTakeover.line} 行)`
    );
  }

  if (adapter) {
    const dnsMode = adapter.ipv4DnsMode === "static" ? "静态" : "DHCP";
    const safeDns = adapter.ipv4Dns.map((ip) => redactSensitiveText(ip)).join(", ") || "自动";
    lines.push(
      `- **活动网卡**: ${adapter.adapterType} · IPv4 ${dnsMode} (\`${safeDns}\`)${adapter.dohEnabled ? " · DoH 已启用" : ""}`
    );
  }

  if (compareResults.length > 0) {
    lines.push(`- **多节点共识判定**: ${verdictLabel}`);
    lines.push(``);
    lines.push(`| 解析节点 | 协议 | 状态 | 延迟 | 返回记录 (TTL) | 判定 |`);
    lines.push(`| :--- | :---: | :---: | :---: | :--- | :--- |`);

    for (const r of compareResults) {
      const key = `${r.server}|${r.protocol}`;
      const v = consensus.perServer.get(key);
      const latency = r.latencyMs !== null ? `${r.latencyMs.toFixed(1)} ms` : "—";
      const recStr = r.error
        ? `错误: ${r.error}`
        : r.records.length > 0
        ? r.records
            .slice(0, 4)
            .map((rec) => `${rec.recordType} ${rec.value} (${formatTtl(rec.ttl)})`)
            .join("<br/>")
        : "无记录";
      lines.push(
        `| ${redactSensitiveText(r.serverLabel)} | ${r.protocol.toUpperCase()} | ${r.rcode} | ${latency} | ${redactSensitiveText(recStr)} | ${v?.note ?? "—"} |`
      );
    }
  } else if (singleResult) {
    lines.push(
      `- **目标服务器**: ${redactSensitiveText(singleResult.serverLabel)} (\`${redactSensitiveText(singleResult.server)}\`, ${singleResult.protocol.toUpperCase()})`
    );
    lines.push(
      `- **响应状态**: \`${singleResult.rcode}\` · ${singleResult.latencyMs !== null ? `${singleResult.latencyMs.toFixed(1)} ms` : "超时"}`
    );
    lines.push(``);
    if (singleResult.error) {
      lines.push(`> 查询错误: ${redactSensitiveText(singleResult.error)}`);
    } else {
      lines.push(`| 名称 | 类型 | TTL | 记录值 |`);
      lines.push(`| :--- | :---: | :---: | :--- |`);
      for (const rec of singleResult.records) {
        lines.push(
          `| \`${rec.name}\` | ${rec.recordType} | ${formatTtl(rec.ttl)} | \`${redactSensitiveText(rec.value)}\` |`
        );
      }
    }
  }

  lines.push(``);
  lines.push(`> *本报告由 RustDNS 自动脱敏，已隐藏本机内网 IP 与 MAC 地址。*`);
  return lines.join("\n");
}
