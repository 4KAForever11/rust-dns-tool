import type {
  AdapterInfo,
  ApplyDnsRequest,
  AppSettings,
  BenchmarkConfig,
  BenchmarkProgressEvent,
  BenchmarkResult,
  DnsPreset,
  DnsSnapshot,
  LookupResult,
  OperationOutcome,
  RecordType,
  SystemEnvInfo,
} from "../types/dns";

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

async function tauriInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<T>(cmd, args);
}

// ── Browser preview fallback dataset (only used outside Tauri, e.g. Vite visual audit) ──
const PREVIEW_ADAPTERS: AdapterInfo[] = [
  {
    name: "以太网",
    description: "Intel(R) Ethernet Controller (3) I225-V",
    guid: "{A8F32B19-74C1-4E2A-9D41-3C8E71B409F2}",
    ifIndex: 14,
    adapterType: "Ethernet",
    connected: true,
    macAddress: "D8-BB-C1-42-9A-18",
    ipv4Addresses: ["192.168.31.108"],
    ipv6Addresses: ["fe80::4c2b:19a4:8f12:30d9"],
    ipv4DnsMode: "static",
    ipv4Dns: ["223.5.5.5", "223.6.6.6"],
    ipv6DnsMode: "dhcp",
    ipv6Dns: ["2400:3200::1"],
    dohEnabled: false,
  },
  {
    name: "WLAN",
    description: "Intel(R) Wi-Fi 6E AX211 160MHz",
    guid: "{C1E44D08-29F0-4B18-88A3-91D520A674C0}",
    ifIndex: 8,
    adapterType: "Wi-Fi",
    connected: false,
    macAddress: "A4-6B-B6-1F-30-E4",
    ipv4Addresses: [],
    ipv6Addresses: [],
    ipv4DnsMode: "dhcp",
    ipv4Dns: [],
    ipv6DnsMode: "dhcp",
    ipv6Dns: [],
    dohEnabled: false,
  },
];

const PREVIEW_PRESETS: DnsPreset[] = [
  {
    id: "builtin-ali",
    group: "国内公共 DNS",
    name: "阿里 AliDNS",
    primary: "223.5.5.5",
    secondary: "223.6.6.6",
    ipv6Primary: "2400:3200::1",
    ipv6Secondary: "2400:3200:baba::1",
    dohUrl: "https://dns.alidns.com/dns-query",
    protocol: "udp",
    note: "阿里云全网 BGP 公共解析，支持 IPv6 与 DoH",
    isBuiltin: true,
    tags: ["BGP", "IPv6", "DoH"],
  },
  {
    id: "builtin-dnspod",
    group: "国内公共 DNS",
    name: "腾讯 DNSPod",
    primary: "119.29.29.29",
    secondary: "119.28.28.28",
    ipv6Primary: "2402:4e00::",
    ipv6Secondary: "2402:4e00:1::",
    dohUrl: "https://doh.pub/dns-query",
    protocol: "udp",
    note: "腾讯云 BGP 公共 DNS，国内解析速度快",
    isBuiltin: true,
    tags: ["BGP", "IPv6", "DoH"],
  },
  {
    id: "builtin-bytedance",
    group: "国内公共 DNS",
    name: "字节跳动 TrafficRoute",
    primary: "180.184.1.1",
    secondary: "180.184.2.2",
    ipv6Primary: null,
    ipv6Secondary: null,
    dohUrl: null,
    protocol: "udp",
    note: "火山引擎公共 DNS，低延迟且无广告劫持",
    isBuiltin: true,
    tags: ["低延迟", "纯净"],
  },
  {
    id: "builtin-huawei",
    group: "国内公共 DNS",
    name: "华为云 DNS",
    primary: "122.9.0.10",
    secondary: "122.9.0.11",
    ipv6Primary: null,
    ipv6Secondary: null,
    dohUrl: null,
    protocol: "udp",
    note: "华为云公共解析节点",
    isBuiltin: true,
    tags: ["BGP"],
  },
  {
    id: "builtin-114",
    group: "国内公共 DNS",
    name: "114 DNS",
    primary: "114.114.114.114",
    secondary: "114.114.115.115",
    ipv6Primary: null,
    ipv6Secondary: null,
    dohUrl: null,
    protocol: "udp",
    note: "南京信风经典三网通用 DNS",
    isBuiltin: true,
    tags: ["三网"],
  },
  {
    id: "builtin-cloudflare",
    group: "海外与全球 DNS",
    name: "Cloudflare",
    primary: "1.1.1.1",
    secondary: "1.0.0.1",
    ipv6Primary: "2606:4700:4700::1111",
    ipv6Secondary: "2606:4700:4700::1001",
    dohUrl: "https://cloudflare-dns.com/dns-query",
    protocol: "udp",
    note: "全球 Anycast，注重隐私保护",
    isBuiltin: true,
    tags: ["Anycast", "IPv6", "DoH"],
  },
  {
    id: "builtin-google",
    group: "海外与全球 DNS",
    name: "Google Public DNS",
    primary: "8.8.8.8",
    secondary: "8.8.4.4",
    ipv6Primary: "2001:4860:4860::8888",
    ipv6Secondary: "2001:4860:4860::8844",
    dohUrl: "https://dns.google/dns-query",
    protocol: "udp",
    note: "Google 全球公共 DNS，支持 EDNS Client Subnet",
    isBuiltin: true,
    tags: ["ECS", "IPv6", "DoH"],
  },
  {
    id: "builtin-adguard",
    group: "海外与全球 DNS",
    name: "AdGuard DNS",
    primary: "94.140.14.14",
    secondary: "94.140.15.15",
    ipv6Primary: "2a10:50c0::ad1:ff",
    ipv6Secondary: "2a10:50c0::ad2:ff",
    dohUrl: "https://dns.adguard-dns.com/dns-query",
    protocol: "udp",
    note: "内置广告与追踪域名拦截",
    isBuiltin: true,
    tags: ["去广告", "DoH"],
  },
  {
    id: "builtin-ct-gd",
    group: "运营商骨干 DNS",
    name: "广东电信主备",
    primary: "202.96.128.86",
    secondary: "202.96.128.166",
    ipv6Primary: null,
    ipv6Secondary: null,
    dohUrl: null,
    protocol: "udp",
    note: "广州/东莞/珠三角电信宽带骨干节点",
    isBuiltin: true,
    tags: ["电信", "低延迟"],
  },
  {
    id: "builtin-doh-ali",
    group: "加密 DNS (DoH)",
    name: "阿里 DoH",
    primary: "223.5.5.5",
    secondary: "223.6.6.6",
    ipv6Primary: "2400:3200::1",
    ipv6Secondary: null,
    dohUrl: "https://dns.alidns.com/dns-query",
    protocol: "doh",
    note: "RFC 8484 HTTPS 加密解析，防止本地劫持",
    isBuiltin: true,
    tags: ["DoH", "防劫持"],
  },
  {
    id: "builtin-doh-dnspod",
    group: "加密 DNS (DoH)",
    name: "腾讯 DoH",
    primary: "119.29.29.29",
    secondary: "119.28.28.28",
    ipv6Primary: "2402:4e00::",
    ipv6Secondary: null,
    dohUrl: "https://doh.pub/dns-query",
    protocol: "doh",
    note: "DNSPod HTTPS 加密解析",
    isBuiltin: true,
    tags: ["DoH", "防劫持"],
  },
];

const PREVIEW_RESULTS: Record<string, BenchmarkResult> = {
  "builtin-ct-gd": {
    presetId: "builtin-ct-gd",
    target: "202.96.128.86",
    protocol: "udp",
    avgMs: 7.4,
    minMs: 6.8,
    maxMs: 8.1,
    jitterMs: 0.6,
    successCount: 3,
    totalCount: 3,
    lossPercent: 0,
    resolvedIps: ["183.2.172.177"],
    rcode: "NOERROR",
    error: null,
    testedAt: "2026-12-26T00:55:00Z",
  },
  "builtin-ali": {
    presetId: "builtin-ali",
    target: "223.5.5.5",
    protocol: "udp",
    avgMs: 11.2,
    minMs: 10.4,
    maxMs: 12.1,
    jitterMs: 0.9,
    successCount: 3,
    totalCount: 3,
    lossPercent: 0,
    resolvedIps: ["183.2.172.177"],
    rcode: "NOERROR",
    error: null,
    testedAt: "2026-12-26T00:55:00Z",
  },
  "builtin-dnspod": {
    presetId: "builtin-dnspod",
    target: "119.29.29.29",
    protocol: "udp",
    avgMs: 14.8,
    minMs: 13.9,
    maxMs: 16.0,
    jitterMs: 1.1,
    successCount: 3,
    totalCount: 3,
    lossPercent: 0,
    resolvedIps: ["183.2.172.177"],
    rcode: "NOERROR",
    error: null,
    testedAt: "2026-12-26T00:55:00Z",
  },
  "builtin-bytedance": {
    presetId: "builtin-bytedance",
    target: "180.184.1.1",
    protocol: "udp",
    avgMs: 16.5,
    minMs: 15.2,
    maxMs: 17.9,
    jitterMs: 1.3,
    successCount: 3,
    totalCount: 3,
    lossPercent: 0,
    resolvedIps: ["183.2.172.177"],
    rcode: "NOERROR",
    error: null,
    testedAt: "2026-12-26T00:55:00Z",
  },
  "builtin-huawei": {
    presetId: "builtin-huawei",
    target: "122.9.0.10",
    protocol: "udp",
    avgMs: 21.3,
    minMs: 19.8,
    maxMs: 23.1,
    jitterMs: 1.7,
    successCount: 3,
    totalCount: 3,
    lossPercent: 0,
    resolvedIps: ["183.2.172.177"],
    rcode: "NOERROR",
    error: null,
    testedAt: "2026-12-26T00:55:00Z",
  },
  "builtin-114": {
    presetId: "builtin-114",
    target: "114.114.114.114",
    protocol: "udp",
    avgMs: 29.4,
    minMs: 27.6,
    maxMs: 31.5,
    jitterMs: 1.9,
    successCount: 3,
    totalCount: 3,
    lossPercent: 0,
    resolvedIps: ["183.2.172.177"],
    rcode: "NOERROR",
    error: null,
    testedAt: "2026-12-26T00:55:00Z",
  },
  "builtin-doh-ali": {
    presetId: "builtin-doh-ali",
    target: "https://dns.alidns.com/dns-query",
    protocol: "doh",
    avgMs: 36.2,
    minMs: 32.0,
    maxMs: 41.8,
    jitterMs: 4.5,
    successCount: 3,
    totalCount: 3,
    lossPercent: 0,
    resolvedIps: ["183.2.172.177"],
    rcode: "NOERROR",
    error: null,
    testedAt: "2026-12-26T00:55:00Z",
  },
  "builtin-doh-dnspod": {
    presetId: "builtin-doh-dnspod",
    target: "https://doh.pub/dns-query",
    protocol: "doh",
    avgMs: 42.7,
    minMs: 38.4,
    maxMs: 47.9,
    jitterMs: 4.9,
    successCount: 3,
    totalCount: 3,
    lossPercent: 0,
    resolvedIps: ["183.2.172.177"],
    rcode: "NOERROR",
    error: null,
    testedAt: "2026-12-26T00:55:00Z",
  },
  "builtin-cloudflare": {
    presetId: "builtin-cloudflare",
    target: "1.1.1.1",
    protocol: "udp",
    avgMs: 84.6,
    minMs: 79.1,
    maxMs: 91.2,
    jitterMs: 5.8,
    successCount: 3,
    totalCount: 3,
    lossPercent: 0,
    resolvedIps: ["183.2.172.42"],
    rcode: "NOERROR",
    error: null,
    testedAt: "2026-12-26T00:55:00Z",
  },
  "builtin-google": {
    presetId: "builtin-google",
    target: "8.8.8.8",
    protocol: "udp",
    avgMs: 118.4,
    minMs: 112.0,
    maxMs: 126.5,
    jitterMs: 7.2,
    successCount: 2,
    totalCount: 3,
    lossPercent: 33.3,
    resolvedIps: ["183.2.172.42"],
    rcode: "NOERROR",
    error: null,
    testedAt: "2026-12-26T00:55:00Z",
  },
  "builtin-adguard": {
    presetId: "builtin-adguard",
    target: "94.140.14.14",
    protocol: "udp",
    avgMs: null,
    minMs: null,
    maxMs: null,
    jitterMs: null,
    successCount: 0,
    totalCount: 3,
    lossPercent: 100,
    resolvedIps: [],
    rcode: null,
    error: "网络超时",
    testedAt: "2026-12-26T00:55:00Z",
  },
};

const PREVIEW_SNAPSHOTS: DnsSnapshot[] = [
  {
    id: "snap-1",
    createdAt: "2026-12-26T00:42:10Z",
    adapterName: "以太网",
    reason: "切换至 阿里 AliDNS 前自动备份",
    ipv4Mode: "dhcp",
    ipv4Dns: ["192.168.31.1"],
    ipv6Mode: "dhcp",
    ipv6Dns: [],
  },
];

let previewSettings: AppSettings = {
  theme: "light",
  language: "zh",
  benchmark: {
    testDomain: "www.baidu.com",
    rounds: 3,
    timeoutMs: 1500,
    concurrency: 24,
    queryType: "A",
  },
  minimizeToTray: false,
  autoFlushCache: true,
  autoBackupBeforeApply: true,
};

let previewCustomPresets: DnsPreset[] = [];

export const api = {
  async getSystemEnv(): Promise<SystemEnvInfo> {
    if (isTauriRuntime()) return tauriInvoke("get_system_env");
    return {
      isAdmin: true,
      windowsVersion: "Windows 10 Pro 22H2",
      windowsBuild: 19045,
      dohSupported: false,
      appVersion: "1.0.0",
    };
  },

  async listAdapters(): Promise<AdapterInfo[]> {
    if (isTauriRuntime()) return tauriInvoke("list_adapters");
    return [...PREVIEW_ADAPTERS];
  },

  async listPresets(): Promise<DnsPreset[]> {
    if (isTauriRuntime()) return tauriInvoke("list_presets");
    return [...PREVIEW_PRESETS, ...previewCustomPresets];
  },

  async getBenchmarkCache(): Promise<Record<string, BenchmarkResult>> {
    if (isTauriRuntime()) return tauriInvoke("get_benchmark_cache");
    return { ...PREVIEW_RESULTS };
  },

  async startBenchmark(
    presetIds: string[],
    config: BenchmarkConfig
  ): Promise<BenchmarkResult[]> {
    if (isTauriRuntime()) {
      return tauriInvoke("start_benchmark", { presetIds, config });
    }
    return presetIds
      .map((id) => PREVIEW_RESULTS[id])
      .filter((r): r is BenchmarkResult => Boolean(r));
  },

  async cancelBenchmark(): Promise<void> {
    if (isTauriRuntime()) return tauriInvoke("cancel_benchmark");
  },

  async onBenchmarkProgress(
    cb: (evt: BenchmarkProgressEvent) => void
  ): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    const unlisten = await listen<BenchmarkProgressEvent>(
      "benchmark-progress",
      (event) => cb(event.payload)
    );
    return unlisten;
  },

  async applyDns(request: ApplyDnsRequest): Promise<OperationOutcome> {
    if (isTauriRuntime()) return tauriInvoke("apply_dns", { request });
    return {
      ok: true,
      message: `预览模式：已模拟将「${request.adapterName}」DNS 切换为 ${request.label}`,
      detail: null,
    };
  },

  async resetDns(adapterName: string): Promise<OperationOutcome> {
    if (isTauriRuntime()) return tauriInvoke("reset_dns", { adapterName });
    return {
      ok: true,
      message: `预览模式：已模拟恢复「${adapterName}」为 DHCP 自动获取`,
      detail: null,
    };
  },

  async flushDnsCache(): Promise<OperationOutcome> {
    if (isTauriRuntime()) return tauriInvoke("flush_dns_cache");
    return { ok: true, message: "系统 DNS 缓存已刷新", detail: null };
  },

  async relaunchAsAdmin(): Promise<OperationOutcome> {
    if (isTauriRuntime()) return tauriInvoke("relaunch_as_admin");
    return { ok: true, message: "预览模式：无需提权", detail: null };
  },

  async saveCustomPreset(preset: DnsPreset): Promise<DnsPreset[]> {
    if (isTauriRuntime()) return tauriInvoke("save_custom_preset", { preset });
    previewCustomPresets = [
      ...previewCustomPresets.filter((p) => p.id !== preset.id),
      { ...preset, isBuiltin: false },
    ];
    return [...PREVIEW_PRESETS, ...previewCustomPresets];
  },

  async deleteCustomPreset(presetId: string): Promise<DnsPreset[]> {
    if (isTauriRuntime()) return tauriInvoke("delete_custom_preset", { presetId });
    previewCustomPresets = previewCustomPresets.filter((p) => p.id !== presetId);
    return [...PREVIEW_PRESETS, ...previewCustomPresets];
  },

  async importPresetsJson(jsonText: string): Promise<DnsPreset[]> {
    if (isTauriRuntime()) return tauriInvoke("import_presets_json", { jsonText });
    const parsed = JSON.parse(jsonText) as DnsPreset[];
    previewCustomPresets = [...previewCustomPresets, ...parsed.map((p) => ({ ...p, isBuiltin: false }))];
    return [...PREVIEW_PRESETS, ...previewCustomPresets];
  },

  async exportCustomPresetsJson(): Promise<string> {
    if (isTauriRuntime()) return tauriInvoke("export_custom_presets_json");
    return JSON.stringify(previewCustomPresets, null, 2);
  },

  async listSnapshots(): Promise<DnsSnapshot[]> {
    if (isTauriRuntime()) return tauriInvoke("list_snapshots");
    return [...PREVIEW_SNAPSHOTS];
  },

  async createManualSnapshot(adapterName: string): Promise<DnsSnapshot[]> {
    if (isTauriRuntime()) return tauriInvoke("create_manual_snapshot", { adapterName });
    return [...PREVIEW_SNAPSHOTS];
  },

  async rollbackSnapshot(snapshotId: string): Promise<OperationOutcome> {
    if (isTauriRuntime()) return tauriInvoke("rollback_snapshot", { snapshotId });
    return { ok: true, message: `预览模式：已回滚快照 ${snapshotId}`, detail: null };
  },

  async deleteSnapshot(snapshotId: string): Promise<DnsSnapshot[]> {
    if (isTauriRuntime()) return tauriInvoke("delete_snapshot", { snapshotId });
    return PREVIEW_SNAPSHOTS.filter((s) => s.id !== snapshotId);
  },

  async runDnsLookup(
    domain: string,
    recordType: RecordType,
    server: string,
    serverLabel: string,
    protocol: "udp" | "tcp" | "doh"
  ): Promise<LookupResult> {
    if (isTauriRuntime()) {
      return tauriInvoke("run_dns_lookup", {
        domain,
        recordType,
        server,
        serverLabel,
        protocol,
      });
    }
    return {
      domain,
      server,
      serverLabel,
      protocol,
      queryType: recordType,
      rcode: "NOERROR",
      latencyMs: 11.6,
      records: [
        { name: domain, recordType: "CNAME", ttl: 240, value: "www.a.shifen.com" },
        { name: "www.a.shifen.com", recordType: "A", ttl: 60, value: "183.2.172.177" },
        { name: "www.a.shifen.com", recordType: "A", ttl: 60, value: "183.2.172.42" },
      ],
      error: null,
    };
  },

  async compareDnsResolvers(
    domain: string,
    recordType: RecordType,
    adapterName: string | null
  ): Promise<LookupResult[]> {
    if (isTauriRuntime()) {
      return tauriInvoke("compare_dns_resolvers", {
        domain,
        recordType,
        adapterName,
      });
    }
    return [
      {
        domain,
        server: "223.5.5.5",
        serverLabel: "当前网卡 DNS (223.5.5.5)",
        protocol: "udp",
        queryType: recordType,
        rcode: "NOERROR",
        latencyMs: 11.4,
        records: [{ name: domain, recordType: "A", ttl: 60, value: "183.2.172.177" }],
        error: null,
      },
      {
        domain,
        server: "https://dns.alidns.com/dns-query",
        serverLabel: "阿里 DoH",
        protocol: "doh",
        queryType: recordType,
        rcode: "NOERROR",
        latencyMs: 34.2,
        records: [{ name: domain, recordType: "A", ttl: 60, value: "183.2.172.177" }],
        error: null,
      },
      {
        domain,
        server: "119.29.29.29",
        serverLabel: "腾讯 DNSPod",
        protocol: "udp",
        queryType: recordType,
        rcode: "NOERROR",
        latencyMs: 15.1,
        records: [{ name: domain, recordType: "A", ttl: 60, value: "183.2.172.177" }],
        error: null,
      },
      {
        domain,
        server: "https://cloudflare-dns.com/dns-query",
        serverLabel: "Cloudflare DoH",
        protocol: "doh",
        queryType: recordType,
        rcode: "NOERROR",
        latencyMs: 92.8,
        records: [{ name: domain, recordType: "A", ttl: 120, value: "183.2.172.42" }],
        error: null,
      },
    ];
  },

  async getSettings(): Promise<AppSettings> {
    if (isTauriRuntime()) return tauriInvoke("get_settings");
    return { ...previewSettings };
  },

  async saveSettings(settings: AppSettings): Promise<AppSettings> {
    if (isTauriRuntime()) return tauriInvoke("save_settings", { settings });
    previewSettings = { ...settings };
    return { ...previewSettings };
  },

  async clearBenchmarkCache(): Promise<void> {
    if (isTauriRuntime()) return tauriInvoke("clear_benchmark_cache");
  },
};
