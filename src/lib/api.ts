import type {
  AdapterInfo,
  ApplyDnsRequest,
  AppSettings,
  AutomationEventLog,
  BenchmarkConfig,
  BenchmarkProgressEvent,
  BenchmarkResult,
  ConnectivityCheckResult,
  DnsPreset,
  DnsProtocol,
  DnsSnapshot,
  DownloadedUpdateInfo,
  HostsGroup,
  HostsMatchInfo,
  HostsSyncOutcome,
  HostsSyntaxIssue,
  HostsWorkbenchState,
  LocalProxyConfig,
  LocalProxyStatus,
  LookupResult,
  NetworkContextSnapshot,
  NetworkRule,
  OperationOutcome,
  PortCheckResult,
  ProxyLogBatchEvent,
  ProxyQueryLogEntry,
  RecordType,
  SystemEnvInfo,
  UpdateCheckResult,
  UpdateDownloadProgressEvent,
  UpdateNetworkProfile,
  UpdateRouteMode,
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
    dnsSuffix: "lan",
    gatewayIp: "192.168.31.1",
    gatewayMac: "8C-53-C3-91-04-B2",
    wifiSsid: null,
    wifiBssid: null,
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
  {
    id: "builtin-dot-ali",
    group: "加密 DNS (DoT / DoQ)",
    name: "阿里 AliDNS DoT",
    primary: "223.5.5.5",
    secondary: "223.6.6.6",
    ipv6Primary: "2400:3200::1",
    ipv6Secondary: null,
    dohUrl: "https://dns.alidns.com/dns-query",
    tlsServerName: "dns.alidns.com",
    protocol: "dot",
    note: "RFC 7858 TLS:853 加密解析",
    isBuiltin: true,
    tags: ["DoT", "TLS"],
  },
  {
    id: "builtin-doq-ali",
    group: "加密 DNS (DoT / DoQ)",
    name: "阿里 AliDNS DoQ",
    primary: "223.5.5.5",
    secondary: "223.6.6.6",
    ipv6Primary: "2400:3200::1",
    ipv6Secondary: null,
    dohUrl: "https://dns.alidns.com/dns-query",
    tlsServerName: "dns.alidns.com",
    protocol: "doq",
    note: "RFC 9250 QUIC:853 零队头阻塞加密解析",
    isBuiltin: true,
    tags: ["DoQ", "QUIC"],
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
    minMs: 14.2,
    maxMs: 78.8,
    jitterMs: 4.5,
    firstMs: 78.8,
    warmAvgMs: 14.9,
    cdnTcpMs: 19.4,
    suspectedPollution: false,
    successCount: 3,
    totalCount: 3,
    lossPercent: 0,
    resolvedIps: ["183.2.172.177"],
    rcode: "NOERROR",
    error: null,
    testedAt: "2026-12-26T00:55:00Z",
  },
  "builtin-dot-ali": {
    presetId: "builtin-dot-ali",
    target: "223.5.5.5 (dns.alidns.com)",
    protocol: "dot",
    avgMs: 28.4,
    minMs: 12.6,
    maxMs: 58.2,
    jitterMs: 3.1,
    firstMs: 58.2,
    warmAvgMs: 13.5,
    cdnTcpMs: 18.9,
    suspectedPollution: false,
    successCount: 3,
    totalCount: 3,
    lossPercent: 0,
    resolvedIps: ["183.2.172.177"],
    rcode: "NOERROR",
    error: null,
    testedAt: "2026-12-26T00:55:00Z",
  },
  "builtin-doq-ali": {
    presetId: "builtin-doq-ali",
    target: "223.5.5.5 (dns.alidns.com)",
    protocol: "doq",
    avgMs: 24.6,
    minMs: 11.8,
    maxMs: 49.0,
    jitterMs: 2.8,
    firstMs: 49.0,
    warmAvgMs: 12.4,
    cdnTcpMs: 19.1,
    suspectedPollution: false,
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
    createdAt: new Date(Date.now() - 5 * 60 * 1000).toISOString(),
    adapterName: "以太网",
    reason: "切换至 阿里 AliDNS",
    ipv4Mode: "dhcp",
    ipv4Dns: ["192.168.31.1"],
    ipv6Mode: "dhcp",
    ipv6Dns: [],
    targetSummary: "223.5.5.5, 223.6.6.6",
  },
  {
    id: "snap-2",
    createdAt: new Date(Date.now() - 48 * 60 * 1000).toISOString(),
    adapterName: "以太网",
    reason: "切换至 腾讯 DNSPod",
    ipv4Mode: "static",
    ipv4Dns: ["114.114.114.114", "114.114.115.115"],
    ipv6Mode: "dhcp",
    ipv6Dns: [],
    targetSummary: "119.29.29.29, 119.28.28.28",
  },
];

let previewSettings: AppSettings = {
  theme: "system",
  language: "zh",
  benchmark: {
    testDomain: "www.baidu.com",
    scenario: "cn",
    antiCache: false,
    checkCdnTcp443: false,
    rounds: 3,
    timeoutMs: 1500,
    concurrency: 24,
    queryType: "A",
  },
  minimizeToTray: false,
  autoFlushCache: true,
  autoBackupBeforeApply: true,
  dohAllowFallback: true,
  safeApplyEnabled: true,
  favoriteIds: [
    "builtin-ali",
    "builtin-dnspod",
    "builtin-cloudflare",
    "builtin-doh-ali",
  ],
  automationEnabled: true,
  updateRouteMode: "auto",
  updateMirrorUrl: "https://gh-proxy.gdpicp.top/",
};

let previewRules: NetworkRule[] = [
  {
    id: "rule-home",
    name: "家里光纤宽带",
    enabled: true,
    priority: 10,
    targetAdapter: null,
    matcher: { kind: "gatewayMac", value: "8C-53-C3-91-04-B2" },
    action: { kind: "applyPreset", presetId: "builtin-doh-ali" },
    skipIfVpnActive: true,
  },
  {
    id: "rule-office",
    name: "公司内网办公",
    enabled: true,
    priority: 20,
    targetAdapter: null,
    matcher: { kind: "dnsSuffix", value: "corp.internal" },
    action: { kind: "resetDhcp", presetId: null },
    skipIfVpnActive: true,
  },
];

let previewAutoLogs: AutomationEventLog[] = [
  {
    id: "auto-1",
    timestamp: new Date(Date.now() - 8 * 60 * 1000).toISOString(),
    ruleId: "rule-home",
    ruleName: "家里光纤宽带",
    adapterName: "以太网",
    status: "applied",
    message: "自动规则「家里光纤宽带」已生效：已将「以太网」DNS 切换为 阿里 DoH",
  },
];

let previewCustomPresets: DnsPreset[] = [];

export const api = {
  isDesktop(): boolean {
    return isTauriRuntime();
  },

  async syncWindowAppearance(resolvedTheme: "light" | "dark"): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke("sync_window_appearance", { resolvedTheme });
    }
  },

  async showMainWindow(): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke("show_main_window");
    }
  },

  async windowMinimize(): Promise<void> {
    if (!isTauriRuntime()) return;
    const { getCurrentWindow } = await import("@tauri-apps/api/window");
    await getCurrentWindow().minimize();
  },

  async windowToggleMaximize(): Promise<boolean> {
    if (!isTauriRuntime()) return false;
    const { getCurrentWindow } = await import("@tauri-apps/api/window");
    const win = getCurrentWindow();
    await win.toggleMaximize();
    return win.isMaximized();
  },

  async windowIsMaximized(): Promise<boolean> {
    if (!isTauriRuntime()) return false;
    const { getCurrentWindow } = await import("@tauri-apps/api/window");
    return getCurrentWindow().isMaximized();
  },

  async windowClose(): Promise<void> {
    if (!isTauriRuntime()) return;
    const { getCurrentWindow } = await import("@tauri-apps/api/window");
    await getCurrentWindow().close();
  },

  async onWindowResized(cb: () => void): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { getCurrentWindow } = await import("@tauri-apps/api/window");
    return getCurrentWindow().onResized(() => cb());
  },

  async getSystemEnv(): Promise<SystemEnvInfo> {
    if (isTauriRuntime()) return tauriInvoke("get_system_env");
    return {
      isAdmin: true,
      windowsVersion: "Windows 11 Pro 24H2",
      windowsBuild: 26100,
      dohSupported: true,
      nativeDnsApiSupported: true,
      backdropMaterial: "mica",
      appVersion: "2.3.0",
      repoUrl: "https://github.com/4KAForever11/rust-dns-tool",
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
      snapshotId: "snap-1",
    };
  },

  async resetDns(adapterName: string): Promise<OperationOutcome> {
    if (isTauriRuntime()) return tauriInvoke("reset_dns", { adapterName });
    return {
      ok: true,
      message: `预览模式：已模拟恢复「${adapterName}」为 DHCP 自动获取`,
      detail: null,
      snapshotId: "snap-1",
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

  async setActiveAdapter(adapterName: string): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke("set_active_adapter", { adapterName });
    }
  },

  async verifyDnsConnectivity(
    targetIp: string | null,
    dohUrl: string | null,
    domains: string[] = []
  ): Promise<ConnectivityCheckResult> {
    if (isTauriRuntime()) {
      return tauriInvoke("verify_dns_connectivity", {
        targetIp,
        dohUrl,
        domains,
      });
    }
    return {
      ok: true,
      passed: 3,
      total: 3,
      avgMs: 14.2,
      probes: [
        { domain: "www.baidu.com", ok: true, latencyMs: 11.4, resolvedIp: "183.2.172.177", error: null },
        { domain: "www.qq.com", ok: true, latencyMs: 13.8, resolvedIp: "183.47.126.15", error: null },
        { domain: "www.bing.com", ok: true, latencyMs: 17.4, resolvedIp: "202.89.233.100", error: null },
      ],
    };
  },

  async onAdapterUpdated(
    cb: (payload: { ok: boolean; message: string }) => void
  ): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen<{ ok: boolean; message: string }>("adapter-updated", (e) =>
      cb(e.payload)
    );
  },

  async onTrayActionResult(
    cb: (payload: { ok: boolean; needsAdmin?: boolean; message: string }) => void
  ): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen<{ ok: boolean; needsAdmin?: boolean; message: string }>(
      "tray-action-result",
      (e) => cb(e.payload)
    );
  },

  async runDnsLookup(
    domain: string,
    recordType: RecordType,
    server: string,
    serverLabel: string,
    protocol: DnsProtocol,
    tlsServerName?: string | null,
    ecs?: string | null
  ): Promise<LookupResult> {
    if (isTauriRuntime()) {
      return tauriInvoke("run_dns_lookup", {
        domain,
        recordType,
        server,
        serverLabel,
        protocol,
        tlsServerName: tlsServerName ?? null,
        ecs: ecs ?? null,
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
    adapterName: string | null,
    ecs?: string | null
  ): Promise<LookupResult[]> {
    if (isTauriRuntime()) {
      return tauriInvoke("compare_dns_resolvers", {
        domain,
        recordType,
        adapterName,
        ecs: ecs ?? null,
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

  // ── v2.0 Auto-Profile Network Sensing & Rules ──

  async getNetworkContext(): Promise<NetworkContextSnapshot> {
    if (isTauriRuntime()) return tauriInvoke("get_network_context");
    return {
      capturedAt: new Date().toISOString(),
      vpnActive: false,
      vpnAdapters: [],
      systemProxy: null,
      primaryInterface: {
        adapterName: "以太网",
        adapterGuid: "{A8F32B19-74C1-4E2A-9D41-3C8E71B409F2}",
        adapterType: "Ethernet",
        ipv4Addresses: ["192.168.31.108"],
        dnsSuffix: "lan",
        gatewayIp: "192.168.31.1",
        gatewayMac: "8C-53-C3-91-04-B2",
        wifiSsid: null,
        wifiBssid: null,
      },
      interfaces: [
        {
          adapterName: "以太网",
          adapterGuid: "{A8F32B19-74C1-4E2A-9D41-3C8E71B409F2}",
          adapterType: "Ethernet",
          ipv4Addresses: ["192.168.31.108"],
          dnsSuffix: "lan",
          gatewayIp: "192.168.31.1",
          gatewayMac: "8C-53-C3-91-04-B2",
          wifiSsid: null,
          wifiBssid: null,
        },
      ],
      matchedRuleId: "rule-home",
      matchedRuleName: "家里光纤宽带",
    };
  },

  async listNetworkRules(): Promise<NetworkRule[]> {
    if (isTauriRuntime()) return tauriInvoke("list_network_rules");
    return [...previewRules];
  },

  async saveNetworkRule(rule: NetworkRule): Promise<NetworkRule[]> {
    if (isTauriRuntime()) return tauriInvoke("save_network_rule", { rule });
    const id = rule.id || `rule-${Math.random().toString(16).slice(2, 8)}`;
    const next = { ...rule, id };
    previewRules = [
      ...previewRules.filter((r) => r.id !== id),
      next,
    ].sort((a, b) => a.priority - b.priority);
    return [...previewRules];
  },

  async deleteNetworkRule(ruleId: string): Promise<NetworkRule[]> {
    if (isTauriRuntime()) return tauriInvoke("delete_network_rule", { ruleId });
    previewRules = previewRules.filter((r) => r.id !== ruleId);
    return [...previewRules];
  },

  async evaluateNetworkRulesNow(): Promise<
    [NetworkContextSnapshot, AutomationEventLog | null]
  > {
    if (isTauriRuntime()) return tauriInvoke("evaluate_network_rules_now");
    const ctx = await this.getNetworkContext();
    return [ctx, previewAutoLogs[0] ?? null];
  },

  async listAutomationLogs(): Promise<AutomationEventLog[]> {
    if (isTauriRuntime()) return tauriInvoke("list_automation_logs");
    return [...previewAutoLogs];
  },

  async clearAutomationLogs(): Promise<void> {
    if (isTauriRuntime()) return tauriInvoke("clear_automation_logs");
    previewAutoLogs = [];
  },

  async onNetworkContextUpdated(
    cb: (ctx: NetworkContextSnapshot) => void
  ): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen<NetworkContextSnapshot>("network-context-updated", (e) =>
      cb(e.payload)
    );
  },

  async onAutomationTriggered(
    cb: (entry: AutomationEventLog) => void
  ): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen<AutomationEventLog>("automation-triggered", (e) =>
      cb(e.payload)
    );
  },

  // ── v2.0 Smart In-App Updater & External Browser ──

  async openExternalUrl(url: string): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke("open_external_url", { url });
    } else if (typeof window !== "undefined") {
      window.open(url, "_blank", "noopener,noreferrer");
    }
  },

  async detectUpdateRoute(
    routeMode?: UpdateRouteMode,
    mirrorUrl?: string
  ): Promise<UpdateNetworkProfile> {
    if (isTauriRuntime()) {
      return tauriInvoke("detect_update_route", {
        routeMode: routeMode ?? null,
        mirrorUrl: mirrorUrl ?? null,
      });
    }
    const mirror = mirrorUrl || "https://gh-proxy.gdpicp.top/";
    return {
      systemProxy: null,
      tunActive: false,
      tunAdapters: [],
      countryCode: "CN",
      isChinaIp: true,
      chosenRoute: routeMode === "direct" ? "direct_github" : "mirror",
      chosenRouteLabel:
        routeMode === "direct"
          ? "强制 GitHub 官方直连"
          : "检测到中国大陆 IP · 自动使用加速站 (gh-proxy.gdpicp.top)",
      mirrorUrl: mirror,
    };
  },

  async checkAppUpdate(
    routeMode?: UpdateRouteMode,
    mirrorUrl?: string
  ): Promise<UpdateCheckResult> {
    if (isTauriRuntime()) {
      return tauriInvoke("check_app_update", {
        routeMode: routeMode ?? null,
        mirrorUrl: mirrorUrl ?? null,
      });
    }
    const network = await this.detectUpdateRoute(routeMode, mirrorUrl);
    return {
      currentVersion: "2.0.0",
      latestVersion: "2.0.0",
      hasUpdate: false,
      releaseName: "RustDNS v2.0.0",
      releaseNotes:
        "- 原生 Win32 SetInterfaceDnsSettings 零黑窗原子写入与快照回滚\n- 网络环境感知与规则自动切换 (Auto-Profile)\n- 智能路由在线更新中心（支持系统代理 / TUN / gh-proxy 加速站）",
      publishedAt: new Date().toISOString(),
      htmlUrl: "https://github.com/4KAForever11/rust-dns-tool/releases",
      assetName: "RustDNS-v2.0.0-windows-x64-portable.exe",
      assetSize: 8011776,
      githubDownloadUrl:
        "https://github.com/4KAForever11/rust-dns-tool/releases/download/v2.0.0/RustDNS-v2.0.0-windows-x64-portable.exe",
      resolvedDownloadUrl:
        "https://gh-proxy.gdpicp.top/https://github.com/4KAForever11/rust-dns-tool/releases/download/v2.0.0/RustDNS-v2.0.0-windows-x64-portable.exe",
      network,
    };
  },

  async downloadAppUpdate(
    githubDownloadUrl: string,
    version: string,
    routeMode?: UpdateRouteMode,
    mirrorUrl?: string
  ): Promise<DownloadedUpdateInfo> {
    if (isTauriRuntime()) {
      return tauriInvoke("download_app_update", {
        githubDownloadUrl,
        version,
        routeMode: routeMode ?? null,
        mirrorUrl: mirrorUrl ?? null,
      });
    }
    return {
      version,
      filePath: `C:\\Temp\\RustDNS-v${version}-windows-x64-portable.exe`,
      fileSize: 8011776,
      sha256OrNote: "PE 签名校验通过 (7.64 MB)",
      routeUsed: "检测到中国大陆 IP · 自动使用加速站 (gh-proxy.gdpicp.top)",
    };
  },

  async installAppUpdate(downloadedPath: string): Promise<OperationOutcome> {
    if (isTauriRuntime()) {
      return tauriInvoke("install_app_update", { downloadedPath });
    }
    return {
      ok: true,
      message: "预览模式：已模拟替换并重启新版 RustDNS",
      detail: downloadedPath,
    };
  },

  async onUpdateDownloadProgress(
    cb: (evt: UpdateDownloadProgressEvent) => void
  ): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen<UpdateDownloadProgressEvent>(
      "update-download-progress",
      (e) => cb(e.payload)
    );
  },

  // ── v2.1 Local Resolution Governance: Hosts Group Workbench ──

  async getHostsWorkbench(): Promise<HostsWorkbenchState> {
    if (isTauriRuntime()) return tauriInvoke("get_hosts_workbench");
    return buildPreviewHostsWorkbench();
  },

  async saveHostsGroup(group: HostsGroup): Promise<HostsWorkbenchState> {
    if (isTauriRuntime()) return tauriInvoke("save_hosts_group", { group });
    const id = group.id || `hosts-${Math.random().toString(16).slice(2, 8)}`;
    const next = { ...group, id };
    previewHostsGroups = [
      ...previewHostsGroups.filter((g) => g.id !== id),
      next,
    ].sort((a, b) => a.priority - b.priority);
    return buildPreviewHostsWorkbench();
  },

  async deleteHostsGroup(groupId: string): Promise<HostsWorkbenchState> {
    if (isTauriRuntime()) return tauriInvoke("delete_hosts_group", { groupId });
    previewHostsGroups = previewHostsGroups.filter((g) => g.id !== groupId);
    return buildPreviewHostsWorkbench();
  },

  async reorderHostsGroups(orderedIds: string[]): Promise<HostsWorkbenchState> {
    if (isTauriRuntime()) {
      return tauriInvoke("reorder_hosts_groups", { orderedIds });
    }
    orderedIds.forEach((id, idx) => {
      const g = previewHostsGroups.find((item) => item.id === id);
      if (g) g.priority = (idx + 1) * 10;
    });
    previewHostsGroups.sort((a, b) => a.priority - b.priority);
    return buildPreviewHostsWorkbench();
  },

  async validateHostsText(content: string): Promise<HostsSyntaxIssue[]> {
    if (isTauriRuntime()) return tauriInvoke("validate_hosts_text", { content });
    return validateHostsTextPreview(content);
  },

  async syncRemoteHostsGroup(groupId: string): Promise<HostsSyncOutcome> {
    if (isTauriRuntime()) {
      return tauriInvoke("sync_remote_hosts_group", { groupId });
    }
    const g = previewHostsGroups.find((item) => item.id === groupId);
    if (!g) throw new Error("未找到指定的分组");
    g.lastSyncedAt = new Date().toISOString();
    g.lastSyncStatus = "not_modified";
    g.lastSyncError = null;
    return {
      ok: true,
      status: "not_modified",
      message: `预览模式：「${g.name}」远端内容未变化 (HTTP 304)`,
      group: { ...g },
      changed: false,
    };
  },

  async applyHostsWorkbench(): Promise<OperationOutcome> {
    if (isTauriRuntime()) return tauriInvoke("apply_hosts_workbench");
    previewHostsDirty = false;
    return {
      ok: true,
      message: "预览模式：已模拟原子写入系统 Hosts，并刷新 DNS 缓存",
      detail: "C:\\Windows\\System32\\drivers\\etc\\hosts",
    };
  },

  async restoreOriginalHostsFile(): Promise<OperationOutcome> {
    if (isTauriRuntime()) return tauriInvoke("restore_original_hosts_file");
    previewHostsGroups = previewHostsGroups.map((g) => ({ ...g, enabled: false }));
    previewHostsDirty = false;
    return {
      ok: true,
      message: "预览模式：已模拟还原原始系统 Hosts 并移除托管块",
      detail: "C:\\Windows\\System32\\drivers\\etc\\hosts",
    };
  },

  async checkHostsTakeover(domain: string): Promise<HostsMatchInfo | null> {
    if (isTauriRuntime()) return tauriInvoke("check_hosts_takeover", { domain });
    const clean = domain.trim().toLowerCase().replace(/\.$/, "");
    if (clean === "api.local.test") {
      return {
        domain: "api.local.test",
        ip: "127.0.0.1",
        sourceKind: "managed",
        groupId: "hosts-local-dev",
        groupName: "Local Dev (本地开发)",
        line: 14,
        hasConflict: true,
        shadowedCount: 1,
      };
    }
    return null;
  },

  async onHostsUpdated(
    cb: (outcome: OperationOutcome) => void
  ): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen<OperationOutcome>("hosts-updated", (e) => cb(e.payload));
  },

  // ── v2.2 Built-in Lightweight Local DNS Proxy (127.0.0.1:53) ──

  async getLocalProxyStatus(): Promise<LocalProxyStatus> {
    if (isTauriRuntime()) return tauriInvoke("get_local_proxy_status");
    return { ...previewProxyStatus, config: { ...previewProxyConfig } };
  },

  async checkProxyPort(port?: number): Promise<PortCheckResult> {
    if (isTauriRuntime()) return tauriInvoke("check_proxy_port", { port: port ?? null });
    return {
      available: true,
      conflicts: [],
      message: "127.0.0.1:53 (UDP/TCP) 空闲可用，可安全启动本地 DNS 代理",
    };
  },

  async updateLocalProxyConfig(config: LocalProxyConfig): Promise<LocalProxyStatus> {
    if (isTauriRuntime()) return tauriInvoke("update_local_proxy_config", { config });
    previewProxyConfig = { ...config };
    previewProxyStatus = { ...previewProxyStatus, config: { ...config } };
    return { ...previewProxyStatus };
  },

  async startLocalProxy(adapterName: string): Promise<OperationOutcome> {
    if (isTauriRuntime()) return tauriInvoke("start_local_proxy", { adapterName });
    previewProxyStatus = {
      ...previewProxyStatus,
      running: true,
      boundAdapter: adapterName,
      startedAt: new Date().toISOString(),
    };
    return {
      ok: true,
      message: `预览模式：本地代理已启动 (127.0.0.1:53) 并接管「${adapterName}」`,
      detail: null,
    };
  },

  async stopLocalProxy(): Promise<OperationOutcome> {
    if (isTauriRuntime()) return tauriInvoke("stop_local_proxy");
    previewProxyStatus = {
      ...previewProxyStatus,
      running: false,
      boundAdapter: null,
      startedAt: null,
    };
    return {
      ok: true,
      message: "预览模式：已停止本地代理并原子还原原网卡 DNS",
      detail: null,
    };
  },

  async recoverStaleProxyLock(): Promise<OperationOutcome> {
    if (isTauriRuntime()) return tauriInvoke("recover_stale_proxy_lock");
    previewProxyStatus = { ...previewProxyStatus, staleRecoveryLock: null };
    return { ok: true, message: "预览模式：已一键恢复网卡 DNS", detail: null };
  },

  async getProxyLogs(): Promise<ProxyQueryLogEntry[]> {
    if (isTauriRuntime()) return tauriInvoke("get_proxy_logs");
    return [...previewProxyLogs];
  },

  async clearProxyLogs(): Promise<void> {
    if (isTauriRuntime()) return tauriInvoke("clear_proxy_logs");
    previewProxyLogs = [];
  },

  async clearProxyCache(): Promise<void> {
    if (isTauriRuntime()) return tauriInvoke("clear_proxy_cache");
  },

  async onProxyLogBatch(
    cb: (evt: ProxyLogBatchEvent) => void
  ): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen<ProxyLogBatchEvent>("proxy-log-batch", (e) => cb(e.payload));
  },
};

// ── Preview dataset for v2.2 Local DNS Proxy ──
let previewProxyConfig: LocalProxyConfig = {
  listenPort: 53,
  primaryPresetId: "builtin-doq-ali",
  secondaryPresetId: "builtin-dot-ali",
  globalPresetId: "builtin-doh-ali",
  hedgedEnabled: true,
  hedgedDelayMs: 40,
  cacheEnabled: true,
  staleGraceSecs: 3600,
  enableHostsOverride: true,
  enableIntranetDhcpFallback: true,
  enableGeoSplit: false,
  blockMode: "zeroIp",
  blockRules: [
    "||doubleclick.net^",
    "||googlesyndication.com^",
    "*.adservice.google.com",
  ],
  routeRules: [
    {
      id: "route-corp-local",
      pattern: "*.corp.local",
      target: "dhcp",
      enabled: true,
      note: "内网域名回落原网卡 DHCP 上游",
    },
  ],
};

let previewProxyStatus: LocalProxyStatus = {
  running: true,
  listenAddr: "127.0.0.1:53",
  boundAdapter: "以太网",
  dhcpUpstream: "192.168.31.1",
  activePrimaryLabel: "阿里 AliDNS DoQ (DoQ)",
  activeSecondaryLabel: "阿里 AliDNS DoT (DoT)",
  startedAt: new Date(Date.now() - 12 * 60 * 1000).toISOString(),
  staleRecoveryLock: null,
  stats: {
    totalQueries: 428,
    cacheHits: 294,
    staleHits: 18,
    blockedQueries: 41,
    hostsOverrides: 15,
    upstreamErrors: 2,
    hedgedWins: 9,
    cacheEntries: 162,
    avgLatencyMs: 6.4,
  },
  config: previewProxyConfig,
};

let previewProxyLogs: ProxyQueryLogEntry[] = [
  {
    id: 105,
    timestamp: new Date(Date.now() - 1200).toISOString(),
    domain: "api.github.com",
    qtype: "A",
    upstream: "阿里 AliDNS DoQ (DoQ)",
    action: "proxy",
    rcode: "NOERROR",
    latencyMs: 22.4,
    answers: ["20.205.243.168"],
  },
  {
    id: 104,
    timestamp: new Date(Date.now() - 2500).toISOString(),
    domain: "ad.doubleclick.net",
    qtype: "A",
    upstream: "本地拦截规则",
    action: "block",
    rcode: "NOERROR",
    latencyMs: 0.04,
    answers: ["0.0.0.0"],
  },
  {
    id: 103,
    timestamp: new Date(Date.now() - 4100).toISOString(),
    domain: "www.bilibili.com",
    qtype: "A",
    upstream: "缓存 (阿里 AliDNS DoQ)",
    action: "cache",
    rcode: "NOERROR",
    latencyMs: 0.12,
    answers: ["112.90.139.96"],
  },
  {
    id: 102,
    timestamp: new Date(Date.now() - 6800).toISOString(),
    domain: "api.local.test",
    qtype: "A",
    upstream: "Hosts [Local Dev (本地开发)]",
    action: "hosts",
    rcode: "NOERROR",
    latencyMs: 0.08,
    answers: ["127.0.0.1"],
  },
  {
    id: 101,
    timestamp: new Date(Date.now() - 9200).toISOString(),
    domain: "git.corp.local",
    qtype: "A",
    upstream: "原网卡 DHCP (192.168.31.1)",
    action: "proxy",
    rcode: "NOERROR",
    latencyMs: 3.1,
    answers: ["10.18.4.12"],
  },
  {
    id: 100,
    timestamp: new Date(Date.now() - 14000).toISOString(),
    domain: "static.npmjs.com",
    qtype: "HTTPS",
    upstream: "乐观缓存 · 后台刷新 (阿里 DoT)",
    action: "stale_cache",
    rcode: "NOERROR",
    latencyMs: 0.19,
    answers: ["104.16.25.34"],
  },
];

// ── Preview helpers for v2.1 Hosts Workbench ──
let previewHostsDirty = true;
const PREVIEW_SYSTEM_UNMANAGED = `# Copyright (c) 1993-2009 Microsoft Corp.
127.0.0.1 localhost

# Added by Docker Desktop
192.168.31.108 host.docker.internal
192.168.31.108 gateway.docker.internal
# End of section
`;

let previewHostsGroups: HostsGroup[] = [
  {
    id: "hosts-local-dev",
    name: "Local Dev (本地开发)",
    kind: "local",
    enabled: true,
    priority: 10,
    content: `# 本地微服务联调环境
127.0.0.1 api.local.test
127.0.0.1 admin.local.test
::1       ipv6.local.test
`,
    remoteUrl: null,
    updateIntervalHours: 0,
    etag: null,
    lastModified: null,
    lastSyncedAt: null,
    lastSyncStatus: null,
    lastSyncError: null,
    note: "本地前后端联调映射",
  },
  {
    id: "hosts-staging",
    name: "Staging 预发环境",
    kind: "local",
    enabled: true,
    priority: 20,
    content: `# 预发联调节点（与 Local Dev 的 api.local.test 存在刻意演示冲突）
10.20.4.88 api.local.test
10.20.4.89 auth.staging.test
`,
    remoteUrl: null,
    updateIntervalHours: 0,
    etag: null,
    lastModified: null,
    lastSyncedAt: null,
    lastSyncStatus: null,
    lastSyncError: null,
    note: "测试服灰度环境",
  },
  {
    id: "hosts-github520",
    name: "GitHub520 加速订阅",
    kind: "remote",
    enabled: true,
    priority: 30,
    content: `# GitHub520 Host Start
140.82.113.4 github.com
185.199.108.133 raw.githubusercontent.com
185.199.109.153 assets-cdn.github.com
`,
    remoteUrl: "https://raw.hellogithub.com/hosts",
    updateIntervalHours: 12,
    etag: '"w/67a9f2-hosts"',
    lastModified: null,
    lastSyncedAt: new Date(Date.now() - 18 * 60 * 1000).toISOString(),
    lastSyncStatus: "ok",
    lastSyncError: null,
    note: "定时拉取社区 GitHub 加速 Hosts（ETag 增量更新）",
  },
];

function validateHostsTextPreview(content: string): HostsSyntaxIssue[] {
  const issues: HostsSyntaxIssue[] = [];
  content.split(/\r?\n/).forEach((raw, idx) => {
    const body = raw.split("#")[0].trim();
    if (!body) return;
    const parts = body.split(/\s+/);
    const ip = parts[0];
    const isV4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(ip);
    const isV6 = ip.includes(":");
    if (!isV4 && !isV6) {
      issues.push({
        line: idx + 1,
        severity: "error",
        message: `无效的 IP 地址「${ip}」`,
        raw,
      });
    } else if (parts.length < 2) {
      issues.push({
        line: idx + 1,
        severity: "error",
        message: `IP「${ip}」后缺少对应的域名`,
        raw,
      });
    }
  });
  return issues;
}

function buildPreviewHostsWorkbench(): HostsWorkbenchState {
  const enabled = [...previewHostsGroups]
    .filter((g) => g.enabled)
    .sort((a, b) => a.priority - b.priority);
  const managedLines = [
    "# >>> RustDNS Managed Start (Do not edit manually) >>>",
    ...enabled.flatMap((g) => [
      `# [Group: ${g.name}]`,
      g.content.trim(),
      "",
    ]),
    "# <<< RustDNS Managed End <<<",
  ].join("\n");

  const hasConflict =
    enabled.some((g) => g.id === "hosts-local-dev") &&
    enabled.some((g) => g.id === "hosts-staging");

  return {
    hostsPath: "C:\\Windows\\System32\\drivers\\etc\\hosts",
    backupPath: "C:\\Users\\User\\AppData\\Roaming\\RustDNS\\hosts.rustdns.orig",
    hasOriginalBackup: true,
    groups: previewHostsGroups.map((g) => ({ ...g })),
    systemUnmanagedContent: PREVIEW_SYSTEM_UNMANAGED,
    systemUnmanagedEntryCount: 3,
    activeEntryCount: 8,
    conflicts: hasConflict
      ? [
          {
            domain: "api.local.test",
            winningIp: "127.0.0.1",
            winningGroupId: "hosts-local-dev",
            winningGroupName: "Local Dev (本地开发)",
            candidates: [
              {
                groupId: "hosts-local-dev",
                groupName: "Local Dev (本地开发)",
                priority: 10,
                ip: "127.0.0.1",
                line: 2,
                isWinner: true,
              },
              {
                groupId: "hosts-staging",
                groupName: "Staging 预发环境",
                priority: 20,
                ip: "10.20.4.88",
                line: 2,
                isWinner: false,
              },
            ],
          },
        ]
      : [],
    mergedPreview: `${PREVIEW_SYSTEM_UNMANAGED}\n${managedLines}`,
    isDirty: previewHostsDirty,
  };
}
