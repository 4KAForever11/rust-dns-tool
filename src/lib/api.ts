import type {
  AdapterInfo,
  AlertDispatchRecord,
  AntiLeakStatus,
  AppProcessPolicy,
  AppProcessSummary,
  ApplyDnsRequest,
  AppSettings,
  AutomationEventLog,
  BatchSiteTestRow,
  BenchmarkConfig,
  BenchmarkProgressEvent,
  BenchmarkResult,
  CacheEntryView,
  CacheManagerSnapshot,
  ConnectivityCheckResult,
  DailyQualityReport,
  DnsBypassFinding,
  DnsPreset,
  DnsProtocol,
  DnsSnapshot,
  DownloadedUpdateInfo,
  DualEchoReply,
  ExportedDiagnosticReport,
  FaultTimelineResponse,
  HealthFixExecutionResult,
  HistoryQueryFilter,
  HostsGroup,
  HostsMatchInfo,
  HostsSyncOutcome,
  HostsSyntaxIssue,
  HostsWorkbenchState,
  HourlyMetricPoint,
  LocalProxyConfig,
  LocalProxyStatus,
  LookupResult,
  MtrAnalysis,
  MtrHistorySnapshot,
  MtrHopSnapshot,
  NetworkBenchmarkProfile,
  NetworkContextSnapshot,
  NetworkHealthReport,
  NetworkProfileSummary,
  NetworkRule,
  OperationOutcome,
  PortCheckResult,
  PresetStabilityRecord,
  ProcessProfile,
  ProxyCoexistStatus,
  ProxyLogBatchEvent,
  ProxyQueryLogEntry,
  RecordType,
  RedactionOptions,
  SafeApplyStateEvent,
  SecurityEvent,
  SensitiveFieldPreview,
  SiteDoctorReport,
  SiteMonitorSample,
  SiteMonitorTarget,
  SubscriptionAuditReport,
  SubscriptionUpdatePreview,
  SystemEnvInfo,
  TelemetryDbStats,
  TelemetryPrivacyConfig,
  TempAllowEntry,
  UpdateChannel,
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
  updateChannel: "stable",
  autoCheckUpdateOnStartup: true,
  proxyCoexist: {
    enabled: true,
    autoSuspendHostsOnProxy: true,
    autoGeoSplitOnProxy: true,
    routeGlobalDohViaSystemProxy: true,
    autoPauseLocalProxyOnTun: true,
    autoWhitelistProxyClients: true,
    skipAutoProfileOnSystemProxy: true,
  },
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
      appVersion: "4.7.0",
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

  async getActiveNetworkProfile(
    adapterName?: string | null
  ): Promise<NetworkBenchmarkProfile> {
    if (isTauriRuntime()) {
      return tauriInvoke("get_active_network_profile", {
        adapterName: adapterName ?? null,
      });
    }
    return {
      profileId: "preview-eth",
      label: adapterName || "以太网",
      adapterName: adapterName || "以太网",
      adapterGuid: PREVIEW_ADAPTERS[0].guid,
      wifiSsid: null,
      gatewayIp: "192.168.31.1",
      proxyState: "direct",
      routeLabel: "系统默认路由",
      ipv4Available: true,
      ipv6Available: false,
      lastBenchmarkedAt: new Date().toISOString(),
      scenario: "cn",
      queryType: "A",
      precisionMode: "standard",
      configHash: null,
      stale: false,
      isLegacy: false,
      bestPresetId: "builtin-ct-gd",
      bestPresetName: "广东电信主备",
      bestAvgMs: 7.4,
      bestScore: 95.2,
      results: { ...PREVIEW_RESULTS },
      stability: {},
    };
  },

  async listNetworkProfiles(): Promise<NetworkProfileSummary[]> {
    if (isTauriRuntime()) return tauriInvoke("list_network_profiles");
    return [
      {
        profileId: "preview-eth",
        label: "以太网",
        adapterName: "以太网",
        wifiSsid: null,
        proxyState: "direct",
        routeLabel: "系统默认路由",
        ipv4Available: true,
        ipv6Available: false,
        lastBenchmarkedAt: new Date().toISOString(),
        stale: false,
        isLegacy: false,
        testedCount: Object.keys(PREVIEW_RESULTS).length,
        bestPresetId: "builtin-ct-gd",
        bestPresetName: "广东电信主备",
        bestAvgMs: 7.4,
        bestScore: 95.2,
      },
    ];
  },

  async getNetworkProfileById(
    profileId: string
  ): Promise<NetworkBenchmarkProfile> {
    if (isTauriRuntime()) {
      return tauriInvoke("get_network_profile_by_id", { profileId });
    }
    return this.getActiveNetworkProfile();
  },

  async deleteNetworkProfile(
    profileId: string
  ): Promise<NetworkProfileSummary[]> {
    if (isTauriRuntime()) {
      return tauriInvoke("delete_network_profile", { profileId });
    }
    return [];
  },

  async getBenchmarkCache(
    adapterName?: string | null,
    profileId?: string | null
  ): Promise<Record<string, BenchmarkResult>> {
    if (isTauriRuntime()) {
      return tauriInvoke("get_benchmark_cache", {
        adapterName: adapterName ?? null,
        profileId: profileId ?? null,
      });
    }
    return { ...PREVIEW_RESULTS };
  },

  async startBenchmark(
    presetIds: string[],
    config: BenchmarkConfig,
    adapterName?: string | null
  ): Promise<BenchmarkResult[]> {
    if (isTauriRuntime()) {
      return tauriInvoke("start_benchmark", {
        presetIds,
        config,
        adapterName: adapterName ?? null,
      });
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

  async clearBenchmarkCache(
    adapterName?: string | null,
    profileId?: string | null
  ): Promise<void> {
    if (isTauriRuntime()) {
      return tauriInvoke("clear_benchmark_cache", {
        adapterName: adapterName ?? null,
        profileId: profileId ?? null,
      });
    }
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

  async startupUpdate(): Promise<boolean> {
    return isTauriRuntime() ? tauriInvoke<boolean>("startup_update") : false;
  },

  async checkAppUpdate(
    routeMode?: UpdateRouteMode,
    mirrorUrl?: string,
    channel?: UpdateChannel
  ): Promise<UpdateCheckResult> {
    if (isTauriRuntime()) {
      return tauriInvoke("check_app_update", {
        routeMode: routeMode ?? null,
        mirrorUrl: mirrorUrl ?? null,
        channel: channel ?? null,
      });
    }
    const network = await this.detectUpdateRoute(routeMode, mirrorUrl);
    return {
      currentVersion: "4.7.0",
      latestVersion: "4.7.0",
      hasUpdate: false,
      releaseName: "RustDNS v4.7.0",
      releaseNotes:
        "- 游戏与会议专注模式 2.0：新增 Steam、腾讯游戏、Discord、腾讯会议、Zoom、直播推流 6 大内置场景与自定义档案\n- 4 阶段独立统计：拆分规则匹配、发起探测、成功优选、改变 IP 顺序，并持久化专注会话结束报告（明确区分本机 DNS 延迟与游戏服务器延迟）\n- WFP 进程防火墙体验升级：支持 5/30/60 分钟限时拦截、进程退出自动解除、按应用分组与批量启停删除、只读规则影响范围预览、一键撤销最近修改与应用联网历史时间轴",
      publishedAt: new Date().toISOString(),
      htmlUrl: "https://github.com/4KAForever11/rust-dns-tool/releases",
      assetName: "RustDNS-v4.7.0-windows-x64-portable.exe",
      assetSize: 28500000,
      githubDownloadUrl:
        "https://github.com/4KAForever11/rust-dns-tool/releases/download/v4.7.0/RustDNS-v4.7.0-windows-x64-portable.exe",
      resolvedDownloadUrl:
        "https://gh-proxy.gdpicp.top/https://github.com/4KAForever11/rust-dns-tool/releases/download/v4.7.0/RustDNS-v4.7.0-windows-x64-portable.exe",
      channel: channel ?? "stable",
      isPrerelease: false,
      network,
    };
  },

  async downloadAppUpdate(
    githubDownloadUrl: string,
    version: string,
    routeMode?: UpdateRouteMode,
    mirrorUrl?: string,
    channel?: UpdateChannel
  ): Promise<DownloadedUpdateInfo> {
    if (isTauriRuntime()) {
      return tauriInvoke("download_app_update", {
        githubDownloadUrl,
        version,
        routeMode: routeMode ?? null,
        mirrorUrl: mirrorUrl ?? null,
        channel: channel ?? null,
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

  // ── v4.5.0 Granular Cache Manager, Temporary Allowlist & Subscription Audit 2.0 ──

  async getProxyCacheSnapshot(opts?: {
    query?: string;
    qtype?: string;
    onlyNegative?: boolean;
    limit?: number;
  }): Promise<CacheManagerSnapshot> {
    if (isTauriRuntime()) {
      return tauriInvoke("get_proxy_cache_snapshot", {
        query: opts?.query ?? null,
        qtype: opts?.qtype ?? null,
        onlyNegative: opts?.onlyNegative ?? false,
        limit: opts?.limit ?? 200,
      });
    }
    return {
      running: false,
      totalEntries: 0,
      negativeEntries: 0,
      staleEntries: 0,
      estimatedBytes: 0,
      maxEntries: 4096,
      maxMemoryBytes: 8 * 1024 * 1024,
      freshHits: 0,
      staleHits: 0,
      bgRefreshes: 0,
      upstreamQueries: 0,
      hitRatePercent: 0,
      hotDomains: [],
      entries: [],
      warmupDomains: ["www.baidu.com", "github.com", "www.bilibili.com"],
    };
  },

  async deleteProxyCacheEntry(domain: string, qtype: number): Promise<boolean> {
    if (isTauriRuntime()) {
      return tauriInvoke("delete_proxy_cache_entry", { domain, qtype });
    }
    return true;
  },

  async purgeProxyCacheFiltered(opts?: {
    suffix?: string;
    qtype?: string;
    onlyNegative?: boolean;
  }): Promise<number> {
    if (isTauriRuntime()) {
      return tauriInvoke("purge_proxy_cache_filtered", {
        suffix: opts?.suffix ?? null,
        qtype: opts?.qtype ?? null,
        onlyNegative: opts?.onlyNegative ?? false,
      });
    }
    return 0;
  },

  async refreshProxyCacheEntry(
    domain: string,
    qtype: number
  ): Promise<CacheEntryView> {
    if (isTauriRuntime()) {
      return tauriInvoke("refresh_proxy_cache_entry", { domain, qtype });
    }
    return {
      domain,
      qtype,
      qtypeName: qtype === 28 ? "AAAA" : "A",
      rcodeName: "NOERROR",
      answers: ["93.184.216.34"],
      upstreamLabel: "Preview",
      originalTtl: 60,
      remainingTtl: 60,
      hitCount: 1,
      isNegative: false,
      isStale: false,
      approxBytes: 256,
    };
  },

  async warmupProxyCache(
    domains: string[]
  ): Promise<{ total: number; succeeded: number; items: { domain: string; ok: boolean; ms: number; detail: string }[] }> {
    if (isTauriRuntime()) {
      return tauriInvoke("warmup_proxy_cache", { domains });
    }
    return { total: domains.length, succeeded: domains.length, items: [] };
  },

  async listTempAllows(): Promise<TempAllowEntry[]> {
    if (isTauriRuntime()) return tauriInvoke("list_temp_allows");
    return [];
  },

  async addTempAllow(
    domain: string,
    durationMins: 5 | 30 | 60,
    processKey?: string | null,
    processName?: string | null
  ): Promise<TempAllowEntry[]> {
    if (isTauriRuntime()) {
      return tauriInvoke("add_temp_allow", {
        domain,
        durationMins,
        processKey: processKey ?? null,
        processName: processName ?? null,
      });
    }
    return [];
  },

  async revokeTempAllow(id: string): Promise<TempAllowEntry[]> {
    if (isTauriRuntime()) return tauriInvoke("revoke_temp_allow", { id });
    return [];
  },

  async auditFilterSubscriptions(): Promise<SubscriptionAuditReport> {
    if (isTauriRuntime()) return tauriInvoke("audit_filter_subscriptions");
    return {
      subscriptions: [],
      conflicts: [],
      totalDuplicates: 0,
      totalOverlaps: 0,
      sampledBlockedQueries: 0,
    };
  },

  async previewSubscriptionUpdate(
    subId: string
  ): Promise<SubscriptionUpdatePreview> {
    if (isTauriRuntime()) {
      return tauriInvoke("preview_subscription_update", { subId });
    }
    return {
      subId,
      name: subId,
      added: 0,
      removed: 0,
      newRuleCount: 0,
      newlyBlockedCommonSites: [],
      newlyAllowedCommonSites: [],
      sampleAdded: [],
      sampleRemoved: [],
    };
  },

  async restoreSubscriptionVersion(
    subId: string,
    versionId: string
  ): Promise<LocalProxyStatus> {
    if (isTauriRuntime()) {
      return tauriInvoke("restore_subscription_version", { subId, versionId });
    }
    return this.getLocalProxyStatus();
  },

  async batchTestFilterSites(
    domains: string[],
    process?: string | null
  ): Promise<BatchSiteTestRow[]> {
    if (isTauriRuntime()) {
      return tauriInvoke("batch_test_filter_sites", {
        domains,
        process: process ?? null,
      });
    }
    return [];
  },

  async onProxyLogBatch(
    cb: (evt: ProxyLogBatchEvent) => void
  ): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen<ProxyLogBatchEvent>("proxy-log-batch", (e) => cb(e.payload));
  },

  // ── v3.0 ETW Process Attribution & App Networking Profiles ──

  async getAppProfiles(): Promise<AppProcessSummary[]> {
    if (isTauriRuntime()) return tauriInvoke("get_app_profiles");
    return previewAppProfiles.map((a) => ({
      ...a,
      topDomains: a.topDomains.map((d) => ({ ...d })),
      policy: { ...a.policy },
    }));
  },

  async saveAppProcessPolicy(
    policy: AppProcessPolicy
  ): Promise<AppProcessSummary[]> {
    if (isTauriRuntime()) {
      return tauriInvoke("save_app_process_policy", { policy });
    }
    const key = policy.processKey.toLowerCase();
    previewAppProfiles = previewAppProfiles.map((a) =>
      a.processKey.toLowerCase() === key ? { ...a, policy: { ...policy } } : a
    );
    return previewAppProfiles.map((a) => ({ ...a }));
  },

  async resetAppProfiles(): Promise<void> {
    if (isTauriRuntime()) return tauriInvoke("reset_app_profiles");
    previewAppProfiles = [];
  },

  async resetUpstreamHealth(): Promise<void> {
    if (isTauriRuntime()) return tauriInvoke("reset_upstream_health");
    previewProxyStatus = { ...previewProxyStatus, upstreamHealth: [] };
  },

  // ── v3.2 100k Rule Engine, Bypass Audit, Anti-Leak Lock & Heuristics ──

  async getSecurityEvents(): Promise<SecurityEvent[]> {
    if (isTauriRuntime()) return tauriInvoke("get_security_events");
    return [...previewSecurityEvents];
  },

  async clearSecurityEvents(): Promise<void> {
    if (isTauriRuntime()) return tauriInvoke("clear_security_events");
    previewSecurityEvents = [];
  },

  async scanDnsBypass(): Promise<DnsBypassFinding[]> {
    if (isTauriRuntime()) return tauriInvoke("scan_dns_bypass");
    return [...previewBypassFindings];
  },

  async getAntiLeakStatus(): Promise<AntiLeakStatus> {
    if (isTauriRuntime()) return tauriInvoke("get_anti_leak_status");
    return { ...previewAntiLeakStatus };
  },

  async setAntiLeakLock(enabled: boolean): Promise<OperationOutcome> {
    if (isTauriRuntime()) return tauriInvoke("set_anti_leak_lock", { enabled });
    previewAntiLeakStatus = {
      ...previewAntiLeakStatus,
      locked: enabled,
      ruleCount: enabled ? 6 : 0,
      message: enabled
        ? "预览模式：防泄漏严格锁已生效（6 条 RustDNS_AntiLeak_* 规则）"
        : "预览模式：已解除防泄漏严格锁并清理全部规则",
    };
    previewProxyStatus = { ...previewProxyStatus, antiLeakLocked: enabled };
    return { ok: true, message: previewAntiLeakStatus.message, detail: null };
  },

  async syncRuleSubscription(subId: string): Promise<LocalProxyStatus> {
    if (isTauriRuntime()) return tauriInvoke("sync_rule_subscription", { subId });
    previewProxyConfig = {
      ...previewProxyConfig,
      ruleSubscriptions: (previewProxyConfig.ruleSubscriptions ?? []).map((s) =>
        s.id === subId
          ? {
              ...s,
              enabled: true,
              ruleCount: 58420,
              lastSyncedAt: new Date().toISOString(),
              lastError: null,
            }
          : s
      ),
    };
    previewProxyStatus = {
      ...previewProxyStatus,
      ruleEngine: {
        totalRules: 108420,
        blockRules: 106810,
        allowRules: 1610,
        regexRules: 14,
        trieNodes: 142600,
      },
      config: previewProxyConfig,
    };
    return { ...previewProxyStatus };
  },

  async inspectProcessInfo(pid: number): Promise<ProcessProfile> {
    if (isTauriRuntime()) return tauriInvoke("inspect_process_info", { pid });
    return {
      pid,
      creationTime: 133800000000000000,
      processKey: "c:\\program files\\google\\chrome\\application\\chrome.exe",
      name: "chrome.exe",
      exePath: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
      productName: "Google Chrome",
      company: "Google LLC",
      signed: true,
      signer: "Google LLC",
      iconDataUrl: null,
    };
  },

  // ── v3.3 SQLite WAL Telemetry & Proactive Alerting ──
  async getHourlyMetrics(hours = 24): Promise<HourlyMetricPoint[]> {
    if (isTauriRuntime()) return tauriInvoke("get_hourly_metrics", { hours });
    return buildPreviewHourlyMetrics(hours);
  },

  async searchQueryHistory(
    filter: HistoryQueryFilter
  ): Promise<ProxyQueryLogEntry[]> {
    if (isTauriRuntime()) return tauriInvoke("search_query_history", { filter });
    const dom = (filter.domain ?? "").trim().toLowerCase();
    const proc = (filter.processName ?? "").trim().toLowerCase();
    const act = (filter.action ?? "").trim().toLowerCase();
    const minMs = filter.minLatencyMs ?? 0;
    const limit = filter.limit ?? 100;
    return previewProxyLogs
      .filter((e) => {
        if (dom && !e.domain.toLowerCase().includes(dom)) return false;
        if (proc && !(e.processName ?? "").toLowerCase().includes(proc)) return false;
        if (act && e.action.toLowerCase() !== act) return false;
        if (minMs > 0 && e.latencyMs < minMs) return false;
        return true;
      })
      .slice(0, limit);
  },

  async getTelemetryDbStats(): Promise<TelemetryDbStats> {
    if (isTauriRuntime()) return tauriInvoke("get_telemetry_db_stats");
    return {
      dbPath: "C:\\Users\\User\\AppData\\Roaming\\RustDNS\\telemetry.db",
      dbSizeBytes: 1843200,
      totalEvents: 18426,
      totalHours: 168,
      eventRetentionDays: 7,
      hourlyRetentionDays: 90,
    };
  },

  async getAlertHistory(): Promise<AlertDispatchRecord[]> {
    if (isTauriRuntime()) return tauriInvoke("get_alert_history");
    return [...previewAlertHistory];
  },

  async clearAlertHistory(): Promise<void> {
    if (isTauriRuntime()) return tauriInvoke("clear_alert_history");
    previewAlertHistory = [];
  },

  async sendTestAlert(): Promise<AlertDispatchRecord> {
    if (isTauriRuntime()) return tauriInvoke("send_test_alert");
    const rec: AlertDispatchRecord = {
      id: Date.now(),
      timestamp: new Date().toISOString(),
      kind: "test",
      title: "RustDNS 测试告警",
      body: "主动告警通道联通性测试成功（来自本地 RustDNS 引擎）。",
      channels: [
        ...(previewProxyConfig.alerts?.windowsToast ? ["Windows 通知"] : []),
        ...(previewProxyConfig.alerts?.webhookUrl ? ["Webhook"] : []),
        ...(previewProxyConfig.alerts?.barkUrl ? ["Bark"] : []),
        ...(previewProxyConfig.alerts?.serverchanKey ? ["Server酱"] : []),
      ],
      delivered: true,
      error: null,
    };
    previewAlertHistory = [rec, ...previewAlertHistory].slice(0, 50);
    return rec;
  },

  async onSecurityAlert(
    cb: (payload: { title: string; body: string }) => void
  ): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen<{ title: string; body: string }>("security-alert", (event) =>
      cb(event.payload)
    );
  },

  // ── v3.4 Proxy Coexistence (Clash Verge / v2rayN / System Proxy / TUN) ──
  async getProxyCoexistStatus(): Promise<ProxyCoexistStatus> {
    if (isTauriRuntime()) return tauriInvoke("get_proxy_coexist_status");
    return {
      ...previewCoexistStatus,
      config: previewSettings.proxyCoexist ?? previewCoexistStatus.config,
    };
  },

  async syncProxyCoexistence(): Promise<ProxyCoexistStatus> {
    if (isTauriRuntime()) return tauriInvoke("sync_proxy_coexistence");
    previewCoexistStatus = {
      ...previewCoexistStatus,
      lastActionMessage: "预览模式：代理共存策略已同步",
      config: previewSettings.proxyCoexist ?? previewCoexistStatus.config,
    };
    return { ...previewCoexistStatus };
  },

  async suspendHostsForProxy(reason?: string): Promise<OperationOutcome> {
    if (isTauriRuntime()) {
      return tauriInvoke("suspend_hosts_for_proxy", { reason: reason ?? null });
    }
    previewCoexistStatus = {
      ...previewCoexistStatus,
      hostsSuspended: true,
      hostsSuspendedAt: new Date().toISOString(),
      hostsSuspendedReason: reason ?? "检测到系统代理开启 (http://127.0.0.1:7897)",
    };
    return {
      ok: true,
      message: "预览模式：已暂停 RustDNS 受管 Hosts 恢复默认（保留 Docker/WSL 原生段）",
      detail: null,
    };
  },

  async resumeHostsAfterProxy(): Promise<OperationOutcome> {
    if (isTauriRuntime()) return tauriInvoke("resume_hosts_after_proxy");
    previewCoexistStatus = {
      ...previewCoexistStatus,
      hostsSuspended: false,
      hostsSuspendedAt: null,
      hostsSuspendedReason: null,
    };
    return {
      ok: true,
      message: "预览模式：已恢复受管 Hosts 分组",
      detail: null,
    };
  },

  async onProxyCoexistUpdated(
    cb: (status: ProxyCoexistStatus) => void
  ): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen<ProxyCoexistStatus>("proxy-coexist-updated", (event) =>
      cb(event.payload)
    );
  },

  async applyPresetSmart(
    adapterName: string,
    presetId: string
  ): Promise<OperationOutcome> {
    if (isTauriRuntime()) {
      return tauriInvoke("apply_preset_smart", { adapterName, presetId });
    }
    return {
      ok: true,
      message: `预览模式：已智能应用预设 ${presetId}`,
      detail: null,
    };
  },

  async updateTelemetryPrivacy(
    privacy: TelemetryPrivacyConfig
  ): Promise<TelemetryDbStats> {
    if (isTauriRuntime()) {
      return tauriInvoke("update_telemetry_privacy", { privacy });
    }
    return {
      dbPath: "preview/telemetry.db",
      dbSizeBytes: 128_000,
      totalEvents: 0,
      totalHours: 0,
      eventRetentionDays: privacy.eventRetentionDays,
      hourlyRetentionDays: privacy.hourlyRetentionDays,
      privacy,
    };
  },

  async purgeTelemetryRange(hoursAgo: number | null): Promise<number> {
    if (isTauriRuntime()) {
      return tauriInvoke("purge_telemetry_range", { hoursAgo });
    }
    return 0;
  },

  async exportTelemetryHistory(
    filter: HistoryQueryFilter,
    format: "csv" | "json"
  ): Promise<string> {
    if (isTauriRuntime()) {
      return tauriInvoke("export_telemetry_history", { filter, format });
    }
    return format === "json" ? "[]" : "timestamp,domain,qtype,action,rcode,latency_ms,process,upstream,answers\n";
  },

  async runNetworkHealthCheck(
    adapterName?: string | null
  ): Promise<NetworkHealthReport> {
    if (isTauriRuntime()) {
      return tauriInvoke("run_network_health_check", {
        adapterName: adapterName ?? null,
      });
    }
    return {
      checkedAt: new Date().toISOString(),
      adapterName: adapterName ?? "以太网",
      score: 92,
      overallStatus: "warn",
      summary: "预览模式：9 项体检完成",
      items: [],
      fixes: [],
    };
  },

  async applyHealthFixes(
    adapterName: string,
    fixIds: string[]
  ): Promise<HealthFixExecutionResult> {
    if (isTauriRuntime()) {
      return tauriInvoke("apply_health_fixes", { adapterName, fixIds });
    }
    return {
      ok: true,
      summary: `预览模式：已执行 ${fixIds.length} 项修复`,
      results: [],
      undoSnapshotId: null,
    };
  },

  async diagnoseWebsite(
    domain: string,
    adapter: string | null,
    compareProxyDirect?: boolean
  ): Promise<SiteDoctorReport> {
    if (isTauriRuntime()) {
      return tauriInvoke("diagnose_website", {
        domain,
        adapter,
        compareProxyDirect: compareProxyDirect ?? false,
      });
    }
    return {
      domain,
      checkedAt: new Date().toISOString(),
      severity: "ok",
      verdictTitle: "预览模式：网站链路正常",
      verdictDetail: `${domain} 预览诊断正常`,
      suggestion: "请在桌面端运行真实诊断",
      ipv4Ips: ["140.82.113.4"],
      ipv6Ips: [],
      ipv4Reachable: true,
      ipv6Reachable: false,
      httpStatus: 200,
      ttfbMs: 42.3,
      redirects: [],
      ipProbes: [
        { ip: "140.82.113.4", family: "IPv4", ok: true, ms: 28.4, error: null },
      ],
      tlsInfo: {
        verified: true,
        protocolVersion: "TLSv1.3",
        cipherSuite: "TLS13_AES_256_GCM_SHA384",
        certChainLen: 3,
        leafSubject: domain,
        targetIp: "140.82.113.4",
        handshakeMs: 46.2,
        error: null,
      },
      pathComparison: compareProxyDirect
        ? [
            {
              path: "direct",
              label: "直连路径（跳过系统 HTTP 代理）",
              ok: true,
              httpStatus: 200,
              ttfbMs: 45.1,
              finalUrl: `https://${domain}/`,
              error: null,
            },
          ]
        : [],
      steps: [],
      actions: [],
    };
  },

  // ── v4.6.0 Network Fault Analysis Center, Site Monitor, Daily Report & WinMTR Pro ──

  async getFaultTimeline(
    hours = 24,
    category?: string | null
  ): Promise<FaultTimelineResponse> {
    if (isTauriRuntime()) {
      return tauriInvoke("get_fault_timeline", {
        hours,
        category: category ?? null,
      });
    }
    return {
      hours,
      events: [],
      episodes: [],
      totalOutageSecs: 0,
      errorCount: 0,
      warnCount: 0,
      summary: `最近 ${hours} 小时内尚未记录到网络异常事件。`,
    };
  },

  async clearFaultTimeline(): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke("clear_fault_timeline");
    }
  },

  async getMonitorSites(): Promise<SiteMonitorTarget[]> {
    if (isTauriRuntime()) return tauriInvoke("get_monitor_sites");
    return [
      { id: "baidu", name: "百度", domain: "www.baidu.com", enabled: true },
      { id: "github", name: "GitHub", domain: "github.com", enabled: true },
    ];
  },

  async saveMonitorSites(
    targets: SiteMonitorTarget[]
  ): Promise<SiteMonitorTarget[]> {
    if (isTauriRuntime()) {
      return tauriInvoke("save_monitor_sites_cmd", { targets });
    }
    return targets;
  },

  async runSiteMonitor(): Promise<SiteMonitorSample[]> {
    if (isTauriRuntime()) return tauriInvoke("run_site_monitor_cmd");
    return [];
  },

  async getMonitorSamples(hours = 24): Promise<SiteMonitorSample[]> {
    if (isTauriRuntime()) return tauriInvoke("get_monitor_samples_cmd", { hours });
    return [];
  },

  async getDailyQualityReport(hours = 24): Promise<DailyQualityReport> {
    if (isTauriRuntime()) return tauriInvoke("get_daily_quality_report", { hours });
    return {
      generatedAt: new Date().toISOString(),
      hours,
      grade: "A+",
      headline: "网络质量优秀 · 零故障中断",
      adapterSummary: "以太网 · DNS 223.5.5.5",
      proxyRunning: false,
      totalQueries: 0,
      cacheHitRatePct: 0,
      blockRatePct: 0,
      avgDnsLatencyMs: 0,
      episodeCount: 0,
      recoveredEpisodes: 0,
      totalOutageSecs: 0,
      errorEvents: 0,
      warnEvents: 0,
      siteAvailabilityPct: null,
      siteSummaries: [],
      recentEpisodes: [],
    };
  },

  async previewDiagnosticExport(
    options?: Partial<RedactionOptions>
  ): Promise<SensitiveFieldPreview> {
    if (isTauriRuntime()) {
      return tauriInvoke("preview_diagnostic_export_cmd", {
        options: options ?? null,
      });
    }
    return {
      domains: [],
      ips: [],
      ssids: [],
      paths: [],
      eventCount: 0,
      monitorSampleCount: 0,
      mtrSnapshotCount: 0,
    };
  },

  async exportDiagnosticReport(
    format: "csv" | "json" | "html",
    options?: Partial<RedactionOptions>
  ): Promise<ExportedDiagnosticReport> {
    if (isTauriRuntime()) {
      return tauriInvoke("export_diagnostic_report_cmd", {
        format,
        options: options ?? null,
      });
    }
    return {
      format,
      filename: `RustDNS-diagnostic-report.${format}`,
      content: "",
      savedPath: "",
      redactedDomains: 0,
      redactedIps: 0,
      redactedSsids: 0,
      redactedPaths: 0,
    };
  },

  async hopBatchV6(
    host: string,
    start: number
  ): Promise<[string, DualEchoReply[]]> {
    return tauriInvoke("hop_batch_v6", { host, start });
  },

  async analyzeMtr(hops: MtrHopSnapshot[]): Promise<MtrAnalysis> {
    if (isTauriRuntime()) return tauriInvoke("analyze_mtr", { hops });
    return {
      verdict: "incomplete",
      summary: "预览模式",
      hasIcmpRateLimitHint: false,
      icmpRateLimitedHops: [],
      realDestLoss: false,
      destLossPercent: null,
      onsetLossHop: null,
      biggestJumpHop: null,
      biggestJumpMs: null,
      routeChangedHops: [],
      hints: [],
    };
  },

  async saveMtrSnapshot(
    host: string,
    resolvedIp: string,
    family: "ipv4" | "ipv6",
    rounds: number,
    hops: MtrHopSnapshot[]
  ): Promise<MtrHistorySnapshot> {
    return tauriInvoke("save_mtr_snapshot_cmd", {
      host,
      resolvedIp,
      family,
      rounds,
      hops,
    });
  },

  async listMtrHistory(
    host?: string | null,
    limit = 20
  ): Promise<MtrHistorySnapshot[]> {
    if (isTauriRuntime()) {
      return tauriInvoke("list_mtr_history_cmd", {
        host: host ?? null,
        limit,
      });
    }
    return [];
  },

  async getBenchmarkStability(
    adapterName?: string | null,
    profileId?: string | null
  ): Promise<Record<string, PresetStabilityRecord>> {
    if (isTauriRuntime()) {
      return tauriInvoke("get_benchmark_stability", {
        adapterName: adapterName ?? null,
        profileId: profileId ?? null,
      });
    }
    return {};
  },

  async getSafeApplyState(): Promise<SafeApplyStateEvent | null> {
    if (isTauriRuntime()) return tauriInvoke("get_safe_apply_state");
    return null;
  },

  async confirmSafeApply(sessionId?: string): Promise<OperationOutcome> {
    if (isTauriRuntime()) {
      return tauriInvoke("confirm_safe_apply", { sessionId: sessionId ?? null });
    }
    return { ok: true, message: "预览模式：已确认保留配置", detail: null };
  },

  async rollbackSafeApply(
    sessionId?: string,
    reason?: string
  ): Promise<OperationOutcome> {
    if (isTauriRuntime()) {
      return tauriInvoke("rollback_safe_apply", {
        sessionId: sessionId ?? null,
        reason: reason ?? null,
      });
    }
    return { ok: true, message: "预览模式：已回滚至切换前配置", detail: null };
  },

  async onSafeApplyState(
    cb: (evt: SafeApplyStateEvent) => void
  ): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const { listen } = await import("@tauri-apps/api/event");
    return listen<SafeApplyStateEvent>("safe-apply-state", (event) =>
      cb(event.payload)
    );
  },
};

let previewCoexistStatus: ProxyCoexistStatus = {
  mode: "system_proxy",
  proxyActive: true,
  systemProxy: "http://127.0.0.1:7897",
  pacUrl: null,
  tunActive: false,
  tunAdapters: [],
  detectedClients: [
    {
      processName: "clash-verge.exe",
      displayName: "Clash Verge",
      family: "clash",
      pid: 12480,
      exePath: "C:\\Program Files\\Clash Verge\\clash-verge.exe",
    },
    {
      processName: "verge-mihomo.exe",
      displayName: "Mihomo / Clash Verge 内核",
      family: "clash",
      pid: 12904,
      exePath: "C:\\Program Files\\Clash Verge\\verge-mihomo.exe",
    },
  ],
  hostsSuspended: true,
  hostsSuspendedAt: new Date(Date.now() - 4 * 60 * 1000).toISOString(),
  hostsSuspendedReason: "检测到系统代理开启 (http://127.0.0.1:7897)",
  localProxyPausedForTun: false,
  effectiveGeoSplit: true,
  globalDohProxied: true,
  recommendedSummary:
    "已检测到系统代理 http://127.0.0.1:7897（识别到 Clash Verge / Mihomo / Clash Verge 内核）；受管 Hosts 自动暂停恢复默认；本地代理自动激活国内外 DNS 分流（国内直连低延迟 + 海外 DoH 经由系统代理防污染）",
  lastActionMessage: null,
  config: {
    enabled: true,
    autoSuspendHostsOnProxy: true,
    autoGeoSplitOnProxy: true,
    routeGlobalDohViaSystemProxy: true,
    autoPauseLocalProxyOnTun: true,
    autoWhitelistProxyClients: true,
    skipAutoProfileOnSystemProxy: true,
  },
};

// ── Preview dataset for v2.2 Local DNS Proxy ──
let previewProxyConfig: LocalProxyConfig = {
  listenPort: 53,
  primaryPresetId: "builtin-doq-ali",
  secondaryPresetId: "builtin-dot-ali",
  globalPresetId: "builtin-doh-cf",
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
  speedPick: {
    enabled: true,
    mode: "fastFirst",
    probePorts: [443, 80],
    icmpFallback: true,
    maxCandidates: 6,
    cacheTtlSecs: 300,
    strictBudgetMs: 150,
    strictDomains: [
      "*.steampowered.com",
      "*.steamcontent.com",
      "*.github.com",
      "*.githubusercontent.com",
    ],
  },
  smartDualStackEnabled: true,
  ipv4AdvantageMs: 30,
  stripHttpsIpv6hint: true,
  stripHttpsEch: false,
  dropAaaaRules: [],
  security: {
    rebindingProtection: true,
    dgaDetection: true,
    tunnelDetection: true,
    qpsLimitPerProcess: 80,
  },
  ruleSubscriptions: [
    {
      id: "sub-adguard-dns",
      name: "AdGuard DNS Filter (官方广告与追踪)",
      url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
      enabled: true,
      ruleCount: 58420,
      lastSyncedAt: new Date(Date.now() - 25 * 60 * 1000).toISOString(),
      lastError: null,
    },
    {
      id: "sub-anti-ad",
      name: "anti-AD 中文广告过滤规则",
      url: "https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/anti-ad-adguard.txt",
      enabled: true,
      ruleCount: 49997,
      lastSyncedAt: new Date(Date.now() - 25 * 60 * 1000).toISOString(),
      lastError: null,
    },
  ],
  alerts: {
    enabled: true,
    cooldownSecs: 180,
    windowsToast: true,
    webhookUrl: "",
    barkUrl: "",
    serverchanKey: "",
    alertOnDgaTunnel: true,
    alertOnRebinding: true,
    alertOnUpstreamOutage: true,
  },
};

let previewAlertHistory: AlertDispatchRecord[] = [
  {
    id: 1,
    timestamp: new Date(Date.now() - 18 * 60 * 1000).toISOString(),
    kind: "rebinding",
    title: "RustDNS 拦截 DNS Rebinding 攻击",
    body: "进程 helper_updater.exe 解析 rebind-probe.untrusted.example 返回内网地址 192.168.1.1，已 REFUSED 拦截",
    channels: ["Windows 通知"],
    delivered: true,
    error: null,
  },
];

function buildPreviewHourlyMetrics(hours: number): HourlyMetricPoint[] {
  const count = Math.min(Math.max(hours, 6), 168);
  const now = Date.now();
  const points: HourlyMetricPoint[] = [];
  for (let i = count - 1; i >= 0; i--) {
    const dt = new Date(now - i * 3600 * 1000);
    const bucket = `${dt.toISOString().slice(0, 13)}:00`;
    const wave = Math.sin((count - i) * 0.45);
    const total = Math.round(520 + wave * 180 + (i % 5) * 42);
    const cacheHits = Math.round(total * (0.68 + (i % 4) * 0.03));
    const blocked = Math.round(total * 0.08 + (i % 3) * 6);
    const p50 = Number((4.8 + Math.abs(wave) * 3.4 + (i % 3) * 0.6).toFixed(1));
    const p95 = Number((p50 * 3.4 + 6.2 + (i % 4) * 2.1).toFixed(1));
    const p99 = Number((p95 * 1.55 + 8.5 + (i % 5) * 3.4).toFixed(1));
    points.push({
      hourBucket: bucket,
      totalQueries: total,
      cacheHits,
      blockedQueries: blocked,
      filterBlocks: blocked,
      threatEvents: i === 2 ? 1 : 0,
      speedPickSavedMs: Number((28.5 + Math.abs(wave) * 14.2).toFixed(1)),
      p50Ms: p50,
      p95Ms: p95,
      p99Ms: p99,
    });
  }
  return points;
}

let previewAntiLeakStatus: AntiLeakStatus = {
  locked: false,
  ruleCount: 0,
  whitelistedApps: [],
  message: "防泄漏严格锁未开启（当前处于只读审计模式）",
};

let previewBypassFindings: DnsBypassFinding[] = [
  {
    pid: 16540,
    processName: "helper_updater.exe",
    processKey: "c:\\programdata\\thirdparty\\helper_updater.exe",
    exePath: "C:\\ProgramData\\ThirdParty\\helper_updater.exe",
    company: null,
    signed: false,
    protocol: "TCP:53",
    remoteAddr: "8.8.8.8",
    remotePort: 53,
    providerHint: "明文外部 DNS 绕过",
  },
  {
    pid: 14820,
    processName: "chrome.exe",
    processKey: "c:\\program files\\google\\chrome\\application\\chrome.exe",
    exePath: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    company: "Google LLC",
    signed: true,
    protocol: "DoH:443",
    remoteAddr: "1.1.1.1",
    remotePort: 443,
    providerHint: "疑似内置私有 DoH (Cloudflare DoH)",
  },
];

let previewSecurityEvents: SecurityEvent[] = [
  {
    id: 1,
    timestamp: new Date(Date.now() - 90 * 1000).toISOString(),
    kind: "rebinding",
    severity: "high",
    domain: "rebind-probe.untrusted.example",
    processName: "helper_updater.exe",
    processKey: "c:\\programdata\\thirdparty\\helper_updater.exe",
    detail: "公网域名解析出内网/回环地址 192.168.1.1，疑似 DNS Rebinding 攻击，已拦截",
    actionTaken: "REFUSED 拦截",
  },
];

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
    speedPickHits: 87,
    speedPickAvgSavedMs: 38.4,
    singleflightMerged: 26,
    aaaaSuppressed: 14,
    httpsRewritten: 9,
    threatsBlocked: 1,
    qpsThrottled: 0,
  },
  etw: {
    active: true,
    eventsCaptured: 1284,
    etwMatched: 342,
    socketMatched: 86,
    statusMessage: "ETW Microsoft-Windows-DNS-Client 实时归因运行中",
  },
  ruleEngine: {
    totalRules: 108420,
    blockRules: 106810,
    allowRules: 1610,
    regexRules: 14,
    trieNodes: 142600,
  },
  antiLeakLocked: false,
  upstreamHealth: [
    {
      label: "阿里 AliDNS DoQ (DoQ)",
      ewmaMs: 16.4,
      successCount: 148,
      failureCount: 0,
      consecutiveFailures: 0,
      successRate: 100.0,
      healthScore: 98.9,
      circuitState: "closed",
      backoffRemainingSecs: 0,
    },
    {
      label: "阿里 AliDNS DoT (DoT)",
      ewmaMs: 21.8,
      successCount: 34,
      failureCount: 1,
      consecutiveFailures: 0,
      successRate: 97.1,
      healthScore: 95.6,
      circuitState: "closed",
      backoffRemainingSecs: 0,
    },
  ],
  config: previewProxyConfig,
};

let previewAppProfiles: AppProcessSummary[] = [
  {
    processKey: "c:\\program files\\google\\chrome\\application\\chrome.exe",
    name: "chrome.exe",
    productName: "Google Chrome",
    company: "Google LLC",
    exePath: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    signed: true,
    signer: "Google LLC",
    iconDataUrl: null,
    recentPids: [14820, 19304],
    totalQueries: 214,
    blockedQueries: 29,
    cacheHits: 146,
    errorQueries: 0,
    etwAttributed: 142,
    socketAttributed: 72,
    avgLatencyMs: 5.2,
    lastSeenAt: new Date(Date.now() - 1800).toISOString(),
    topDomains: [
      { domain: "www.bilibili.com", queries: 42, blocked: 0, lastAction: "cache", lastSeenAt: new Date(Date.now() - 4100).toISOString() },
      { domain: "ad.doubleclick.net", queries: 19, blocked: 19, lastAction: "block", lastSeenAt: new Date(Date.now() - 2500).toISOString() },
      { domain: "pagead2.googlesyndication.com", queries: 10, blocked: 10, lastAction: "block", lastSeenAt: new Date(Date.now() - 9200).toISOString() },
      { domain: "static.npmjs.com", queries: 14, blocked: 0, lastAction: "stale_cache", lastSeenAt: new Date(Date.now() - 15000).toISOString() },
    ],
    policy: {
      processKey: "c:\\program files\\google\\chrome\\application\\chrome.exe",
      displayName: "chrome.exe",
      blockTrackers: true,
      preferSpeedPick: true,
      allowDirectBypass: false,
      customUpstreamPresetId: null,
    },
  },
  {
    processKey: "c:\\users\\dev\\appdata\\local\\programs\\microsoft vs code\\code.exe",
    name: "Code.exe",
    productName: "Visual Studio Code",
    company: "Microsoft Corporation",
    exePath: "C:\\Users\\dev\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe",
    signed: true,
    signer: "Microsoft Corporation",
    iconDataUrl: null,
    recentPids: [8412],
    totalQueries: 118,
    blockedQueries: 4,
    cacheHits: 84,
    errorQueries: 0,
    etwAttributed: 104,
    socketAttributed: 14,
    avgLatencyMs: 9.8,
    lastSeenAt: new Date(Date.now() - 1200).toISOString(),
    topDomains: [
      { domain: "api.github.com", queries: 48, blocked: 0, lastAction: "proxy", lastSeenAt: new Date(Date.now() - 1200).toISOString() },
      { domain: "api.local.test", queries: 31, blocked: 0, lastAction: "hosts", lastSeenAt: new Date(Date.now() - 6800).toISOString() },
      { domain: "git.corp.local", queries: 19, blocked: 0, lastAction: "proxy", lastSeenAt: new Date(Date.now() - 9500).toISOString() },
      { domain: "vortex.data.microsoft.com", queries: 4, blocked: 4, lastAction: "block", lastSeenAt: new Date(Date.now() - 32000).toISOString() },
    ],
    policy: {
      processKey: "c:\\users\\dev\\appdata\\local\\programs\\microsoft vs code\\code.exe",
      displayName: "Code.exe",
      blockTrackers: true,
      preferSpeedPick: false,
      allowDirectBypass: false,
      customUpstreamPresetId: "builtin-doh-cf",
    },
  },
  {
    processKey: "d:\\games\\steam\\bin\\cef\\cef.win7x64\\steamwebhelper.exe",
    name: "steamwebhelper.exe",
    productName: "Steam Client WebHelper",
    company: "Valve Corporation",
    exePath: "D:\\Games\\Steam\\bin\\cef\\cef.win7x64\\steamwebhelper.exe",
    signed: true,
    signer: "Valve Corp.",
    iconDataUrl: null,
    recentPids: [22416],
    totalQueries: 64,
    blockedQueries: 0,
    cacheHits: 49,
    errorQueries: 1,
    etwAttributed: 64,
    socketAttributed: 0,
    avgLatencyMs: 14.3,
    lastSeenAt: new Date(Date.now() - 28000).toISOString(),
    topDomains: [
      { domain: "store.steampowered.com", queries: 28, blocked: 0, lastAction: "cache", lastSeenAt: new Date(Date.now() - 28000).toISOString() },
      { domain: "cdn.cloudflare.steamstatic.com", queries: 22, blocked: 0, lastAction: "proxy", lastSeenAt: new Date(Date.now() - 35000).toISOString() },
    ],
    policy: {
      processKey: "d:\\games\\steam\\bin\\cef\\cef.win7x64\\steamwebhelper.exe",
      displayName: "steamwebhelper.exe",
      blockTrackers: true,
      preferSpeedPick: true,
      allowDirectBypass: false,
      customUpstreamPresetId: null,
    },
  },
  {
    processKey: "c:\\programdata\\thirdparty\\helper_updater.exe",
    name: "helper_updater.exe",
    productName: null,
    company: null,
    exePath: "C:\\ProgramData\\ThirdParty\\helper_updater.exe",
    signed: false,
    signer: null,
    iconDataUrl: null,
    recentPids: [16540],
    totalQueries: 32,
    blockedQueries: 8,
    cacheHits: 15,
    errorQueries: 1,
    etwAttributed: 32,
    socketAttributed: 0,
    avgLatencyMs: 4.1,
    lastSeenAt: new Date(Date.now() - 44000).toISOString(),
    topDomains: [
      { domain: "ads.pangle.io", queries: 8, blocked: 8, lastAction: "block", lastSeenAt: new Date(Date.now() - 44000).toISOString() },
      { domain: "update.vendor-cdn.example", queries: 12, blocked: 0, lastAction: "proxy", lastSeenAt: new Date(Date.now() - 52000).toISOString() },
    ],
    policy: {
      processKey: "c:\\programdata\\thirdparty\\helper_updater.exe",
      displayName: "helper_updater.exe",
      blockTrackers: true,
      preferSpeedPick: false,
      allowDirectBypass: false,
      customUpstreamPresetId: null,
    },
  },
];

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
    processPid: 8412,
    processName: "Code.exe",
    processKey: "c:\\users\\dev\\appdata\\local\\programs\\microsoft vs code\\code.exe",
    processPath: "C:\\Users\\dev\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe",
    processCompany: "Microsoft Corporation",
    processSigned: true,
    processSigner: "Microsoft Corporation",
    attributionSource: "etw",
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
    processPid: 14820,
    processName: "chrome.exe",
    processKey: "c:\\program files\\google\\chrome\\application\\chrome.exe",
    processPath: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    processCompany: "Google LLC",
    processSigned: true,
    processSigner: "Google LLC",
    attributionSource: "socket",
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
    processPid: 14820,
    processName: "chrome.exe",
    processKey: "c:\\program files\\google\\chrome\\application\\chrome.exe",
    processPath: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    processCompany: "Google LLC",
    processSigned: true,
    processSigner: "Google LLC",
    attributionSource: "etw",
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
    processPid: 8412,
    processName: "Code.exe",
    processKey: "c:\\users\\dev\\appdata\\local\\programs\\microsoft vs code\\code.exe",
    processPath: "C:\\Users\\dev\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe",
    processCompany: "Microsoft Corporation",
    processSigned: true,
    processSigner: "Microsoft Corporation",
    attributionSource: "etw",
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
    suspendedByProxy: previewCoexistStatus.hostsSuspended,
    suspendedReason: previewCoexistStatus.hostsSuspendedReason,
  };
}
