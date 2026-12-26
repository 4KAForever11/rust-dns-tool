export type DnsProtocol = "udp" | "tcp" | "doh" | "dot" | "doq";
export type DnsMode = "dhcp" | "static" | "unknown";
export type BenchmarkScenario =
  | "cn"
  | "dev"
  | "gaming"
  | "streaming"
  | "pollution"
  | "custom";

export type RecordType =
  | "A"
  | "AAAA"
  | "CNAME"
  | "MX"
  | "TXT"
  | "NS"
  | "PTR"
  | "SOA"
  | "SRV"
  | "CAA"
  | "HTTPS";

export interface DnsPreset {
  id: string;
  group: string;
  name: string;
  primary: string;
  secondary: string | null;
  ipv6Primary: string | null;
  ipv6Secondary: string | null;
  dohUrl: string | null;
  tlsServerName?: string | null;
  protocol: DnsProtocol;
  note: string;
  isBuiltin: boolean;
  tags: string[];
}

export interface BenchmarkConfig {
  testDomain: string;
  scenario: BenchmarkScenario;
  antiCache: boolean;
  checkCdnTcp443: boolean;
  rounds: number;
  timeoutMs: number;
  concurrency: number;
  queryType: RecordType;
}

export interface BenchmarkResult {
  presetId: string;
  target: string;
  protocol: DnsProtocol;
  avgMs: number | null;
  minMs: number | null;
  maxMs: number | null;
  jitterMs: number | null;
  firstMs?: number | null;
  warmAvgMs?: number | null;
  cdnTcpMs?: number | null;
  suspectedPollution?: boolean;
  successCount: number;
  totalCount: number;
  lossPercent: number;
  resolvedIps: string[];
  rcode: string | null;
  error: string | null;
  testedAt: string;
}

export interface BenchmarkProgressEvent {
  done: number;
  total: number;
  result: BenchmarkResult;
}

export interface ConnectivityProbeItem {
  domain: string;
  ok: boolean;
  latencyMs: number | null;
  resolvedIp: string | null;
  error: string | null;
}

export interface ConnectivityCheckResult {
  ok: boolean;
  passed: number;
  total: number;
  avgMs: number | null;
  probes: ConnectivityProbeItem[];
}

export interface AdapterInfo {
  name: string;
  description: string;
  guid: string;
  ifIndex: number;
  adapterType: string;
  connected: boolean;
  macAddress: string;
  ipv4Addresses: string[];
  ipv6Addresses: string[];
  ipv4DnsMode: DnsMode;
  ipv4Dns: string[];
  ipv6DnsMode: DnsMode;
  ipv6Dns: string[];
  dohEnabled: boolean;
  dnsSuffix?: string | null;
  gatewayIp?: string | null;
  gatewayMac?: string | null;
  wifiSsid?: string | null;
  wifiBssid?: string | null;
}

export interface DnsSnapshot {
  id: string;
  createdAt: string;
  adapterName: string;
  adapterGuid?: string | null;
  reason: string;
  ipv4Mode: DnsMode;
  ipv4Dns: string[];
  ipv6Mode: DnsMode;
  ipv6Dns: string[];
  dohEnabled?: boolean;
  dohUrl?: string | null;
  targetSummary?: string | null;
}

export interface DnsRecordItem {
  name: string;
  recordType: string;
  ttl: number;
  value: string;
}

export interface LookupResult {
  domain: string;
  server: string;
  serverLabel: string;
  protocol: DnsProtocol;
  queryType: RecordType;
  rcode: string;
  latencyMs: number | null;
  records: DnsRecordItem[];
  error: string | null;
}

export type ThemeMode = "system" | "light" | "dark";

export type UpdateRouteMode = "auto" | "direct" | "mirror";

export interface AppSettings {
  theme: ThemeMode;
  language: "zh" | "en";
  benchmark: BenchmarkConfig;
  minimizeToTray: boolean;
  autoFlushCache: boolean;
  autoBackupBeforeApply: boolean;
  dohAllowFallback: boolean;
  safeApplyEnabled: boolean;
  favoriteIds: string[];
  automationEnabled: boolean;
  updateRouteMode: UpdateRouteMode;
  updateMirrorUrl: string;
}

export interface SystemEnvInfo {
  isAdmin: boolean;
  windowsVersion: string;
  windowsBuild: number;
  dohSupported: boolean;
  nativeDnsApiSupported?: boolean;
  backdropMaterial: "mica" | "solid" | string;
  appVersion: string;
  repoUrl?: string;
}

// ── v2.0 Auto-Profile Network Sensing & Rules ──

export type MatcherKind =
  | "ssid"
  | "bssid"
  | "gatewayMac"
  | "dnsSuffix"
  | "adapterName";

export interface NetworkMatcher {
  kind: MatcherKind;
  value: string;
}

export type ActionKind = "applyPreset" | "resetDhcp" | "enableLocalProxy";

export interface ProfileAction {
  kind: ActionKind;
  presetId?: string | null;
}

export interface NetworkRule {
  id: string;
  name: string;
  enabled: boolean;
  priority: number;
  targetAdapter?: string | null;
  matcher: NetworkMatcher;
  action: ProfileAction;
  skipIfVpnActive: boolean;
}

export interface ObservedNetworkInterface {
  adapterName: string;
  adapterGuid: string;
  adapterType: string;
  ipv4Addresses: string[];
  dnsSuffix: string | null;
  gatewayIp: string | null;
  gatewayMac: string | null;
  wifiSsid: string | null;
  wifiBssid: string | null;
}

export interface NetworkContextSnapshot {
  capturedAt: string;
  vpnActive: boolean;
  vpnAdapters: string[];
  systemProxy: string | null;
  primaryInterface: ObservedNetworkInterface | null;
  interfaces: ObservedNetworkInterface[];
  matchedRuleId: string | null;
  matchedRuleName: string | null;
}

export interface AutomationEventLog {
  id: string;
  timestamp: string;
  ruleId: string | null;
  ruleName: string;
  adapterName: string;
  status: "applied" | "skipped_vpn" | "needs_admin" | "already_active" | "error" | string;
  message: string;
}

// ── v2.0 Smart In-App Updater ──

export interface UpdateNetworkProfile {
  systemProxy: string | null;
  tunActive: boolean;
  tunAdapters: string[];
  countryCode: string | null;
  isChinaIp: boolean;
  chosenRoute: "proxy_github" | "tun_github" | "mirror" | "direct_github" | string;
  chosenRouteLabel: string;
  mirrorUrl: string;
}

export interface UpdateCheckResult {
  currentVersion: string;
  latestVersion: string;
  hasUpdate: boolean;
  releaseName: string;
  releaseNotes: string;
  publishedAt: string | null;
  htmlUrl: string;
  assetName: string | null;
  assetSize: number | null;
  githubDownloadUrl: string | null;
  resolvedDownloadUrl: string | null;
  network: UpdateNetworkProfile;
}

export interface UpdateDownloadProgressEvent {
  downloadedBytes: number;
  totalBytes: number | null;
  percent: number | null;
  routeUsed: string;
  stage: "downloading" | "verifying" | "ready" | string;
}

export interface DownloadedUpdateInfo {
  version: string;
  filePath: string;
  fileSize: number;
  sha256OrNote: string;
  routeUsed: string;
}

export interface ApplyDnsRequest {
  adapterName: string;
  ipv4Primary: string | null;
  ipv4Secondary: string | null;
  ipv6Primary: string | null;
  ipv6Secondary: string | null;
  ipv4ResetDhcp?: boolean;
  ipv6ResetDhcp?: boolean;
  dohUrl: string | null;
  dohAllowFallback?: boolean;
  clearDohIps?: string[];
  label: string;
}

export interface OperationOutcome {
  ok: boolean;
  message: string;
  detail: string | null;
  snapshotId?: string | null;
}

// ── v2.1 Local Resolution Governance: Hosts Group Workbench ──

export type HostsGroupKind = "local" | "remote";

export interface HostsGroup {
  id: string;
  name: string;
  kind: HostsGroupKind;
  enabled: boolean;
  priority: number;
  content: string;
  remoteUrl: string | null;
  updateIntervalHours: number;
  etag: string | null;
  lastModified: string | null;
  lastSyncedAt: string | null;
  lastSyncStatus: "ok" | "not_modified" | "error" | string | null;
  lastSyncError: string | null;
  note: string;
}

export interface HostsSyntaxIssue {
  line: number;
  severity: "error" | "warning" | string;
  message: string;
  raw: string;
}

export interface HostsConflictCandidate {
  groupId: string;
  groupName: string;
  priority: number;
  ip: string;
  line: number;
  isWinner: boolean;
}

export interface HostsConflict {
  domain: string;
  winningIp: string;
  winningGroupId: string;
  winningGroupName: string;
  candidates: HostsConflictCandidate[];
}

export interface HostsMatchInfo {
  domain: string;
  ip: string;
  sourceKind: "managed" | "system_unmanaged" | string;
  groupId: string | null;
  groupName: string;
  line: number;
  hasConflict: boolean;
  shadowedCount: number;
}

export interface HostsWorkbenchState {
  hostsPath: string;
  backupPath: string;
  hasOriginalBackup: boolean;
  groups: HostsGroup[];
  systemUnmanagedContent: string;
  systemUnmanagedEntryCount: number;
  activeEntryCount: number;
  conflicts: HostsConflict[];
  mergedPreview: string;
  isDirty: boolean;
}

export interface HostsSyncOutcome {
  ok: boolean;
  status: "ok" | "not_modified" | "error" | string;
  message: string;
  group: HostsGroup;
  changed: boolean;
}

// ── v2.2 Built-in Lightweight Local DNS Proxy (127.0.0.1:53) ──

export type ProxyBlockMode = "zeroIp" | "nxDomain";

export interface ProxyRouteRule {
  id: string;
  pattern: string;
  target: string; // "primary" | "secondary" | "dhcp" | "global" | "preset:<id>"
  enabled: boolean;
  note: string;
}

export interface LocalProxyConfig {
  listenPort: number;
  primaryPresetId: string;
  secondaryPresetId: string | null;
  globalPresetId: string | null;
  hedgedEnabled: boolean;
  hedgedDelayMs: number;
  cacheEnabled: boolean;
  staleGraceSecs: number;
  enableHostsOverride: boolean;
  enableIntranetDhcpFallback: boolean;
  enableGeoSplit: boolean;
  blockMode: ProxyBlockMode;
  blockRules: string[];
  routeRules: ProxyRouteRule[];
}

export interface PortConflictInfo {
  protocol: "UDP" | "TCP" | string;
  localAddr: string;
  port: number;
  pid: number;
  processName: string;
  hint: string | null;
}

export interface PortCheckResult {
  available: boolean;
  conflicts: PortConflictInfo[];
  message: string;
}

export interface ProxyActiveLock {
  adapterName: string;
  adapterGuid: string;
  snapshotId: string;
  dhcpUpstream: string | null;
  startedAt: string;
  pid: number;
}

export interface ProxyStats {
  totalQueries: number;
  cacheHits: number;
  staleHits: number;
  blockedQueries: number;
  hostsOverrides: number;
  upstreamErrors: number;
  hedgedWins: number;
  cacheEntries: number;
  avgLatencyMs: number;
}

export interface ProxyQueryLogEntry {
  id: number;
  timestamp: string;
  domain: string;
  qtype: string;
  upstream: string;
  action: "cache" | "stale_cache" | "proxy" | "block" | "hosts" | "error" | string;
  rcode: string;
  latencyMs: number;
  answers: string[];
}

export interface ProxyLogBatchEvent {
  entries: ProxyQueryLogEntry[];
  stats: ProxyStats;
}

export interface LocalProxyStatus {
  running: boolean;
  listenAddr: string;
  boundAdapter: string | null;
  dhcpUpstream: string | null;
  activePrimaryLabel: string;
  activeSecondaryLabel: string | null;
  startedAt: string | null;
  staleRecoveryLock: ProxyActiveLock | null;
  stats: ProxyStats;
  config: LocalProxyConfig;
}
