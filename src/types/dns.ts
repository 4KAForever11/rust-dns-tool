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

export type RecommendMode = "balanced" | "gaming" | "video" | "dev" | "privacy";

export interface PresetStabilityRecord {
  presetId: string;
  samples: number;
  stabilityScore: number;
  emaLatencyMs: number | null;
  lastUpdated: string;
}

export interface PresetScoreBreakdown {
  latency: number;
  success: number;
  cdn: number;
  jitter: number;
  stability: number;
}

export interface PresetScore {
  presetId: string;
  totalScore: number;
  eligible: boolean;
  disqualifyReason: string | null;
  breakdown: PresetScoreBreakdown;
  summary: string;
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
  directDnsOk?: boolean;
  systemResolveOk?: boolean;
  ipv4Ok?: boolean;
  ipv6Ok?: boolean;
  httpsOk?: boolean;
  httpsLatencyMs?: number | null;
  grade?: string;
  summary?: string;
}

export interface SafeApplyStateEvent {
  sessionId: string;
  phase: "probing" | "confirming" | "rolling_back" | "kept" | "rolled_back" | "recovered";
  adapterName: string;
  label: string;
  snapshotId: string;
  secondsLeft: number;
  totalSeconds: number;
  probeResult: ConnectivityCheckResult | null;
  message: string | null;
  wasLocalProxyRunning: boolean;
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
export type UpdateChannel = "stable" | "beta";

export interface ProxyCoexistConfig {
  enabled: boolean;
  autoSuspendHostsOnProxy: boolean;
  autoGeoSplitOnProxy: boolean;
  routeGlobalDohViaSystemProxy: boolean;
  autoPauseLocalProxyOnTun: boolean;
  autoWhitelistProxyClients: boolean;
  skipAutoProfileOnSystemProxy: boolean;
}

export interface DetectedProxyClient {
  processName: string;
  displayName: string;
  family: "clash" | "v2ray" | "sing-box" | "other" | string;
  pid: number;
  exePath: string | null;
}

export interface ProxyCoexistStatus {
  mode: "none" | "system_proxy" | "tun" | "tun_and_system_proxy" | string;
  proxyActive: boolean;
  systemProxy: string | null;
  pacUrl: string | null;
  tunActive: boolean;
  tunAdapters: string[];
  detectedClients: DetectedProxyClient[];
  hostsSuspended: boolean;
  hostsSuspendedAt: string | null;
  hostsSuspendedReason: string | null;
  localProxyPausedForTun: boolean;
  effectiveGeoSplit: boolean;
  globalDohProxied: boolean;
  recommendedSummary: string;
  lastActionMessage: string | null;
  config: ProxyCoexistConfig;
}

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
  updateChannel?: UpdateChannel;
  autoCheckUpdateOnStartup?: boolean;
  proxyCoexist?: ProxyCoexistConfig;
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
  channel?: UpdateChannel | string;
  isPrerelease?: boolean;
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
  suspendedByProxy?: boolean;
  suspendedReason?: string | null;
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

export type SpeedPickMode = "fastFirst" | "strictRace";

export interface SpeedPickConfig {
  enabled: boolean;
  mode: SpeedPickMode;
  probePorts: number[];
  icmpFallback: boolean;
  maxCandidates: number;
  cacheTtlSecs: number;
  strictBudgetMs: number;
  strictDomains: string[];
}

export interface UpstreamHealthSummary {
  label: string;
  ewmaMs: number;
  successCount: number;
  failureCount: number;
  consecutiveFailures: number;
  successRate: number;
  healthScore: number;
  circuitState: "closed" | "open" | "half_open" | string;
  backoffRemainingSecs: number;
}

export interface SecurityPolicyConfig {
  rebindingProtection: boolean;
  dgaDetection: boolean;
  tunnelDetection: boolean;
  qpsLimitPerProcess: number;
}

export interface RuleSubscription {
  id: string;
  name: string;
  url: string;
  enabled: boolean;
  ruleCount: number;
  lastSyncedAt: string | null;
  lastError: string | null;
}

export interface SecurityEvent {
  id: number;
  timestamp: string;
  kind: "rebinding" | "dga" | "tunnel" | "qps_flood" | "bypass" | string;
  severity: "critical" | "high" | "medium" | string;
  domain: string;
  processName: string | null;
  processKey: string | null;
  detail: string;
  actionTaken: string;
}

export interface DnsBypassFinding {
  pid: number;
  processName: string;
  processKey: string;
  exePath: string | null;
  company: string | null;
  signed: boolean;
  protocol: string;
  remoteAddr: string;
  remotePort: number;
  providerHint: string | null;
}

export interface AntiLeakStatus {
  locked: boolean;
  ruleCount: number;
  whitelistedApps: string[];
  message: string;
}

export interface RuleEngineStats {
  totalRules: number;
  blockRules: number;
  allowRules: number;
  regexRules: number;
  trieNodes: number;
}

export interface AlertConfig {
  enabled: boolean;
  cooldownSecs: number;
  windowsToast: boolean;
  webhookUrl: string;
  barkUrl: string;
  serverchanKey: string;
  alertOnDgaTunnel: boolean;
  alertOnRebinding: boolean;
  alertOnUpstreamOutage: boolean;
}

export interface HourlyMetricPoint {
  filterBlocks?: number | null;
  hourBucket: string;
  totalQueries: number;
  cacheHits: number;
  blockedQueries: number;
  threatEvents: number;
  speedPickSavedMs: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
}

export interface HistoryQueryFilter {
  domain?: string | null;
  processName?: string | null;
  action?: string | null;
  minLatencyMs?: number | null;
  limit?: number | null;
}

export interface TelemetryPrivacyConfig {
  mode: "full" | "stats_only" | "disabled" | string;
  eventRetentionDays: number;
  hourlyRetentionDays: number;
  maskDomains: boolean;
  excludedProcesses: string[];
  maxDbSizeMb: number;
}

export interface TelemetryDbStats {
  dbPath: string;
  dbSizeBytes: number;
  totalEvents: number;
  totalHours: number;
  eventRetentionDays: number;
  hourlyRetentionDays: number;
  privacy?: TelemetryPrivacyConfig;
}

export interface AlertDispatchRecord {
  id: number;
  timestamp: string;
  kind: string;
  title: string;
  body: string;
  channels: string[];
  delivered: boolean;
  error: string | null;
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
  speedPick?: SpeedPickConfig;
  smartDualStackEnabled?: boolean;
  ipv4AdvantageMs?: number;
  stripHttpsIpv6hint?: boolean;
  stripHttpsEch?: boolean;
  dropAaaaRules?: string[];
  security?: SecurityPolicyConfig;
  ruleSubscriptions?: RuleSubscription[];
  alerts?: AlertConfig;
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
  speedPickHits?: number;
  speedPickAvgSavedMs?: number;
  singleflightMerged?: number;
  aaaaSuppressed?: number;
  httpsRewritten?: number;
  threatsBlocked?: number;
  qpsThrottled?: number;
}

// ── v3.0 ETW Process Attribution & App Networking Profiles ──

export interface ProcessProfile {
  pid: number;
  creationTime: number;
  processKey: string;
  name: string;
  exePath: string | null;
  productName: string | null;
  company: string | null;
  signed: boolean;
  signer: string | null;
  iconDataUrl: string | null;
}

export interface HealthCheckItem {
  id: string;
  name: string;
  status: "ok" | "warn" | "error" | string;
  statusLabel: string;
  summary: string;
  detail: string | null;
  latencyMs: number | null;
}

export interface HealthFixAction {
  id: string;
  title: string;
  description: string;
  preview: string;
  requiresAdmin: boolean;
  reversible: boolean;
  defaultSelected: boolean;
}

export interface NetworkHealthReport {
  checkedAt: string;
  adapterName: string;
  score: number;
  overallStatus: "ok" | "warn" | "error" | string;
  summary: string;
  items: HealthCheckItem[];
  fixes: HealthFixAction[];
}

export interface HealthFixExecutionItem {
  fixId: string;
  ok: boolean;
  message: string;
  undoSnapshotId: string | null;
}

export interface HealthFixExecutionResult {
  ok: boolean;
  summary: string;
  results: HealthFixExecutionItem[];
  undoSnapshotId: string | null;
}

export interface SiteDoctorStep {
  id: string;
  title: string;
  status: "ok" | "warn" | "error" | "info" | string;
  summary: string;
  detail: string | null;
  latencyMs: number | null;
}

export interface SiteDoctorAction {
  id: string;
  label: string;
  description: string;
  fixId: string | null;
  navTab: string | null;
}

export interface SiteDoctorReport {
  domain: string;
  checkedAt: string;
  severity: "ok" | "warn" | "error" | string;
  verdictTitle: string;
  verdictDetail: string;
  suggestion: string;
  ipv4Ips: string[];
  ipv6Ips: string[];
  ipv4Reachable: boolean;
  ipv6Reachable: boolean;
  httpStatus: number | null;
  steps: SiteDoctorStep[];
  actions: SiteDoctorAction[];
}

export interface AppDomainStat {
  domain: string;
  queries: number;
  blocked: number;
  lastAction: string;
  lastSeenAt: string;
  firstSeenAt?: string;
  isNewDomain?: boolean;
  attributionSource?: string;
}

export interface AppTimelineEvent {
  timestamp: string;
  domain: string;
  action: string;
  source: string;
  confidence: string;
  latencyMs: number | null;
  isNewDomain: boolean;
}

export interface AppProcessPolicy {
  processKey: string;
  displayName: string;
  blockTrackers: boolean;
  preferSpeedPick: boolean;
  allowDirectBypass: boolean;
  customUpstreamPresetId: string | null;
}

export interface AppProcessSummary {
  processKey: string;
  name: string;
  productName: string | null;
  company: string | null;
  exePath: string | null;
  signed: boolean;
  signer: string | null;
  iconDataUrl: string | null;
  recentPids: number[];
  totalQueries: number;
  measuredQueries?: number;
  observedEvents?: number;
  blockedQueries: number;
  cacheHits: number;
  errorQueries: number;
  etwAttributed: number;
  socketAttributed: number;
  avgLatencyMs: number;
  hasMeasuredLatency?: boolean;
  confidence?: "high" | "medium" | "low" | string;
  newDomainCount?: number;
  lastSeenAt: string;
  topDomains: AppDomainStat[];
  recentTimeline?: AppTimelineEvent[];
  policy: AppProcessPolicy;
}

export interface EtwTelemetry {
  active: boolean;
  eventsCaptured: number;
  etwMatched: number;
  socketMatched: number;
  statusMessage: string;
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
  processPid?: number | null;
  processName?: string | null;
  processKey?: string | null;
  processPath?: string | null;
  processCompany?: string | null;
  processSigned?: boolean | null;
  processSigner?: string | null;
  attributionSource?: "etw" | "socket" | string | null;
}

export interface ProxyLogBatchEvent {
  entries: ProxyQueryLogEntry[];
  stats: ProxyStats;
  etw?: EtwTelemetry;
  upstreamHealth?: UpstreamHealthSummary[];
  appsUpdated?: boolean;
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
  etw?: EtwTelemetry;
  upstreamHealth?: UpstreamHealthSummary[];
  ruleEngine?: RuleEngineStats;
  antiLeakLocked?: boolean;
  config: LocalProxyConfig;
}
