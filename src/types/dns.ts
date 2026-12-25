export type DnsProtocol = "udp" | "tcp" | "doh";
export type DnsMode = "dhcp" | "static" | "unknown";
export type RecordType = "A" | "AAAA" | "CNAME" | "MX" | "TXT" | "NS";

export interface DnsPreset {
  id: string;
  group: string;
  name: string;
  primary: string;
  secondary: string | null;
  ipv6Primary: string | null;
  ipv6Secondary: string | null;
  dohUrl: string | null;
  protocol: DnsProtocol;
  note: string;
  isBuiltin: boolean;
  tags: string[];
}

export interface BenchmarkConfig {
  testDomain: string;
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
}

export interface DnsSnapshot {
  id: string;
  createdAt: string;
  adapterName: string;
  reason: string;
  ipv4Mode: DnsMode;
  ipv4Dns: string[];
  ipv6Mode: DnsMode;
  ipv6Dns: string[];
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

export interface AppSettings {
  theme: "light" | "dark";
  language: "zh" | "en";
  benchmark: BenchmarkConfig;
  minimizeToTray: boolean;
  autoFlushCache: boolean;
  autoBackupBeforeApply: boolean;
}

export interface SystemEnvInfo {
  isAdmin: boolean;
  windowsVersion: string;
  windowsBuild: number;
  dohSupported: boolean;
  appVersion: string;
}

export interface ApplyDnsRequest {
  adapterName: string;
  ipv4Primary: string | null;
  ipv4Secondary: string | null;
  ipv6Primary: string | null;
  ipv6Secondary: string | null;
  dohUrl: string | null;
  label: string;
}

export interface OperationOutcome {
  ok: boolean;
  message: string;
  detail: string | null;
}
