use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsProtocol {
    Udp,
    Tcp,
    Doh,
    Dot,
    Doq,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsMode {
    Dhcp,
    Static,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RecordType {
    A,
    Aaaa,
    Cname,
    Mx,
    Txt,
    Ns,
    Ptr,
    Soa,
    Srv,
    Caa,
    Https,
}

impl RecordType {
    pub fn qtype_code(self) -> u16 {
        match self {
            RecordType::A => 1,
            RecordType::Ns => 2,
            RecordType::Cname => 5,
            RecordType::Soa => 6,
            RecordType::Ptr => 12,
            RecordType::Mx => 15,
            RecordType::Txt => 16,
            RecordType::Aaaa => 28,
            RecordType::Srv => 33,
            RecordType::Https => 65,
            RecordType::Caa => 257,
        }
    }

    pub fn from_code(code: u16) -> &'static str {
        match code {
            1 => "A",
            2 => "NS",
            5 => "CNAME",
            6 => "SOA",
            12 => "PTR",
            15 => "MX",
            16 => "TXT",
            28 => "AAAA",
            33 => "SRV",
            65 => "HTTPS",
            257 => "CAA",
            _ => "OTHER",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DnsPreset {
    pub id: String,
    pub group: String,
    pub name: String,
    pub primary: String,
    pub secondary: Option<String>,
    pub ipv6_primary: Option<String>,
    pub ipv6_secondary: Option<String>,
    pub doh_url: Option<String>,
    #[serde(default)]
    pub tls_server_name: Option<String>,
    pub protocol: DnsProtocol,
    pub note: String,
    pub is_builtin: bool,
    pub tags: Vec<String>,
}

fn default_scenario() -> String {
    "domestic".to_string()
}

fn default_precision_mode() -> String {
    "fast".to_string()
}

fn default_continuous_interval() -> u64 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BenchmarkConfig {
    pub test_domain: String,
    pub rounds: u8,
    pub timeout_ms: u64,
    pub concurrency: usize,
    pub query_type: RecordType,
    #[serde(default = "default_scenario")]
    pub scenario: String,
    #[serde(default)]
    pub anti_cache: bool,
    #[serde(default)]
    pub check_cdn_tcp443: bool,
    /// Precision profile: "fast" (3), "standard" (10), "precise" (30), "deep" (100), "continuous"
    #[serde(default = "default_precision_mode")]
    pub precision_mode: String,
    /// Interval in seconds when `precision_mode == "continuous"`
    #[serde(default = "default_continuous_interval")]
    pub continuous_interval_secs: u64,
}

impl Default for BenchmarkConfig {
    fn default() -> Self {
        Self {
            test_domain: "www.baidu.com".to_string(),
            rounds: 3,
            timeout_ms: 1500,
            concurrency: 24,
            query_type: RecordType::A,
            scenario: "domestic".to_string(),
            anti_cache: false,
            check_cdn_tcp443: false,
            precision_mode: default_precision_mode(),
            continuous_interval_secs: default_continuous_interval(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DomainProbeStat {
    pub domain: String,
    pub ok_count: u8,
    pub total_count: u8,
    pub avg_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BenchmarkResult {
    pub preset_id: String,
    pub target: String,
    pub protocol: DnsProtocol,
    pub avg_ms: Option<f64>,
    pub min_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    #[serde(default)]
    pub p50_ms: Option<f64>,
    /// Only populated when `success_count >= 5` to prevent misleading P95 on tiny samples.
    #[serde(default)]
    pub p95_ms: Option<f64>,
    #[serde(default)]
    pub outlier_count: u8,
    #[serde(default)]
    pub first_ms: Option<f64>,
    #[serde(default)]
    pub warm_avg_ms: Option<f64>,
    #[serde(default)]
    pub cdn_tcp_ms: Option<f64>,
    #[serde(default)]
    pub cdn_probes: Vec<CdnProbe>,
    #[serde(default)]
    pub domain_probes: Vec<DomainProbeStat>,
    #[serde(default)]
    pub suspected_pollution: bool,
    pub success_count: u8,
    pub total_count: u8,
    pub loss_percent: f64,
    pub resolved_ips: Vec<String>,
    pub rcode: Option<String>,
    pub error: Option<String>,
    pub tested_at: String,
    #[serde(default)]
    pub network_profile_id: Option<String>,
    #[serde(default)]
    pub route_label: Option<String>,
    #[serde(default)]
    pub scenario: Option<String>,
    #[serde(default)]
    pub query_type: Option<RecordType>,
    #[serde(default)]
    pub precision_mode: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum RecommendMode {
    #[default]
    Balanced,
    Gaming,
    Video,
    Dev,
    Privacy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PresetStabilityRecord {
    pub preset_id: String,
    pub samples: u32,
    pub stability_score: f64,
    pub ema_latency_ms: Option<f64>,
    pub last_updated: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PresetScoreBreakdown {
    pub latency: f64,
    pub success: f64,
    pub cdn: f64,
    pub jitter: f64,
    pub stability: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PresetScore {
    pub preset_id: String,
    pub total_score: f64,
    pub eligible: bool,
    pub disqualify_reason: Option<String>,
    pub breakdown: PresetScoreBreakdown,
    pub summary: String,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub confidence_label: String,
    #[serde(default)]
    pub confidence_reason: String,
    #[serde(default)]
    pub sample_count: u8,
}

/// Isolated per-network benchmark & stability profile (v4.4.0).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct NetworkBenchmarkProfile {
    pub profile_id: String,
    pub label: String,
    pub adapter_name: String,
    pub adapter_guid: String,
    pub wifi_ssid: Option<String>,
    pub gateway_ip: Option<String>,
    /// "direct" | "system_proxy" | "tun" | "tun_and_system_proxy"
    pub proxy_state: String,
    /// Honest probe route label (e.g. "系统默认路由" / "系统代理活跃" / "TUN 隧道活跃")
    pub route_label: String,
    pub ipv4_available: bool,
    pub ipv6_available: bool,
    pub last_benchmarked_at: Option<String>,
    pub scenario: Option<String>,
    pub query_type: Option<RecordType>,
    pub precision_mode: Option<String>,
    pub config_hash: Option<String>,
    /// True when last benchmark is older than 24 hours.
    #[serde(default)]
    pub stale: bool,
    /// True for read-only migrated pre-v4.4.0 cache with unknown network origin.
    #[serde(default)]
    pub is_legacy: bool,
    pub best_preset_id: Option<String>,
    pub best_preset_name: Option<String>,
    pub best_avg_ms: Option<f64>,
    pub best_score: Option<f64>,
    #[serde(default)]
    pub results: std::collections::HashMap<String, BenchmarkResult>,
    #[serde(default)]
    pub stability: std::collections::HashMap<String, PresetStabilityRecord>,
}

/// Lightweight summary item returned when listing saved network environments.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkProfileSummary {
    pub profile_id: String,
    pub label: String,
    pub adapter_name: String,
    pub wifi_ssid: Option<String>,
    pub proxy_state: String,
    pub route_label: String,
    pub ipv4_available: bool,
    pub ipv6_available: bool,
    pub last_benchmarked_at: Option<String>,
    pub stale: bool,
    pub is_legacy: bool,
    pub tested_count: usize,
    pub best_preset_id: Option<String>,
    pub best_preset_name: Option<String>,
    pub best_avg_ms: Option<f64>,
    pub best_score: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectivityProbeItem {
    pub domain: String,
    pub ok: bool,
    pub latency_ms: Option<f64>,
    pub resolved_ip: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectivityCheckResult {
    pub ok: bool,
    pub passed: usize,
    pub total: usize,
    pub avg_ms: Option<f64>,
    pub probes: Vec<ConnectivityProbeItem>,
    #[serde(default)]
    pub direct_dns_ok: bool,
    #[serde(default)]
    pub system_resolve_ok: bool,
    #[serde(default)]
    pub ipv4_ok: bool,
    #[serde(default)]
    pub ipv6_ok: bool,
    #[serde(default)]
    pub https_ok: bool,
    #[serde(default)]
    pub https_latency_ms: Option<f64>,
    #[serde(default)]
    pub grade: String,
    #[serde(default)]
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafeApplyStateEvent {
    pub session_id: String,
    /// "probing" | "confirming" | "rolling_back" | "kept" | "rolled_back" | "recovered"
    pub phase: String,
    pub adapter_name: String,
    pub label: String,
    pub snapshot_id: String,
    pub seconds_left: u32,
    pub total_seconds: u32,
    pub probe_result: Option<ConnectivityCheckResult>,
    pub message: Option<String>,
    pub was_local_proxy_running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BenchmarkProgressEvent {
    pub done: usize,
    pub total: usize,
    pub result: BenchmarkResult,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdapterInfo {
    pub name: String,
    pub description: String,
    pub guid: String,
    pub if_index: u32,
    pub adapter_type: String,
    pub connected: bool,
    pub mac_address: String,
    pub ipv4_addresses: Vec<String>,
    pub ipv6_addresses: Vec<String>,
    pub ipv4_dns_mode: DnsMode,
    pub ipv4_dns: Vec<String>,
    pub ipv6_dns_mode: DnsMode,
    pub ipv6_dns: Vec<String>,
    pub doh_enabled: bool,
    #[serde(default)]
    pub dns_suffix: Option<String>,
    #[serde(default)]
    pub gateway_ip: Option<String>,
    #[serde(default)]
    pub gateway_mac: Option<String>,
    #[serde(default)]
    pub wifi_ssid: Option<String>,
    #[serde(default)]
    pub wifi_bssid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NativeServerDohBackup {
    pub server_index: u32,
    pub template: Option<String>,
    pub flags: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NativeDnsStackBackup {
    pub version: u32,
    pub flags: u64,
    pub name_server: Option<String>,
    pub domain: Option<String>,
    pub search_list: Option<String>,
    #[serde(default)]
    pub doh_properties: Vec<NativeServerDohBackup>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsSnapshot {
    pub id: String,
    pub created_at: String,
    pub adapter_name: String,
    #[serde(default)]
    pub adapter_guid: Option<String>,
    pub reason: String,
    pub ipv4_mode: DnsMode,
    pub ipv4_dns: Vec<String>,
    pub ipv6_mode: DnsMode,
    pub ipv6_dns: Vec<String>,
    #[serde(default)]
    pub doh_enabled: bool,
    #[serde(default)]
    pub doh_url: Option<String>,
    #[serde(default)]
    pub target_summary: Option<String>,
    #[serde(default)]
    pub native_v4: Option<NativeDnsStackBackup>,
    #[serde(default)]
    pub native_v6: Option<NativeDnsStackBackup>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DnsRecordItem {
    pub name: String,
    pub record_type: String,
    pub ttl: u32,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LookupResult {
    pub domain: String,
    pub server: String,
    pub server_label: String,
    pub protocol: DnsProtocol,
    pub query_type: RecordType,
    pub rcode: String,
    pub latency_ms: Option<f64>,
    pub records: Vec<DnsRecordItem>,
    pub error: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_favorites() -> Vec<String> {
    vec![
        "builtin-ali".to_string(),
        "builtin-dnspod".to_string(),
        "builtin-cloudflare".to_string(),
        "builtin-google".to_string(),
    ]
}

fn default_update_route_mode() -> String {
    "auto".to_string()
}

fn default_update_mirror_url() -> String {
    "https://gh-proxy.gdpicp.top/".to_string()
}

fn default_update_channel() -> String {
    "stable".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProxyCoexistConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// When System Proxy or TUN mode is detected, strip RustDNS managed Hosts block back to default
    /// (preserving Docker/WSL/unmanaged entries) and restore automatically when proxy turns off.
    #[serde(default = "default_true")]
    pub auto_suspend_hosts_on_proxy: bool,
    /// Automatically activate domestic vs global DNS geo-splitting in local proxy while System Proxy is active.
    #[serde(default = "default_true")]
    pub auto_geo_split_on_proxy: bool,
    /// Forward global (overseas) DoH queries via the detected System Proxy (e.g. Clash Verge / v2rayN)
    /// while keeping domestic DoH/DoQ/DoT strictly direct (`no_proxy`).
    #[serde(default = "default_true")]
    pub route_global_doh_via_system_proxy: bool,
    /// Automatically stop RustDNS 127.0.0.1:53 local proxy when a TUN adapter (Clash Verge / v2rayN TUN)
    /// becomes active to avoid Port 53 / DNS loop conflicts, and resume once TUN disconnects.
    #[serde(default = "default_true")]
    pub auto_pause_local_proxy_on_tun: bool,
    /// Automatically whitelist detected proxy clients (Clash Verge / Mihomo / v2rayN / Xray / Sing-box)
    /// in Windows Firewall Anti-Leak strict lock rules.
    #[serde(default = "default_true")]
    pub auto_whitelist_proxy_clients: bool,
    /// Also skip Auto-Profile DNS switching while System Proxy is active (in addition to TUN/VPN).
    #[serde(default = "default_true")]
    pub skip_auto_profile_on_system_proxy: bool,
}

impl Default for ProxyCoexistConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_suspend_hosts_on_proxy: true,
            auto_geo_split_on_proxy: true,
            route_global_doh_via_system_proxy: true,
            auto_pause_local_proxy_on_tun: true,
            auto_whitelist_proxy_clients: true,
            skip_auto_profile_on_system_proxy: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DetectedProxyClient {
    pub process_name: String,
    pub display_name: String,
    pub family: String, // "clash" | "v2ray" | "sing-box" | "other"
    pub pid: u32,
    pub exe_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostsSuspendState {
    pub suspended: bool,
    pub suspended_at: String,
    pub reason: String,
    #[serde(default)]
    pub had_enabled_groups: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyCoexistStatus {
    pub mode: String, // "none" | "system_proxy" | "tun" | "tun_and_system_proxy"
    pub proxy_active: bool,
    pub system_proxy: Option<String>,
    pub pac_url: Option<String>,
    pub tun_active: bool,
    pub tun_adapters: Vec<String>,
    pub detected_clients: Vec<DetectedProxyClient>,
    pub hosts_suspended: bool,
    pub hosts_suspended_at: Option<String>,
    pub hosts_suspended_reason: Option<String>,
    pub local_proxy_paused_for_tun: bool,
    pub effective_geo_split: bool,
    pub global_doh_proxied: bool,
    pub recommended_summary: String,
    pub last_action_message: Option<String>,
    pub config: ProxyCoexistConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    pub theme: String,
    pub language: String,
    pub benchmark: BenchmarkConfig,
    pub minimize_to_tray: bool,
    pub auto_flush_cache: bool,
    pub auto_backup_before_apply: bool,
    #[serde(default = "default_true")]
    pub doh_allow_fallback: bool,
    #[serde(default = "default_true")]
    pub safe_apply_enabled: bool,
    #[serde(default = "default_favorites")]
    pub favorite_ids: Vec<String>,
    #[serde(default = "default_true")]
    pub automation_enabled: bool,
    #[serde(default = "default_update_route_mode")]
    pub update_route_mode: String,
    #[serde(default = "default_update_mirror_url")]
    pub update_mirror_url: String,
    #[serde(default = "default_update_channel")]
    pub update_channel: String,
    #[serde(default = "default_true")]
    pub auto_check_update_on_startup: bool,
    #[serde(default)]
    pub proxy_coexist: ProxyCoexistConfig,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: "system".to_string(),
            language: "zh".to_string(),
            benchmark: BenchmarkConfig::default(),
            minimize_to_tray: false,
            auto_flush_cache: true,
            auto_backup_before_apply: true,
            doh_allow_fallback: true,
            safe_apply_enabled: true,
            favorite_ids: default_favorites(),
            automation_enabled: true,
            update_route_mode: default_update_route_mode(),
            update_mirror_url: default_update_mirror_url(),
            update_channel: default_update_channel(),
            auto_check_update_on_startup: true,
            proxy_coexist: ProxyCoexistConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemEnvInfo {
    pub is_admin: bool,
    pub windows_version: String,
    pub windows_build: u32,
    pub doh_supported: bool,
    #[serde(default)]
    pub native_dns_api_supported: bool,
    pub backdrop_material: String,
    pub app_version: String,
    #[serde(default)]
    pub repo_url: String,
}

// ── v2.0 Auto-Profile Network Sensing & Rules ──

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MatcherKind {
    Ssid,
    Bssid,
    GatewayMac,
    DnsSuffix,
    AdapterName,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkMatcher {
    pub kind: MatcherKind,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ActionKind {
    ApplyPreset,
    ResetDhcp,
    EnableLocalProxy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileAction {
    pub kind: ActionKind,
    #[serde(default)]
    pub preset_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub priority: u32,
    #[serde(default)]
    pub target_adapter: Option<String>,
    pub matcher: NetworkMatcher,
    pub action: ProfileAction,
    #[serde(default = "default_true")]
    pub skip_if_vpn_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservedNetworkInterface {
    pub adapter_name: String,
    pub adapter_guid: String,
    pub adapter_type: String,
    pub ipv4_addresses: Vec<String>,
    pub dns_suffix: Option<String>,
    pub gateway_ip: Option<String>,
    pub gateway_mac: Option<String>,
    pub wifi_ssid: Option<String>,
    pub wifi_bssid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkContextSnapshot {
    pub captured_at: String,
    pub vpn_active: bool,
    pub vpn_adapters: Vec<String>,
    pub system_proxy: Option<String>,
    pub primary_interface: Option<ObservedNetworkInterface>,
    pub interfaces: Vec<ObservedNetworkInterface>,
    pub matched_rule_id: Option<String>,
    pub matched_rule_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutomationEventLog {
    pub id: String,
    pub timestamp: String,
    pub rule_id: Option<String>,
    pub rule_name: String,
    pub adapter_name: String,
    pub status: String, // "applied" | "skipped_vpn" | "needs_admin" | "already_active" | "error"
    pub message: String,
}

// ── v2.0 Smart In-App Updater Models ──

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateNetworkProfile {
    pub system_proxy: Option<String>,
    pub tun_active: bool,
    pub tun_adapters: Vec<String>,
    pub country_code: Option<String>,
    pub is_china_ip: bool,
    pub chosen_route: String, // "proxy_github" | "tun_github" | "mirror" | "direct_github"
    pub chosen_route_label: String,
    pub mirror_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub has_update: bool,
    pub release_name: String,
    pub release_notes: String,
    pub published_at: Option<String>,
    pub html_url: String,
    pub asset_name: Option<String>,
    pub asset_size: Option<u64>,
    pub github_download_url: Option<String>,
    pub resolved_download_url: Option<String>,
    #[serde(default = "default_update_channel")]
    pub channel: String,
    #[serde(default)]
    pub is_prerelease: bool,
    pub network: UpdateNetworkProfile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateDownloadProgressEvent {
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub percent: Option<f64>,
    pub route_used: String,
    pub stage: String, // "downloading" | "verifying" | "ready"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadedUpdateInfo {
    pub version: String,
    pub file_path: String,
    pub file_size: u64,
    pub sha256_or_note: String,
    pub route_used: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyDnsRequest {
    pub adapter_name: String,
    pub ipv4_primary: Option<String>,
    pub ipv4_secondary: Option<String>,
    pub ipv6_primary: Option<String>,
    pub ipv6_secondary: Option<String>,
    #[serde(default)]
    pub ipv4_reset_dhcp: bool,
    #[serde(default)]
    pub ipv6_reset_dhcp: bool,
    pub doh_url: Option<String>,
    #[serde(default)]
    pub doh_allow_fallback: Option<bool>,
    #[serde(default)]
    pub clear_doh_ips: Vec<String>,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OperationOutcome {
    pub ok: bool,
    pub message: String,
    pub detail: Option<String>,
    #[serde(default)]
    pub snapshot_id: Option<String>,
}

// ── v2.1 Local Resolution Governance: Hosts Group Workbench ──

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HostsGroupKind {
    Local,
    Remote,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostsGroup {
    pub id: String,
    pub name: String,
    pub kind: HostsGroupKind,
    pub enabled: bool,
    pub priority: u32,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub remote_url: Option<String>,
    #[serde(default)]
    pub update_interval_hours: u32,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub last_modified: Option<String>,
    #[serde(default)]
    pub last_synced_at: Option<String>,
    #[serde(default)]
    pub last_sync_status: Option<String>, // "ok" | "not_modified" | "error"
    #[serde(default)]
    pub last_sync_error: Option<String>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostsSyntaxIssue {
    pub line: usize,
    pub severity: String, // "error" | "warning"
    pub message: String,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostsConflictCandidate {
    pub group_id: String,
    pub group_name: String,
    pub priority: u32,
    pub ip: String,
    pub line: usize,
    pub is_winner: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostsConflict {
    pub domain: String,
    pub winning_ip: String,
    pub winning_group_id: String,
    pub winning_group_name: String,
    pub candidates: Vec<HostsConflictCandidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostsMatchInfo {
    pub domain: String,
    pub ip: String,
    pub source_kind: String, // "managed" | "system_unmanaged"
    pub group_id: Option<String>,
    pub group_name: String,
    pub line: usize,
    pub has_conflict: bool,
    pub shadowed_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostsWorkbenchState {
    pub hosts_path: String,
    pub backup_path: String,
    pub has_original_backup: bool,
    pub groups: Vec<HostsGroup>,
    pub system_unmanaged_content: String,
    pub system_unmanaged_entry_count: usize,
    pub active_entry_count: usize,
    pub conflicts: Vec<HostsConflict>,
    pub merged_preview: String,
    pub is_dirty: bool,
    #[serde(default)]
    pub suspended_by_proxy: bool,
    #[serde(default)]
    pub suspended_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostsSyncOutcome {
    pub ok: bool,
    pub status: String, // "ok" | "not_modified" | "error"
    pub message: String,
    pub group: HostsGroup,
    pub changed: bool,
}

// ── v2.2 Built-in Lightweight Local DNS Proxy (127.0.0.1:53) ──

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ProxyBlockMode {
    ZeroIp,
    NxDomain,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyRouteRule {
    pub id: String,
    pub pattern: String, // e.g. "*.corp.local", "github.com", "/^intranet\./"
    pub target: String,  // "primary" | "secondary" | "dhcp" | "global" | "preset:<id>"
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub note: String,
}

fn default_proxy_port() -> u16 {
    53
}
fn default_hedged_delay_ms() -> u64 {
    40
}
fn default_stale_grace_secs() -> u64 {
    3600
}
fn default_cache_max_entries() -> usize {
    4096
}
fn default_cache_max_memory_kb() -> usize {
    8192
}
fn default_primary_preset_id() -> String {
    "builtin-doh-ali".to_string()
}
fn default_secondary_preset_id() -> Option<String> {
    Some("builtin-dot-dnspod".to_string())
}
fn default_global_preset_id() -> Option<String> {
    Some("builtin-doh-cf".to_string())
}
fn default_block_mode() -> ProxyBlockMode {
    ProxyBlockMode::ZeroIp
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalProxyConfig {
    #[serde(default = "default_proxy_port")]
    pub listen_port: u16,
    #[serde(default = "default_primary_preset_id")]
    pub primary_preset_id: String,
    #[serde(default = "default_secondary_preset_id")]
    pub secondary_preset_id: Option<String>,
    #[serde(default = "default_global_preset_id")]
    pub global_preset_id: Option<String>,
    #[serde(default = "default_true")]
    pub hedged_enabled: bool,
    #[serde(default = "default_hedged_delay_ms")]
    pub hedged_delay_ms: u64,
    #[serde(default = "default_true")]
    pub cache_enabled: bool,
    #[serde(default = "default_stale_grace_secs")]
    pub stale_grace_secs: u64,
    #[serde(default = "default_cache_max_entries")]
    pub cache_max_entries: usize,
    #[serde(default = "default_cache_max_memory_kb")]
    pub cache_max_memory_kb: usize,
    #[serde(default)]
    pub cache_warmup_domains: Vec<String>,
    #[serde(default = "default_true")]
    pub enable_hosts_override: bool,
    #[serde(default = "default_true")]
    pub enable_intranet_dhcp_fallback: bool,
    #[serde(default)]
    pub enable_geo_split: bool,
    #[serde(default = "default_block_mode")]
    pub block_mode: ProxyBlockMode,
    #[serde(default)]
    pub block_rules: Vec<String>,
    #[serde(default)]
    pub route_rules: Vec<ProxyRouteRule>,
    #[serde(default)]
    pub speed_pick: SpeedPickConfig,
    #[serde(default = "default_true")]
    pub smart_dual_stack_enabled: bool,
    #[serde(default = "default_ipv4_advantage_ms")]
    pub ipv4_advantage_ms: u64,
    #[serde(default = "default_true")]
    pub strip_https_ipv6hint: bool,
    #[serde(default)]
    pub strip_https_ech: bool,
    #[serde(default)]
    pub drop_aaaa_rules: Vec<String>,
    #[serde(default)]
    pub security: SecurityPolicyConfig,
    #[serde(default)]
    pub rule_subscriptions: Vec<RuleSubscription>,
    #[serde(default)]
    pub alerts: AlertConfig,
    #[serde(default)]
    pub telemetry_privacy: TelemetryPrivacyConfig,
}

fn default_alert_cooldown_secs() -> u64 {
    180
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_alert_cooldown_secs")]
    pub cooldown_secs: u64,
    #[serde(default = "default_true")]
    pub windows_toast: bool,
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default)]
    pub bark_url: String,
    #[serde(default)]
    pub serverchan_key: String,
    #[serde(default = "default_true")]
    pub alert_on_dga_tunnel: bool,
    #[serde(default = "default_true")]
    pub alert_on_rebinding: bool,
    #[serde(default = "default_true")]
    pub alert_on_upstream_outage: bool,
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            cooldown_secs: 180,
            windows_toast: true,
            webhook_url: String::new(),
            bark_url: String::new(),
            serverchan_key: String::new(),
            alert_on_dga_tunnel: true,
            alert_on_rebinding: true,
            alert_on_upstream_outage: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HourlyMetricPoint {
    pub hour_bucket: String,
    pub total_queries: u64,
    pub cache_hits: u64,
    pub blocked_queries: u64,
    #[serde(default)]
    pub filter_blocks: Option<u64>,
    pub threat_events: u64,
    pub speed_pick_saved_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryQueryFilter {
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub process_name: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub min_latency_ms: Option<f64>,
    #[serde(default)]
    pub limit: Option<usize>,
}

fn default_telemetry_mode() -> String {
    "full".to_string()
}

fn default_event_retention_days() -> u32 {
    7
}

fn default_hourly_retention_days() -> u32 {
    90
}

fn default_max_db_size_mb() -> u32 {
    100
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryPrivacyConfig {
    /// "full" (events + hourly stats) | "stats_only" (hourly stats only) | "disabled" (no history)
    #[serde(default = "default_telemetry_mode")]
    pub mode: String,
    #[serde(default = "default_event_retention_days")]
    pub event_retention_days: u32,
    #[serde(default = "default_hourly_retention_days")]
    pub hourly_retention_days: u32,
    #[serde(default)]
    pub mask_domains: bool,
    #[serde(default)]
    pub excluded_processes: Vec<String>,
    #[serde(default = "default_max_db_size_mb")]
    pub max_db_size_mb: u32,
}

impl Default for TelemetryPrivacyConfig {
    fn default() -> Self {
        Self {
            mode: default_telemetry_mode(),
            event_retention_days: default_event_retention_days(),
            hourly_retention_days: default_hourly_retention_days(),
            mask_domains: false,
            excluded_processes: Vec::new(),
            max_db_size_mb: default_max_db_size_mb(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryDbStats {
    pub db_path: String,
    pub db_size_bytes: u64,
    pub total_events: u64,
    pub total_hours: u64,
    pub event_retention_days: u32,
    pub hourly_retention_days: u32,
    #[serde(default)]
    pub privacy: TelemetryPrivacyConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertDispatchRecord {
    pub id: u64,
    pub timestamp: String,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub channels: Vec<String>,
    pub delivered: bool,
    pub error: Option<String>,
}

fn default_qps_limit() -> u32 {
    80
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityPolicyConfig {
    #[serde(default = "default_true")]
    pub rebinding_protection: bool,
    #[serde(default = "default_true")]
    pub dga_detection: bool,
    #[serde(default = "default_true")]
    pub tunnel_detection: bool,
    #[serde(default = "default_qps_limit")]
    pub qps_limit_per_process: u32,
}

impl Default for SecurityPolicyConfig {
    fn default() -> Self {
        Self {
            rebinding_protection: true,
            dga_detection: true,
            tunnel_detection: true,
            qps_limit_per_process: 80,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSubscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    #[serde(default)]
    pub rule_count: usize,
    #[serde(default)]
    pub last_synced_at: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityEvent {
    pub id: u64,
    pub timestamp: String,
    pub kind: String,     // "rebinding" | "dga" | "tunnel" | "qps_flood" | "bypass"
    pub severity: String, // "critical" | "high" | "medium"
    pub domain: String,
    pub process_name: Option<String>,
    pub process_key: Option<String>,
    pub detail: String,
    pub action_taken: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsBypassFinding {
    pub pid: u32,
    pub process_name: String,
    pub process_key: String,
    pub exe_path: Option<String>,
    pub company: Option<String>,
    pub signed: bool,
    pub protocol: String, // "TCP:53" | "UDP:53" | "TCP:853" | "DoH:443"
    pub remote_addr: String,
    pub remote_port: u16,
    pub provider_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntiLeakStatus {
    pub locked: bool,
    pub rule_count: usize,
    pub whitelisted_apps: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleEngineStats {
    pub total_rules: usize,
    pub block_rules: usize,
    pub allow_rules: usize,
    pub regex_rules: usize,
    pub trie_nodes: usize,
}

impl Default for LocalProxyConfig {
    fn default() -> Self {
        Self {
            listen_port: 53,
            primary_preset_id: default_primary_preset_id(),
            secondary_preset_id: default_secondary_preset_id(),
            global_preset_id: default_global_preset_id(),
            hedged_enabled: true,
            hedged_delay_ms: 40,
            cache_enabled: true,
            stale_grace_secs: 3600,
            cache_max_entries: default_cache_max_entries(),
            cache_max_memory_kb: default_cache_max_memory_kb(),
            cache_warmup_domains: vec![
                "www.baidu.com".to_string(),
                "github.com".to_string(),
                "www.bilibili.com".to_string(),
            ],
            enable_hosts_override: true,
            enable_intranet_dhcp_fallback: true,
            enable_geo_split: false,
            block_mode: ProxyBlockMode::ZeroIp,
            block_rules: vec![
                "||doubleclick.net^".to_string(),
                "||googlesyndication.com^".to_string(),
                "*.adservice.google.com".to_string(),
            ],
            route_rules: vec![
                ProxyRouteRule {
                    id: "route-corp-local".to_string(),
                    pattern: "*.corp.local".to_string(),
                    target: "dhcp".to_string(),
                    enabled: true,
                    note: "内网域名自动回落原网卡 DHCP 上游".to_string(),
                },
            ],
            speed_pick: SpeedPickConfig::default(),
            smart_dual_stack_enabled: true,
            ipv4_advantage_ms: 30,
            strip_https_ipv6hint: true,
            strip_https_ech: false,
            drop_aaaa_rules: Vec::new(),
            security: SecurityPolicyConfig::default(),
            rule_subscriptions: vec![
                RuleSubscription {
                    id: "sub-adguard-dns".to_string(),
                    name: "AdGuard DNS Filter (官方广告与追踪)".to_string(),
                    url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt".to_string(),
                    enabled: false,
                    rule_count: 0,
                    last_synced_at: None,
                    last_error: None,
                },
                RuleSubscription {
                    id: "sub-anti-ad".to_string(),
                    name: "anti-AD 中文广告过滤规则".to_string(),
                    url: "https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/anti-ad-adguard.txt".to_string(),
                    enabled: false,
                    rule_count: 0,
                    last_synced_at: None,
                    last_error: None,
                },
            ],
            alerts: AlertConfig::default(),
            telemetry_privacy: TelemetryPrivacyConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SpeedPickMode {
    FastFirst,
    StrictRace,
}

fn default_speed_pick_mode() -> SpeedPickMode {
    SpeedPickMode::FastFirst
}

fn default_probe_ports() -> Vec<u16> {
    vec![443, 80]
}

fn default_max_candidates() -> usize {
    6
}

fn default_speed_pick_ttl() -> u64 {
    300
}

fn default_strict_budget_ms() -> u64 {
    150
}

fn default_ipv4_advantage_ms() -> u64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedPickConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_speed_pick_mode")]
    pub mode: SpeedPickMode,
    #[serde(default = "default_probe_ports")]
    pub probe_ports: Vec<u16>,
    #[serde(default = "default_true")]
    pub icmp_fallback: bool,
    #[serde(default = "default_max_candidates")]
    pub max_candidates: usize,
    #[serde(default = "default_speed_pick_ttl")]
    pub cache_ttl_secs: u64,
    #[serde(default = "default_strict_budget_ms")]
    pub strict_budget_ms: u64,
    #[serde(default)]
    pub strict_domains: Vec<String>,
}

impl Default for SpeedPickConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: SpeedPickMode::FastFirst,
            probe_ports: default_probe_ports(),
            icmp_fallback: true,
            max_candidates: 6,
            cache_ttl_secs: 300,
            strict_budget_ms: 150,
            strict_domains: vec![
                "*.steampowered.com".to_string(),
                "*.steamcontent.com".to_string(),
                "*.github.com".to_string(),
                "*.githubusercontent.com".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamHealthSummary {
    pub label: String,
    pub ewma_ms: f64,
    pub success_count: u64,
    pub failure_count: u64,
    pub consecutive_failures: u32,
    pub success_rate: f64,
    pub health_score: f64,
    pub circuit_state: String, // "closed" | "open" | "half_open"
    pub backoff_remaining_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortConflictInfo {
    pub protocol: String, // "UDP" | "TCP"
    pub local_addr: String,
    pub port: u16,
    pub pid: u32,
    pub process_name: String,
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortCheckResult {
    pub available: bool,
    pub conflicts: Vec<PortConflictInfo>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyActiveLock {
    pub adapter_name: String,
    pub adapter_guid: String,
    pub snapshot_id: String,
    pub dhcp_upstream: Option<String>,
    pub started_at: String,
    pub pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyStats {
    pub total_queries: u64,
    pub cache_hits: u64,
    pub stale_hits: u64,
    pub blocked_queries: u64,
    pub hosts_overrides: u64,
    pub upstream_errors: u64,
    pub hedged_wins: u64,
    pub cache_entries: usize,
    pub avg_latency_ms: f64,
    #[serde(default)]
    pub speed_pick_hits: u64,
    #[serde(default)]
    pub speed_pick_avg_saved_ms: f64,
    #[serde(default)]
    pub singleflight_merged: u64,
    #[serde(default)]
    pub aaaa_suppressed: u64,
    #[serde(default)]
    pub https_rewritten: u64,
    #[serde(default)]
    pub threats_blocked: u64,
    #[serde(default)]
    pub qps_throttled: u64,
    #[serde(default)]
    pub bg_refreshes: u64,
    #[serde(default)]
    pub upstream_queries: u64,
}

// ── v4.5.0 Granular Cache Manager, Temporary Allowlist & Subscription Audit 2.0 ──

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheEntryView {
    pub domain: String,
    pub qtype: u16,
    pub qtype_name: String,
    pub rcode_name: String,
    pub answers: Vec<String>,
    pub upstream_label: String,
    pub original_ttl: u32,
    pub remaining_ttl: u32,
    pub hit_count: u32,
    pub is_negative: bool,
    pub is_stale: bool,
    pub approx_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HotDomainEntry {
    pub domain: String,
    pub qtype_name: String,
    pub hit_count: u32,
    pub remaining_ttl: u32,
    pub is_negative: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheManagerSnapshot {
    pub running: bool,
    pub total_entries: usize,
    pub negative_entries: usize,
    pub stale_entries: usize,
    pub estimated_bytes: usize,
    pub max_entries: usize,
    pub max_memory_bytes: usize,
    pub fresh_hits: u64,
    pub stale_hits: u64,
    pub bg_refreshes: u64,
    pub upstream_queries: u64,
    pub hit_rate_percent: f64,
    pub hot_domains: Vec<HotDomainEntry>,
    pub entries: Vec<CacheEntryView>,
    pub warmup_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TempAllowEntry {
    pub id: String,
    pub domain: String,
    pub process_key: Option<String>,
    pub process_name: Option<String>,
    pub created_at: i64,
    pub expires_at: i64,
    pub remaining_secs: i64,
    pub duration_mins: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionVersionInfo {
    pub version_id: String,
    pub saved_at: String,
    pub rule_count: usize,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionAuditItem {
    pub sub_id: String,
    pub name: String,
    pub enabled: bool,
    pub rule_count: usize,
    pub duplicate_count: usize,
    pub overlap_count: usize,
    pub hit_count: usize,
    pub stale_warning: Option<String>,
    pub last_synced_at: Option<String>,
    pub last_error: Option<String>,
    pub versions: Vec<SubscriptionVersionInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleConflictItem {
    pub domain: String,
    pub block_source: String,
    pub allow_source: String,
    pub effective: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionAuditReport {
    pub subscriptions: Vec<SubscriptionAuditItem>,
    pub conflicts: Vec<RuleConflictItem>,
    pub total_duplicates: usize,
    pub total_overlaps: usize,
    pub sampled_blocked_queries: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionUpdatePreview {
    pub sub_id: String,
    pub name: String,
    pub added: usize,
    pub removed: usize,
    pub new_rule_count: usize,
    pub newly_blocked_common_sites: Vec<String>,
    pub newly_allowed_common_sites: Vec<String>,
    pub sample_added: Vec<String>,
    pub sample_removed: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchSiteTestRow {
    pub domain: String,
    pub blocked: bool,
    pub stage: String,
    pub action: String,
    pub source: String,
    pub jump_tab: Option<String>,
    pub jump_sub_tab: Option<String>,
    pub ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessProfile {
    pub pid: u32,
    pub creation_time: u64,
    pub process_key: String,
    pub name: String,
    pub exe_path: Option<String>,
    pub product_name: Option<String>,
    pub company: Option<String>,
    pub signed: bool,
    pub signer: Option<String>,
    pub icon_data_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppDomainStat {
    pub domain: String,
    pub queries: u64,
    pub blocked: u64,
    pub last_action: String,
    pub last_seen_at: String,
    #[serde(default)]
    pub first_seen_at: String,
    #[serde(default)]
    pub is_new_domain: bool,
    #[serde(default)]
    pub attribution_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppTimelineEvent {
    pub timestamp: String,
    pub domain: String,
    pub action: String,
    pub source: String,
    pub confidence: String,
    pub latency_ms: Option<f64>,
    pub is_new_domain: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppProcessPolicy {
    pub process_key: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default = "default_true")]
    pub block_trackers: bool,
    #[serde(default)]
    pub prefer_speed_pick: bool,
    #[serde(default)]
    pub allow_direct_bypass: bool,
    #[serde(default)]
    pub custom_upstream_preset_id: Option<String>,
}

impl AppProcessPolicy {
    pub fn default_for(process_key: &str, display_name: &str) -> Self {
        Self {
            process_key: process_key.to_string(),
            display_name: display_name.to_string(),
            block_trackers: true,
            prefer_speed_pick: false,
            allow_direct_bypass: false,
            custom_upstream_preset_id: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppProcessSummary {
    pub process_key: String,
    pub name: String,
    pub product_name: Option<String>,
    pub company: Option<String>,
    pub exe_path: Option<String>,
    pub signed: bool,
    pub signer: Option<String>,
    pub icon_data_url: Option<String>,
    pub recent_pids: Vec<u32>,
    pub total_queries: u64,
    #[serde(default)]
    pub measured_queries: u64,
    #[serde(default)]
    pub observed_events: u64,
    pub blocked_queries: u64,
    pub cache_hits: u64,
    pub error_queries: u64,
    pub etw_attributed: u64,
    pub socket_attributed: u64,
    pub avg_latency_ms: f64,
    #[serde(default)]
    pub has_measured_latency: bool,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub new_domain_count: u64,
    pub last_seen_at: String,
    pub top_domains: Vec<AppDomainStat>,
    #[serde(default)]
    pub recent_timeline: Vec<AppTimelineEvent>,
    pub policy: AppProcessPolicy,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EtwTelemetry {
    pub active: bool,
    pub events_captured: u64,
    pub etw_matched: u64,
    pub socket_matched: u64,
    pub status_message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyQueryLogEntry {
    pub id: u64,
    pub timestamp: String,
    pub domain: String,
    pub qtype: String,
    pub upstream: String,
    pub action: String, // "cache" | "stale_cache" | "proxy" | "block" | "hosts" | "error"
    pub rcode: String,
    pub latency_ms: f64,
    pub answers: Vec<String>,
    #[serde(default)]
    pub process_pid: Option<u32>,
    #[serde(default)]
    pub process_name: Option<String>,
    #[serde(default)]
    pub process_key: Option<String>,
    #[serde(default)]
    pub process_path: Option<String>,
    #[serde(default)]
    pub process_company: Option<String>,
    #[serde(default)]
    pub process_signed: Option<bool>,
    #[serde(default)]
    pub process_signer: Option<String>,
    #[serde(default)]
    pub attribution_source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalProxyStatus {
    pub running: bool,
    pub listen_addr: String,
    pub bound_adapter: Option<String>,
    pub dhcp_upstream: Option<String>,
    pub active_primary_label: String,
    pub active_secondary_label: Option<String>,
    pub started_at: Option<String>,
    pub stale_recovery_lock: Option<ProxyActiveLock>,
    pub stats: ProxyStats,
    #[serde(default)]
    pub etw: EtwTelemetry,
    #[serde(default)]
    pub upstream_health: Vec<UpstreamHealthSummary>,
    #[serde(default)]
    pub rule_engine: RuleEngineStats,
    #[serde(default)]
    pub anti_leak_locked: bool,
    pub config: LocalProxyConfig,
}

pub fn validate_ip(input: &str) -> Result<IpAddr, String> {
    input
        .trim()
        .parse::<IpAddr>()
        .map_err(|_| format!("无效的 IP 地址: {}", input.trim()))
}

pub fn validate_doh_url(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    if !trimmed.starts_with("https://") || trimmed.len() <= 10 {
        return Err(format!("DoH 地址必须以 https:// 开头: {}", trimmed));
    }
    Ok(trimmed.to_string())
}

#[derive(Debug,Clone,Serialize,Deserialize)]
#[serde(rename_all="camelCase")]
pub struct CdnProbe {
 pub ip:String,
 pub ms:Option<f64>,
 pub error:Option<String>,
}
