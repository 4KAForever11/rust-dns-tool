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
        }
    }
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
    pub first_ms: Option<f64>,
    #[serde(default)]
    pub warm_avg_ms: Option<f64>,
    #[serde(default)]
    pub cdn_tcp_ms: Option<f64>,
    #[serde(default)]
    pub suspected_pollution: bool,
    pub success_count: u8,
    pub total_count: u8,
    pub loss_percent: f64,
    pub resolved_ips: Vec<String>,
    pub rcode: Option<String>,
    pub error: Option<String>,
    pub tested_at: String,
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
