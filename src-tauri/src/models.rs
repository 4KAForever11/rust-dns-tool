use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsProtocol {
    Udp,
    Tcp,
    Doh,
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
}

impl RecordType {
    pub fn qtype_code(self) -> u16 {
        match self {
            RecordType::A => 1,
            RecordType::Ns => 2,
            RecordType::Cname => 5,
            RecordType::Mx => 15,
            RecordType::Txt => 16,
            RecordType::Aaaa => 28,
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
    pub protocol: DnsProtocol,
    pub note: String,
    pub is_builtin: bool,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BenchmarkConfig {
    pub test_domain: String,
    pub rounds: u8,
    pub timeout_ms: u64,
    pub concurrency: usize,
    pub query_type: RecordType,
}

impl Default for BenchmarkConfig {
    fn default() -> Self {
        Self {
            test_domain: "www.baidu.com".to_string(),
            rounds: 3,
            timeout_ms: 1500,
            concurrency: 24,
            query_type: RecordType::A,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsSnapshot {
    pub id: String,
    pub created_at: String,
    pub adapter_name: String,
    pub reason: String,
    pub ipv4_mode: DnsMode,
    pub ipv4_dns: Vec<String>,
    pub ipv6_mode: DnsMode,
    pub ipv6_dns: Vec<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    pub theme: String,
    pub language: String,
    pub benchmark: BenchmarkConfig,
    pub minimize_to_tray: bool,
    pub auto_flush_cache: bool,
    pub auto_backup_before_apply: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: "light".to_string(),
            language: "zh".to_string(),
            benchmark: BenchmarkConfig::default(),
            minimize_to_tray: false,
            auto_flush_cache: true,
            auto_backup_before_apply: true,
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
    pub app_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyDnsRequest {
    pub adapter_name: String,
    pub ipv4_primary: Option<String>,
    pub ipv4_secondary: Option<String>,
    pub ipv6_primary: Option<String>,
    pub ipv6_secondary: Option<String>,
    pub doh_url: Option<String>,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OperationOutcome {
    pub ok: bool,
    pub message: String,
    pub detail: Option<String>,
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
