use crate::models::{
    validate_doh_url, validate_ip, AppSettings, AutomationEventLog, BenchmarkResult, DnsPreset,
    DnsProtocol, DnsSnapshot, NetworkRule,
};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

const MAX_SNAPSHOTS: usize = 30;

#[allow(clippy::too_many_arguments)]
fn p(
    id: &str,
    group: &str,
    name: &str,
    primary: &str,
    secondary: Option<&str>,
    ipv6_primary: Option<&str>,
    ipv6_secondary: Option<&str>,
    doh_url: Option<&str>,
    protocol: DnsProtocol,
    note: &str,
    tags: &[&str],
) -> DnsPreset {
    p_tls(
        id,
        group,
        name,
        primary,
        secondary,
        ipv6_primary,
        ipv6_secondary,
        doh_url,
        None,
        protocol,
        note,
        tags,
    )
}

#[allow(clippy::too_many_arguments)]
fn p_tls(
    id: &str,
    group: &str,
    name: &str,
    primary: &str,
    secondary: Option<&str>,
    ipv6_primary: Option<&str>,
    ipv6_secondary: Option<&str>,
    doh_url: Option<&str>,
    tls_server_name: Option<&str>,
    protocol: DnsProtocol,
    note: &str,
    tags: &[&str],
) -> DnsPreset {
    DnsPreset {
        id: id.to_string(),
        group: group.to_string(),
        name: name.to_string(),
        primary: primary.to_string(),
        secondary: secondary.map(str::to_string),
        ipv6_primary: ipv6_primary.map(str::to_string),
        ipv6_secondary: ipv6_secondary.map(str::to_string),
        doh_url: doh_url.map(str::to_string),
        tls_server_name: tls_server_name.map(str::to_string),
        protocol,
        note: note.to_string(),
        is_builtin: true,
        tags: tags.iter().map(|t| t.to_string()).collect(),
    }
}

pub fn builtin_presets() -> Vec<DnsPreset> {
    vec![
        // ── 国内公共 DNS ──
        p(
            "builtin-ali",
            "国内公共 DNS",
            "阿里 AliDNS",
            "223.5.5.5",
            Some("223.6.6.6"),
            Some("2400:3200::1"),
            Some("2400:3200:baba::1"),
            Some("https://dns.alidns.com/dns-query"),
            DnsProtocol::Udp,
            "阿里云 BGP 公共解析，全网稳定低延迟，支持 IPv6 与 DoH",
            &["BGP", "IPv6", "DoH"],
        ),
        p(
            "builtin-dnspod",
            "国内公共 DNS",
            "腾讯 DNSPod",
            "119.29.29.29",
            Some("119.28.28.28"),
            Some("2402:4e00::"),
            Some("2402:4e00:1::"),
            Some("https://doh.pub/dns-query"),
            DnsProtocol::Udp,
            "腾讯云 BGP 公共 DNS，国内 CDN 调度精准",
            &["BGP", "IPv6", "DoH"],
        ),
        p(
            "builtin-bytedance",
            "国内公共 DNS",
            "字节跳动 TrafficRoute",
            "180.184.1.1",
            Some("180.184.2.2"),
            None,
            None,
            None,
            DnsProtocol::Udp,
            "火山引擎公共 DNS，响应迅速且无广告劫持",
            &["低延迟", "纯净"],
        ),
        p(
            "builtin-huawei",
            "国内公共 DNS",
            "华为云 DNS",
            "122.9.0.10",
            Some("122.9.0.11"),
            None,
            None,
            None,
            DnsProtocol::Udp,
            "华为云国内 BGP 公共解析节点",
            &["BGP"],
        ),
        p(
            "builtin-114",
            "国内公共 DNS",
            "114 DNS",
            "114.114.114.114",
            Some("114.114.115.115"),
            None,
            None,
            None,
            DnsProtocol::Udp,
            "南京信风经典三网通用公共 DNS",
            &["三网"],
        ),
        p(
            "builtin-114-sec",
            "国内公共 DNS",
            "114 安全防护版",
            "114.114.114.119",
            Some("114.114.115.119"),
            None,
            None,
            None,
            DnsProtocol::Udp,
            "拦截钓鱼、木马与恶意域名",
            &["安全"],
        ),
        p(
            "builtin-baidu",
            "国内公共 DNS",
            "百度 BaiduDNS",
            "180.76.76.76",
            Some("223.5.5.5"),
            Some("2400:da00::6666"),
            None,
            None,
            DnsProtocol::Udp,
            "百度公共 DNS，支持 IPv6 双栈",
            &["BGP", "IPv6"],
        ),
        p(
            "builtin-360",
            "国内公共 DNS",
            "360 安全 DNS",
            "101.226.4.6",
            Some("218.30.118.6"),
            None,
            None,
            Some("https://doh.360.cn/dns-query"),
            DnsProtocol::Udp,
            "360 公共 DNS，带恶意站点拦截",
            &["安全", "DoH"],
        ),
        p(
            "builtin-cnnic",
            "国内公共 DNS",
            "CNNIC SDNS",
            "1.2.4.8",
            Some("210.2.4.8"),
            None,
            None,
            None,
            DnsProtocol::Udp,
            "中科院 CNNIC 公益公共 DNS",
            &["公益"],
        ),
        // ── 海外与全球 DNS ──
        p(
            "builtin-cloudflare",
            "海外与全球 DNS",
            "Cloudflare",
            "1.1.1.1",
            Some("1.0.0.1"),
            Some("2606:4700:4700::1111"),
            Some("2606:4700:4700::1001"),
            Some("https://cloudflare-dns.com/dns-query"),
            DnsProtocol::Udp,
            "全球 Anycast 网络，零日志隐私承诺",
            &["Anycast", "IPv6", "DoH"],
        ),
        p(
            "builtin-cloudflare-sec",
            "海外与全球 DNS",
            "Cloudflare 安全版",
            "1.1.1.2",
            Some("1.0.0.2"),
            Some("2606:4700:4700::1112"),
            Some("2606:4700:4700::1002"),
            Some("https://security.cloudflare-dns.com/dns-query"),
            DnsProtocol::Udp,
            "Cloudflare 恶意软件与钓鱼拦截版本",
            &["安全", "IPv6", "DoH"],
        ),
        p(
            "builtin-google",
            "海外与全球 DNS",
            "Google Public DNS",
            "8.8.8.8",
            Some("8.8.4.4"),
            Some("2001:4860:4860::8888"),
            Some("2001:4860:4860::8844"),
            Some("https://dns.google/dns-query"),
            DnsProtocol::Udp,
            "Google 全球公共 DNS，支持 EDNS Client Subnet",
            &["ECS", "IPv6", "DoH"],
        ),
        p(
            "builtin-quad9",
            "海外与全球 DNS",
            "Quad9 安全 DNS",
            "9.9.9.9",
            Some("149.112.112.112"),
            Some("2620:fe::fe"),
            Some("2620:fe::9"),
            Some("https://dns.quad9.net/dns-query"),
            DnsProtocol::Udp,
            "瑞士非营利安全威胁拦截 DNS，支持 DNSSEC",
            &["安全", "IPv6", "DoH"],
        ),
        p(
            "builtin-opendns",
            "海外与全球 DNS",
            "Cisco OpenDNS",
            "208.67.222.222",
            Some("208.67.220.220"),
            Some("2620:119:35::35"),
            Some("2620:119:53::53"),
            Some("https://doh.opendns.com/dns-query"),
            DnsProtocol::Udp,
            "Cisco OpenDNS 全球高可用节点",
            &["企业级", "DoH"],
        ),
        p(
            "builtin-adguard",
            "海外与全球 DNS",
            "AdGuard DNS",
            "94.140.14.14",
            Some("94.140.15.15"),
            Some("2a10:50c0::ad1:ff"),
            Some("2a10:50c0::ad2:ff"),
            Some("https://dns.adguard-dns.com/dns-query"),
            DnsProtocol::Udp,
            "内置广告、追踪器与弹窗域名过滤",
            &["去广告", "IPv6", "DoH"],
        ),
        p(
            "builtin-controld",
            "海外与全球 DNS",
            "Control D 无过滤",
            "76.76.2.0",
            Some("76.76.10.0"),
            Some("2606:1a40::"),
            Some("2606:1a40:1::"),
            Some("https://freedns.controld.com/p0"),
            DnsProtocol::Udp,
            "高速全球 Anycast 无过滤解析",
            &["Anycast", "DoH"],
        ),
        // ── 运营商骨干 DNS（覆盖全国主要电信/联通/移动，保留广东/东莞电信） ──
        p(
            "builtin-ct-gd-a",
            "运营商骨干 DNS",
            "广东/东莞电信主备",
            "202.96.128.86",
            Some("202.96.128.166"),
            None,
            None,
            None,
            DnsProtocol::Udp,
            "广东/东莞/广州电信本地骨干默认节点",
            &["电信", "广东"],
        ),
        p(
            "builtin-ct-gd-b",
            "运营商骨干 DNS",
            "广东/深圳电信备用",
            "202.96.134.133",
            Some("202.96.128.68"),
            None,
            None,
            None,
            DnsProtocol::Udp,
            "珠三角/深圳电信常用低延迟节点",
            &["电信", "广东"],
        ),
        p(
            "builtin-ct-bj",
            "运营商骨干 DNS",
            "北京电信",
            "219.141.136.10",
            Some("219.141.140.10"),
            None,
            None,
            None,
            DnsProtocol::Udp,
            "北京电信骨干 DNS",
            &["电信", "华北"],
        ),
        p(
            "builtin-ct-sh",
            "运营商骨干 DNS",
            "上海电信",
            "202.96.209.5",
            Some("202.96.209.133"),
            None,
            None,
            None,
            DnsProtocol::Udp,
            "上海电信骨干 DNS",
            &["电信", "华东"],
        ),
        p(
            "builtin-ct-js",
            "运营商骨干 DNS",
            "江苏电信",
            "218.2.2.2",
            Some("218.4.4.4"),
            None,
            None,
            None,
            DnsProtocol::Udp,
            "江苏电信骨干 DNS",
            &["电信", "华东"],
        ),
        p(
            "builtin-ct-zj",
            "运营商骨干 DNS",
            "浙江电信",
            "202.101.172.35",
            Some("61.153.177.196"),
            None,
            None,
            None,
            DnsProtocol::Udp,
            "浙江电信骨干 DNS",
            &["电信", "华东"],
        ),
        p(
            "builtin-ct-sc",
            "运营商骨干 DNS",
            "四川电信",
            "61.139.2.69",
            Some("218.6.200.139"),
            None,
            None,
            None,
            DnsProtocol::Udp,
            "四川电信骨干 DNS",
            &["电信", "西南"],
        ),
        p(
            "builtin-ct-hb",
            "运营商骨干 DNS",
            "湖北电信",
            "202.103.24.68",
            Some("202.103.0.117"),
            None,
            None,
            None,
            DnsProtocol::Udp,
            "湖北电信骨干 DNS",
            &["电信", "华中"],
        ),
        p(
            "builtin-cu-gd",
            "运营商骨干 DNS",
            "广东联通",
            "210.21.196.6",
            Some("221.5.88.88"),
            None,
            None,
            None,
            DnsProtocol::Udp,
            "广东联通骨干 DNS",
            &["联通", "广东"],
        ),
        p(
            "builtin-cu-bj",
            "运营商骨干 DNS",
            "北京联通",
            "123.123.123.123",
            Some("123.123.123.124"),
            None,
            None,
            None,
            DnsProtocol::Udp,
            "北京联通骨干 DNS",
            &["联通", "华北"],
        ),
        p(
            "builtin-cm-gd",
            "运营商骨干 DNS",
            "广东移动",
            "211.136.192.6",
            Some("211.139.163.6"),
            None,
            None,
            None,
            DnsProtocol::Udp,
            "广东移动骨干 DNS",
            &["移动", "广东"],
        ),
        p(
            "builtin-cm-bj",
            "运营商骨干 DNS",
            "北京移动",
            "221.130.33.52",
            Some("221.130.33.60"),
            None,
            None,
            None,
            DnsProtocol::Udp,
            "北京移动骨干 DNS",
            &["移动", "华北"],
        ),
        // ── IPv6 公共 DNS ──
        p(
            "builtin-v6-ali",
            "IPv6 公共 DNS",
            "阿里 AliDNS IPv6",
            "2400:3200::1",
            Some("2400:3200:baba::1"),
            Some("2400:3200::1"),
            Some("2400:3200:baba::1"),
            Some("https://dns.alidns.com/dns-query"),
            DnsProtocol::Udp,
            "纯 IPv6 链路直连阿里云公共解析",
            &["IPv6", "国内"],
        ),
        p(
            "builtin-v6-dnspod",
            "IPv6 公共 DNS",
            "腾讯 DNSPod IPv6",
            "2402:4e00::",
            Some("2402:4e00:1::"),
            Some("2402:4e00::"),
            Some("2402:4e00:1::"),
            Some("https://doh.pub/dns-query"),
            DnsProtocol::Udp,
            "纯 IPv6 链路直连腾讯云公共解析",
            &["IPv6", "国内"],
        ),
        p(
            "builtin-v6-baidu",
            "IPv6 公共 DNS",
            "百度 DNS IPv6",
            "2400:da00::6666",
            None,
            Some("2400:da00::6666"),
            None,
            None,
            DnsProtocol::Udp,
            "百度 IPv6 公共解析节点",
            &["IPv6", "国内"],
        ),
        p(
            "builtin-v6-cf",
            "IPv6 公共 DNS",
            "Cloudflare IPv6",
            "2606:4700:4700::1111",
            Some("2606:4700:4700::1001"),
            Some("2606:4700:4700::1111"),
            Some("2606:4700:4700::1001"),
            Some("https://cloudflare-dns.com/dns-query"),
            DnsProtocol::Udp,
            "Cloudflare 全球 IPv6 公共解析",
            &["IPv6", "海外"],
        ),
        p(
            "builtin-v6-google",
            "IPv6 公共 DNS",
            "Google IPv6",
            "2001:4860:4860::8888",
            Some("2001:4860:4860::8844"),
            Some("2001:4860:4860::8888"),
            Some("2001:4860:4860::8844"),
            Some("https://dns.google/dns-query"),
            DnsProtocol::Udp,
            "Google 全球 IPv6 公共解析",
            &["IPv6", "海外"],
        ),
        p(
            "builtin-v6-quad9",
            "IPv6 公共 DNS",
            "Quad9 IPv6",
            "2620:fe::fe",
            Some("2620:fe::9"),
            Some("2620:fe::fe"),
            Some("2620:fe::9"),
            Some("https://dns.quad9.net/dns-query"),
            DnsProtocol::Udp,
            "Quad9 IPv6 安全解析节点",
            &["IPv6", "安全"],
        ),
        // ── 加密 DNS (DoH) ──
        p(
            "builtin-doh-ali",
            "加密 DNS (DoH)",
            "阿里 AliDNS DoH",
            "223.5.5.5",
            Some("223.6.6.6"),
            Some("2400:3200::1"),
            Some("2400:3200:baba::1"),
            Some("https://dns.alidns.com/dns-query"),
            DnsProtocol::Doh,
            "RFC 8484 HTTPS 加密解析，防止本地 ISP 劫持",
            &["DoH", "国内", "防劫持"],
        ),
        p(
            "builtin-doh-dnspod",
            "加密 DNS (DoH)",
            "腾讯 DNSPod DoH",
            "119.29.29.29",
            Some("119.28.28.28"),
            Some("2402:4e00::"),
            Some("2402:4e00:1::"),
            Some("https://doh.pub/dns-query"),
            DnsProtocol::Doh,
            "DNSPod HTTPS 加密解析",
            &["DoH", "国内", "防劫持"],
        ),
        p(
            "builtin-doh-360",
            "加密 DNS (DoH)",
            "360 安全 DoH",
            "101.226.4.6",
            Some("218.30.118.6"),
            None,
            None,
            Some("https://doh.360.cn/dns-query"),
            DnsProtocol::Doh,
            "360 加密解析，内置安全防护",
            &["DoH", "安全"],
        ),
        p(
            "builtin-doh-cf",
            "加密 DNS (DoH)",
            "Cloudflare DoH",
            "1.1.1.1",
            Some("1.0.0.1"),
            Some("2606:4700:4700::1111"),
            Some("2606:4700:4700::1001"),
            Some("https://cloudflare-dns.com/dns-query"),
            DnsProtocol::Doh,
            "Cloudflare 全球 HTTPS 加密 DNS",
            &["DoH", "海外"],
        ),
        p(
            "builtin-doh-google",
            "加密 DNS (DoH)",
            "Google DoH",
            "8.8.8.8",
            Some("8.8.4.4"),
            Some("2001:4860:4860::8888"),
            Some("2001:4860:4860::8844"),
            Some("https://dns.google/dns-query"),
            DnsProtocol::Doh,
            "Google 全球 HTTPS 加密 DNS",
            &["DoH", "海外"],
        ),
        p(
            "builtin-doh-adguard",
            "加密 DNS (DoH)",
            "AdGuard DoH",
            "94.140.14.14",
            Some("94.140.15.15"),
            Some("2a10:50c0::ad1:ff"),
            Some("2a10:50c0::ad2:ff"),
            Some("https://dns.adguard-dns.com/dns-query"),
            DnsProtocol::Doh,
            "AdGuard 加密广告拦截 DNS",
            &["DoH", "去广告"],
        ),
        // ── 加密 DNS (DoT / DoQ) ──
        p_tls(
            "builtin-dot-ali",
            "加密 DNS (DoT / DoQ)",
            "阿里 AliDNS DoT",
            "223.5.5.5",
            Some("223.6.6.6"),
            Some("2400:3200::1"),
            Some("2400:3200:baba::1"),
            Some("https://dns.alidns.com/dns-query"),
            Some("dns.alidns.com"),
            DnsProtocol::Dot,
            "RFC 7858 TLS:853 加密解析，国内直连低延迟",
            &["DoT", "国内", "TLS"],
        ),
        p_tls(
            "builtin-dot-dnspod",
            "加密 DNS (DoT / DoQ)",
            "腾讯 DNSPod DoT",
            "1.12.12.12",
            Some("120.53.53.53"),
            Some("2402:4e00::"),
            Some("2402:4e00:1::"),
            Some("https://doh.pub/dns-query"),
            Some("dot.pub"),
            DnsProtocol::Dot,
            "腾讯云 TLS:853 加密解析 (dot.pub)",
            &["DoT", "国内", "TLS"],
        ),
        p_tls(
            "builtin-dot-cf",
            "加密 DNS (DoT / DoQ)",
            "Cloudflare DoT",
            "1.1.1.1",
            Some("1.0.0.1"),
            Some("2606:4700:4700::1111"),
            Some("2606:4700:4700::1001"),
            Some("https://cloudflare-dns.com/dns-query"),
            Some("one.one.one.one"),
            DnsProtocol::Dot,
            "Cloudflare TLS:853 加密解析",
            &["DoT", "海外", "TLS"],
        ),
        p_tls(
            "builtin-dot-google",
            "加密 DNS (DoT / DoQ)",
            "Google DoT",
            "8.8.8.8",
            Some("8.8.4.4"),
            Some("2001:4860:4860::8888"),
            Some("2001:4860:4860::8844"),
            Some("https://dns.google/dns-query"),
            Some("dns.google"),
            DnsProtocol::Dot,
            "Google TLS:853 加密解析",
            &["DoT", "海外", "TLS"],
        ),
        p_tls(
            "builtin-dot-adguard",
            "加密 DNS (DoT / DoQ)",
            "AdGuard DoT",
            "94.140.14.14",
            Some("94.140.15.15"),
            Some("2a10:50c0::ad1:ff"),
            Some("2a10:50c0::ad2:ff"),
            Some("https://dns.adguard-dns.com/dns-query"),
            Some("dns.adguard-dns.com"),
            DnsProtocol::Dot,
            "AdGuard 去广告 TLS:853 加密解析",
            &["DoT", "去广告"],
        ),
        p_tls(
            "builtin-doq-ali",
            "加密 DNS (DoT / DoQ)",
            "阿里 AliDNS DoQ",
            "223.5.5.5",
            Some("223.6.6.6"),
            Some("2400:3200::1"),
            None,
            Some("https://dns.alidns.com/dns-query"),
            Some("dns.alidns.com"),
            DnsProtocol::Doq,
            "RFC 9250 QUIC:853 零队头阻塞加密解析",
            &["DoQ", "QUIC", "国内"],
        ),
        p_tls(
            "builtin-doq-adguard",
            "加密 DNS (DoT / DoQ)",
            "AdGuard DoQ",
            "94.140.14.14",
            Some("94.140.15.15"),
            Some("2a10:50c0::ad1:ff"),
            None,
            Some("https://dns.adguard-dns.com/dns-query"),
            Some("dns.adguard-dns.com"),
            DnsProtocol::Doq,
            "AdGuard QUIC:853 去广告加密解析",
            &["DoQ", "QUIC", "去广告"],
        ),
        p_tls(
            "builtin-doq-controld",
            "加密 DNS (DoT / DoQ)",
            "Control D DoQ",
            "76.76.2.0",
            Some("76.76.10.0"),
            Some("2606:1a40::"),
            None,
            Some("https://freedns.controld.com/p0"),
            Some("p0.freedns.controld.com"),
            DnsProtocol::Doq,
            "Control D 全球 Anycast QUIC:853 加密解析",
            &["DoQ", "QUIC", "海外"],
        ),
    ]
}

#[derive(Debug, Clone)]
pub struct AppStore {
    pub base_dir: PathBuf,
}

impl AppStore {
    pub fn new(base_dir: PathBuf) -> Self {
        Self { base_dir }
    }

    pub fn default_app_dir() -> PathBuf {
        dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("RustDNS")
    }

    fn ensure_dir(&self) -> Result<(), String> {
        fs::create_dir_all(&self.base_dir).map_err(|e| format!("无法创建配置目录: {}", e))
    }

    fn custom_presets_path(&self) -> PathBuf {
        self.base_dir.join("custom_presets.json")
    }

    fn cache_path(&self) -> PathBuf {
        self.base_dir.join("benchmark_cache.json")
    }

    fn snapshots_path(&self) -> PathBuf {
        self.base_dir.join("snapshots.json")
    }

    fn settings_path(&self) -> PathBuf {
        self.base_dir.join("settings.json")
    }

    fn rules_path(&self) -> PathBuf {
        self.base_dir.join("network_rules.json")
    }

    fn automation_logs_path(&self) -> PathBuf {
        self.base_dir.join("automation_logs.json")
    }

    fn stability_path(&self) -> PathBuf {
        self.base_dir.join("benchmark_stability.json")
    }

    fn network_profiles_dir(&self) -> PathBuf {
        self.base_dir.join("network_profiles")
    }

    fn network_profile_path(&self, profile_id: &str) -> PathBuf {
        let safe: String = profile_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(64)
            .collect();
        self.network_profiles_dir().join(format!("{safe}.json"))
    }

    /// Computes a deterministic per-network profile fingerprint combining adapter identity,
    /// Wi-Fi SSID, gateway IP/MAC, DNS suffix, and proxy/TUN state.
    pub fn compute_network_profile_id(
        adapter_guid: &str,
        wifi_ssid: Option<&str>,
        gateway_ip: Option<&str>,
        gateway_mac: Option<&str>,
        dns_suffix: Option<&str>,
        proxy_state: &str,
    ) -> String {
        use sha2::{Digest, Sha256};
        let raw = format!(
            "{}|{}|{}|{}|{}|{}",
            adapter_guid.trim().to_ascii_lowercase(),
            wifi_ssid.unwrap_or("").trim(),
            gateway_ip.unwrap_or("").trim(),
            gateway_mac.unwrap_or("").trim().to_ascii_uppercase(),
            dns_suffix.unwrap_or("").trim().to_ascii_lowercase(),
            proxy_state.trim().to_ascii_lowercase(),
        );
        let digest = Sha256::digest(raw.as_bytes());
        digest.iter().take(16).map(|b| format!("{b:02x}")).collect()
    }

    /// Computes a compact hash of benchmark config parameters so mismatched scenarios/modes are traceable.
    pub fn compute_benchmark_config_hash(cfg: &crate::models::BenchmarkConfig) -> String {
        use sha2::{Digest, Sha256};
        let raw = format!(
            "{}|{}|{:?}|{}|{}|{}",
            cfg.scenario,
            cfg.test_domain,
            cfg.query_type,
            cfg.anti_cache,
            cfg.check_cdn_tcp443,
            cfg.precision_mode
        );
        let digest = Sha256::digest(raw.as_bytes());
        digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
    }

    /// Returns true if an RFC3339 timestamp is older than 24 hours relative to `now_ts`.
    pub fn is_timestamp_stale_24h(iso: Option<&str>, now_ts: i64) -> bool {
        let Some(raw) = iso else { return false };
        let Ok(dt) = chrono::DateTime::parse_from_rfc3339(raw) else {
            return true;
        };
        now_ts.saturating_sub(dt.timestamp()) > 24 * 3600
    }

    /// Loads a saved network profile by ID, dynamically refreshing its `stale` (>24h) flag.
    pub fn load_network_profile(
        &self,
        profile_id: &str,
    ) -> Option<crate::models::NetworkBenchmarkProfile> {
        let path = self.network_profile_path(profile_id);
        let text = fs::read_to_string(path).ok()?;
        let mut prof: crate::models::NetworkBenchmarkProfile = serde_json::from_str(&text).ok()?;
        let now = chrono::Utc::now().timestamp();
        prof.stale = Self::is_timestamp_stale_24h(prof.last_benchmarked_at.as_deref(), now);
        Some(prof)
    }

    /// Atomically persists a network profile (`.tmp` + rename) to avoid corruption on crash/power loss.
    pub fn save_network_profile(
        &self,
        profile: &crate::models::NetworkBenchmarkProfile,
    ) -> Result<(), String> {
        let dir = self.network_profiles_dir();
        fs::create_dir_all(&dir).map_err(|e| format!("无法创建网络档案目录: {e}"))?;
        let path = self.network_profile_path(&profile.profile_id);
        let tmp = path.with_extension("tmp");
        let data = serde_json::to_string_pretty(profile)
            .map_err(|e| format!("序列化网络档案失败: {e}"))?;
        fs::write(&tmp, data).map_err(|e| format!("写入网络档案临时文件失败: {e}"))?;
        fs::rename(&tmp, &path).map_err(|e| format!("保存网络档案失败: {e}"))
    }

    /// Records benchmark results + EMA stability strictly into the specified network profile,
    /// computing best recommendation summary and refreshing timestamps.
    pub fn record_network_benchmark(
        &self,
        mut base: crate::models::NetworkBenchmarkProfile,
        results: &[BenchmarkResult],
        config: &crate::models::BenchmarkConfig,
        presets: &[DnsPreset],
    ) -> Result<crate::models::NetworkBenchmarkProfile, String> {
        if let Some(existing) = self.load_network_profile(&base.profile_id) {
            base.results = existing.results;
            base.stability = existing.stability;
        }
        let now_iso = chrono::Utc::now().to_rfc3339();
        for res in results {
            let mut stamped = res.clone();
            stamped.network_profile_id = Some(base.profile_id.clone());
            stamped.route_label = Some(base.route_label.clone());
            base.results.insert(res.preset_id.clone(), stamped);
            let updated = crate::scoring::update_stability_record(
                base.stability.get(&res.preset_id),
                res,
                &now_iso,
            );
            base.stability.insert(res.preset_id.clone(), updated);
        }

        base.last_benchmarked_at = Some(now_iso);
        base.scenario = Some(config.scenario.clone());
        base.query_type = Some(config.query_type);
        base.precision_mode = Some(config.precision_mode.clone());
        base.config_hash = Some(Self::compute_benchmark_config_hash(config));
        base.stale = false;
        base.is_legacy = false;

        let ranked = crate::scoring::rank_presets(
            presets,
            &base.results,
            &base.stability,
            crate::models::RecommendMode::Balanced,
        );
        if let Some(best) = ranked.into_iter().find(|s| s.eligible) {
            base.best_preset_id = Some(best.preset_id.clone());
            base.best_preset_name = presets
                .iter()
                .find(|p| p.id == best.preset_id)
                .map(|p| p.name.clone());
            base.best_avg_ms = base.results.get(&best.preset_id).and_then(|r| r.avg_ms);
            base.best_score = Some(best.total_score);
        }

        self.save_network_profile(&base)?;
        Ok(base)
    }

    /// Returns a read-only view of pre-v4.4.0 unscoped cache (`benchmark_cache.json`), if present.
    /// Never merged automatically into a real network profile so old results cannot pollute a new network.
    pub fn load_legacy_unscoped_profile(&self) -> Option<crate::models::NetworkBenchmarkProfile> {
        let results = self.load_cache();
        if results.is_empty() {
            return None;
        }
        let stability = self.load_stability_history();
        let last_at = results
            .values()
            .map(|r| r.tested_at.as_str())
            .max()
            .map(str::to_string);
        let now = chrono::Utc::now().timestamp();
        Some(crate::models::NetworkBenchmarkProfile {
            profile_id: "legacy-unscoped".to_string(),
            label: "历史未分网记录（仅供查看）".to_string(),
            adapter_name: "未知网卡".to_string(),
            adapter_guid: String::new(),
            wifi_ssid: None,
            gateway_ip: None,
            proxy_state: "unknown".to_string(),
            route_label: "历史无来源记录".to_string(),
            ipv4_available: true,
            ipv6_available: false,
            stale: Self::is_timestamp_stale_24h(last_at.as_deref(), now),
            last_benchmarked_at: last_at,
            scenario: None,
            query_type: None,
            precision_mode: None,
            config_hash: None,
            is_legacy: true,
            best_preset_id: None,
            best_preset_name: None,
            best_avg_ms: None,
            best_score: None,
            results,
            stability,
        })
    }

    /// Lists all saved per-network profiles (plus legacy read-only profile if present),
    /// ordered most recently benchmarked first.
    pub fn list_network_profiles(&self) -> Vec<crate::models::NetworkProfileSummary> {
        let mut out = Vec::new();
        let now = chrono::Utc::now().timestamp();
        if let Ok(entries) = fs::read_dir(self.network_profiles_dir()) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("json") {
                    continue;
                }
                if let Ok(text) = fs::read_to_string(&path) {
                    if let Ok(prof) =
                        serde_json::from_str::<crate::models::NetworkBenchmarkProfile>(&text)
                    {
                        let stale =
                            Self::is_timestamp_stale_24h(prof.last_benchmarked_at.as_deref(), now);
                        out.push(crate::models::NetworkProfileSummary {
                            profile_id: prof.profile_id,
                            label: prof.label,
                            adapter_name: prof.adapter_name,
                            wifi_ssid: prof.wifi_ssid,
                            proxy_state: prof.proxy_state,
                            route_label: prof.route_label,
                            ipv4_available: prof.ipv4_available,
                            ipv6_available: prof.ipv6_available,
                            last_benchmarked_at: prof.last_benchmarked_at,
                            stale,
                            is_legacy: prof.is_legacy,
                            tested_count: prof.results.len(),
                            best_preset_id: prof.best_preset_id,
                            best_preset_name: prof.best_preset_name,
                            best_avg_ms: prof.best_avg_ms,
                            best_score: prof.best_score,
                        });
                    }
                }
            }
        }
        out.sort_by(|a, b| b.last_benchmarked_at.cmp(&a.last_benchmarked_at));
        if let Some(leg) = self.load_legacy_unscoped_profile() {
            out.push(crate::models::NetworkProfileSummary {
                profile_id: leg.profile_id,
                label: leg.label,
                adapter_name: leg.adapter_name,
                wifi_ssid: None,
                proxy_state: leg.proxy_state,
                route_label: leg.route_label,
                ipv4_available: leg.ipv4_available,
                ipv6_available: leg.ipv6_available,
                last_benchmarked_at: leg.last_benchmarked_at,
                stale: leg.stale,
                is_legacy: true,
                tested_count: leg.results.len(),
                best_preset_id: None,
                best_preset_name: None,
                best_avg_ms: None,
                best_score: None,
            });
        }
        out
    }

    pub fn delete_network_profile(&self, profile_id: &str) -> Result<(), String> {
        if profile_id == "legacy-unscoped" {
            self.clear_cache()?;
            let _ = fs::remove_file(self.stability_path());
            return Ok(());
        }
        let path = self.network_profile_path(profile_id);
        if path.exists() {
            fs::remove_file(path).map_err(|e| format!("删除网络档案失败: {e}"))?;
        }
        Ok(())
    }

    pub fn load_stability_history(
        &self,
    ) -> HashMap<String, crate::models::PresetStabilityRecord> {
        fs::read_to_string(self.stability_path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn record_benchmark_stability(
        &self,
        results: &[BenchmarkResult],
    ) -> HashMap<String, crate::models::PresetStabilityRecord> {
        let mut map = self.load_stability_history();
        let now = chrono::Utc::now().to_rfc3339();
        for res in results {
            let updated = crate::scoring::update_stability_record(
                map.get(&res.preset_id),
                res,
                &now,
            );
            map.insert(res.preset_id.clone(), updated);
        }
        if self.ensure_dir().is_ok() {
            if let Ok(data) = serde_json::to_string_pretty(&map) {
                let _ = fs::write(self.stability_path(), data);
            }
        }
        map
    }

    pub fn list_all_presets(&self) -> Vec<DnsPreset> {
        let mut all = builtin_presets();
        all.extend(self.load_custom_presets());
        all
    }

    pub fn load_custom_presets(&self) -> Vec<DnsPreset> {
        let path = self.custom_presets_path();
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<DnsPreset>>(&s).ok())
            .unwrap_or_default()
    }

    fn write_custom_presets(&self, presets: &[DnsPreset]) -> Result<(), String> {
        self.ensure_dir()?;
        let data = serde_json::to_string_pretty(presets)
            .map_err(|e| format!("序列化自定义预设失败: {}", e))?;
        fs::write(self.custom_presets_path(), data)
            .map_err(|e| format!("保存自定义预设失败: {}", e))
    }

    fn validate_preset(preset: &DnsPreset) -> Result<(), String> {
        if preset.name.trim().is_empty() {
            return Err("预设名称不能为空".to_string());
        }
        match preset.protocol {
            DnsProtocol::Doh => {
                let url = preset
                    .doh_url
                    .as_deref()
                    .ok_or_else(|| "DoH 预设必须填写 DoH URL".to_string())?;
                validate_doh_url(url)?;
                if !preset.primary.trim().is_empty() {
                    validate_ip(&preset.primary)?;
                }
            }
            _ => {
                validate_ip(&preset.primary)?;
            }
        }
        if let Some(sec) = preset.secondary.as_deref().filter(|s| !s.trim().is_empty()) {
            validate_ip(sec)?;
        }
        if let Some(v6) = preset.ipv6_primary.as_deref().filter(|s| !s.trim().is_empty()) {
            validate_ip(v6)?;
        }
        if let Some(v6s) = preset
            .ipv6_secondary
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            validate_ip(v6s)?;
        }
        Ok(())
    }

    pub fn save_custom_preset(&self, mut preset: DnsPreset) -> Result<Vec<DnsPreset>, String> {
        Self::validate_preset(&preset)?;
        preset.is_builtin = false;
        if preset.id.trim().is_empty() {
            preset.id = format!("custom-{:08x}", rand::random::<u32>());
        }
        if preset.group.trim().is_empty() {
            preset.group = "自定义".to_string();
        }
        let mut custom = self.load_custom_presets();
        if let Some(existing) = custom.iter_mut().find(|p| p.id == preset.id) {
            *existing = preset;
        } else {
            custom.push(preset);
        }
        self.write_custom_presets(&custom)?;
        Ok(self.list_all_presets())
    }

    pub fn delete_custom_preset(&self, preset_id: &str) -> Result<Vec<DnsPreset>, String> {
        let mut custom = self.load_custom_presets();
        custom.retain(|p| p.id != preset_id);
        self.write_custom_presets(&custom)?;
        Ok(self.list_all_presets())
    }

    pub fn replace_custom_presets(&self, presets: Vec<DnsPreset>) -> Result<Vec<DnsPreset>, String> {
        let mut cleaned = Vec::with_capacity(presets.len());
        for mut p in presets {
            p.is_builtin = false;
            Self::validate_preset(&p)?;
            cleaned.push(p);
        }
        self.write_custom_presets(&cleaned)?;
        Ok(self.list_all_presets())
    }

    pub fn import_presets_json(&self, json_text: &str) -> Result<Vec<DnsPreset>, String> {
        let incoming: Vec<DnsPreset> = serde_json::from_str(json_text)
            .map_err(|e| format!("JSON 解析失败: {}", e))?;
        let mut custom = self.load_custom_presets();
        for mut item in incoming {
            Self::validate_preset(&item)?;
            item.is_builtin = false;
            if item.id.trim().is_empty() || item.id.starts_with("builtin-") {
                item.id = format!("custom-{:08x}", rand::random::<u32>());
            }
            if item.group.trim().is_empty() {
                item.group = "自定义".to_string();
            }
            if let Some(existing) = custom.iter_mut().find(|p| p.id == item.id) {
                *existing = item;
            } else {
                custom.push(item);
            }
        }
        self.write_custom_presets(&custom)?;
        Ok(self.list_all_presets())
    }

    pub fn export_custom_presets_json(&self) -> Result<String, String> {
        let custom = self.load_custom_presets();
        serde_json::to_string_pretty(&custom).map_err(|e| format!("导出 JSON 失败: {}", e))
    }

    pub fn load_cache(&self) -> HashMap<String, BenchmarkResult> {
        fs::read_to_string(self.cache_path())
            .ok()
            .and_then(|s| serde_json::from_str::<HashMap<String, BenchmarkResult>>(&s).ok())
            .unwrap_or_default()
    }

    pub fn save_cache(&self, cache: &HashMap<String, BenchmarkResult>) -> Result<(), String> {
        self.ensure_dir()?;
        let data = serde_json::to_string_pretty(cache)
            .map_err(|e| format!("序列化测速缓存失败: {}", e))?;
        fs::write(self.cache_path(), data).map_err(|e| format!("写入测速缓存失败: {}", e))
    }

    pub fn clear_cache(&self) -> Result<(), String> {
        let path = self.cache_path();
        if path.exists() {
            fs::remove_file(path).map_err(|e| format!("清空缓存失败: {}", e))?;
        }
        Ok(())
    }

    pub fn load_snapshots(&self) -> Vec<DnsSnapshot> {
        fs::read_to_string(self.snapshots_path())
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<DnsSnapshot>>(&s).ok())
            .unwrap_or_default()
    }

    fn write_snapshots(&self, snaps: &[DnsSnapshot]) -> Result<(), String> {
        self.ensure_dir()?;
        let data = serde_json::to_string_pretty(snaps)
            .map_err(|e| format!("序列化快照失败: {}", e))?;
        fs::write(self.snapshots_path(), data).map_err(|e| format!("保存快照失败: {}", e))
    }

    pub fn add_snapshot(&self, snapshot: DnsSnapshot) -> Result<Vec<DnsSnapshot>, String> {
        let mut snaps = self.load_snapshots();
        snaps.insert(0, snapshot);
        if snaps.len() > MAX_SNAPSHOTS {
            snaps.truncate(MAX_SNAPSHOTS);
        }
        self.write_snapshots(&snaps)?;
        Ok(snaps)
    }

    pub fn delete_snapshot(&self, snapshot_id: &str) -> Result<Vec<DnsSnapshot>, String> {
        let mut snaps = self.load_snapshots();
        snaps.retain(|s| s.id != snapshot_id);
        self.write_snapshots(&snaps)?;
        Ok(snaps)
    }

    pub fn load_settings(&self) -> AppSettings {
        fs::read_to_string(self.settings_path())
            .ok()
            .and_then(|s| serde_json::from_str::<AppSettings>(&s).ok())
            .unwrap_or_default()
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<AppSettings, String> {
        self.ensure_dir()?;
        let data = serde_json::to_string_pretty(settings)
            .map_err(|e| format!("序列化设置失败: {}", e))?;
        fs::write(self.settings_path(), data).map_err(|e| format!("保存设置失败: {}", e))?;
        Ok(settings.clone())
    }

    pub fn load_rules(&self) -> Vec<NetworkRule> {
        let mut rules: Vec<NetworkRule> = fs::read_to_string(self.rules_path())
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<NetworkRule>>(&s).ok())
            .unwrap_or_default();
        rules.sort_by_key(|r| r.priority);
        rules
    }

    fn write_rules(&self, rules: &[NetworkRule]) -> Result<(), String> {
        self.ensure_dir()?;
        let data = serde_json::to_string_pretty(rules)
            .map_err(|e| format!("序列化自动规则失败: {}", e))?;
        fs::write(self.rules_path(), data).map_err(|e| format!("保存自动规则失败: {}", e))
    }

    pub fn save_rule(&self, mut rule: NetworkRule) -> Result<Vec<NetworkRule>, String> {
        if rule.name.trim().is_empty() {
            return Err("规则名称不能为空".to_string());
        }
        if rule.matcher.value.trim().is_empty() {
            return Err("网络匹配特征值不能为空".to_string());
        }
        rule.name = rule.name.trim().to_string();
        rule.matcher.value = rule.matcher.value.trim().to_string();
        if rule.id.trim().is_empty() {
            rule.id = format!("rule-{:08x}", rand::random::<u32>());
        }

        let mut rules = self.load_rules();
        if rule.priority == 0 {
            rule.priority = (rules.len() as u32 + 1) * 10;
        }
        if let Some(existing) = rules.iter_mut().find(|r| r.id == rule.id) {
            *existing = rule;
        } else {
            rules.push(rule);
        }
        rules.sort_by_key(|r| r.priority);
        self.write_rules(&rules)?;
        Ok(rules)
    }

    pub fn delete_rule(&self, rule_id: &str) -> Result<Vec<NetworkRule>, String> {
        let mut rules = self.load_rules();
        rules.retain(|r| r.id != rule_id);
        self.write_rules(&rules)?;
        Ok(rules)
    }

    pub fn replace_rules(&self, mut rules: Vec<NetworkRule>) -> Result<Vec<NetworkRule>, String> {
        rules.sort_by_key(|r| r.priority);
        self.write_rules(&rules)?;
        Ok(rules)
    }

    pub fn load_automation_logs(&self) -> Vec<AutomationEventLog> {
        fs::read_to_string(self.automation_logs_path())
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<AutomationEventLog>>(&s).ok())
            .unwrap_or_default()
    }

    pub fn append_automation_log(&self, entry: AutomationEventLog) -> Vec<AutomationEventLog> {
        let mut logs = self.load_automation_logs();
        logs.insert(0, entry);
        if logs.len() > MAX_SNAPSHOTS {
            logs.truncate(MAX_SNAPSHOTS);
        }
        if self.ensure_dir().is_ok() {
            if let Ok(data) = serde_json::to_string_pretty(&logs) {
                let _ = fs::write(self.automation_logs_path(), data);
            }
        }
        logs
    }

    pub fn clear_automation_logs(&self) -> Result<(), String> {
        let path = self.automation_logs_path();
        if path.exists() {
            fs::remove_file(path).map_err(|e| format!("清空自动化日志失败: {}", e))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{DnsMode, DnsProtocol};

    fn temp_store(name: &str) -> AppStore {
        let dir = std::env::temp_dir().join(format!(
            "rust_dns_test_{}_{}",
            name,
            rand::random::<u32>()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        AppStore::new(dir)
    }

    #[test]
    fn builtin_catalog_contains_ipv4_ipv6_doh_and_isp_groups() {
        let presets = builtin_presets();
        assert!(presets.len() >= 30, "should have comprehensive presets");
        assert!(presets.iter().any(|p| p.protocol == DnsProtocol::Doh));
        assert!(presets.iter().any(|p| p.group.contains("IPv6")));
        assert!(presets.iter().any(|p| p.group.contains("国内公共")));
        assert!(presets.iter().any(|p| p.group.contains("海外")));
        assert!(presets.iter().any(|p| p.group.contains("运营商")));
    }

    #[test]
    fn custom_presets_crud_and_json_roundtrip() {
        let store = temp_store("presets_crud");
        let custom = DnsPreset {
            id: "custom-office".to_string(),
            group: "自定义".to_string(),
            name: "公司内网 DNS".to_string(),
            primary: "10.0.0.53".to_string(),
            secondary: Some("223.5.5.5".to_string()),
            ipv6_primary: None,
            ipv6_secondary: None,
            doh_url: None,
            tls_server_name: None,
            protocol: DnsProtocol::Udp,
            note: "内网域名解析".to_string(),
            is_builtin: false,
            tags: vec!["内网".to_string()],
        };

        let all = store.save_custom_preset(custom.clone()).unwrap();
        assert!(all.iter().any(|p| p.id == "custom-office"));

        let exported = store.export_custom_presets_json().unwrap();
        assert!(exported.contains("10.0.0.53"));

        let after_del = store.delete_custom_preset("custom-office").unwrap();
        assert!(!after_del.iter().any(|p| p.id == "custom-office"));

        let after_import = store.import_presets_json(&exported).unwrap();
        assert!(after_import.iter().any(|p| p.primary == "10.0.0.53"));

        let _ = std::fs::remove_dir_all(&store.base_dir);
    }

    #[test]
    fn snapshots_keep_most_recent_and_support_delete() {
        let store = temp_store("snapshots");
        for i in 0..35 {
            store
                .add_snapshot(DnsSnapshot {
                    id: format!("snap-{}", i),
                    created_at: format!("2026-12-26T00:{:02}:00Z", i % 60),
                    adapter_name: "以太网".to_string(),
                    adapter_guid: Some("{00000000-0000-0000-0000-000000000000}".to_string()),
                    reason: format!("backup {}", i),
                    ipv4_mode: DnsMode::Dhcp,
                    ipv4_dns: vec!["192.168.1.1".to_string()],
                    ipv6_mode: DnsMode::Dhcp,
                    ipv6_dns: vec![],
                    doh_enabled: false,
                    doh_url: None,
                    target_summary: Some("223.5.5.5, 223.6.6.6".to_string()),
                    native_v4: None,
                    native_v6: None,
                })
                .unwrap();
        }
        let snaps = store.load_snapshots();
        assert_eq!(snaps.len(), 30);
        assert_eq!(snaps[0].id, "snap-34");

        let remaining = store.delete_snapshot("snap-34").unwrap();
        assert_eq!(remaining.len(), 29);

        let _ = std::fs::remove_dir_all(&store.base_dir);
    }

    #[test]
    fn network_profiles_are_isolated_support_staleness_and_legacy_view() {
        let store = temp_store("network_profiles_v440");
        let presets = builtin_presets();
        let cfg = crate::models::BenchmarkConfig::default();

        let home_id = AppStore::compute_network_profile_id(
            "{NIC-1}",
            Some("Home-WiFi-5G"),
            Some("192.168.1.1"),
            Some("AA-BB-CC-DD-EE-01"),
            Some("lan"),
            "direct",
        );
        let hotspot_id = AppStore::compute_network_profile_id(
            "{NIC-1}",
            Some("iPhone-Hotspot"),
            Some("172.20.10.1"),
            Some("11-22-33-44-55-66"),
            None,
            "direct",
        );
        assert_ne!(home_id, hotspot_id);

        let sample_res = BenchmarkResult {
            preset_id: presets[0].id.clone(),
            target: presets[0].primary.clone(),
            protocol: presets[0].protocol,
            avg_ms: Some(11.5),
            min_ms: Some(9.0),
            max_ms: Some(15.0),
            jitter_ms: Some(1.8),
            p50_ms: Some(11.0),
            p95_ms: Some(14.5),
            outlier_count: 0,
            first_ms: Some(15.0),
            warm_avg_ms: Some(10.5),
            cdn_tcp_ms: Some(22.0),
            cdn_probes: vec![],
            domain_probes: vec![],
            suspected_pollution: false,
            success_count: 10,
            total_count: 10,
            loss_percent: 0.0,
            resolved_ips: vec!["223.5.5.5".to_string()],
            rcode: Some("NOERROR".to_string()),
            error: None,
            tested_at: chrono::Utc::now().to_rfc3339(),
            network_profile_id: None,
            route_label: None,
            scenario: Some("domestic".to_string()),
            query_type: Some(crate::models::RecordType::A),
            precision_mode: Some("standard".to_string()),
        };

        let home_base = crate::models::NetworkBenchmarkProfile {
            profile_id: home_id.clone(),
            label: "Home-WiFi-5G · Wi-Fi".to_string(),
            adapter_name: "Wi-Fi".to_string(),
            adapter_guid: "{NIC-1}".to_string(),
            wifi_ssid: Some("Home-WiFi-5G".to_string()),
            gateway_ip: Some("192.168.1.1".to_string()),
            proxy_state: "direct".to_string(),
            route_label: "系统默认路由".to_string(),
            ipv4_available: true,
            ipv6_available: false,
            ..Default::default()
        };

        let saved_home = store
            .record_network_benchmark(home_base, &[sample_res.clone()], &cfg, &presets)
            .unwrap();
        assert_eq!(saved_home.results.len(), 1);
        assert!(!saved_home.stale);
        assert_eq!(
            saved_home.results[&presets[0].id]
                .network_profile_id
                .as_deref(),
            Some(home_id.as_str())
        );

        // Switching to mobile hotspot sees NO Home-WiFi results
        assert!(store.load_network_profile(&hotspot_id).is_none());

        // Legacy cache remains read-only and separate
        let mut legacy = HashMap::new();
        legacy.insert(presets[1].id.clone(), sample_res);
        store.save_cache(&legacy).unwrap();
        let legacy_view = store.load_legacy_unscoped_profile().expect("legacy view");
        assert!(legacy_view.is_legacy);
        assert_eq!(legacy_view.profile_id, "legacy-unscoped");

        let list = store.list_network_profiles();
        assert_eq!(list.len(), 2);
        assert!(list.iter().any(|p| p.profile_id == home_id && !p.is_legacy));
        assert!(list.iter().any(|p| p.is_legacy));

        // >24h staleness check
        let now = chrono::Utc::now().timestamp();
        let old_iso = (chrono::Utc::now() - chrono::Duration::hours(26)).to_rfc3339();
        let fresh_iso = (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339();
        assert!(AppStore::is_timestamp_stale_24h(Some(&old_iso), now));
        assert!(!AppStore::is_timestamp_stale_24h(Some(&fresh_iso), now));

        store.delete_network_profile(&home_id).unwrap();
        assert!(store.load_network_profile(&home_id).is_none());
        let _ = std::fs::remove_dir_all(&store.base_dir);
    }
}
