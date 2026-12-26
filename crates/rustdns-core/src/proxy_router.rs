use crate::dns_protocol::{
    forward_wire_doh, forward_wire_doq, forward_wire_dot, forward_wire_tcp, forward_wire_udp,
};
use crate::models::{DnsPreset, DnsProtocol, LocalProxyConfig, ProxyRouteRule};
use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct ResolvedUpstream {
    pub label: String,
    pub protocol: DnsProtocol,
    pub ip: Option<IpAddr>,
    pub doh_url: Option<String>,
    pub sni: Option<String>,
}

impl ResolvedUpstream {
    pub fn from_preset(p: &DnsPreset) -> Option<Self> {
        let ip = p.primary.trim().parse::<IpAddr>().ok();
        // Self-loop guard: never forward local proxy back to 127.0.0.1 / ::1
        if let Some(addr) = ip {
            if addr.is_loopback() && p.protocol != DnsProtocol::Doh {
                return None;
            }
        }
        Some(Self {
            label: format!("{} ({})", p.name, proto_tag(p.protocol)),
            protocol: p.protocol,
            ip,
            doh_url: p.doh_url.clone(),
            sni: p.tls_server_name.clone(),
        })
    }

    pub fn from_dhcp_ip(ip_str: &str) -> Option<Self> {
        let ip = ip_str.trim().parse::<IpAddr>().ok()?;
        if ip.is_loopback() {
            return None;
        }
        Some(Self {
            label: format!("原网卡 DHCP ({})", ip),
            protocol: DnsProtocol::Udp,
            ip: Some(ip),
            doh_url: None,
            sni: None,
        })
    }
}

fn proto_tag(p: DnsProtocol) -> &'static str {
    match p {
        DnsProtocol::Udp => "UDP",
        DnsProtocol::Tcp => "TCP",
        DnsProtocol::Doh => "DoH",
        DnsProtocol::Dot => "DoT",
        DnsProtocol::Doq => "DoQ",
    }
}

/// Matches a domain against flexible rule syntax:
/// - Exact: `example.com`
/// - Wildcard suffix: `*.example.com` (matches both `a.example.com` and `example.com`)
/// - AdGuard syntax: `||example.com^`
/// - Regex: `/^ad[0-9]+\./`
/// - Glob: `*tracker*`
pub fn domain_matches_pattern(domain: &str, raw_pattern: &str) -> bool {
    let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let pat = raw_pattern.trim();
    if dom.is_empty() || pat.is_empty() || pat.starts_with('#') || pat.starts_with('!') {
        return false;
    }

    // Regex pattern `/.../`
    if pat.starts_with('/') && pat.ends_with('/') && pat.len() > 2 {
        let expr = &pat[1..pat.len() - 1];
        if let Ok(re) = regex_lite::Regex::new(expr) {
            return re.is_match(&dom);
        }
        return false;
    }

    let low = pat.to_ascii_lowercase();

    // AdGuard block syntax: `||example.com^`
    if let Some(rest) = low.strip_prefix("||") {
        let clean = rest.trim_end_matches('^').trim_end_matches('.');
        return dom == clean || dom.ends_with(&format!(".{}", clean));
    }

    // Leading wildcard suffix `*.example.com` or `.example.com`
    if let Some(suffix) = low.strip_prefix("*.").or_else(|| low.strip_prefix('.')) {
        let clean = suffix.trim_end_matches('.');
        return dom == clean || dom.ends_with(&format!(".{}", clean));
    }

    // General wildcard glob (`*ads*`)
    if low.contains('*') {
        let escaped = low
            .chars()
            .map(|c| match c {
                '*' => ".*".to_string(),
                '.' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' | '\\' => {
                    format!("\\{}", c)
                }
                other => other.to_string(),
            })
            .collect::<String>();
        if let Ok(re) = regex_lite::Regex::new(&format!("^{}$", escaped)) {
            return re.is_match(&dom);
        }
        return false;
    }

    // Plain domain match (exact or subdomain)
    let clean = low.trim_end_matches('.');
    dom == clean || dom.ends_with(&format!(".{}", clean))
}

pub fn is_blocked_domain(domain: &str, rules: &[String]) -> bool {
    rules.iter().any(|r| domain_matches_pattern(domain, r))
}

pub fn is_intranet_domain(domain: &str) -> bool {
    let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if dom.is_empty() {
        return false;
    }
    // Single-label hostnames (e.g. `router`, `nas`, `fileserver`) or private/local TLDs
    if !dom.contains('.') {
        return true;
    }
    const INTRANET_SUFFIXES: &[&str] = &[
        ".local",
        ".lan",
        ".home",
        ".home.arpa",
        ".internal",
        ".intranet",
        ".corp",
        ".localdomain",
        ".in-addr.arpa",
        ".ip6.arpa",
    ];
    INTRANET_SUFFIXES.iter().any(|s| dom.ends_with(s))
}

pub fn is_domestic_cn_domain(domain: &str) -> bool {
    let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if dom.ends_with(".cn") || dom.ends_with(".中国") {
        return true;
    }
    const CN_COMMON: &[&str] = &[
        "baidu.com",
        "bdstatic.com",
        "qq.com",
        "weixin.qq.com",
        "wechat.com",
        "taobao.com",
        "tmall.com",
        "alicdn.com",
        "aliyuncs.com",
        "alipay.com",
        "jd.com",
        "360buyimg.com",
        "bilibili.com",
        "hdslb.com",
        "163.com",
        "126.com",
        "netease.com",
        "douyin.com",
        "bytedance.com",
        "byteimg.com",
        "zhihu.com",
        "weibo.com",
        "mi.com",
        "xiaomi.com",
        "huawei.com",
        "huaweicloud.com",
        "csdn.net",
        "gitee.com",
        "feishu.cn",
        "dingtalk.com",
    ];
    CN_COMMON
        .iter()
        .any(|d| dom == *d || dom.ends_with(&format!(".{}", d)))
}

#[derive(Debug, Clone)]
pub enum RouteDecision {
    PrimaryWithHedge,
    Single(ResolvedUpstream),
}

pub fn decide_upstream_route(
    domain: &str,
    config: &LocalProxyConfig,
    presets: &[DnsPreset],
    dhcp_upstream: Option<&ResolvedUpstream>,
    primary: &ResolvedUpstream,
    secondary: Option<&ResolvedUpstream>,
    global: Option<&ResolvedUpstream>,
) -> RouteDecision {
    // 1. Explicit user domain routing rules (highest priority)
    for rule in config.route_rules.iter().filter(|r| r.enabled) {
        if domain_matches_pattern(domain, &rule.pattern) {
            return resolve_route_target(rule, presets, dhcp_upstream, primary, secondary, global);
        }
    }

    // 2. Built-in intranet / LAN suffix -> original adapter DHCP upstream
    if config.enable_intranet_dhcp_fallback && is_intranet_domain(domain) {
        if let Some(dhcp) = dhcp_upstream {
            return RouteDecision::Single(dhcp.clone());
        }
    }

    // 3. Optional Domestic vs Global Geo-Split routing
    if config.enable_geo_split {
        if is_domestic_cn_domain(domain) {
            return RouteDecision::PrimaryWithHedge;
        }
        if let Some(gl) = global {
            return RouteDecision::Single(gl.clone());
        }
    }

    RouteDecision::PrimaryWithHedge
}

fn resolve_route_target(
    rule: &ProxyRouteRule,
    presets: &[DnsPreset],
    dhcp_upstream: Option<&ResolvedUpstream>,
    primary: &ResolvedUpstream,
    secondary: Option<&ResolvedUpstream>,
    global: Option<&ResolvedUpstream>,
) -> RouteDecision {
    match rule.target.trim() {
        "dhcp" => {
            if let Some(d) = dhcp_upstream {
                RouteDecision::Single(d.clone())
            } else {
                RouteDecision::PrimaryWithHedge
            }
        }
        "secondary" => {
            if let Some(s) = secondary {
                RouteDecision::Single(s.clone())
            } else {
                RouteDecision::PrimaryWithHedge
            }
        }
        "global" => {
            if let Some(g) = global {
                RouteDecision::Single(g.clone())
            } else {
                RouteDecision::PrimaryWithHedge
            }
        }
        "primary" => RouteDecision::Single(primary.clone()),
        other => {
            if let Some(pid) = other.strip_prefix("preset:") {
                if let Some(p) = presets.iter().find(|item| item.id == pid) {
                    if let Some(up) = ResolvedUpstream::from_preset(p) {
                        return RouteDecision::Single(up);
                    }
                }
            }
            RouteDecision::PrimaryWithHedge
        }
    }
}

pub async fn forward_to_upstream(
    http_client: &reqwest::Client,
    upstream: &ResolvedUpstream,
    wire_query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    match upstream.protocol {
        DnsProtocol::Doh => {
            let url = upstream
                .doh_url
                .as_deref()
                .ok_or_else(|| "DoH 上游缺少 URL".to_string())?;
            forward_wire_doh(http_client, url, wire_query, timeout)
                .await
                .map_err(|e| e.to_string())
        }
        DnsProtocol::Dot => {
            let ip = upstream
                .ip
                .ok_or_else(|| "DoT 上游缺少 IP".to_string())?;
            forward_wire_dot(ip, 853, upstream.sni.as_deref(), wire_query, timeout)
                .await
                .map_err(|e| e.to_string())
        }
        DnsProtocol::Doq => {
            let ip = upstream
                .ip
                .ok_or_else(|| "DoQ 上游缺少 IP".to_string())?;
            forward_wire_doq(ip, 853, upstream.sni.as_deref(), wire_query, timeout)
                .await
                .map_err(|e| e.to_string())
        }
        DnsProtocol::Tcp => {
            let ip = upstream
                .ip
                .ok_or_else(|| "TCP 上游缺少 IP".to_string())?;
            forward_wire_tcp(ip, 53, wire_query, timeout)
                .await
                .map_err(|e| e.to_string())
        }
        DnsProtocol::Udp => {
            let ip = upstream
                .ip
                .ok_or_else(|| "UDP 上游缺少 IP".to_string())?;
            forward_wire_udp(ip, 53, wire_query, timeout)
                .await
                .map_err(|e| e.to_string())
        }
    }
}

/// Hedged Request Racing:
/// Sends query to `primary` immediately. If `hedged_enabled` and `secondary` exists and `primary`
/// hasn't answered within `hedged_delay_ms` (default 40ms), fires `secondary` concurrently and
/// returns whichever succeeds first! Returns `(wire_response, winning_upstream_label, won_by_hedge)`.
pub async fn forward_with_hedged_race(
    http_client: &reqwest::Client,
    primary: &ResolvedUpstream,
    secondary: Option<&ResolvedUpstream>,
    hedged_enabled: bool,
    hedged_delay_ms: u64,
    wire_query: &[u8],
    timeout: Duration,
) -> Result<(Vec<u8>, String, bool), String> {
    let Some(sec) = secondary.filter(|_| hedged_enabled) else {
        let resp = forward_to_upstream(http_client, primary, wire_query, timeout).await?;
        return Ok((resp, primary.label.clone(), false));
    };

    let p_fut = forward_to_upstream(http_client, primary, wire_query, timeout);
    tokio::pin!(p_fut);

    let delay = Duration::from_millis(hedged_delay_ms.clamp(10, 500));

    // Phase 1: Give primary a head start of `delay` (e.g. 40ms)
    tokio::select! {
        res = &mut p_fut => {
            match res {
                Ok(bytes) => return Ok((bytes, primary.label.clone(), false)),
                Err(p_err) => {
                    // Primary failed quickly; immediately fall back to secondary!
                    return forward_to_upstream(http_client, sec, wire_query, timeout)
                        .await
                        .map(|b| (b, format!("{} [备援]", sec.label), true))
                        .map_err(|s_err| format!("主上游({}) 与副上游({}) 均失败", p_err, s_err));
                }
            }
        }
        _ = tokio::time::sleep(delay) => {}
    }

    // Phase 2: 40ms elapsed without primary response — launch hedged secondary and race both!
    let s_fut = forward_to_upstream(http_client, sec, wire_query, timeout);
    tokio::pin!(s_fut);

    tokio::select! {
        res_p = &mut p_fut => {
            match res_p {
                Ok(bytes) => Ok((bytes, primary.label.clone(), false)),
                Err(p_err) => {
                    s_fut
                        .await
                        .map(|b| (b, format!("{} [竞速胜出]", sec.label), true))
                        .map_err(|s_err| format!("主上游({}) 与副上游({}) 均失败", p_err, s_err))
                }
            }
        }
        res_s = &mut s_fut => {
            match res_s {
                Ok(bytes) => Ok((bytes, format!("{} [竞速胜出]", sec.label), true)),
                Err(s_err) => {
                    p_fut
                        .await
                        .map(|b| (b, primary.label.clone(), false))
                        .map_err(|p_err| format!("主上游({}) 与副上游({}) 均失败", p_err, s_err))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_adguard_wildcard_regex_and_intranet_patterns() {
        assert!(domain_matches_pattern("ad.doubleclick.net", "||doubleclick.net^"));
        assert!(domain_matches_pattern("doubleclick.net", "||doubleclick.net^"));
        assert!(!domain_matches_pattern("notdoubleclick.net", "||doubleclick.net^"));

        assert!(domain_matches_pattern("git.corp.local", "*.corp.local"));
        assert!(domain_matches_pattern("ad42.tracker.io", "/^ad[0-9]+\\./"));
        assert!(domain_matches_pattern("metrics-track-01.app.com", "*track*"));

        assert!(is_intranet_domain("nas"));
        assert!(is_intranet_domain("gitlab.corp.internal"));
        assert!(!is_intranet_domain("github.com"));

        assert!(is_domestic_cn_domain("www.baidu.com"));
        assert!(is_domestic_cn_domain("gov.cn"));
        assert!(!is_domestic_cn_domain("github.com"));
    }
}
