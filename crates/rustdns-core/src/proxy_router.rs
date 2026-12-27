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

pub fn is_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] == 18 || o[1] == 19)
        }
        IpAddr::V6(_) => false,
    }
}

pub fn is_domestic_cn_domain(domain: &str) -> bool {
    let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if dom.is_empty() {
        return false;
    }
    if dom.ends_with(".cn")
        || dom.ends_with(".中国")
        || dom.ends_with(".xn--fiqs8s")
        || dom.ends_with(".xn--fiqz9s")
        || dom.ends_with(".公司")
        || dom.ends_with(".网络")
    {
        return true;
    }
    const CN_COMMON: &[&str] = &[
        // Search, Portals & Knowledge
        "baidu.com", "bdstatic.com", "bdimg.com", "bcebos.com", "baidubce.com",
        "sogou.com", "so.com", "360.cn", "360safe.com", "zhihu.com", "zhimg.com",
        "douban.com", "doubanio.com", "jianshu.com", "juejin.cn", "csdn.net",
        "cnblogs.com", "oschina.net", "gitee.com", "51cto.com", "segmentfault.com",
        "sspai.com", "ithome.com", "chiphell.com", "nga.cn", "ngabbs.com",
        // Tencent Ecosystem
        "qq.com", "gtimg.com", "qpic.cn", "qlogo.cn", "weixin.qq.com", "wechat.com",
        "tencent.com", "tencent-cloud.net", "qcloud.com", "myqcloud.com", "dnspod.cn",
        "doh.pub", "dot.pub", "weiyun.com", "wetype.cn", "weread.qq.com",
        // Alibaba / Ant Group
        "taobao.com", "tmall.com", "alicdn.com", "aliyuncs.com", "aliyun.com",
        "alidns.com", "alibaba.com", "1688.com", "alipay.com", "alipayobjects.com",
        "antgroup.com", "amap.com", "autonavi.com", "dingtalk.com", "yuque.com",
        "ele.me", "fliggy.com", "cainiao.com", "youku.com", "ykimg.com",
        // ByteDance / Douyin / Feishu
        "douyin.com", "douyinpic.com", "douyinvod.com", "bytedance.com", "byteimg.com",
        "bytetos.com", "bytedns.net", "volces.com", "volcengine.com", "toutiao.com",
        "ixigua.com", "feishu.cn", "larkoffice.com", "jianying.com", "coze.cn",
        // E-commerce, Local Life & Travel
        "jd.com", "360buyimg.com", "jdcloud.com", "pinduoduo.com", "yangkeduo.com",
        "meituan.com", "meituan.net", "dianping.com", "dpfile.com", "ctrip.com",
        "trip.com", "12306.cn", "didiglobal.com", "xiaojukeji.com", "suning.com",
        "vip.com", "smzdm.com", "xiaohongshu.com", "xhscdn.com", "dewu.com",
        // Video, Music, Social & Live Streaming
        "bilibili.com", "hdslb.com", "bilivideo.com", "biliapi.net", "acfun.cn",
        "weibo.com", "sina.com.cn", "sinaimg.cn", "iqiyi.com", "qiyipic.com",
        "mgtv.com", "kuaishou.com", "kwimgs.com", "douyu.com", "huya.com",
        "163.com", "126.com", "126.net", "netease.com", "music.163.com", "kugou.com",
        "kuwo.cn", "ximalaya.com", "migu.cn",
        // Hardware, Cloud, Telco & OS Services in China
        "mi.com", "xiaomi.com", "miui.com", "xiaomi.net", "huawei.com", "huaweicloud.com",
        "hicloud.com", "dbankcdn.com", "honor.com", "oppo.com", "heytap.com", "vivo.com",
        "meizu.com", "lenovo.com", "dji.com", "wps.cn", "wpscdn.cn", "kingsoft.com",
        "qiniu.com", "qiniucdn.com", "upyun.com", "ucloud.cn", "ksyun.com", "ctyun.cn",
        "189.cn", "10086.cn", "10010.com", "chinamobile.com", "chinatelecom.com.cn",
        // China Gaming & Domestic CDN Mirrors
        "mihoyo.com", "hoyoverse.com", "hypergryph.com", "kurogame.com", "tap.io",
        "taptap.com", "steamserver.net", "steamcontent.com", "dl.steam.clngaa.com",
        "tsinghua.edu.cn", "ustc.edu.cn", "tuna.tsinghua.edu.cn", "npmmirror.com",
        // Finance & Banking
        "icbc.com.cn", "ccb.com", "abchina.com", "boc.cn", "cmbchina.com",
        "bankcomm.com", "pingan.com", "unionpay.com", "eastmoney.com", "futunn.com",
        // Apple / Microsoft China CDN endpoints
        "icloud.com.cn", "apple-dns.cn", "cdn-apple.com", "msftconnecttest.com",
        "windowsupdate.com",
    ];
    CN_COMMON
        .iter()
        .any(|d| dom == *d || dom.ends_with(&format!(".{}", d)))
}

#[derive(Debug, Clone)]
pub enum RouteDecision {
    PrimaryWithHedge,
    Single(ResolvedUpstream),
    /// Routed to the overseas/global upstream by Geo-Split (eligible for System Proxy DoH tunneling)
    GlobalSplit(ResolvedUpstream),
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
    decide_upstream_route_ex(
        domain,
        config,
        presets,
        dhcp_upstream,
        primary,
        secondary,
        global,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn decide_upstream_route_ex(
    domain: &str,
    config: &LocalProxyConfig,
    presets: &[DnsPreset],
    dhcp_upstream: Option<&ResolvedUpstream>,
    primary: &ResolvedUpstream,
    secondary: Option<&ResolvedUpstream>,
    global: Option<&ResolvedUpstream>,
    force_geo_split: bool,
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

    // 3. Domestic vs Global Geo-Split routing (manual or auto-enabled by Proxy Coexistence)
    if config.enable_geo_split || force_geo_split {
        if is_domestic_cn_domain(domain) {
            return RouteDecision::PrimaryWithHedge;
        }
        if let Some(gl) = global {
            return RouteDecision::GlobalSplit(gl.clone());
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
                RouteDecision::GlobalSplit(g.clone())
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
            // Fast 1-retry on UDP: recovers from single-packet loss in ~1.1s instead of
            // stalling 3s and returning SERVFAIL to the browser.
            let first_timeout = timeout.min(Duration::from_millis(1100));
            match forward_wire_udp(ip, 53, wire_query, first_timeout).await {
                Ok(resp) => Ok(resp),
                Err(first_err) => {
                    let retry_timeout = timeout
                        .saturating_sub(first_timeout)
                        .max(Duration::from_millis(900));
                    forward_wire_udp(ip, 53, wire_query, retry_timeout)
                        .await
                        .map_err(|e| format!("{} (重试后仍失败: {})", first_err, e))
                }
            }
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
    let Some(sec) = secondary else {
        let resp = forward_to_upstream(http_client, primary, wire_query, timeout).await?;
        return Ok((resp, primary.label.clone(), false));
    };

    if !hedged_enabled {
        // Sequential failover: even when hedged racing is off, immediately fall back to
        // secondary if primary fails instead of returning SERVFAIL to the browser.
        return match forward_to_upstream(http_client, primary, wire_query, timeout).await {
            Ok(bytes) => Ok((bytes, primary.label.clone(), false)),
            Err(p_err) => forward_to_upstream(http_client, sec, wire_query, timeout)
                .await
                .map(|b| (b, format!("{} [备援]", sec.label), true))
                .map_err(|s_err| format!("主上游({}) 与副上游({}) 均失败", p_err, s_err)),
        };
    }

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
        assert!(is_domestic_cn_domain("www.xiaohongshu.com"));
        assert!(is_domestic_cn_domain("api.bilibili.com"));
        assert!(is_domestic_cn_domain("gov.cn"));
        assert!(!is_domestic_cn_domain("github.com"));
        assert!(!is_domestic_cn_domain("openai.com"));
    }

    #[test]
    fn auto_geo_split_routes_domestic_direct_and_overseas_to_global_split() {
        let cfg = LocalProxyConfig::default(); // enable_geo_split defaults to false
        let primary = ResolvedUpstream {
            label: "AliDNS (DoH)".to_string(),
            protocol: DnsProtocol::Doh,
            ip: Some("223.5.5.5".parse().unwrap()),
            doh_url: Some("https://dns.alidns.com/dns-query".to_string()),
            sni: None,
        };
        let global = ResolvedUpstream {
            label: "Cloudflare DoH (DoH)".to_string(),
            protocol: DnsProtocol::Doh,
            ip: Some("1.1.1.1".parse().unwrap()),
            doh_url: Some("https://cloudflare-dns.com/dns-query".to_string()),
            sni: None,
        };

        // When force_geo_split=true (System Proxy coexistence active):
        assert!(matches!(
            decide_upstream_route_ex("www.bilibili.com", &cfg, &[], None, &primary, None, Some(&global), true),
            RouteDecision::PrimaryWithHedge
        ));
        assert!(matches!(
            decide_upstream_route_ex("api.github.com", &cfg, &[], None, &primary, None, Some(&global), true),
            RouteDecision::GlobalSplit(ref u) if u.label.contains("Cloudflare")
        ));
        assert!(is_fake_ip("198.18.0.15".parse().unwrap()));
        assert!(!is_fake_ip("1.1.1.1".parse().unwrap()));
    }
}
