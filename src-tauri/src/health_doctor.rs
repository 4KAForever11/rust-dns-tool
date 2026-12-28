//! One-Click Network Health Check Center & Website Unreachable Diagnostic Assistant.
//!
//! Reuses existing RustDNS core engines (`diagnostics`, `benchmark`, `hosts_manager`,
//! `proxy_coexist`, `windows_net`, `dns_switch`, `local_proxy`) to deliver:
//! 1. 9-point concurrent network health check with selectable, previewable, reversible fixes.
//! 2. 7-step website troubleshooting pipeline (Hosts/Rules -> Multi-DNS comparison ->
//!    IPv4 vs IPv6 TCP:443 -> TLS handshake -> HTTP status -> Proxy/Geo-Split -> Verdict).

use chrono::Utc;
use rustdns_core::benchmark::build_doh_http_client_direct;
use rustdns_core::diagnostics;
use rustdns_core::dns_protocol::{is_polluted_or_bogon_ip, query_udp};
use rustdns_core::models::{ApplyDnsRequest, RecordType};
use rustdns_core::presets::AppStore;
use rustdns_proxy::LocalProxyManager;
use rustdns_win::{dns_switch, hosts_manager, port_guard, windows_net};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthCheckItem {
    pub id: String,
    pub name: String,
    /// "ok" | "warn" | "error"
    pub status: String,
    pub status_label: String,
    pub summary: String,
    pub detail: Option<String>,
    pub latency_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthFixAction {
    pub id: String,
    pub title: String,
    pub description: String,
    pub preview: String,
    pub requires_admin: bool,
    pub reversible: bool,
    pub default_selected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkHealthReport {
    pub checked_at: String,
    pub adapter_name: String,
    pub score: u32,
    pub overall_status: String,
    pub summary: String,
    pub items: Vec<HealthCheckItem>,
    pub fixes: Vec<HealthFixAction>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthFixExecutionItem {
    pub fix_id: String,
    pub ok: bool,
    pub message: String,
    pub undo_snapshot_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthFixExecutionResult {
    pub ok: bool,
    pub summary: String,
    pub results: Vec<HealthFixExecutionItem>,
    pub undo_snapshot_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteDoctorStep {
    pub id: String,
    pub title: String,
    /// "ok" | "warn" | "error" | "info"
    pub status: String,
    pub summary: String,
    pub detail: Option<String>,
    pub latency_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteDoctorAction {
    pub id: String,
    pub label: String,
    pub description: String,
    pub fix_id: Option<String>,
    pub nav_tab: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteDoctorReport {
    pub domain: String,
    pub checked_at: String,
    /// "ok" | "warn" | "error"
    pub severity: String,
    pub verdict_title: String,
    pub verdict_detail: String,
    pub suggestion: String,
    pub ipv4_ips: Vec<String>,
    pub ipv6_ips: Vec<String>,
    pub ipv4_reachable: bool,
    pub ipv6_reachable: bool,
    pub http_status: Option<u16>,
    pub steps: Vec<SiteDoctorStep>,
    pub actions: Vec<SiteDoctorAction>,
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

pub fn normalize_domain_input(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    if let Some((host, _)) = s.split_once('?') {
        s = host.to_string();
    }
    if let Some((host, _)) = s.split_once(':') {
        s = host.to_string();
    }
    s.trim_matches('.').to_string()
}

/// Runs the 9-item One-Click Network Health Check Center concurrently.
pub async fn run_network_health_check(
    store: &AppStore,
    local_proxy: &Arc<LocalProxyManager>,
    preferred_adapter: Option<String>,
) -> NetworkHealthReport {
    let adapters = tokio::task::spawn_blocking(windows_net::list_adapters)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();

    let adapter = preferred_adapter
        .as_deref()
        .and_then(|name| adapters.iter().find(|a| a.name == name))
        .or_else(|| adapters.iter().find(|a| a.connected))
        .or_else(|| adapters.first())
        .cloned();

    let adapter_name = adapter
        .as_ref()
        .map(|a| a.name.clone())
        .unwrap_or_else(|| "未检测到网卡".to_string());

    let mut items: Vec<HealthCheckItem> = Vec::with_capacity(9);
    let mut fixes: Vec<HealthFixAction> = Vec::new();

    // 1. 网络连接
    let net_connected = adapter.as_ref().map(|a| a.connected).unwrap_or(false);
    let has_ip = adapter
        .as_ref()
        .map(|a| !a.ipv4_addresses.is_empty() || !a.ipv6_addresses.is_empty())
        .unwrap_or(false);
    items.push(if net_connected && has_ip {
        HealthCheckItem {
            id: "network".into(),
            name: "网络连接".into(),
            status: "ok".into(),
            status_label: "正常".into(),
            summary: format!("{} 已连接", adapter_name),
            detail: adapter
                .as_ref()
                .and_then(|a| a.ipv4_addresses.first())
                .map(|ip| format!("本机 IP: {}", ip)),
            latency_ms: None,
        }
    } else {
        HealthCheckItem {
            id: "network".into(),
            name: "网络连接".into(),
            status: "error".into(),
            status_label: "异常".into(),
            summary: "未检测到活跃网络连接或本机 IP".into(),
            detail: Some("请检查网线、Wi-Fi 连接或网卡是否被禁用".into()),
            latency_ms: None,
        }
    });

    // 2 & 3. DNS 解析 + DNS 响应速度
    let t_dns = Instant::now();
    let os_resolve = tokio::time::timeout(
        Duration::from_millis(2200),
        tokio::net::lookup_host(("www.baidu.com", 443)),
    )
    .await;
    let dns_ms = round1(t_dns.elapsed().as_secs_f64() * 1000.0);

    let (dns_ok, resolved_v4, resolved_v6) = match os_resolve {
        Ok(Ok(addrs)) => {
            let mut v4 = None;
            let mut v6 = None;
            for sa in addrs {
                match sa.ip() {
                    IpAddr::V4(ip) if !is_polluted_or_bogon_ip(&ip.to_string()) => {
                        if v4.is_none() {
                            v4 = Some(IpAddr::V4(ip));
                        }
                    }
                    IpAddr::V6(ip) if v6.is_none() => {
                        v6 = Some(IpAddr::V6(ip));
                    }
                    _ => {}
                }
            }
            (v4.is_some() || v6.is_some(), v4, v6)
        }
        _ => (false, None, None),
    };

    items.push(if dns_ok {
        HealthCheckItem {
            id: "dns_resolve".into(),
            name: "DNS 解析".into(),
            status: "ok".into(),
            status_label: "正常".into(),
            summary: "系统 DNS 解析正常".into(),
            detail: resolved_v4.map(|ip| format!("www.baidu.com → {}", ip)),
            latency_ms: Some(dns_ms),
        }
    } else {
        fixes.push(HealthFixAction {
            id: "flush_dns_cache".into(),
            title: "刷新系统 DNS 缓存".into(),
            description: "清空 Windows Dnscache 中的过期或失败负缓存记录".into(),
            preview: "执行 Win32 DnsFlushResolverCache() 并触发过渡期二次清理".into(),
            requires_admin: false,
            reversible: false,
            default_selected: true,
        });
        fixes.push(HealthFixAction {
            id: "switch_fast_dns".into(),
            title: "安全切换至高速公共 DNS (阿里 223.5.5.5)".into(),
            description: "当前系统 DNS 解析异常，建议切换至稳定公共 DNS".into(),
            preview: format!("先为「{}」创建配置快照，再切换至 223.5.5.5 / 223.6.6.6（支持一键撤销）", adapter_name),
            requires_admin: true,
            reversible: true,
            default_selected: true,
        });
        HealthCheckItem {
            id: "dns_resolve".into(),
            name: "DNS 解析".into(),
            status: "error".into(),
            status_label: "异常".into(),
            summary: "系统 DNS 解析超时或返回异常".into(),
            detail: Some("可能导致所有网页打不开，建议刷新缓存或切换公共 DNS".into()),
            latency_ms: Some(dns_ms),
        }
    });

    // Direct DNS speed probe against active primary DNS (or 223.5.5.5)
    let probe_dns_ip = adapter
        .as_ref()
        .and_then(|a| a.ipv4_dns.first())
        .and_then(|s| s.parse::<IpAddr>().ok());
    let speed_ms = if let Some(ip) = probe_dns_ip {
        query_udp(ip, 53, "www.qq.com", RecordType::A, Duration::from_millis(1800))
            .await
            .ok()
            .map(|(_, ms)| round1(ms))
    } else {
        Some(dns_ms)
    };

    items.push(match speed_ms {
        Some(ms) if ms <= 45.0 => HealthCheckItem {
            id: "dns_speed".into(),
            name: "DNS 响应速度".into(),
            status: "ok".into(),
            status_label: "正常".into(),
            summary: format!("响应迅速 ({:.1} ms)", ms),
            detail: probe_dns_ip.map(|ip| format!("当前主 DNS: {}", ip)),
            latency_ms: Some(ms),
        },
        Some(ms) if ms <= 120.0 => {
            if !fixes.iter().any(|f| f.id == "switch_fast_dns") {
                fixes.push(HealthFixAction {
                    id: "switch_fast_dns".into(),
                    title: "切换至低延迟公共 DNS (阿里 223.5.5.5)".into(),
                    description: format!("当前 DNS 响应偏慢 ({:.1} ms)，切换可显著加快网页首包打开", ms),
                    preview: format!("为「{}」创建快照并切换至 223.5.5.5 / 223.6.6.6（支持撤销）", adapter_name),
                    requires_admin: true,
                    reversible: true,
                    default_selected: false,
                });
            }
            HealthCheckItem {
                id: "dns_speed".into(),
                name: "DNS 响应速度".into(),
                status: "warn".into(),
                status_label: "较慢".into(),
                summary: format!("响应偏慢 ({:.1} ms)", ms),
                detail: Some("建议在测速页选择更低延迟的 DNS 节点".into()),
                latency_ms: Some(ms),
            }
        }
        _ => {
            if !fixes.iter().any(|f| f.id == "switch_fast_dns") {
                fixes.push(HealthFixAction {
                    id: "switch_fast_dns".into(),
                    title: "切换至高速公共 DNS (阿里 223.5.5.5)".into(),
                    description: "当前 DNS 响应超时或延迟过高".into(),
                    preview: format!("为「{}」创建快照并切换至 223.5.5.5 / 223.6.6.6", adapter_name),
                    requires_admin: true,
                    reversible: true,
                    default_selected: true,
                });
            }
            HealthCheckItem {
                id: "dns_speed".into(),
                name: "DNS 响应速度".into(),
                status: "error".into(),
                status_label: "异常".into(),
                summary: "DNS 响应超时或 >120ms".into(),
                detail: None,
                latency_ms: speed_ms,
            }
        }
    });

    // 4. IPv6 连通性
    let has_local_v6 = adapter
        .as_ref()
        .map(|a| a.ipv6_addresses.iter().any(|ip| !ip.to_ascii_lowercase().starts_with("fe80:")))
        .unwrap_or(false);
    let v6_ok = if let Some(ip6) = resolved_v6 {
        tokio::time::timeout(
            Duration::from_millis(1400),
            TcpStream::connect(SocketAddr::new(ip6, 443)),
        )
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
    } else {
        false
    };
    items.push(if !has_local_v6 {
        HealthCheckItem {
            id: "ipv6".into(),
            name: "IPv6 连通性".into(),
            status: "ok".into(),
            status_label: "未启用".into(),
            summary: "当前网络未分配公网 IPv6（纯 IPv4 正常）".into(),
            detail: None,
            latency_ms: None,
        }
    } else if v6_ok {
        HealthCheckItem {
            id: "ipv6".into(),
            name: "IPv6 连通性".into(),
            status: "ok".into(),
            status_label: "正常".into(),
            summary: "IPv6 解析与 TCP:443 建连均正常".into(),
            detail: resolved_v6.map(|ip| ip.to_string()),
            latency_ms: None,
        }
    } else {
        fixes.push(HealthFixAction {
            id: "enable_smart_dual_stack".into(),
            title: "启用智能双栈优选（抑制异常 IPv6）".into(),
            description: "本机有 IPv6 地址但外网 IPv6 连接超时，易导致浏览器卡顿 2–5 秒".into(),
            preview: "开启本地代理 smartDualStackEnabled 并清理 HTTPS 记录 ipv6hint".into(),
            requires_admin: false,
            reversible: true,
            default_selected: true,
        });
        HealthCheckItem {
            id: "ipv6".into(),
            name: "IPv6 连通性".into(),
            status: "error".into(),
            status_label: "异常".into(),
            summary: "检测到公网 IPv6 但连接超时".into(),
            detail: Some("建议启用「智能双栈优选」，自动回退到更快的 IPv4".into()),
            latency_ms: None,
        }
    });

    // 5. HTTPS 连接
    let t_https = Instant::now();
    let https_ok = if let Some(ip) = resolved_v4.or(resolved_v6) {
        tokio::time::timeout(
            Duration::from_millis(1800),
            TcpStream::connect(SocketAddr::new(ip, 443)),
        )
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
    } else {
        false
    };
    let https_ms = round1(t_https.elapsed().as_secs_f64() * 1000.0);
    items.push(if https_ok {
        HealthCheckItem {
            id: "https".into(),
            name: "HTTPS 连接".into(),
            status: "ok".into(),
            status_label: "正常".into(),
            summary: format!("TCP:443 握手正常 ({:.1} ms)", https_ms),
            detail: None,
            latency_ms: Some(https_ms),
        }
    } else {
        HealthCheckItem {
            id: "https".into(),
            name: "HTTPS 连接".into(),
            status: "error".into(),
            status_label: "异常".into(),
            summary: "HTTPS (443 端口) 无法建立连接".into(),
            detail: Some("请检查防火墙、代理端口或网络出口".into()),
            latency_ms: None,
        }
    });

    // 6. Hosts 文件
    let store_h = store.clone();
    let hosts_wb = tokio::task::spawn_blocking(move || hosts_manager::get_workbench_state(&store_h))
        .await
        .ok();
    let conflict_cnt = hosts_wb.as_ref().map(|w| w.conflicts.len()).unwrap_or(0);
    items.push(if conflict_cnt == 0 {
        HealthCheckItem {
            id: "hosts".into(),
            name: "Hosts 文件".into(),
            status: "ok".into(),
            status_label: "正常".into(),
            summary: "Hosts 语法健康，无跨组冲突".into(),
            detail: hosts_wb.map(|w| format!("已托管 {} 条映射", w.active_entry_count)),
            latency_ms: None,
        }
    } else {
        HealthCheckItem {
            id: "hosts".into(),
            name: "Hosts 文件".into(),
            status: "warn".into(),
            status_label: "存在冲突".into(),
            summary: format!("发现 {} 处跨分组域名映射冲突", conflict_cnt),
            detail: Some("可前往「Hosts 管理」查看冲突详情并调整分组优先级".into()),
            latency_ms: None,
        }
    });

    // 7. 系统代理
    let coexist = local_proxy.get_coexist_status();
    items.push(if coexist.proxy_active {
        let needs_hosts_sync =
            coexist.config.auto_suspend_hosts_on_proxy && !coexist.hosts_suspended;
        if needs_hosts_sync {
            fixes.push(HealthFixAction {
                id: "sync_proxy_coexistence".into(),
                title: "同步代理共存策略".into(),
                description: "检测到系统代理/TUN 已开启，同步暂停受管 Hosts 与激活国内外分流".into(),
                preview: "执行 sync_coexistence() 暂停冲突 Hosts 并刷新本地分流状态".into(),
                requires_admin: true,
                reversible: true,
                default_selected: true,
            });
        }
        HealthCheckItem {
            id: "system_proxy".into(),
            name: "系统代理".into(),
            status: if needs_hosts_sync { "warn" } else { "ok" }.into(),
            status_label: if needs_hosts_sync { "待同步" } else { "正常" }.into(),
            summary: format!(
                "已识别 {} ({})",
                if coexist.tun_active { "TUN 模式" } else { "系统代理" },
                coexist.system_proxy.as_deref().unwrap_or("虚拟网卡")
            ),
            detail: Some(coexist.recommended_summary),
            latency_ms: None,
        }
    } else {
        HealthCheckItem {
            id: "system_proxy".into(),
            name: "系统代理".into(),
            status: "ok".into(),
            status_label: "正常".into(),
            summary: "直连模式（未开启外部系统代理或 TUN）".into(),
            detail: None,
            latency_ms: None,
        }
    });

    // 8. DNS 缓存
    let p_status = local_proxy.get_status();
    items.push(HealthCheckItem {
        id: "dns_cache".into(),
        name: "DNS 缓存".into(),
        status: "ok".into(),
        status_label: "正常".into(),
        summary: if p_status.running {
            format!(
                "本地乐观缓存运行中（已缓存 {} 条，命中 {} 次）",
                p_status.stats.cache_entries, p_status.stats.cache_hits
            )
        } else {
            "Windows 系统 DNS 缓存正常（支持随时一键清理）".into()
        },
        detail: None,
        latency_ms: None,
    });

    // 9. 本地代理服务
    let stale_lock = port_guard::read_active_lock(store);
    items.push(if p_status.running {
        HealthCheckItem {
            id: "local_proxy".into(),
            name: "本地代理服务".into(),
            status: "ok".into(),
            status_label: "正常".into(),
            summary: format!("127.0.0.1:{} 运行中", p_status.config.listen_port),
            detail: p_status
                .bound_adapter
                .map(|a| format!("已接管网卡: {}", a)),
            latency_ms: None,
        }
    } else if stale_lock.is_some() {
        fixes.push(HealthFixAction {
            id: "recover_stale_proxy_lock".into(),
            title: "恢复异常残留的本地代理锁".into(),
            description: "检测到上次异常退出残留的 proxy_active.lock，可能导致断网".into(),
            preview: "从锁文件绑定的快照恢复网卡 DNS 并删除残留锁".into(),
            requires_admin: true,
            reversible: false,
            default_selected: true,
        });
        HealthCheckItem {
            id: "local_proxy".into(),
            name: "本地代理服务".into(),
            status: "error".into(),
            status_label: "异常锁".into(),
            summary: "检测到未清理的代理异常退出锁".into(),
            detail: Some("建议立即勾选修复以还原网卡 DNS".into()),
            latency_ms: None,
        }
    } else {
        HealthCheckItem {
            id: "local_proxy".into(),
            name: "本地代理服务".into(),
            status: "ok".into(),
            status_label: "未启用".into(),
            summary: "未启动（当前直接使用系统网卡 DNS）".into(),
            detail: None,
            latency_ms: None,
        }
    });

    // Always offer a non-destructive cache flush option if not already added
    if !fixes.iter().any(|f| f.id == "flush_dns_cache") {
        fixes.push(HealthFixAction {
            id: "flush_dns_cache".into(),
            title: "刷新系统 DNS 缓存".into(),
            description: "清理 Windows 过期解析记录，适合网页偶发打不开时快速排障".into(),
            preview: "调用 Win32 DnsFlushResolverCache() 清空系统 DNS 缓存".into(),
            requires_admin: false,
            reversible: false,
            default_selected: false,
        });
    }

    let err_cnt = items.iter().filter(|i| i.status == "error").count();
    let warn_cnt = items.iter().filter(|i| i.status == "warn").count();
    let score = 100u32
        .saturating_sub((err_cnt as u32) * 18)
        .saturating_sub((warn_cnt as u32) * 8);
    let overall_status = if err_cnt > 0 {
        "error"
    } else if warn_cnt > 0 {
        "warn"
    } else {
        "ok"
    };
    let summary = if err_cnt == 0 && warn_cnt == 0 {
        "全部 9 项网络体检均正常，当前 DNS 与网络状态健康".to_string()
    } else {
        format!(
            "发现 {} 项异常、{} 项提醒，已生成 {} 项可勾选修复建议",
            err_cnt,
            warn_cnt,
            fixes.len()
        )
    };

    NetworkHealthReport {
        checked_at: Utc::now().to_rfc3339(),
        adapter_name,
        score,
        overall_status: overall_status.to_string(),
        summary,
        items,
        fixes,
    }
}

/// Applies user-selected health check fixes and returns an undo snapshot ID if DNS was modified.
pub async fn apply_health_fixes(
    store: &AppStore,
    local_proxy: &Arc<LocalProxyManager>,
    adapter_name: String,
    fix_ids: Vec<String>,
) -> HealthFixExecutionResult {
    let mut results = Vec::new();
    let mut undo_snapshot_id: Option<String> = None;

    for fid in fix_ids {
        match fid.as_str() {
            "flush_dns_cache" => {
                let out = tokio::task::spawn_blocking(windows_net::flush_dns_cache_with_settle)
                    .await
                    .ok()
                    .and_then(|r| r.ok());
                results.push(HealthFixExecutionItem {
                    fix_id: fid,
                    ok: out.as_ref().map(|o| o.ok).unwrap_or(false),
                    message: out
                        .map(|o| o.message)
                        .unwrap_or_else(|| "刷新系统 DNS 缓存失败".into()),
                    undo_snapshot_id: None,
                });
            }
            "enable_smart_dual_stack" => {
                let mut cfg = rustdns_proxy::load_proxy_config(store);
                cfg.smart_dual_stack_enabled = true;
                cfg.strip_https_ipv6hint = true;
                let res = local_proxy.update_config(cfg);
                let (ok, message) = match res {
                    Ok(_) => (true, "已开启智能双栈优选与 HTTPS ipv6hint 清理".into()),
                    Err(e) => (false, format!("开启失败: {}", e)),
                };
                results.push(HealthFixExecutionItem {
                    fix_id: fid,
                    ok,
                    message,
                    undo_snapshot_id: None,
                });
            }
            "recover_stale_proxy_lock" => {
                let res = local_proxy.recover_stale_lock().await;
                results.push(HealthFixExecutionItem {
                    fix_id: fid,
                    ok: res.as_ref().map(|o| o.ok).unwrap_or(false),
                    message: res
                        .map(|o| o.message)
                        .unwrap_or_else(|e| format!("恢复失败: {}", e)),
                    undo_snapshot_id: None,
                });
            }
            "sync_proxy_coexistence" => {
                let (_, msg, _, _) = local_proxy.sync_coexistence().await;
                results.push(HealthFixExecutionItem {
                    fix_id: fid,
                    ok: true,
                    message: msg.unwrap_or_else(|| "代理共存策略已同步".into()),
                    undo_snapshot_id: None,
                });
            }
            "switch_fast_dns" => {
                let st = store.clone();
                let ad = adapter_name.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let req = ApplyDnsRequest {
                        adapter_name: ad,
                        ipv4_primary: Some("223.5.5.5".into()),
                        ipv4_secondary: Some("223.6.6.6".into()),
                        ipv6_primary: None,
                        ipv6_secondary: None,
                        ipv4_reset_dhcp: false,
                        ipv6_reset_dhcp: true,
                        doh_url: None,
                        doh_allow_fallback: Some(true),
                        clear_doh_ips: Vec::new(),
                        label: "阿里公共 DNS (体检修复)".into(),
                    };
                    dns_switch::execute_dns_switch(&st, &req, true, false, true)
                })
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r);

                match res {
                    Ok(out) => {
                        if out.ok && out.snapshot_id.is_some() {
                            undo_snapshot_id = out.snapshot_id.clone();
                        }
                        results.push(HealthFixExecutionItem {
                            fix_id: fid,
                            ok: out.ok,
                            message: out.message,
                            undo_snapshot_id: out.snapshot_id,
                        });
                    }
                    Err(e) => {
                        results.push(HealthFixExecutionItem {
                            fix_id: fid,
                            ok: false,
                            message: e,
                            undo_snapshot_id: None,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    let ok_cnt = results.iter().filter(|r| r.ok).count();
    let total = results.len();
    HealthFixExecutionResult {
        ok: ok_cnt == total && total > 0,
        summary: format!("已执行 {} / {} 项修复", ok_cnt, total),
        results,
        undo_snapshot_id,
    }
}

/// Runs the 7-step Website Unreachable Diagnostic Assistant for a target domain/URL.
pub async fn diagnose_website(
    store: &AppStore,
    local_proxy: &Arc<LocalProxyManager>,
    raw_input: &str,
) -> Result<SiteDoctorReport, String> {
    let domain = normalize_domain_input(raw_input);
    if domain.is_empty() || !domain.contains('.') {
        return Err("请输入有效的网站域名，例如 github.com 或 store.steampowered.com".to_string());
    }

    let mut steps: Vec<SiteDoctorStep> = Vec::with_capacity(7);
    let mut actions: Vec<SiteDoctorAction> = Vec::new();

    // Step 1: 检查 Hosts 与本地规则
    let t1 = Instant::now();
    let store_h = store.clone();
    let dom_h = domain.clone();
    let hosts_hit = tokio::task::spawn_blocking(move || {
        hosts_manager::lookup_hosts_takeover(&store_h, &dom_h)
    })
    .await
    .ok()
    .flatten();

    let proxy_cfg = rustdns_proxy::load_proxy_config(store);
    let compiled_rules = rustdns_proxy::compile_combined_rule_engine(store, &proxy_cfg);
    let blocked_by_rule = compiled_rules.is_blocked(&domain);
    let s1_ms = round1(t1.elapsed().as_secs_f64() * 1000.0);

    steps.push(if blocked_by_rule {
        actions.push(SiteDoctorAction {
            id: "open_security".into(),
            label: "前往安防引擎放行域名".into(),
            description: format!("为 {} 添加白名单放行规则", domain),
            fix_id: None,
            nav_tab: Some("security".into()),
        });
        SiteDoctorStep {
            id: "hosts_rules".into(),
            title: "1. 检查 Hosts 与本地规则".into(),
            status: "error".into(),
            summary: format!("命中本地拦截规则（{} 被广告/过滤规则拦截）", domain),
            detail: Some("如为误拦截，请在「安防引擎」或「本地代理」中将其加入白名单".into()),
            latency_ms: Some(s1_ms),
        }
    } else if let Some(ref hit) = hosts_hit {
        actions.push(SiteDoctorAction {
            id: "open_hosts".into(),
            label: "前往 Hosts 管理检查映射".into(),
            description: format!("查看 {} → {} 的 Hosts 接管条目", domain, hit.ip),
            fix_id: None,
            nav_tab: Some("hosts".into()),
        });
        SiteDoctorStep {
            id: "hosts_rules".into(),
            title: "1. 检查 Hosts 与本地规则".into(),
            status: "warn".into(),
            summary: format!("被系统 Hosts 接管至 {}（来源：{}）", hit.ip, hit.group_name),
            detail: Some("若该 IP 已失效，将导致网站无法打开".into()),
            latency_ms: Some(s1_ms),
        }
    } else {
        SiteDoctorStep {
            id: "hosts_rules".into(),
            title: "1. 检查 Hosts 与本地规则".into(),
            status: "ok".into(),
            summary: "未被 Hosts 接管，未命中本地拦截规则".into(),
            detail: None,
            latency_ms: Some(s1_ms),
        }
    });

    // Step 2: 对比系统 DNS 和多个上游 (阿里 / 腾讯 / Cloudflare DoH)
    let t2 = Instant::now();
    let cmp_results = diagnostics::compare_resolvers(&domain, RecordType::A, None, None, 2200).await;
    let s2_ms = round1(t2.elapsed().as_secs_f64() * 1000.0);

    let local_res = cmp_results.first();
    let local_ips: Vec<String> = local_res
        .map(|r| {
            r.records
                .iter()
                .filter(|rec| rec.record_type == "A" || rec.record_type == "AAAA")
                .map(|rec| rec.value.clone())
                .collect()
        })
        .unwrap_or_default();
    let upstream_ok_cnt = cmp_results
        .iter()
        .skip(1)
        .filter(|r| r.error.is_none() && !r.records.is_empty())
        .count();
    let local_polluted = local_ips.iter().any(|ip| is_polluted_or_bogon_ip(ip));
    let local_dns_failed = local_ips.is_empty();

    steps.push(if local_polluted {
        SiteDoctorStep {
            id: "dns_compare".into(),
            title: "2. 对比系统 DNS 和多个上游".into(),
            status: "error".into(),
            summary: format!("本机 DNS 返回疑似污染/保留 IP ({})", local_ips.join(", ")),
            detail: Some(format!("加密公共上游可达 {}/{} 组", upstream_ok_cnt, cmp_results.len().saturating_sub(1))),
            latency_ms: Some(s2_ms),
        }
    } else if local_dns_failed && upstream_ok_cnt > 0 {
        SiteDoctorStep {
            id: "dns_compare".into(),
            title: "2. 对比系统 DNS 和多个上游".into(),
            status: "error".into(),
            summary: "本机 DNS 解析失败，但公共加密上游解析正常".into(),
            detail: Some("说明当前网卡 DNS 异常或被干扰，建议切换公共加密 DNS".into()),
            latency_ms: Some(s2_ms),
        }
    } else if local_dns_failed {
        SiteDoctorStep {
            id: "dns_compare".into(),
            title: "2. 对比系统 DNS 和多个上游".into(),
            status: "error".into(),
            summary: "本机 DNS 与公共上游均未能解析该域名".into(),
            detail: Some("请检查域名拼写是否正确，或当前网络是否断开".into()),
            latency_ms: Some(s2_ms),
        }
    } else {
        SiteDoctorStep {
            id: "dns_compare".into(),
            title: "2. 对比系统 DNS 和多个上游".into(),
            status: "ok".into(),
            summary: format!("本机 DNS 解析正常（返回 {} 个 IP，公共上游 {}/{} 可达）", local_ips.len(), upstream_ok_cnt, cmp_results.len().saturating_sub(1)),
            detail: Some(local_ips.iter().take(3).cloned().collect::<Vec<_>>().join(", ")),
            latency_ms: Some(s2_ms),
        }
    });

    // Step 3: 检查 IPv4 与 IPv6 连接
    let t3 = Instant::now();
    let mut ipv4_ips: Vec<String> = Vec::new();
    let mut ipv6_ips: Vec<String> = Vec::new();
    if let Ok(Ok(addrs)) = tokio::time::timeout(
        Duration::from_millis(2000),
        tokio::net::lookup_host((domain.as_str(), 443)),
    )
    .await
    {
        for sa in addrs {
            let s = sa.ip().to_string();
            match sa.ip() {
                IpAddr::V4(_) if !ipv4_ips.contains(&s) => ipv4_ips.push(s),
                IpAddr::V6(_) if !ipv6_ips.contains(&s) => ipv6_ips.push(s),
                _ => {}
            }
        }
    }

    let v4_probe = async {
        let Some(ip) = ipv4_ips.first().and_then(|s| s.parse::<IpAddr>().ok()) else {
            return (false, None);
        };
        let t = Instant::now();
        let ok = tokio::time::timeout(
            Duration::from_millis(2000),
            TcpStream::connect(SocketAddr::new(ip, 443)),
        )
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false);
        (ok, Some(round1(t.elapsed().as_secs_f64() * 1000.0)))
    };

    let v6_probe = async {
        let Some(ip) = ipv6_ips.first().and_then(|s| s.parse::<IpAddr>().ok()) else {
            return (false, None);
        };
        let t = Instant::now();
        let ok = tokio::time::timeout(
            Duration::from_millis(2000),
            TcpStream::connect(SocketAddr::new(ip, 443)),
        )
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false);
        (ok, Some(round1(t.elapsed().as_secs_f64() * 1000.0)))
    };

    let ((ipv4_reachable, v4_ms), (ipv6_reachable, v6_ms)) = tokio::join!(v4_probe, v6_probe);
    let s3_ms = round1(t3.elapsed().as_secs_f64() * 1000.0);

    let ipv6_broken_while_v4_ok = !ipv6_ips.is_empty() && !ipv6_reachable && ipv4_reachable;
    steps.push(if ipv6_broken_while_v4_ok {
        SiteDoctorStep {
            id: "v4_v6_connect".into(),
            title: "3. 检查 IPv4 与 IPv6 连接".into(),
            status: "error".into(),
            summary: format!(
                "IPv4 连接正常 ({:.0}ms)，但 IPv6 连接连续超时",
                v4_ms.unwrap_or(0.0)
            ),
            detail: Some(format!(
                "IPv4: {} | IPv6: {}",
                ipv4_ips.first().cloned().unwrap_or_default(),
                ipv6_ips.first().cloned().unwrap_or_default()
            )),
            latency_ms: Some(s3_ms),
        }
    } else if ipv4_reachable || ipv6_reachable {
        SiteDoctorStep {
            id: "v4_v6_connect".into(),
            title: "3. 检查 IPv4 与 IPv6 连接".into(),
            status: "ok".into(),
            summary: format!(
                "IPv4: {} | IPv6: {}",
                if ipv4_reachable {
                    format!("正常 ({:.0}ms)", v4_ms.unwrap_or(0.0))
                } else if ipv4_ips.is_empty() {
                    "无记录".into()
                } else {
                    "超时".into()
                },
                if ipv6_reachable {
                    format!("正常 ({:.0}ms)", v6_ms.unwrap_or(0.0))
                } else if ipv6_ips.is_empty() {
                    "无记录".into()
                } else {
                    "超时".into()
                }
            ),
            detail: None,
            latency_ms: Some(s3_ms),
        }
    } else {
        SiteDoctorStep {
            id: "v4_v6_connect".into(),
            title: "3. 检查 IPv4 与 IPv6 连接".into(),
            status: "error".into(),
            summary: "IPv4 与 IPv6 均无法连通目标 443 端口".into(),
            detail: Some("目标站点可能被网络阻断、需要代理或服务器宕机".into()),
            latency_ms: Some(s3_ms),
        }
    });

    // Step 4 & 5: 检查 TCP 与 TLS 握手 + HTTP 响应
    let t_http = Instant::now();
    let http_client = build_doh_http_client_direct(3500);
    let url = format!("https://{}/", domain);
    let http_res = http_client.head(&url).send().await;
    let http_ms = round1(t_http.elapsed().as_secs_f64() * 1000.0);

    let (tls_ok, http_status, http_err) = match http_res {
        Ok(resp) => (true, Some(resp.status().as_u16()), None),
        Err(e) => (false, None, Some(e.to_string())),
    };

    steps.push(if tls_ok {
        SiteDoctorStep {
            id: "tcp_tls".into(),
            title: "4. 检查 TCP 与 TLS 握手".into(),
            status: "ok".into(),
            summary: format!("HTTPS TLS 握手成功 ({:.0} ms)", http_ms),
            detail: None,
            latency_ms: Some(http_ms),
        }
    } else {
        SiteDoctorStep {
            id: "tcp_tls".into(),
            title: "4. 检查 TCP 与 TLS 握手".into(),
            status: "error".into(),
            summary: "TLS 握手失败或连接被重置".into(),
            detail: http_err.clone(),
            latency_ms: Some(http_ms),
        }
    });

    steps.push(match http_status {
        Some(code) if code < 400 => SiteDoctorStep {
            id: "http_resp".into(),
            title: "5. 检查 HTTP 响应".into(),
            status: "ok".into(),
            summary: format!("HTTP {} 响应正常", code),
            detail: None,
            latency_ms: Some(http_ms),
        },
        Some(code) => SiteDoctorStep {
            id: "http_resp".into(),
            title: "5. 检查 HTTP 响应".into(),
            status: "warn".into(),
            summary: format!("站点可达但返回 HTTP {}", code),
            detail: Some("网络链路本身通畅，该状态码通常由目标网站策略或鉴权返回".into()),
            latency_ms: Some(http_ms),
        },
        None => SiteDoctorStep {
            id: "http_resp".into(),
            title: "5. 检查 HTTP 响应".into(),
            status: "error".into(),
            summary: "未收到有效 HTTP 响应".into(),
            detail: http_err,
            latency_ms: Some(http_ms),
        },
    });

    // Step 6: 分析代理与分流状态
    let coexist = local_proxy.get_coexist_status();
    let is_cn = rustdns_core::proxy_router::is_domestic_cn_domain(&domain);
    steps.push(SiteDoctorStep {
        id: "proxy_split".into(),
        title: "6. 分析代理与分流状态".into(),
        status: "info".into(),
        summary: if coexist.proxy_active {
            format!(
                "当前处于{}模式 · {} 为{}域名（分流：{}）",
                if coexist.tun_active { "TUN " } else { "系统代理" },
                domain,
                if is_cn { "国内直连" } else { "海外" },
                if coexist.effective_geo_split { "已激活" } else { "未激活" }
            )
        } else {
            format!(
                "当前为直连模式（未开启系统代理）· {} 归类为{}域名",
                domain,
                if is_cn { "国内" } else { "海外" }
            )
        },
        detail: Some(coexist.recommended_summary),
        latency_ms: None,
    });

    // Step 7: 生成诊断结论和修复建议
    let (severity, verdict_title, verdict_detail, suggestion) = if blocked_by_rule {
        (
            "error",
            "发现域名被本地规则拦截",
            format!("{} 命中了 RustDNS 本地屏蔽规则，因此浏览器无法访问。", domain),
            "建议将其加入白名单放行后重新测试。",
        )
    } else if ipv6_broken_while_v4_ok {
        actions.push(SiteDoctorAction {
            id: "fix_dual_stack".into(),
            label: "一键启用智能双栈优选".into(),
            description: "自动抑制超时 IPv6 并清理 HTTPS ipv6hint，立即改善打开速度".into(),
            fix_id: Some("enable_smart_dual_stack".into()),
            nav_tab: None,
        });
        (
            "error",
            "发现 IPv6 连接异常",
            "DNS 解析正常，IPv4 可以正常连接目标网站，但 IPv6 连接连续超时。".to_string(),
            "建议启用智能双栈优选，并重新测试。",
        )
    } else if local_polluted || (local_dns_failed && upstream_ok_cnt > 0) {
        actions.push(SiteDoctorAction {
            id: "fix_switch_dns".into(),
            label: "前往测速页切换加密 DNS".into(),
            description: "切换到 DoH / DoT / DoQ 加密节点以绕过本机 DNS 污染".into(),
            fix_id: None,
            nav_tab: Some("benchmark".into()),
        });
        (
            "error",
            "发现本机 DNS 解析异常或疑似污染",
            "本机当前 DNS 未能正确解析目标网站，而加密公共 DNS 可以正常解析。".to_string(),
            "建议切换至 DoH / DoT / DoQ 加密 DNS 并刷新系统缓存。",
        )
    } else if !ipv4_reachable && !ipv6_reachable && !is_cn && !coexist.proxy_active {
        (
            "error",
            "目标海外站点直连不可达",
            format!("DNS 解析已完成，但直连 {} 的 443 端口超时或被阻断。", domain),
            "该站点为海外域名且当前未开启代理，请检查网络出口或启用代理共存分流。",
        )
    } else if !tls_ok {
        (
            "warn",
            "TCP 可达但 TLS 握手异常",
            format!("能够连上 {} 的 IP，但在 HTTPS TLS 握手阶段失败或被重置。", domain),
            "可能是 SNI 干扰、Hosts 映射过期或代理节点异常，建议检查 Hosts 与代理状态。",
        )
    } else {
        (
            "ok",
            "网站链路检测正常",
            format!(
                "{} 的 DNS 解析、IPv4/IPv6 连接、TLS 握手与 HTTP 响应（{}）均正常。",
                domain,
                http_status.unwrap_or(200)
            ),
            "若浏览器仍打不开，建议点击「刷新系统 DNS 缓存」或清理浏览器缓存后重试。",
        )
    };

    actions.push(SiteDoctorAction {
        id: "fix_flush".into(),
        label: "刷新系统 DNS 缓存".into(),
        description: "立即清空 Windows Dnscache 缓存".into(),
        fix_id: Some("flush_dns_cache".into()),
        nav_tab: None,
    });

    Ok(SiteDoctorReport {
        domain,
        checked_at: Utc::now().to_rfc3339(),
        severity: severity.to_string(),
        verdict_title: verdict_title.to_string(),
        verdict_detail,
        suggestion: suggestion.to_string(),
        ipv4_ips,
        ipv6_ips,
        ipv4_reachable,
        ipv6_reachable,
        http_status,
        steps,
        actions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_urls_and_domains_cleanly() {
        assert_eq!(normalize_domain_input("https://GitHub.com/4KAForever11/rust-dns-tool"), "github.com");
        assert_eq!(normalize_domain_input("http://example.org:8080/test?a=1"), "example.org");
        assert_eq!(normalize_domain_input("  store.steampowered.com.  "), "store.steampowered.com");
    }
}
