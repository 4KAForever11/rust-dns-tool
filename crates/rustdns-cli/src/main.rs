use chrono::Utc;
use clap::{Parser, Subcommand};
use rustdns_core::benchmark::{run_benchmark_batch, scenario_domains};
use rustdns_core::diagnostics::{compare_resolvers, lookup_domain};
use rustdns_core::models::{
    AdapterInfo, ApplyDnsRequest, BenchmarkConfig, BenchmarkResult, DnsPreset, DnsProtocol,
    DnsSnapshot, HostsGroupKind, RecordType,
};
use rustdns_core::presets::AppStore;
use rustdns_proxy::LocalProxyManager;
use rustdns_win::{hosts_manager, port_guard, windows_net};
use std::net::IpAddr;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

#[derive(Parser, Debug)]
#[command(
    name = "rustdns",
    version,
    about = "RustDNS CLI — Windows 高性能 DNS 测速、切换、诊断、Hosts 与本地代理命令行工具",
    long_about = None
)]
struct Cli {
    /// 以机器可读的 JSON 格式输出结果
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// 列出本机网络适配器及其当前 DNS / DoH 状态
    Adapters,

    /// 列出所有内置与自定义 DNS 预设
    Presets {
        /// 按分组过滤（如 国内、海外、加密、运营商）
        #[arg(short, long)]
        group: Option<String>,
    },

    /// 并发测速 DNS 解析器（支持场景包、防缓存与 CDN 443 调度质量探测）
    Bench {
        /// 场景或预设过滤：cn / dev / game / stream / anti_pollution / all / 或预设 ID/别名（如 alidns）
        #[arg(short, long, default_value = "cn")]
        preset: String,

        /// 指定测试域名（覆盖场景默认域名）
        #[arg(short, long)]
        domain: Option<String>,

        /// 每个节点测速轮数
        #[arg(short, long, default_value_t = 3)]
        rounds: u32,

        /// 单次查询超时毫秒数
        #[arg(short, long, default_value_t = 1500)]
        timeout: u64,

        /// 随机子域防缓存冷测
        #[arg(long)]
        anti_cache: bool,

        /// 对解析结果并发探测 TCP:443 CDN 调度质量
        #[arg(long)]
        cdn: bool,

        /// 只显示排名前 N 条结果（0 表示全部）
        #[arg(long, default_value_t = 15)]
        top: usize,
    },

    /// 一键应用预设或自定义 IP 到网卡（支持别名如 alidns / dnspod / cloudflare / google）
    Apply {
        /// 预设 ID、别名（如 alidns / cloudflare / dnspod / google / quad9 / 114）或直接填主 DNS IP
        target: String,

        /// 备用 DNS IP（仅当 target 为直接 IP 时有效）
        #[arg(short, long)]
        secondary: Option<String>,

        /// 目标网卡名称（省略则自动选择当前活动主网卡）
        #[arg(short, long)]
        adapter: Option<String>,

        /// Windows 11 DoH 模板 URL（如 https://dns.alidns.com/dns-query）
        #[arg(long)]
        doh: Option<String>,

        /// DoH 严格加密模式（禁止回退明文 UDP）
        #[arg(long)]
        strict_doh: bool,

        /// 跳过切换前快照备份
        #[arg(long)]
        no_backup: bool,
    },

    /// 将指定网卡恢复为自动获取 DNS (DHCP)
    Reset {
        /// 目标网卡名称（省略则自动选择当前活动主网卡）
        #[arg(short, long)]
        adapter: Option<String>,
    },

    /// 刷新 Windows 系统 DNS 缓存
    Flush,

    /// DNS 记录查询与多解析器劫持/污染对比诊断
    Diag {
        /// 目标域名或 IP（PTR 反查）
        domain: String,

        /// 查询记录类型（A / AAAA / CNAME / MX / TXT / NS / SOA / PTR / SRV / CAA / HTTPS）
        #[arg(short = 't', long = "type", default_value = "A")]
        record_type: String,

        /// 指定上游服务器 IP 或预设别名（如 alidns / 8.8.8.8）
        #[arg(short, long)]
        server: Option<String>,

        /// 多节点并行对比（本机 vs 阿里/腾讯/Cloudflare 加密上游）
        #[arg(short, long)]
        compare: bool,

        /// EDNS Client Subnet (ECS) 子网模拟，如 221.130.33.0/24
        #[arg(long)]
        ecs: Option<String>,
    },

    /// 管理 Hosts 分组工作台（状态、应用、同步、还原）
    Hosts {
        #[command(subcommand)]
        action: HostsCmd,
    },

    /// 管理内置轻量本地 DNS 代理 (127.0.0.1:53)
    Proxy {
        #[command(subcommand)]
        action: ProxyCmd,
    },

    /// 检查本机进程画像（签名 / 厂商 / 路径）或查看已保存的应用策略
    Apps {
        /// 可选：按 PID 检查指定 Windows 进程的签名与版本信息
        #[arg(long)]
        pid: Option<u32>,
    },

    /// DNS 绕过审计与防泄漏严格锁管理
    Security {
        #[command(subcommand)]
        action: SecurityCmd,
    },

    /// 查询本地 SQLite WAL 小时级趋势观测指标（P50 / P95 / P99）
    Telemetry {
        /// 查询最近多少小时的聚合数据
        #[arg(long, default_value_t = 24)]
        hours: u32,
    },

    /// 外部代理共存适配（Clash Verge / Mihomo / v2rayN / Sing-box / 系统代理 / TUN）
    Coexist {
        #[command(subcommand)]
        action: CoexistCmd,
    },
}

#[derive(Subcommand, Debug)]
enum CoexistCmd {
    /// 检测当前系统代理、TUN 网卡、运行中的 Clash Verge / v2rayN 等客户端与共存策略
    Status,
    /// 立即按当前代理环境同步执行 Hosts 自动暂停/恢复与分流共存策略
    Sync,
    /// 手动暂停 RustDNS 托管 Hosts 恢复默认（保留分组勾选与 Docker/WSL 原生段）
    HostsSuspend,
    /// 手动恢复被代理共存暂停的托管 Hosts 分组
    HostsResume,
}

#[derive(Subcommand, Debug)]
enum SecurityCmd {
    /// 扫描当前绕过本地代理直连外部 53/853/DoH 的进程
    Audit,
    /// 查看防泄漏严格锁防火墙状态
    Status,
    /// 开启或关闭防泄漏严格锁（RustDNS_AntiLeak_* 出站规则）
    Lock {
        /// on 开启 / off 关闭并清理规则
        mode: String,
    },
}

#[derive(Subcommand, Debug)]
enum HostsCmd {
    /// 查看当前 Hosts 分组与冲突摘要
    Status,
    /// 将已启用的托管分组原子写入系统 Hosts
    Apply,
    /// 还原系统原始 Hosts 备份
    Restore,
    /// 同步所有启用的远程 Hosts 订阅（支持 ETag 增量更新）
    Sync,
}

#[derive(Subcommand, Debug)]
enum ProxyCmd {
    /// 检测 53 端口 (UDP/TCP) 占用情况与进程提示
    Check,
    /// 查看本地代理配置与崩溃恢复锁状态
    Status,
    /// 在前台启动本地 DNS 代理 (127.0.0.1:53)，按 Ctrl+C 自动还原网卡并退出
    Start {
        /// 目标网卡名称（省略则自动选择当前活动主网卡）
        #[arg(short, long)]
        adapter: Option<String>,
    },
    /// 若检测到异常退出残留锁，一键恢复原网卡 DNS 快照
    Recover,
}

fn pick_adapter(adapters: &[AdapterInfo], requested: Option<&str>) -> Result<AdapterInfo, String> {
    if let Some(name) = requested {
        if let Some(found) = adapters
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(name.trim()))
        {
            return Ok(found.clone());
        }
        return Err(format!("未找到名为「{}」的网络适配器", name));
    }
    adapters
        .iter()
        .find(|a| a.connected && !a.adapter_type.eq_ignore_ascii_case("Virtual"))
        .or_else(|| adapters.iter().find(|a| a.connected))
        .or_else(|| adapters.first())
        .cloned()
        .ok_or_else(|| "未检测到任何可用网络适配器".to_string())
}

pub fn resolve_preset_alias<'a>(presets: &'a [DnsPreset], query: &str) -> Option<&'a DnsPreset> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return None;
    }

    // Well-known ergonomic CLI aliases
    let canonical_id = match q.as_str() {
        "ali" | "alidns" | "aliyun" => Some("builtin-ali"),
        "dnspod" | "tencent" | "tx" => Some("builtin-dnspod"),
        "114" | "114dns" => Some("builtin-114"),
        "baidu" => Some("builtin-baidu"),
        "cf" | "cloudflare" | "1.1.1.1" => Some("builtin-cloudflare"),
        "google" | "gg" | "8.8.8.8" => Some("builtin-google"),
        "quad9" | "9.9.9.9" => Some("builtin-quad9"),
        "adguard" => Some("builtin-adguard"),
        "doh-ali" | "alidoh" => Some("builtin-doh-ali"),
        "doh-dnspod" | "doh-tencent" => Some("builtin-doh-dnspod"),
        "doh-cf" | "doh-cloudflare" => Some("builtin-doh-cf"),
        "doh-google" => Some("builtin-doh-google"),
        "dot-ali" => Some("builtin-dot-ali"),
        "dot-cf" => Some("builtin-dot-cf"),
        "doq-ali" => Some("builtin-doq-ali"),
        "doq-adguard" => Some("builtin-doq-adguard"),
        _ => None,
    };

    if let Some(id) = canonical_id {
        if let Some(found) = presets.iter().find(|p| p.id == id) {
            return Some(found);
        }
    }

    // Exact ID or exact name or primary IP match
    presets
        .iter()
        .find(|p| p.id.eq_ignore_ascii_case(&q) || p.name.eq_ignore_ascii_case(&q))
        .or_else(|| {
            presets
                .iter()
                .find(|p| p.id.to_ascii_lowercase().contains(&q) || p.name.to_ascii_lowercase().contains(&q))
        })
}

fn parse_record_type(raw: &str) -> RecordType {
    match raw.trim().to_ascii_uppercase().as_str() {
        "AAAA" => RecordType::Aaaa,
        "CNAME" => RecordType::Cname,
        "MX" => RecordType::Mx,
        "TXT" => RecordType::Txt,
        "NS" => RecordType::Ns,
        "SOA" => RecordType::Soa,
        "PTR" => RecordType::Ptr,
        "SRV" => RecordType::Srv,
        "CAA" => RecordType::Caa,
        "HTTPS" => RecordType::Https,
        _ => RecordType::A,
    }
}

fn proto_short(p: DnsProtocol) -> &'static str {
    match p {
        DnsProtocol::Udp => "UDP",
        DnsProtocol::Tcp => "TCP",
        DnsProtocol::Doh => "DoH",
        DnsProtocol::Dot => "DoT",
        DnsProtocol::Doq => "DoQ",
    }
}

fn print_json<T: serde::Serialize>(val: &T) {
    match serde_json::to_string_pretty(val) {
        Ok(s) => println!("{}", s),
        Err(e) => eprintln!("JSON 序列化失败: {}", e),
    }
}

fn save_backup_snapshot(store: &AppStore, adapter: &AdapterInfo, reason: String, target: Option<String>) {
    let (doh_enabled, doh_url) =
        windows_net::detect_adapter_doh_state(&adapter.guid, &adapter.ipv4_dns, &adapter.ipv6_dns);
    let (native_v4, native_v6) = windows_net::capture_native_interface_backup(&adapter.guid);
    let snap = DnsSnapshot {
        id: format!("snap-cli-{:08x}", rand::random::<u32>()),
        created_at: Utc::now().to_rfc3339(),
        adapter_name: adapter.name.clone(),
        adapter_guid: Some(adapter.guid.clone()),
        reason,
        ipv4_mode: adapter.ipv4_dns_mode,
        ipv4_dns: adapter.ipv4_dns.clone(),
        ipv6_mode: adapter.ipv6_dns_mode,
        ipv6_dns: adapter.ipv6_dns.clone(),
        doh_enabled,
        doh_url,
        target_summary: target,
        native_v4,
        native_v6,
    };
    let _ = store.add_snapshot(snap);
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let store = AppStore::new(AppStore::default_app_dir());

    match run(cli, store).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("错误: {}", err);
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli, store: AppStore) -> Result<(), String> {
    let as_json = cli.json;

    match cli.command {
        Commands::Adapters => {
            let adapters = windows_net::list_adapters()?;
            if as_json {
                print_json(&adapters);
            } else {
                println!(
                    "{:<20} {:<10} {:<8} {:<26} {:<6}",
                    "网卡名称", "状态", "模式", "当前 IPv4 DNS", "DoH"
                );
                println!("{}", "-".repeat(76));
                for a in &adapters {
                    let dns = if a.ipv4_dns.is_empty() {
                        "DHCP (自动)".to_string()
                    } else {
                        a.ipv4_dns.join(", ")
                    };
                    println!(
                        "{:<20} {:<10} {:<8} {:<26} {:<6}",
                        a.name,
                        if a.connected { "已连接" } else { "未连接" },
                        format!("{:?}", a.ipv4_dns_mode),
                        dns,
                        if a.doh_enabled { "开启" } else { "关闭" }
                    );
                }
            }
        }

        Commands::Presets { group } => {
            let mut list = store.list_all_presets();
            if let Some(g) = group {
                let low = g.trim().to_ascii_lowercase();
                list.retain(|p| p.group.to_ascii_lowercase().contains(&low));
            }
            if as_json {
                print_json(&list);
            } else {
                println!(
                    "{:<22} {:<6} {:<20} {:<24}",
                    "预设 ID", "协议", "名称", "主地址 / 端点"
                );
                println!("{}", "-".repeat(80));
                for p in &list {
                    let ep = p.doh_url.as_deref().unwrap_or(&p.primary);
                    println!(
                        "{:<22} {:<6} {:<20} {}",
                        p.id,
                        proto_short(p.protocol),
                        p.name,
                        ep
                    );
                }
            }
        }

        Commands::Bench {
            preset,
            domain,
            rounds,
            timeout,
            anti_cache,
            cdn,
            top,
        } => {
            let all = store.list_all_presets();
            let preset_arg = preset.trim().to_ascii_lowercase();

            let (scenario, targets): (String, Vec<DnsPreset>) = match preset_arg.as_str() {
                "cn" | "dev" | "game" | "stream" | "anti_pollution" => {
                    (preset_arg.clone(), all.clone())
                }
                "all" => ("cn".to_string(), all.clone()),
                _ => {
                    if let Some(found) = resolve_preset_alias(&all, &preset_arg) {
                        ("cn".to_string(), vec![found.clone()])
                    } else {
                        let matched: Vec<DnsPreset> = all
                            .iter()
                            .filter(|p| {
                                p.group.to_ascii_lowercase().contains(&preset_arg)
                                    || p.tags
                                        .iter()
                                        .any(|t| t.to_ascii_lowercase().contains(&preset_arg))
                            })
                            .cloned()
                            .collect();
                        if matched.is_empty() {
                            return Err(format!(
                                "未找到匹配的测速场景或预设「{}」（支持 cn/dev/game/stream/anti_pollution/all 或预设别名）",
                                preset
                            ));
                        }
                        ("cn".to_string(), matched)
                    }
                }
            };

            let default_domain = scenario_domains(&scenario, "")
                .first()
                .cloned()
                .unwrap_or_else(|| "www.baidu.com".to_string());

            let cfg = BenchmarkConfig {
                test_domain: domain.unwrap_or(default_domain),
                scenario,
                anti_cache,
                check_cdn_tcp443: cdn,
                rounds: rounds.clamp(1, 10) as u8,
                timeout_ms: timeout.clamp(300, 10_000),
                concurrency: 24,
                query_type: RecordType::A,
            };

            let cancel = Arc::new(AtomicBool::new(false));
            let mut results: Vec<BenchmarkResult> =
                run_benchmark_batch(targets.clone(), cfg.clone(), cancel, |_, _, _| {}).await;

            results.sort_by(|a, b| match (a.avg_ms, b.avg_ms) {
                (Some(x), Some(y)) => x.partial_cmp(&y).unwrap_or(std::cmp::Ordering::Equal),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => a.preset_id.cmp(&b.preset_id),
            });

            if top > 0 && results.len() > top {
                results.truncate(top);
            }

            if as_json {
                print_json(&serde_json::json!({
                    "config": cfg,
                    "results": results,
                }));
            } else {
                let preset_map: std::collections::HashMap<_, _> =
                    targets.iter().map(|p| (p.id.as_str(), p)).collect();
                println!(
                    "测速域名: {} | 场景: {} | 轮数: {} | 防缓存: {} | CDN探测: {}",
                    cfg.test_domain, cfg.scenario, cfg.rounds, cfg.anti_cache, cfg.check_cdn_tcp443
                );
                println!(
                    "{:<4} {:<20} {:<5} {:<18} {:>9} {:>9} {:>7} {:>10}",
                    "#", "节点名称", "协议", "主地址", "平均延迟", "最小延迟", "丢包率", "CDN TCP"
                );
                println!("{}", "-".repeat(88));
                for (i, r) in results.iter().enumerate() {
                    let p = preset_map.get(r.preset_id.as_str());
                    let name = p.map(|x| x.name.as_str()).unwrap_or(&r.preset_id);
                    let proto = p.map(|x| proto_short(x.protocol)).unwrap_or("-");
                    let primary = p.map(|x| x.primary.as_str()).unwrap_or("-");
                    let avg = r
                        .avg_ms
                        .map(|v| format!("{:.1} ms", v))
                        .unwrap_or_else(|| "超时".to_string());
                    let min = r
                        .min_ms
                        .map(|v| format!("{:.1} ms", v))
                        .unwrap_or_else(|| "-".to_string());
                    let cdn_ms = r
                        .cdn_tcp_ms
                        .map(|v| format!("{:.1} ms", v))
                        .unwrap_or_else(|| "-".to_string());
                    println!(
                        "{:<4} {:<20} {:<5} {:<18} {:>9} {:>9} {:>6.0}% {:>10}",
                        i + 1,
                        name,
                        proto,
                        primary,
                        avg,
                        min,
                        r.loss_percent,
                        cdn_ms
                    );
                }
            }
        }

        Commands::Apply {
            target,
            secondary,
            adapter,
            doh,
            strict_doh,
            no_backup,
        } => {
            if !windows_net::is_admin() {
                return Err("修改网卡 DNS 需要管理员权限，请以管理员身份运行终端".to_string());
            }
            let adapters = windows_net::list_adapters()?;
            let chosen_adapter = pick_adapter(&adapters, adapter.as_deref())?;
            let presets = store.list_all_presets();

            let req = if let Some(p) = resolve_preset_alias(&presets, &target) {
                let is_pure_v6 = p.primary.contains(':');
                let has_v6 = is_pure_v6 || p.ipv6_primary.is_some();
                let is_doh = p.protocol == DnsProtocol::Doh && p.doh_url.is_some();
                ApplyDnsRequest {
                    adapter_name: chosen_adapter.name.clone(),
                    ipv4_primary: if is_pure_v6 {
                        None
                    } else {
                        Some(p.primary.clone())
                    },
                    ipv4_secondary: if is_pure_v6 { None } else { p.secondary.clone() },
                    ipv6_primary: if is_pure_v6 {
                        Some(p.primary.clone())
                    } else {
                        p.ipv6_primary.clone()
                    },
                    ipv6_secondary: if is_pure_v6 {
                        p.secondary.clone()
                    } else {
                        p.ipv6_secondary.clone()
                    },
                    ipv4_reset_dhcp: false,
                    ipv6_reset_dhcp: !has_v6
                        && chosen_adapter.ipv6_dns_mode == rustdns_core::models::DnsMode::Static,
                    doh_url: doh.or_else(|| if is_doh { p.doh_url.clone() } else { None }),
                    doh_allow_fallback: Some(!strict_doh),
                    clear_doh_ips: if !is_doh && chosen_adapter.doh_enabled {
                        chosen_adapter
                            .ipv4_dns
                            .iter()
                            .chain(chosen_adapter.ipv6_dns.iter())
                            .cloned()
                            .collect()
                    } else {
                        Vec::new()
                    },
                    label: p.name.clone(),
                }
            } else if target.trim().parse::<IpAddr>().is_ok() {
                let is_v6 = target.contains(':');
                ApplyDnsRequest {
                    adapter_name: chosen_adapter.name.clone(),
                    ipv4_primary: if is_v6 { None } else { Some(target.trim().to_string()) },
                    ipv4_secondary: if is_v6 { None } else { secondary.clone() },
                    ipv6_primary: if is_v6 { Some(target.trim().to_string()) } else { None },
                    ipv6_secondary: if is_v6 { secondary.clone() } else { None },
                    ipv4_reset_dhcp: false,
                    ipv6_reset_dhcp: !is_v6
                        && chosen_adapter.ipv6_dns_mode == rustdns_core::models::DnsMode::Static,
                    doh_url: doh,
                    doh_allow_fallback: Some(!strict_doh),
                    clear_doh_ips: Vec::new(),
                    label: format!("CLI 自定义 ({})", target.trim()),
                }
            } else {
                return Err(format!(
                    "无法识别的目标「{}」，请输入预设 ID/别名（如 alidns / cloudflare / dnspod）或合法 IP",
                    target
                ));
            };

            if !no_backup {
                save_backup_snapshot(
                    &store,
                    &chosen_adapter,
                    format!("CLI 切换至 {} 前自动备份", req.label),
                    Some(req.label.clone()),
                );
            }

            let outcome = windows_net::apply_dns(&req)?;
            if outcome.ok {
                let _ = windows_net::flush_dns_cache();
            }
            if as_json {
                print_json(&outcome);
            } else {
                println!("{}", outcome.message);
                if let Some(d) = &outcome.detail {
                    println!("{}", d);
                }
            }
            if !outcome.ok {
                return Err(outcome.message);
            }
        }

        Commands::Reset { adapter } => {
            if !windows_net::is_admin() {
                return Err("恢复 DHCP 需要管理员权限，请以管理员身份运行终端".to_string());
            }
            let adapters = windows_net::list_adapters()?;
            let chosen_adapter = pick_adapter(&adapters, adapter.as_deref())?;
            save_backup_snapshot(
                &store,
                &chosen_adapter,
                "CLI 恢复 DHCP 前自动备份".to_string(),
                Some("DHCP 自动获取".to_string()),
            );
            let outcome = windows_net::reset_dns(&chosen_adapter.name)?;
            if outcome.ok {
                let _ = windows_net::flush_dns_cache();
            }
            if as_json {
                print_json(&outcome);
            } else {
                println!("{}", outcome.message);
            }
            if !outcome.ok {
                return Err(outcome.message);
            }
        }

        Commands::Flush => {
            let outcome = windows_net::flush_dns_cache()?;
            if as_json {
                print_json(&outcome);
            } else {
                println!("{}", outcome.message);
            }
            if !outcome.ok {
                return Err(outcome.message);
            }
        }

        Commands::Diag {
            domain,
            record_type,
            server,
            compare,
            ecs,
        } => {
            let rtype = parse_record_type(&record_type);
            let hosts_match = hosts_manager::lookup_hosts_takeover(&store, &domain);

            if compare {
                let adapters = windows_net::list_adapters().unwrap_or_default();
                let local_ip = pick_adapter(&adapters, None)
                    .ok()
                    .and_then(|a| a.ipv4_dns.first().cloned());
                let results = compare_resolvers(&domain, rtype, local_ip, ecs, 3000).await;
                if as_json {
                    print_json(&serde_json::json!({
                        "domain": domain,
                        "recordType": rtype,
                        "hostsMatch": hosts_match,
                        "results": results,
                    }));
                } else {
                    if let Some(hm) = &hosts_match {
                        println!(
                            "[提示] 域名已被本机 Hosts 接管 -> {} (来源: {})",
                            hm.ip, hm.group_name
                        );
                    }
                    for r in &results {
                        let ans = if let Some(err) = &r.error {
                            format!("ERROR: {}", err)
                        } else if r.records.is_empty() {
                            r.rcode.clone()
                        } else {
                            r.records
                                .iter()
                                .map(|rec| format!("{} (TTL {}s)", rec.value, rec.ttl))
                                .collect::<Vec<_>>()
                                .join(", ")
                        };
                        let lat = r
                            .latency_ms
                            .map(|v| format!("{:>7.1} ms", v))
                            .unwrap_or_else(|| "     超时".to_string());
                        println!("{:<20} {}  [{}]  {}", r.server_label, lat, r.rcode, ans);
                    }
                }
            } else {
                let presets = store.list_all_presets();
                let (srv_addr, srv_label, proto, sni) = if let Some(s) = server {
                    if let Some(p) = resolve_preset_alias(&presets, &s) {
                        let endpoint = p
                            .doh_url
                            .clone()
                            .unwrap_or_else(|| p.primary.clone());
                        (endpoint, p.name.clone(), p.protocol, p.tls_server_name.clone())
                    } else {
                        (s.clone(), s, DnsProtocol::Udp, None)
                    }
                } else {
                    let adapters = windows_net::list_adapters().unwrap_or_default();
                    let local = pick_adapter(&adapters, None)
                        .ok()
                        .and_then(|a| a.ipv4_dns.first().cloned())
                        .unwrap_or_else(|| "223.5.5.5".to_string());
                    (local.clone(), format!("系统当前 ({})", local), DnsProtocol::Udp, None)
                };

                let res = lookup_domain(
                    &domain,
                    rtype,
                    &srv_addr,
                    &srv_label,
                    proto,
                    sni.as_deref(),
                    ecs.as_deref(),
                    3000,
                )
                .await;

                if as_json {
                    print_json(&serde_json::json!({
                        "hostsMatch": hosts_match,
                        "result": res,
                    }));
                } else {
                    if let Some(hm) = &hosts_match {
                        println!(
                            "[提示] 域名已被本机 Hosts 接管 -> {} (来源: {})",
                            hm.ip, hm.group_name
                        );
                    }
                    let lat = res
                        .latency_ms
                        .map(|v| format!("{:.1} ms", v))
                        .unwrap_or_else(|| "超时".to_string());
                    println!(
                        "服务器: {} ({}) | 状态: {} | 耗时: {}",
                        res.server_label, res.server, res.rcode, lat
                    );
                    if let Some(err) = &res.error {
                        return Err(err.clone());
                    }
                    for rec in &res.records {
                        println!("  {:<28} {:<6} {:>6}s  {}", rec.name, rec.record_type, rec.ttl, rec.value);
                    }
                }
            }
        }

        Commands::Hosts { action } => match action {
            HostsCmd::Status => {
                let wb = hosts_manager::get_workbench_state(&store);
                if as_json {
                    print_json(&wb);
                } else {
                    println!(
                        "Hosts 路径: {} | 生效规则: {} 条 | 冲突: {} 项 | 原始备份: {}",
                        wb.hosts_path,
                        wb.active_entry_count,
                        wb.conflicts.len(),
                        if wb.has_original_backup { "已就绪" } else { "未创建" }
                    );
                    for g in &wb.groups {
                        let count = hosts_manager::parse_and_validate_hosts(&g.content).0.len();
                        println!(
                            "  [{}] P{} {:<22} ({:?}) 规则 {} 条",
                            if g.enabled { "启用" } else { "停用" },
                            g.priority,
                            g.name,
                            g.kind,
                            count
                        );
                    }
                }
            }
            HostsCmd::Apply => {
                let outcome = hosts_manager::apply_hosts_to_system(&store)?;
                if as_json {
                    print_json(&outcome);
                } else {
                    println!("{}", outcome.message);
                }
                if !outcome.ok {
                    return Err(outcome.message);
                }
            }
            HostsCmd::Restore => {
                let outcome = hosts_manager::restore_original_hosts(&store)?;
                if as_json {
                    print_json(&outcome);
                } else {
                    println!("{}", outcome.message);
                }
                if !outcome.ok {
                    return Err(outcome.message);
                }
            }
            HostsCmd::Sync => {
                let groups = hosts_manager::load_groups(&store);
                let mut outcomes = Vec::new();
                for g in groups
                    .into_iter()
                    .filter(|g| g.enabled && g.kind == HostsGroupKind::Remote)
                {
                    if let Ok(o) = hosts_manager::sync_remote_group(&store, &g.id).await {
                        outcomes.push(o);
                    }
                }
                if as_json {
                    print_json(&outcomes);
                } else if outcomes.is_empty() {
                    println!("当前没有已启用的远程 Hosts 订阅分组");
                } else {
                    for o in &outcomes {
                        println!("[{}] {}: {}", o.status, o.group.name, o.message);
                    }
                }
            }
        },

        Commands::Proxy { action } => {
            let mgr = LocalProxyManager::new(store.clone());
            match action {
                ProxyCmd::Check => {
                    let check = port_guard::check_port_availability(53);
                    if as_json {
                        print_json(&check);
                    } else {
                        println!("{}", check.message);
                        for c in &check.conflicts {
                            println!(
                                "  {} {}:{} -> {} (PID {}) {}",
                                c.protocol,
                                c.local_addr,
                                c.port,
                                c.process_name,
                                c.pid,
                                c.hint.as_deref().unwrap_or("")
                            );
                        }
                    }
                }
                ProxyCmd::Status => {
                    let status = mgr.get_status();
                    if as_json {
                        print_json(&status);
                    } else {
                        println!(
                            "监听地址: {} | 运行状态: {} | 主上游: {} | 异常锁: {}",
                            status.listen_addr,
                            if status.running { "运行中" } else { "未运行" },
                            status.active_primary_label,
                            status
                                .stale_recovery_lock
                                .as_ref()
                                .map(|l| format!("存在 ({})", l.adapter_name))
                                .unwrap_or_else(|| "无".to_string())
                        );
                    }
                }
                ProxyCmd::Start { adapter } => {
                    let adapters = windows_net::list_adapters()?;
                    let chosen = pick_adapter(&adapters, adapter.as_deref())?;
                    let outcome = mgr.start(chosen.name.clone(), None).await?;
                    if !outcome.ok {
                        return Err(outcome.message);
                    }
                    println!("{}", outcome.message);
                    println!("本地 DNS 代理正在前台运行 (127.0.0.1:53)，按 Ctrl+C 安全停止并还原网卡 DNS…");
                    let _ = tokio::signal::ctrl_c().await;
                    println!("\n正在停止代理并还原网卡配置…");
                    match mgr.stop().await {
                        Ok(stop_res) => println!("{}", stop_res.message),
                        Err(e) => eprintln!("停止代理失败: {}", e),
                    }
                }
                ProxyCmd::Recover => {
                    let outcome = mgr.recover_stale_lock().await?;
                    if as_json {
                        print_json(&outcome);
                    } else {
                        println!("{}", outcome.message);
                    }
                    if !outcome.ok {
                        return Err(outcome.message);
                    }
                }
            }
        }

        Commands::Apps { pid } => {
            let mgr = LocalProxyManager::new(store.clone());
            if let Some(target_pid) = pid {
                let prof = mgr.inspect_process(target_pid);
                if as_json {
                    print_json(&prof);
                } else {
                    println!(
                        "进程: {} (PID {}) | 签名: {} | 签发者: {} | 公司: {}",
                        prof.name,
                        prof.pid,
                        if prof.signed { "已签名" } else { "未签名" },
                        prof.signer.as_deref().unwrap_or("—"),
                        prof.company.as_deref().unwrap_or("—")
                    );
                    if let Some(p) = &prof.exe_path {
                        println!("路径: {}", p);
                    }
                }
            } else {
                let profiles = mgr.get_app_profiles();
                if as_json {
                    print_json(&profiles);
                } else if profiles.is_empty() {
                    println!("暂无已保存的应用策略或运行中进程画像（可通过 `rustdns apps --pid <PID>` 检查任意进程）");
                } else {
                    for app in &profiles {
                        println!(
                            "{:<22} 请求 {:>5} | 拦截 {:>4} | 屏蔽追踪: {} | 专属上游: {}",
                            app.name,
                            app.total_queries,
                            app.blocked_queries,
                            app.policy.block_trackers,
                            app.policy.custom_upstream_preset_id.as_deref().unwrap_or("默认")
                        );
                    }
                }
            }
        }

        Commands::Security { action } => {
            let mgr = LocalProxyManager::new(store.clone());
            match action {
                SecurityCmd::Audit => {
                    let findings = mgr.scan_dns_bypass();
                    if as_json {
                        print_json(&findings);
                    } else if findings.is_empty() {
                        println!("未发现绕过本地代理直连外部 53/853/DoH 的活跃进程");
                    } else {
                        println!("检测到 {} 条疑似 DNS 绕过连接：", findings.len());
                        for f in &findings {
                            println!(
                                "  {:<22} (PID {:>6})  {:<8} {}:{}  {}",
                                f.process_name,
                                f.pid,
                                f.protocol,
                                f.remote_addr,
                                f.remote_port,
                                f.provider_hint.as_deref().unwrap_or("")
                            );
                        }
                    }
                }
                SecurityCmd::Status => {
                    let st = mgr.get_anti_leak_status();
                    if as_json {
                        print_json(&st);
                    } else {
                        println!("{}", st.message);
                    }
                }
                SecurityCmd::Lock { mode } => {
                    let enable = matches!(mode.trim().to_ascii_lowercase().as_str(), "on" | "enable" | "true" | "1");
                    let out = mgr.set_anti_leak_lock(enable)?;
                    if as_json {
                        print_json(&out);
                    } else {
                        println!("{}", out.message);
                    }
                    if !out.ok {
                        return Err(out.message);
                    }
                }
            }
        }

        Commands::Telemetry { hours } => {
            let mgr = LocalProxyManager::new(store.clone());
            let stats = mgr.get_telemetry_db_stats()?;
            let points = mgr.get_hourly_metrics(hours)?;
            if as_json {
                print_json(&serde_json::json!({
                    "dbStats": stats,
                    "hourlyMetrics": points,
                }));
            } else {
                println!(
                    "SQLite WAL 路径: {} | 总明细: {} 条 | 体积: {:.1} KB",
                    stats.db_path,
                    stats.total_events,
                    stats.db_size_bytes as f64 / 1024.0
                );
                if points.is_empty() {
                    println!("尚无小时级聚合观测数据（启动本地代理后自动每 2 秒批量落盘）");
                } else {
                    println!(
                        "{:<18} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8}",
                        "小时窗口", "总请求", "缓存", "拦截", "P50 ms", "P95 ms", "P99 ms"
                    );
                    println!("{}", "-".repeat(74));
                    for p in &points {
                        println!(
                            "{:<18} {:>8} {:>8} {:>8} {:>8.1} {:>8.1} {:>8.1}",
                            p.hour_bucket,
                            p.total_queries,
                            p.cache_hits,
                            p.blocked_queries,
                            p.p50_ms,
                            p.p95_ms,
                            p.p99_ms
                        );
                    }
                }
            }
        }

        Commands::Coexist { action } => {
            let mgr = LocalProxyManager::new(store.clone());
            match action {
                CoexistCmd::Status => {
                    let st = mgr.get_coexist_status();
                    if as_json {
                        print_json(&st);
                    } else {
                        println!(
                            "代理共存模式: {} | 系统代理: {} | TUN 虚拟网卡: {}",
                            st.mode,
                            st.system_proxy.as_deref().unwrap_or("未开启"),
                            if st.tun_active {
                                st.tun_adapters.join(", ")
                            } else {
                                "未开启".to_string()
                            }
                        );
                        if !st.detected_clients.is_empty() {
                            let names: Vec<String> = st
                                .detected_clients
                                .iter()
                                .map(|c| format!("{} ({}, PID {})", c.display_name, c.process_name, c.pid))
                                .collect();
                            println!("识别到的代理客户端: {}", names.join(" | "));
                        }
                        println!(
                            "受管 Hosts 状态: {} | 国内外 DNS 分流: {} | 海外 DoH 经代理转发: {}",
                            if st.hosts_suspended {
                                format!(
                                    "已暂停恢复默认 ({})",
                                    st.hosts_suspended_reason.as_deref().unwrap_or("代理共存")
                                )
                            } else {
                                "正常托管".to_string()
                            },
                            if st.effective_geo_split { "已激活" } else { "关闭" },
                            if st.global_doh_proxied { "已启用" } else { "未启用" }
                        );
                        println!("建议策略: {}", st.recommended_summary);
                    }
                }
                CoexistCmd::Sync => {
                    let (st, msg, _, _) = mgr.sync_coexistence().await;
                    if as_json {
                        print_json(&serde_json::json!({
                            "status": st,
                            "actionMessage": msg,
                        }));
                    } else {
                        println!(
                            "{}",
                            msg.unwrap_or_else(|| format!("代理共存状态已同步：{}", st.recommended_summary))
                        );
                    }
                }
                CoexistCmd::HostsSuspend => {
                    let out = hosts_manager::suspend_managed_hosts_for_proxy(
                        &store,
                        "CLI 手动暂停托管 Hosts 适配代理",
                    )?;
                    if as_json {
                        print_json(&out);
                    } else {
                        println!("{}", out.message);
                    }
                    if !out.ok {
                        return Err(out.message);
                    }
                }
                CoexistCmd::HostsResume => {
                    let out = hosts_manager::resume_managed_hosts_after_proxy(&store)?;
                    if as_json {
                        print_json(&out);
                    } else {
                        println!("{}", out.message);
                    }
                    if !out.ok {
                        return Err(out.message);
                    }
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustdns_core::presets::builtin_presets;

    #[test]
    fn parses_key_cli_commands_and_flags() {
        let c1 = Cli::try_parse_from(["rustdns", "bench", "--preset", "cn", "--json"]).unwrap();
        assert!(c1.json);
        assert!(matches!(c1.command, Commands::Bench { preset, .. } if preset == "cn"));

        let c2 = Cli::try_parse_from(["rustdns", "apply", "alidns"]).unwrap();
        assert!(matches!(c2.command, Commands::Apply { target, .. } if target == "alidns"));

        let c3 = Cli::try_parse_from(["rustdns", "flush", "--json"]).unwrap();
        assert!(c3.json);
        assert!(matches!(c3.command, Commands::Flush));
    }

    #[test]
    fn resolves_friendly_cli_preset_aliases() {
        let presets = builtin_presets();
        assert_eq!(
            resolve_preset_alias(&presets, "alidns").map(|p| p.id.as_str()),
            Some("builtin-ali")
        );
        assert_eq!(
            resolve_preset_alias(&presets, "cloudflare").map(|p| p.id.as_str()),
            Some("builtin-cloudflare")
        );
        assert_eq!(
            resolve_preset_alias(&presets, "dnspod").map(|p| p.id.as_str()),
            Some("builtin-dnspod")
        );
        assert_eq!(
            resolve_preset_alias(&presets, "doq-ali").map(|p| p.id.as_str()),
            Some("builtin-doq-ali")
        );
    }
}
