pub use rustdns_core::proxy_cache as cache;
pub use rustdns_core::proxy_packet as packet;
pub use rustdns_core::proxy_router as router;
pub use rustdns_win::port_guard;

use cache::{CacheLookup, OptimisticDnsCache};
use chrono::Utc;
use packet::{
    build_blocked_response, build_servfail_response, build_static_answer_response,
    extract_response_summary, parse_incoming_query, rewrite_response_txid_and_ttl,
};
use router::{
    decide_upstream_route, forward_to_upstream, forward_with_hedged_race, is_blocked_domain,
    ResolvedUpstream, RouteDecision,
};
use rustdns_core::benchmark::build_doh_http_client;
use rustdns_core::dns_protocol::query_udp;
use rustdns_core::models::{
    ApplyDnsRequest, DnsMode, DnsPreset, DnsProtocol, DnsSnapshot, LocalProxyConfig,
    LocalProxyStatus, OperationOutcome, PortCheckResult, ProxyActiveLock, ProxyQueryLogEntry,
    ProxyStats, RecordType,
};
use rustdns_core::presets::AppStore;
use rustdns_win::{hosts_manager, windows_net};
use std::collections::VecDeque;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyLogBatch {
    pub entries: Vec<ProxyQueryLogEntry>,
    pub stats: ProxyStats,
}

pub type ProxyLogCallback = Arc<dyn Fn(ProxyLogBatch) + Send + Sync>;

const MAX_LOG_ENTRIES: usize = 2000;
const LOG_FLUSH_INTERVAL_MS: u64 = 180;

fn proxy_config_path(store: &AppStore) -> PathBuf {
    store.base_dir.join("proxy_config.json")
}

pub fn load_proxy_config(store: &AppStore) -> LocalProxyConfig {
    fs::read_to_string(proxy_config_path(store))
        .ok()
        .and_then(|s| serde_json::from_str::<LocalProxyConfig>(&s).ok())
        .unwrap_or_default()
}

pub fn save_proxy_config(
    store: &AppStore,
    config: &LocalProxyConfig,
) -> Result<LocalProxyConfig, String> {
    fs::create_dir_all(&store.base_dir).map_err(|e| format!("无法创建配置目录: {}", e))?;
    let json = serde_json::to_string_pretty(config)
        .map_err(|e| format!("序列化本地代理配置失败: {}", e))?;
    fs::write(proxy_config_path(store), json)
        .map_err(|e| format!("保存本地代理配置失败: {}", e))?;
    Ok(config.clone())
}

struct LiveRuntime {
    store: AppStore,
    config: Mutex<LocalProxyConfig>,
    presets: Mutex<Vec<DnsPreset>>,
    dhcp_upstream: Mutex<Option<ResolvedUpstream>>,
    hosts_text_cache: Mutex<(String, Instant)>,
    http_client: reqwest::Client,
    cache: Mutex<OptimisticDnsCache>,
    logs: Mutex<VecDeque<ProxyQueryLogEntry>>,
    pending_batch: Mutex<Vec<ProxyQueryLogEntry>>,
    log_seq: AtomicU64,
    total_queries: AtomicU64,
    cache_hits: AtomicU64,
    stale_hits: AtomicU64,
    blocked_queries: AtomicU64,
    hosts_overrides: AtomicU64,
    upstream_errors: AtomicU64,
    hedged_wins: AtomicU64,
    latency_sum_x10: AtomicU64,
}

impl LiveRuntime {
    fn new(store: AppStore, config: LocalProxyConfig, dhcp_ip: Option<String>) -> Self {
        let presets = store.list_all_presets();
        let dhcp_up = dhcp_ip.as_deref().and_then(ResolvedUpstream::from_dhcp_ip);
        let hosts_raw = fs::read_to_string(hosts_manager::system_hosts_path()).unwrap_or_default();

        Self {
            store,
            config: Mutex::new(config),
            presets: Mutex::new(presets),
            dhcp_upstream: Mutex::new(dhcp_up),
            hosts_text_cache: Mutex::new((hosts_raw, Instant::now())),
            http_client: build_doh_http_client(3000),
            cache: Mutex::new(OptimisticDnsCache::new()),
            logs: Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES)),
            pending_batch: Mutex::new(Vec::with_capacity(64)),
            log_seq: AtomicU64::new(1),
            total_queries: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            stale_hits: AtomicU64::new(0),
            blocked_queries: AtomicU64::new(0),
            hosts_overrides: AtomicU64::new(0),
            upstream_errors: AtomicU64::new(0),
            hedged_wins: AtomicU64::new(0),
            latency_sum_x10: AtomicU64::new(0),
        }
    }

    fn record_log(&self, entry: ProxyQueryLogEntry) {
        self.total_queries.fetch_add(1, Ordering::Relaxed);
        let lat_x10 = (entry.latency_ms * 10.0).round().max(0.0) as u64;
        self.latency_sum_x10.fetch_add(lat_x10, Ordering::Relaxed);

        if let Ok(mut ring) = self.logs.lock() {
            if ring.len() >= MAX_LOG_ENTRIES {
                ring.pop_front();
            }
            ring.push_back(entry.clone());
        }
        if let Ok(mut pending) = self.pending_batch.lock() {
            pending.push(entry);
        }
    }

    fn snapshot_stats(&self) -> ProxyStats {
        let total = self.total_queries.load(Ordering::Relaxed);
        let sum_x10 = self.latency_sum_x10.load(Ordering::Relaxed);
        let avg_latency_ms = if total > 0 {
            ((sum_x10 as f64 / 10.0) / (total as f64) * 10.0).round() / 10.0
        } else {
            0.0
        };
        let cache_entries = self.cache.lock().map(|c| c.len()).unwrap_or(0);

        ProxyStats {
            total_queries: total,
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            stale_hits: self.stale_hits.load(Ordering::Relaxed),
            blocked_queries: self.blocked_queries.load(Ordering::Relaxed),
            hosts_overrides: self.hosts_overrides.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            hedged_wins: self.hedged_wins.load(Ordering::Relaxed),
            cache_entries,
            avg_latency_ms,
        }
    }

    fn resolve_configured_upstreams(
        &self,
        cfg: &LocalProxyConfig,
        presets: &[DnsPreset],
    ) -> (
        ResolvedUpstream,
        Option<ResolvedUpstream>,
        Option<ResolvedUpstream>,
    ) {
        let fallback_primary = ResolvedUpstream {
            label: "阿里 AliDNS DoH (DoH)".to_string(),
            protocol: DnsProtocol::Doh,
            ip: Some(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))),
            doh_url: Some("https://dns.alidns.com/dns-query".to_string()),
            sni: Some("dns.alidns.com".to_string()),
        };

        let primary = presets
            .iter()
            .find(|p| p.id == cfg.primary_preset_id)
            .and_then(ResolvedUpstream::from_preset)
            .unwrap_or(fallback_primary);

        let secondary = cfg
            .secondary_preset_id
            .as_deref()
            .and_then(|id| presets.iter().find(|p| p.id == id))
            .and_then(ResolvedUpstream::from_preset);

        let global = cfg
            .global_preset_id
            .as_deref()
            .and_then(|id| presets.iter().find(|p| p.id == id))
            .and_then(ResolvedUpstream::from_preset);

        (primary, secondary, global)
    }

    fn lookup_hosts_ip(&self, domain: &str) -> Option<(IpAddr, String)> {
        let live_hosts = {
            let mut guard = self.hosts_text_cache.lock().ok()?;
            if guard.1.elapsed() > Duration::from_secs(3) {
                let fresh =
                    fs::read_to_string(hosts_manager::system_hosts_path()).unwrap_or_default();
                guard.0 = fresh;
                guard.1 = Instant::now();
            }
            guard.0.clone()
        };
        let groups = hosts_manager::load_groups(&self.store);
        let matched = hosts_manager::lookup_hosts_takeover_in_text(domain, &live_hosts, &groups)?;
        let ip = matched.ip.parse::<IpAddr>().ok()?;
        Some((ip, matched.group_name))
    }

    async fn process_dns_query(self: &Arc<Self>, raw_query: &[u8]) -> Vec<u8> {
        let started = Instant::now();
        let Ok(query) = parse_incoming_query(raw_query) else {
            return Vec::new();
        };

        let cfg = self
            .config
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let presets = self
            .presets
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let dhcp_up = self.dhcp_upstream.lock().ok().and_then(|g| g.clone());

        // ── Stage 1: Static Blocklist & Hosts Override (< 0.1ms) ──
        if is_blocked_domain(&query.qname, &cfg.block_rules) {
            let (pkt, rcode, answers) = build_blocked_response(&query, cfg.block_mode);
            self.blocked_queries.fetch_add(1, Ordering::Relaxed);
            self.record_log(ProxyQueryLogEntry {
                id: self.log_seq.fetch_add(1, Ordering::Relaxed),
                timestamp: Utc::now().to_rfc3339(),
                domain: query.qname,
                qtype: query.qtype_name,
                upstream: "本地拦截规则".to_string(),
                action: "block".to_string(),
                rcode: rcode.to_string(),
                latency_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
                answers,
            });
            return pkt;
        }

        if cfg.enable_hosts_override && (query.qtype == 1 || query.qtype == 28) {
            if let Some((ip, grp_name)) = self.lookup_hosts_ip(&query.qname) {
                let pkt = build_static_answer_response(&query, ip, 60);
                self.hosts_overrides.fetch_add(1, Ordering::Relaxed);
                let ans = if (query.qtype == 1 && ip.is_ipv4()) || (query.qtype == 28 && ip.is_ipv6()) {
                    vec![ip.to_string()]
                } else {
                    Vec::new()
                };
                self.record_log(ProxyQueryLogEntry {
                    id: self.log_seq.fetch_add(1, Ordering::Relaxed),
                    timestamp: Utc::now().to_rfc3339(),
                    domain: query.qname,
                    qtype: query.qtype_name,
                    upstream: format!("Hosts [{}]", grp_name),
                    action: "hosts".to_string(),
                    rcode: "NOERROR".to_string(),
                    latency_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
                    answers: ans,
                });
                return pkt;
            }
        }

        // ── Stage 2: In-Memory Optimistic Cache (Fresh + Stale-While-Revalidate) ──
        if cfg.cache_enabled {
            let lookup = self
                .cache
                .lock()
                .map(|mut c| c.lookup(&query.qname, query.qtype, cfg.stale_grace_secs))
                .unwrap_or(CacheLookup::Miss);

            match lookup {
                CacheLookup::Fresh {
                    raw_wire,
                    elapsed_secs,
                    rcode_name,
                    answers,
                    upstream_label,
                } => {
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    let resp = rewrite_response_txid_and_ttl(&raw_wire, query.txid, elapsed_secs, None);
                    self.record_log(ProxyQueryLogEntry {
                        id: self.log_seq.fetch_add(1, Ordering::Relaxed),
                        timestamp: Utc::now().to_rfc3339(),
                        domain: query.qname,
                        qtype: query.qtype_name,
                        upstream: format!("缓存 ({})", upstream_label),
                        action: "cache".to_string(),
                        rcode: rcode_name,
                        latency_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
                        answers,
                    });
                    return resp;
                }
                CacheLookup::StaleGrace {
                    raw_wire,
                    rcode_name,
                    answers,
                    upstream_label,
                    should_refresh_bg,
                } => {
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    self.stale_hits.fetch_add(1, Ordering::Relaxed);
                    let resp = rewrite_response_txid_and_ttl(&raw_wire, query.txid, 0, Some(30));

                    if should_refresh_bg {
                        let rt_bg = Arc::clone(self);
                        let q_bytes_bg = raw_query.to_vec();
                        let dom_bg = query.qname.clone();
                        let qt_bg = query.qtype;
                        tokio::spawn(async move {
                            let _ = rt_bg
                                .resolve_via_upstream(&q_bytes_bg, &dom_bg, qt_bg, true)
                                .await;
                            if let Ok(mut c) = rt_bg.cache.lock() {
                                c.finish_bg_refresh(&dom_bg, qt_bg);
                            }
                        });
                    }

                    self.record_log(ProxyQueryLogEntry {
                        id: self.log_seq.fetch_add(1, Ordering::Relaxed),
                        timestamp: Utc::now().to_rfc3339(),
                        domain: query.qname,
                        qtype: query.qtype_name,
                        upstream: format!("乐观缓存 · 后台刷新 ({})", upstream_label),
                        action: "stale_cache".to_string(),
                        rcode: rcode_name,
                        latency_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
                        answers,
                    });
                    return resp;
                }
                CacheLookup::Miss => {}
            }
        }

        // ── Stages 3 & 4: Domain Split Routing + Hedged Upstream Racing ──
        let _ = (presets, dhcp_up);
        match self
            .resolve_via_upstream(raw_query, &query.qname, query.qtype, false)
            .await
        {
            Ok((raw_resp, upstream_label, rcode_name, answers)) => {
                let final_resp = rewrite_response_txid_and_ttl(&raw_resp, query.txid, 0, None);
                self.record_log(ProxyQueryLogEntry {
                    id: self.log_seq.fetch_add(1, Ordering::Relaxed),
                    timestamp: Utc::now().to_rfc3339(),
                    domain: query.qname,
                    qtype: query.qtype_name,
                    upstream: upstream_label,
                    action: "proxy".to_string(),
                    rcode: rcode_name,
                    latency_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
                    answers,
                });
                final_resp
            }
            Err(err_msg) => {
                self.upstream_errors.fetch_add(1, Ordering::Relaxed);
                self.record_log(ProxyQueryLogEntry {
                    id: self.log_seq.fetch_add(1, Ordering::Relaxed),
                    timestamp: Utc::now().to_rfc3339(),
                    domain: query.qname.clone(),
                    qtype: query.qtype_name.clone(),
                    upstream: err_msg,
                    action: "error".to_string(),
                    rcode: "SERVFAIL".to_string(),
                    latency_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
                    answers: Vec::new(),
                });
                build_servfail_response(&query)
            }
        }
    }

    async fn resolve_via_upstream(
        &self,
        raw_query: &[u8],
        domain: &str,
        qtype: u16,
        is_bg_refresh: bool,
    ) -> Result<(Vec<u8>, String, String, Vec<String>), String> {
        let cfg = self
            .config
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let presets = self
            .presets
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let dhcp_up = self.dhcp_upstream.lock().ok().and_then(|g| g.clone());
        let (primary, secondary, global) = self.resolve_configured_upstreams(&cfg, &presets);

        let route = decide_upstream_route(
            domain,
            &cfg,
            &presets,
            dhcp_up.as_ref(),
            &primary,
            secondary.as_ref(),
            global.as_ref(),
        );

        let timeout = Duration::from_millis(3000);
        let (raw_resp, upstream_label, won_hedge) = match route {
            RouteDecision::Single(target) => {
                let bytes = forward_to_upstream(&self.http_client, &target, raw_query, timeout)
                    .await?;
                (bytes, target.label, false)
            }
            RouteDecision::PrimaryWithHedge => {
                forward_with_hedged_race(
                    &self.http_client,
                    &primary,
                    secondary.as_ref(),
                    cfg.hedged_enabled,
                    cfg.hedged_delay_ms,
                    raw_query,
                    timeout,
                )
                .await?
            }
        };

        if won_hedge && !is_bg_refresh {
            self.hedged_wins.fetch_add(1, Ordering::Relaxed);
        }

        let (rcode_name, min_ttl, answers) = extract_response_summary(&raw_resp);

        if cfg.cache_enabled && (rcode_name == "NOERROR" || rcode_name == "NXDOMAIN") {
            if let Ok(mut c) = self.cache.lock() {
                c.insert(
                    domain,
                    qtype,
                    raw_resp.clone(),
                    rcode_name.clone(),
                    answers.clone(),
                    upstream_label.clone(),
                    min_ttl,
                );
            }
        }

        Ok((raw_resp, upstream_label, rcode_name, answers))
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

struct RunningSession {
    runtime: Arc<LiveRuntime>,
    shutdown_tx: watch::Sender<bool>,
    bound_adapter: String,
    dhcp_upstream: Option<String>,
    snapshot_id: String,
    started_at: String,
    listen_port: u16,
}

pub struct LocalProxyManager {
    store: AppStore,
    session: Mutex<Option<RunningSession>>,
    stopping: AtomicBool,
}

impl LocalProxyManager {
    pub fn new(store: AppStore) -> Self {
        Self {
            store,
            session: Mutex::new(None),
            stopping: AtomicBool::new(false),
        }
    }

    pub fn is_running(&self) -> bool {
        self.session
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    pub fn check_port(&self, port: Option<u16>) -> PortCheckResult {
        let p = port.unwrap_or_else(|| load_proxy_config(&self.store).listen_port);
        if self.is_running() {
            return PortCheckResult {
                available: true,
                conflicts: Vec::new(),
                message: format!("RustDNS 本地代理正在监听 127.0.0.1:{}", p),
            };
        }
        port_guard::check_port_availability(p)
    }

    pub fn get_status(&self) -> LocalProxyStatus {
        let config = load_proxy_config(&self.store);
        let presets = self.store.list_all_presets();
        let active_primary_label = presets
            .iter()
            .find(|p| p.id == config.primary_preset_id)
            .map(|p| format!("{} ({:?})", p.name, p.protocol))
            .unwrap_or_else(|| config.primary_preset_id.clone());
        let active_secondary_label = config.secondary_preset_id.as_deref().and_then(|id| {
            presets
                .iter()
                .find(|p| p.id == id)
                .map(|p| format!("{} ({:?})", p.name, p.protocol))
        });

        if let Ok(guard) = self.session.lock() {
            if let Some(sess) = guard.as_ref() {
                return LocalProxyStatus {
                    running: true,
                    listen_addr: format!("127.0.0.1:{}", sess.listen_port),
                    bound_adapter: Some(sess.bound_adapter.clone()),
                    dhcp_upstream: sess.dhcp_upstream.clone(),
                    active_primary_label,
                    active_secondary_label,
                    started_at: Some(sess.started_at.clone()),
                    stale_recovery_lock: None,
                    stats: sess.runtime.snapshot_stats(),
                    config,
                };
            }
        }

        // If NOT running, check if a stale `proxy_active.lock` was left behind by a crash/power cut!
        let stale_lock = port_guard::read_active_lock(&self.store);

        LocalProxyStatus {
            running: false,
            listen_addr: format!("127.0.0.1:{}", config.listen_port),
            bound_adapter: None,
            dhcp_upstream: None,
            active_primary_label,
            active_secondary_label,
            started_at: None,
            stale_recovery_lock: stale_lock,
            stats: ProxyStats {
                total_queries: 0,
                cache_hits: 0,
                stale_hits: 0,
                blocked_queries: 0,
                hosts_overrides: 0,
                upstream_errors: 0,
                hedged_wins: 0,
                cache_entries: 0,
                avg_latency_ms: 0.0,
            },
            config,
        }
    }

    pub fn update_config(&self, next: LocalProxyConfig) -> Result<LocalProxyStatus, String> {
        let saved = save_proxy_config(&self.store, &next)?;
        if let Ok(guard) = self.session.lock() {
            if let Some(sess) = guard.as_ref() {
                if let Ok(mut cfg) = sess.runtime.config.lock() {
                    *cfg = saved;
                }
                if let Ok(mut pr) = sess.runtime.presets.lock() {
                    *pr = self.store.list_all_presets();
                }
                // Clear cache on config/blocklist/routing update so new rules take effect immediately
                if let Ok(mut c) = sess.runtime.cache.lock() {
                    c.clear();
                }
            }
        }
        Ok(self.get_status())
    }

    pub fn get_logs(&self) -> Vec<ProxyQueryLogEntry> {
        if let Ok(guard) = self.session.lock() {
            if let Some(sess) = guard.as_ref() {
                if let Ok(ring) = sess.runtime.logs.lock() {
                    return ring.iter().rev().cloned().collect();
                }
            }
        }
        Vec::new()
    }

    pub fn clear_logs(&self) {
        if let Ok(guard) = self.session.lock() {
            if let Some(sess) = guard.as_ref() {
                if let Ok(mut ring) = sess.runtime.logs.lock() {
                    ring.clear();
                }
                if let Ok(mut pending) = sess.runtime.pending_batch.lock() {
                    pending.clear();
                }
            }
        }
    }

    pub fn clear_cache(&self) {
        if let Ok(guard) = self.session.lock() {
            if let Some(sess) = guard.as_ref() {
                if let Ok(mut c) = sess.runtime.cache.lock() {
                    c.clear();
                }
            }
        }
    }

    /// Starts the local DNS proxy with ALL 3 anti-bricking safeguards:
    /// 1. Port 53 conflict pre-check via Win32 GetExtendedUdpTable / GetExtendedTcpTable
    /// 2. Start 127.0.0.1:53 UDP+TCP listeners FIRST and run mandatory live self-test
    /// 3. Capture native snapshot + write `proxy_active.lock` + switch adapter to 127.0.0.1
    pub async fn start(
        &self,
        adapter_name: String,
        on_batch: Option<ProxyLogCallback>,
    ) -> Result<OperationOutcome, String> {
        if self.is_running() {
            return Ok(OperationOutcome {
                ok: true,
                message: "本地 DNS 代理已在运行中".to_string(),
                detail: None,
                snapshot_id: None,
            });
        }
        if !windows_net::is_admin() {
            return Ok(OperationOutcome {
                ok: false,
                message: "启动本地 DNS 代理（监听 53 端口并接管网卡）需要管理员权限，请先提权重启"
                    .to_string(),
                detail: None,
                snapshot_id: None,
            });
        }

        let config = load_proxy_config(&self.store);
        let port = config.listen_port;

        // ── Safeguard 1: Port 53 conflict pre-check ──
        let port_check = tokio::task::spawn_blocking(move || port_guard::check_port_availability(port))
            .await
            .map_err(|e| e.to_string())?;
        if !port_check.available {
            return Ok(OperationOutcome {
                ok: false,
                message: port_check.message,
                detail: Some(
                    port_check
                        .conflicts
                        .iter()
                        .map(|c| {
                            format!(
                                "{} {}:{} -> {} (PID {}){}",
                                c.protocol,
                                c.local_addr,
                                c.port,
                                c.process_name,
                                c.pid,
                                c.hint
                                    .as_deref()
                                    .map(|h| format!(" — {}", h))
                                    .unwrap_or_default()
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n"),
                ),
                snapshot_id: None,
            });
        }

        // Capture adapter state BEFORE modifying anything
        let adapters = tokio::task::spawn_blocking(windows_net::list_adapters)
            .await
            .map_err(|e| e.to_string())??;
        let target_adapter = adapters
            .into_iter()
            .find(|a| a.name == adapter_name)
            .ok_or_else(|| format!("未找到名为「{}」的网络适配器", adapter_name))?;

        // Remember original non-loopback DNS IP as DHCP intranet fallback upstream
        let dhcp_upstream_ip = target_adapter
            .ipv4_dns
            .iter()
            .find(|ip| ip.as_str() != "127.0.0.1")
            .cloned()
            .or_else(|| target_adapter.gateway_ip.clone());

        // Bind UDP & TCP 127.0.0.1:<port> FIRST (before switching adapter DNS!)
        let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let udp_sock = Arc::new(
            UdpSocket::bind(bind_addr)
                .await
                .map_err(|e| format!("绑定 UDP {} 失败: {}", bind_addr, e))?,
        );
        let tcp_listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| format!("绑定 TCP {} 失败: {}", bind_addr, e))?;

        let runtime = Arc::new(LiveRuntime::new(
            self.store.clone(),
            config.clone(),
            dhcp_upstream_ip.clone(),
        ));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        spawn_proxy_listeners(
            Arc::clone(&runtime),
            udp_sock,
            tcp_listener,
            shutdown_rx,
            on_batch,
        );

        // ── Safeguard 2: Mandatory Self-Test against 127.0.0.1:<port> BEFORE touching NIC ──
        tokio::time::sleep(Duration::from_millis(60)).await;
        let self_test_ok = run_proxy_self_test(port).await;
        if let Err(reason) = self_test_ok {
            let _ = shutdown_tx.send(true);
            return Ok(OperationOutcome {
                ok: false,
                message: format!(
                    "本地代理自检失败（未修改网卡，已自动中止以防断网）：{}",
                    reason
                ),
                detail: Some("请检查所选加密上游（DoH/DoT/DoQ）当前网络是否可达".to_string()),
                snapshot_id: None,
            });
        }

        // ── Safeguard 3: Native Snapshot + Lockfile + Switch Adapter to 127.0.0.1 ──
        let store_clone = self.store.clone();
        let adapter_for_switch = target_adapter.clone();
        let dhcp_for_lock = dhcp_upstream_ip.clone();
        let started_at = Utc::now().to_rfc3339();
        let started_at_clone = started_at.clone();

        let (snap_id, apply_outcome) = tokio::task::spawn_blocking(move || {
            let (doh_enabled, doh_url) = windows_net::detect_adapter_doh_state(
                &adapter_for_switch.guid,
                &adapter_for_switch.ipv4_dns,
                &adapter_for_switch.ipv6_dns,
            );
            let (native_v4, native_v6) =
                windows_net::capture_native_interface_backup(&adapter_for_switch.guid);

            let snap = DnsSnapshot {
                id: format!("snap-proxy-{:08x}", rand::random::<u32>()),
                created_at: Utc::now().to_rfc3339(),
                adapter_name: adapter_for_switch.name.clone(),
                adapter_guid: Some(adapter_for_switch.guid.clone()),
                reason: "开启本地 DNS 代理前自动备份".to_string(),
                ipv4_mode: adapter_for_switch.ipv4_dns_mode,
                ipv4_dns: adapter_for_switch.ipv4_dns.clone(),
                ipv6_mode: adapter_for_switch.ipv6_dns_mode,
                ipv6_dns: adapter_for_switch.ipv6_dns.clone(),
                doh_enabled,
                doh_url,
                target_summary: Some("127.0.0.1 (RustDNS 本地代理)".to_string()),
                native_v4,
                native_v6,
            };
            let _ = store_clone.add_snapshot(snap.clone())?;

            let lock = ProxyActiveLock {
                adapter_name: adapter_for_switch.name.clone(),
                adapter_guid: adapter_for_switch.guid.clone(),
                snapshot_id: snap.id.clone(),
                dhcp_upstream: dhcp_for_lock,
                started_at: started_at_clone,
                pid: std::process::id(),
            };
            port_guard::write_active_lock(&store_clone, &lock)?;

            let req = ApplyDnsRequest {
                adapter_name: adapter_for_switch.name.clone(),
                ipv4_primary: Some("127.0.0.1".to_string()),
                ipv4_secondary: None,
                ipv6_primary: None,
                ipv6_secondary: None,
                ipv4_reset_dhcp: false,
                ipv6_reset_dhcp: adapter_for_switch.ipv6_dns_mode == DnsMode::Static,
                doh_url: None,
                doh_allow_fallback: Some(true),
                clear_doh_ips: if adapter_for_switch.doh_enabled {
                    adapter_for_switch
                        .ipv4_dns
                        .iter()
                        .chain(adapter_for_switch.ipv6_dns.iter())
                        .cloned()
                        .collect()
                } else {
                    Vec::new()
                },
                label: "RustDNS 本地代理 (127.0.0.1)".to_string(),
            };
            let outcome = windows_net::apply_dns(&req)?;
            if outcome.ok {
                let _ = windows_net::flush_dns_cache();
            } else {
                port_guard::remove_active_lock(&store_clone);
            }
            Ok::<(String, OperationOutcome), String>((snap.id, outcome))
        })
        .await
        .map_err(|e| e.to_string())??;

        if !apply_outcome.ok {
            let _ = shutdown_tx.send(true);
            return Ok(apply_outcome);
        }

        if let Ok(mut guard) = self.session.lock() {
            *guard = Some(RunningSession {
                runtime,
                shutdown_tx,
                bound_adapter: target_adapter.name.clone(),
                dhcp_upstream: dhcp_upstream_ip,
                snapshot_id: snap_id.clone(),
                started_at,
                listen_port: port,
            });
        }

        Ok(OperationOutcome {
            ok: true,
            message: format!(
                "本地 DNS 代理已启动 (127.0.0.1:{}) 并完成自检，网卡「{}」已无缝接管",
                port, target_adapter.name
            ),
            detail: apply_outcome.detail,
            snapshot_id: Some(snap_id),
        })
    }

    pub async fn stop(&self) -> Result<OperationOutcome, String> {
        let taken = {
            let mut guard = self.session.lock().map_err(|_| "代理内部锁异常".to_string())?;
            guard.take()
        };

        let Some(sess) = taken else {
            // Even if not running in memory, check if a stale lock exists and clean it up
            if port_guard::read_active_lock(&self.store).is_some() {
                return self.recover_stale_lock().await;
            }
            return Ok(OperationOutcome {
                ok: true,
                message: "本地 DNS 代理当前未运行".to_string(),
                detail: None,
                snapshot_id: None,
            });
        };

        let _ = sess.shutdown_tx.send(true);
        let store_clone = self.store.clone();
        let snap_id = sess.snapshot_id.clone();
        let adapter_name = sess.bound_adapter.clone();

        tokio::task::spawn_blocking(move || {
            let res = restore_from_snapshot_or_dhcp(&store_clone, &snap_id, &adapter_name);
            port_guard::remove_active_lock(&store_clone);
            res
        })
        .await
        .map_err(|e| e.to_string())?
    }

    /// Crash / power-cut self-healing: restores adapter DNS when `proxy_active.lock` was left behind.
    pub async fn recover_stale_lock(&self) -> Result<OperationOutcome, String> {
        let store_clone = self.store.clone();
        tokio::task::spawn_blocking(move || {
            let Some(lock) = port_guard::read_active_lock(&store_clone) else {
                return Ok(OperationOutcome {
                    ok: true,
                    message: "未检测到残留的代理状态锁".to_string(),
                    detail: None,
                    snapshot_id: None,
                });
            };
            if !windows_net::is_admin() {
                return Ok(OperationOutcome {
                    ok: false,
                    message: "恢复异常退出前的网卡 DNS 需要管理员权限，请点击提权重启".to_string(),
                    detail: None,
                    snapshot_id: None,
                });
            }
            let res = restore_from_snapshot_or_dhcp(&store_clone, &lock.snapshot_id, &lock.adapter_name);
            if res.as_ref().map(|o| o.ok).unwrap_or(false) {
                port_guard::remove_active_lock(&store_clone);
            }
            res
        })
        .await
        .map_err(|e| e.to_string())?
    }

    /// Synchronous graceful cleanup invoked on Tray Quit / App Exit / Windows `WM_ENDSESSION`.
    pub fn restore_sync_on_exit(&self) {
        if self.stopping.swap(true, Ordering::SeqCst) {
            return;
        }
        let taken = self.session.lock().ok().and_then(|mut g| g.take());
        if let Some(sess) = taken {
            let _ = sess.shutdown_tx.send(true);
            let _ = restore_from_snapshot_or_dhcp(&self.store, &sess.snapshot_id, &sess.bound_adapter);
            port_guard::remove_active_lock(&self.store);
        }
    }
}

fn restore_from_snapshot_or_dhcp(
    store: &AppStore,
    snapshot_id: &str,
    adapter_name: &str,
) -> Result<OperationOutcome, String> {
    let snaps = store.load_snapshots();
    if let Some(snap) = snaps.into_iter().find(|s| s.id == snapshot_id) {
        if snap.native_v4.is_some() || snap.native_v6.is_some() {
            if let Some(ref guid) = snap.adapter_guid {
                if let Ok(out) = windows_net::restore_native_interface_backup(
                    &snap.adapter_name,
                    guid,
                    snap.native_v4.as_ref(),
                    snap.native_v6.as_ref(),
                ) {
                    if out.ok {
                        let _ = windows_net::flush_dns_cache();
                        return Ok(OperationOutcome {
                            ok: true,
                            message: format!(
                                "已停止本地代理并原子还原「{}」DNS 至开启前配置",
                                snap.adapter_name
                            ),
                            detail: out.detail,
                            snapshot_id: None,
                        });
                    }
                }
            }
        }

        let ipv4_static = snap.ipv4_mode == DnsMode::Static && !snap.ipv4_dns.is_empty();
        let ipv6_static = snap.ipv6_mode == DnsMode::Static && !snap.ipv6_dns.is_empty();
        let req = ApplyDnsRequest {
            adapter_name: snap.adapter_name.clone(),
            ipv4_primary: if ipv4_static { snap.ipv4_dns.first().cloned() } else { None },
            ipv4_secondary: if ipv4_static { snap.ipv4_dns.get(1).cloned() } else { None },
            ipv6_primary: if ipv6_static { snap.ipv6_dns.first().cloned() } else { None },
            ipv6_secondary: if ipv6_static { snap.ipv6_dns.get(1).cloned() } else { None },
            ipv4_reset_dhcp: !ipv4_static,
            ipv6_reset_dhcp: !ipv6_static,
            doh_url: if snap.doh_enabled { snap.doh_url.clone() } else { None },
            doh_allow_fallback: Some(true),
            clear_doh_ips: Vec::new(),
            label: "代理停止还原快照".to_string(),
        };
        let out = windows_net::apply_dns(&req)?;
        if out.ok {
            let _ = windows_net::flush_dns_cache();
        }
        return Ok(OperationOutcome {
            ok: out.ok,
            message: format!("已停止本地代理并还原「{}」原 DNS 配置", snap.adapter_name),
            detail: out.detail,
            snapshot_id: None,
        });
    }

    // Fallback to DHCP if snapshot was manually deleted
    let out = windows_net::reset_dns(adapter_name)?;
    if out.ok {
        let _ = windows_net::flush_dns_cache();
    }
    Ok(out)
}

async fn run_proxy_self_test(port: u16) -> Result<(), String> {
    let probe_domains = ["www.baidu.com", "www.qq.com", "cloudflare.com"];
    let mut last_err = String::new();
    for dom in probe_domains {
        match query_udp(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            dom,
            RecordType::A,
            Duration::from_millis(2500),
        )
        .await
        {
            Ok((parsed, _)) if parsed.rcode == 0 && !parsed.records.is_empty() => return Ok(()),
            Ok((parsed, _)) => last_err = format!("{} 返回状态 {}", dom, parsed.rcode_name),
            Err(e) => last_err = format!("{} -> {}", dom, e),
        }
    }
    Err(last_err)
}

fn spawn_proxy_listeners(
    runtime: Arc<LiveRuntime>,
    udp_sock: Arc<UdpSocket>,
    tcp_listener: TcpListener,
    mut shutdown_rx: watch::Receiver<bool>,
    on_batch: Option<ProxyLogCallback>,
) {
    // 1. UDP listener task
    let rt_udp = Arc::clone(&runtime);
    let mut rx_udp = shutdown_rx.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            tokio::select! {
                _ = rx_udp.changed() => {
                    if *rx_udp.borrow() {
                        break;
                    }
                }
                recv = udp_sock.recv_from(&mut buf) => {
                    if let Ok((len, peer)) = recv {
                        let req_bytes = buf[..len].to_vec();
                        let sock_c = Arc::clone(&udp_sock);
                        let rt_c = Arc::clone(&rt_udp);
                        tokio::spawn(async move {
                            let resp = rt_c.process_dns_query(&req_bytes).await;
                            if !resp.is_empty() {
                                let _ = sock_c.send_to(&resp, peer).await;
                            }
                        });
                    }
                }
            }
        }
    });

    // 2. TCP listener task (RFC 1035 2-byte length prefix)
    let rt_tcp = Arc::clone(&runtime);
    let mut rx_tcp = shutdown_rx.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx_tcp.changed() => {
                    if *rx_tcp.borrow() {
                        break;
                    }
                }
                accepted = tcp_listener.accept() => {
                    if let Ok((mut stream, _peer)) = accepted {
                        let rt_c = Arc::clone(&rt_tcp);
                        tokio::spawn(async move {
                            let mut len_buf = [0u8; 2];
                            if stream.read_exact(&mut len_buf).await.is_err() {
                                return;
                            }
                            let qlen = u16::from_be_bytes(len_buf) as usize;
                            if qlen < 12 || qlen > 65535 {
                                return;
                            }
                            let mut qbuf = vec![0u8; qlen];
                            if stream.read_exact(&mut qbuf).await.is_err() {
                                return;
                            }
                            let resp = rt_c.process_dns_query(&qbuf).await;
                            if !resp.is_empty() && resp.len() <= 65535 {
                                let rlen = (resp.len() as u16).to_be_bytes();
                                let _ = stream.write_all(&rlen).await;
                                let _ = stream.write_all(&resp).await;
                            }
                        });
                    }
                }
            }
        }
    });

    // 3. Anti-jank 180ms Batched Live Query Log Emitter
    if let Some(callback) = on_batch {
        let rt_log = Arc::clone(&runtime);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(LOG_FLUSH_INTERVAL_MS));
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let batch: Vec<ProxyQueryLogEntry> = rt_log
                            .pending_batch
                            .lock()
                            .map(|mut b| std::mem::take(&mut *b))
                            .unwrap_or_default();
                        if !batch.is_empty() {
                            let stats = rt_log.snapshot_stats();
                            callback(ProxyLogBatch {
                                entries: batch,
                                stats,
                            });
                        }
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_udp_proxy_blocks_ads_and_records_ringbuffer_logs() {
        let dir = std::env::temp_dir().join(format!("rustdns_proxy_it_{}", rand::random::<u32>()));
        let store = AppStore::new(dir.clone());
        let cfg = LocalProxyConfig {
            listen_port: 0,
            block_rules: vec!["||ads.test.local^".to_string()],
            ..LocalProxyConfig::default()
        };

        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port = udp.local_addr().unwrap().port();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();

        let runtime = Arc::new(LiveRuntime::new(store, cfg, None));
        let (tx, rx) = watch::channel(false);
        spawn_proxy_listeners(Arc::clone(&runtime), udp, tcp, rx, None);

        let (parsed, _ms) = query_udp(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            "banner.ads.test.local",
            RecordType::A,
            Duration::from_secs(2),
        )
        .await
        .unwrap();

        assert_eq!(parsed.rcode, 0);
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(parsed.records[0].value, "0.0.0.0");

        let stats = runtime.snapshot_stats();
        assert_eq!(stats.total_queries, 1);
        assert_eq!(stats.blocked_queries, 1);

        let _ = tx.send(true);
        let _ = fs::remove_dir_all(&dir);
    }
}
