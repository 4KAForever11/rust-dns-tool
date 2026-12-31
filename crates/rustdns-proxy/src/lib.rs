pub mod alerting;
pub mod health;
pub mod singleflight;
pub mod speed_pick;
/// Ephemeral overlay. Disabling it never rewrites or rolls back user settings.
pub struct Boost {
    pub domains: Vec<String>,
    pub suppressed_domains: Vec<String>,
    pub deferred: Vec<String>,
    pub upstream: Option<String>,
}
static BOOST: arc_swap::ArcSwapOption<Boost> = arc_swap::ArcSwapOption::const_empty();
static BOOST_ACCEL_HITS: AtomicU64 = AtomicU64::new(0);
static BOOST_SUPPRESSED_HITS: AtomicU64 = AtomicU64::new(0);
static BOOST_DEFERRED_HITS: AtomicU64 = AtomicU64::new(0);

pub fn set_boost(config: Option<Boost>) {
    if config.is_none() || BOOST.load().is_none() {
        BOOST_ACCEL_HITS.store(0, Ordering::Relaxed);
        BOOST_SUPPRESSED_HITS.store(0, Ordering::Relaxed);
        BOOST_DEFERRED_HITS.store(0, Ordering::Relaxed);
    }
    BOOST.store(config.map(Arc::new));
}

pub fn is_boost_active() -> bool {
    BOOST.load().is_some()
}

pub fn boost_counters() -> (u64, u64, u64) {
    (
        BOOST_ACCEL_HITS.load(Ordering::Relaxed),
        BOOST_SUPPRESSED_HITS.load(Ordering::Relaxed),
        BOOST_DEFERRED_HITS.load(Ordering::Relaxed),
    )
}

impl Boost {
    pub fn matches(&self, domain: &str) -> bool {
        !router::is_intranet_domain(domain) && is_blocked_domain(domain, &self.domains)
    }

    /// Suppresses background updater/telemetry domains while Focus Mode is active.
    /// Intranet domains and explicitly accelerated whitelist domains are never suppressed.
    pub fn is_suppressed(&self, domain: &str) -> bool {
        !router::is_intranet_domain(domain)
            && !self.matches(domain)
            && is_blocked_domain(domain, &self.suppressed_domains)
    }
}

pub mod telemetry_db;
pub mod risk;
pub mod local_rules;
pub mod rule_files;
pub mod hooks;

pub use rustdns_core::proxy_cache as cache;
pub use rustdns_core::proxy_packet as packet;
pub use rustdns_core::proxy_router as router;
pub use rustdns_core::rule_engine;
pub use rustdns_core::threat_engine;
pub use rustdns_win::anti_leak;
pub use rustdns_win::etw_dns;
pub use rustdns_win::port_guard;
pub use rustdns_win::process_info;
pub use rustdns_win::proxy_coexist;

use alerting::{AlertDispatcher, NativeNotifyCallback};
use arc_swap::ArcSwap;
use cache::{CacheLookup, OptimisticDnsCache};
use chrono::Utc;
use dashmap::DashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use etw_dns::{AttributedProcess, DnsProcessCorrelator};
use health::UpstreamHealthTracker;
use packet::{
    build_blocked_response, build_nodata_response, build_refused_response, build_servfail_response,
    build_static_answer_response, extract_answer_ips, extract_response_summary,
    parse_incoming_query, rewrite_answer_ips_order, rewrite_https_svcb_params,
    rewrite_response_txid_and_ttl,
};
use router::{
    decide_upstream_route_ex, forward_to_upstream, forward_with_hedged_race, is_blocked_domain,
    ResolvedUpstream, RouteDecision,
};
use rule_engine::{CompiledRuleEngine, LiveRuleEngine};
use rustdns_core::benchmark::{build_doh_http_client_direct, build_doh_http_client_with_proxy};
use rustdns_core::dns_protocol::query_udp;
mod filters;
const FILTER_BLOCK_LABEL: &str = "规则引擎拦截";
use rustdns_core::models::{
    AlertDispatchRecord, AntiLeakStatus, AppDomainStat, AppProcessPolicy, AppProcessSummary,
    AppTimelineEvent, ApplyDnsRequest, DnsBypassFinding, DnsMode, DnsPreset, DnsProtocol,
    DnsSnapshot, EtwTelemetry, HistoryQueryFilter, HourlyMetricPoint, LocalProxyConfig,
    LocalProxyStatus, OperationOutcome, PortCheckResult, ProcessProfile, ProxyActiveLock,
    ProxyCoexistStatus, ProxyQueryLogEntry, ProxyStats, RecordType, RuleEngineStats, SecurityEvent,
    SpeedPickMode, TelemetryDbStats, TelemetryPrivacyConfig, UpstreamHealthSummary,
};
use rustdns_core::presets::AppStore;
use rustdns_win::{hosts_manager, windows_net};
use singleflight::SingleflightGroup;
use speed_pick::SpeedPickEngine;
use telemetry_db::TelemetryDb;
use threat_engine::{
    detect_dns_rebinding, detect_dns_tunnel, suspicious_dga_entropy, ThreatHeuristicState,
};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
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
    pub etw: EtwTelemetry,
    pub upstream_health: Vec<UpstreamHealthSummary>,
    #[serde(default)]
    pub apps_updated: bool,
}

type UpstreamFlightResult = (Vec<u8>, String, String, Vec<String>);

pub type ProxyLogCallback = Arc<dyn Fn(ProxyLogBatch) + Send + Sync>;

const MAX_LOG_ENTRIES: usize = 2000;
const MAX_SECURITY_EVENTS: usize = 500;
const LOG_FLUSH_INTERVAL_MS: u64 = 180;

fn rule_sub_cache_path(store: &AppStore, sub_id: &str) -> PathBuf {
    let safe: String = sub_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    store.base_dir.join("rules_cache").join(format!("{}.txt", safe))
}

/// Compiles local block rules + all enabled downloaded rule subscriptions into a single
/// Reversed-Label Trie (`CompiledRuleEngine`) off the hot path.
pub fn compile_combined_rule_engine(store: &AppStore, cfg: &LocalProxyConfig) -> CompiledRuleEngine {
    let mut all_lines: Vec<String> = cfg.block_rules.clone();
    for sub in &cfg.rule_subscriptions {
        if !sub.enabled {
            continue;
        }
        let path = rule_sub_cache_path(store, &sub.id);
        if let Ok(text) = fs::read_to_string(&path) {
            for line in text.lines() {
                all_lines.push(line.to_string());
            }
        }
    }
    CompiledRuleEngine::compile(&all_lines)
}

fn proxy_config_path(store: &AppStore) -> PathBuf {
    store.base_dir.join("proxy_config.json")
}

pub fn telemetry_db_path(store: &AppStore) -> PathBuf {
    store.base_dir.join("telemetry.db")
}

fn app_policies_path(store: &AppStore) -> PathBuf {
    store.base_dir.join("app_policies.json")
}

pub fn load_app_policies(store: &AppStore) -> HashMap<String, AppProcessPolicy> {
    fs::read_to_string(app_policies_path(store))
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<AppProcessPolicy>>(&s).ok())
        .map(|list| {
            list.into_iter()
                .map(|p| (p.process_key.to_ascii_lowercase(), p))
                .collect()
        })
        .unwrap_or_default()
}

pub fn save_app_policies(
    store: &AppStore,
    policies: &HashMap<String, AppProcessPolicy>,
) -> Result<(), String> {
    fs::create_dir_all(&store.base_dir).map_err(|e| format!("无法创建配置目录: {}", e))?;
    let list: Vec<&AppProcessPolicy> = policies.values().collect();
    let json = serde_json::to_string_pretty(&list)
        .map_err(|e| format!("序列化应用策略失败: {}", e))?;
    fs::write(app_policies_path(store), json)
        .map_err(|e| format!("保存应用策略失败: {}", e))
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
    let tmp=proxy_config_path(store).with_extension(format!("{}.tmp",rand::random::<u64>()));
    fs::write(&tmp, json).and_then(|_|fs::rename(tmp,proxy_config_path(store)))
        .map_err(|e| format!("保存本地代理配置失败: {}", e))?;
    Ok(config.clone())
}

struct AppTrafficBucket {
    profile: ProcessProfile,
    recent_pids: Vec<u32>,
    total_queries: u64,
    measured_queries: u64,
    observed_events: u64,
    blocked_queries: u64,
    cache_hits: u64,
    error_queries: u64,
    etw_attributed: u64,
    socket_attributed: u64,
    latency_sum_x10: u64,
    new_domain_count: u64,
    last_seen_at: String,
    domains: HashMap<String, AppDomainStat>,
    timeline: VecDeque<AppTimelineEvent>,
}

#[derive(Debug, Clone, Default)]
struct LiveCoexistRuntime {
    system_proxy: Option<String>,
    hosts_suspended: bool,
    force_geo_split: bool,
    proxy_global_doh: bool,
}

fn compute_live_coexist_runtime(store: &AppStore) -> LiveCoexistRuntime {
    let settings = store.load_settings();
    let cfg = settings.proxy_coexist;
    let system_proxy = windows_net::read_system_proxy();
    let pac_url = proxy_coexist::read_system_pac_url();
    let tun_active = !windows_net::detect_active_vpn_or_tun_adapters().is_empty();
    let has_sys_proxy = system_proxy.is_some() || pac_url.is_some();
    let hosts_suspended = hosts_manager::read_hosts_suspend_state(store)
        .map(|s| s.suspended)
        .unwrap_or(false)
        || (cfg.enabled && cfg.auto_suspend_hosts_on_proxy && (has_sys_proxy || tun_active));
    let force_geo_split = cfg.enabled && cfg.auto_geo_split_on_proxy && has_sys_proxy && !tun_active;
    let proxy_global_doh = cfg.enabled
        && cfg.route_global_doh_via_system_proxy
        && system_proxy.is_some()
        && !tun_active;
    LiveCoexistRuntime {
        system_proxy,
        hosts_suspended,
        force_geo_split,
        proxy_global_doh,
    }
}

/// Immutable read-only hot-path snapshot swapped atomically via `ArcSwap`.
/// Eliminates all Mutex locking and full config/preset Vec cloning on every DNS query.
struct ProxyHotSnapshot {
    config: LocalProxyConfig,
    presets: Vec<DnsPreset>,
    primary: ResolvedUpstream,
    secondary: Option<ResolvedUpstream>,
    global: Option<ResolvedUpstream>,
    coexist: LiveCoexistRuntime,
    cache_namespace: u64,
}

fn resolve_upstreams_for_snapshot(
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

fn compute_cache_namespace(cfg: &LocalProxyConfig, coexist: &LiveCoexistRuntime) -> u64 {
    let mut h = DefaultHasher::new();
    cfg.primary_preset_id.hash(&mut h);
    cfg.secondary_preset_id.hash(&mut h);
    cfg.global_preset_id.hash(&mut h);
    cfg.enable_geo_split.hash(&mut h);
    coexist.force_geo_split.hash(&mut h);
    coexist.proxy_global_doh.hash(&mut h);
    coexist.system_proxy.hash(&mut h);
    coexist.hosts_suspended.hash(&mut h);
    h.finish()
}

fn build_hot_snapshot(
    config: LocalProxyConfig,
    presets: Vec<DnsPreset>,
    coexist: LiveCoexistRuntime,
) -> Arc<ProxyHotSnapshot> {
    let (primary, secondary, global) = resolve_upstreams_for_snapshot(&config, &presets);
    let cache_namespace = compute_cache_namespace(&config, &coexist);
    Arc::new(ProxyHotSnapshot {
        config,
        presets,
        primary,
        secondary,
        global,
        coexist,
        cache_namespace,
    })
}

struct LiveRuntime {
    local: local_rules::Hot,
    store: AppStore,
    hot: Arc<ArcSwap<ProxyHotSnapshot>>,
    dhcp_upstream: Mutex<Option<ResolvedUpstream>>,
    hosts_text_cache: Mutex<(String, Instant)>,
    http_client: reqwest::Client,
    proxy_http_cache: Mutex<(Option<String>, Option<reqwest::Client>)>,
    cache: Mutex<OptimisticDnsCache>,
    logs: Mutex<VecDeque<ProxyQueryLogEntry>>,
    pending_batch: Mutex<Vec<ProxyQueryLogEntry>>,
    correlator: Arc<DnsProcessCorrelator>,
    app_buckets: DashMap<String, Mutex<AppTrafficBucket>>,
    app_policies: Mutex<HashMap<String, AppProcessPolicy>>,
    apps_dirty: AtomicBool,
    etw_direct_dedup: DashMap<(String, String), Instant>,
    proxy_obs_dedup: DashMap<String, Instant>,
    speed_pick: Arc<SpeedPickEngine>,
    health: Arc<UpstreamHealthTracker>,
    singleflight: Arc<SingleflightGroup<UpstreamFlightResult>>,
    rule_engine: Arc<LiveRuleEngine>,
    threats: Arc<ThreatHeuristicState>,
    security_events: Mutex<VecDeque<SecurityEvent>>,
    alerts: Arc<AlertDispatcher>,
    native_notify: Option<NativeNotifyCallback>,
    db_tx: Option<tokio::sync::mpsc::Sender<ProxyQueryLogEntry>>,
    sec_seq: AtomicU64,
    log_seq: AtomicU64,
    total_queries: AtomicU64,
    cache_hits: AtomicU64,
    stale_hits: AtomicU64,
    blocked_queries: AtomicU64,
    hosts_overrides: AtomicU64,
    upstream_errors: AtomicU64,
    hedged_wins: AtomicU64,
    aaaa_suppressed: AtomicU64,
    https_rewritten: AtomicU64,
    threats_blocked: AtomicU64,
    qps_throttled: AtomicU64,
    latency_sum_x10: AtomicU64,
}

impl LiveRuntime {
    fn new(
        store: AppStore,
        config: LocalProxyConfig,
        dhcp_ip: Option<String>,
        correlator: Arc<DnsProcessCorrelator>,
        alerts: Arc<AlertDispatcher>,
        native_notify: Option<NativeNotifyCallback>,
        enable_db_writer: bool,
    ) -> Self {
        let presets = store.list_all_presets();
        let policies = load_app_policies(&store);
        let dhcp_up = dhcp_ip.as_deref().and_then(ResolvedUpstream::from_dhcp_ip);
        let hosts_raw = fs::read_to_string(hosts_manager::system_hosts_path()).unwrap_or_default();
        let compiled_rules = compile_combined_rule_engine(&store, &config);
        let speed_pick = Arc::new(SpeedPickEngine::new());
        let coexist_initial = compute_live_coexist_runtime(&store);
        let hot_snap = build_hot_snapshot(config, presets, coexist_initial);
        let hot_arc = Arc::new(ArcSwap::new(hot_snap));
        let mut initial_cache = OptimisticDnsCache::new();
        initial_cache.switch_namespace(hot_arc.load().cache_namespace);

        let db_tx = if enable_db_writer {
            let sp_ref = Arc::clone(&speed_pick);
            let hot_ref = Arc::clone(&hot_arc);
            Some(TelemetryDb::spawn_batch_writer(
                telemetry_db_path(&store),
                Arc::new(move || sp_ref.stats().1),
                Arc::new(move || hot_ref.load().config.telemetry_privacy.clone()),
            ))
        } else {
            None
        };

        Self {
            store,
            hot: hot_arc,
            dhcp_upstream: Mutex::new(dhcp_up),
            local: Arc::new(arc_swap::ArcSwapOption::empty()),
            hosts_text_cache: Mutex::new((hosts_raw, Instant::now())),
            http_client: build_doh_http_client_direct(3000),
            proxy_http_cache: Mutex::new((None, None)),
            cache: Mutex::new(initial_cache),
            logs: Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES)),
            pending_batch: Mutex::new(Vec::with_capacity(64)),
            correlator,
            app_buckets: DashMap::new(),
            app_policies: Mutex::new(policies),
            apps_dirty: AtomicBool::new(false),
            etw_direct_dedup: DashMap::new(),
            proxy_obs_dedup: DashMap::new(),
            speed_pick,
            health: Arc::new(UpstreamHealthTracker::new()),
            singleflight: Arc::new(SingleflightGroup::new()),
            rule_engine: Arc::new(LiveRuleEngine::new(compiled_rules)),
            threats: Arc::new(ThreatHeuristicState::new()),
            security_events: Mutex::new(VecDeque::with_capacity(MAX_SECURITY_EVENTS)),
            alerts,
            native_notify,
            db_tx,
            sec_seq: AtomicU64::new(1),
            log_seq: AtomicU64::new(1),
            total_queries: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            stale_hits: AtomicU64::new(0),
            blocked_queries: AtomicU64::new(0),
            hosts_overrides: AtomicU64::new(0),
            upstream_errors: AtomicU64::new(0),
            hedged_wins: AtomicU64::new(0),
            aaaa_suppressed: AtomicU64::new(0),
            https_rewritten: AtomicU64::new(0),
            threats_blocked: AtomicU64::new(0),
            qps_throttled: AtomicU64::new(0),
            latency_sum_x10: AtomicU64::new(0),
        }
    }

    fn record_security_event(
        &self,
        kind: &str,
        severity: &str,
        domain: &str,
        attr: Option<&AttributedProcess>,
        detail: String,
        action_taken: &str,
    ) {
        let evt = SecurityEvent {
            id: self.sec_seq.fetch_add(1, Ordering::Relaxed),
            timestamp: Utc::now().to_rfc3339(),
            kind: kind.to_string(),
            severity: severity.to_string(),
            domain: domain.to_string(),
            process_name: attr.map(|a| a.profile.name.clone()),
            process_key: attr.map(|a| a.profile.process_key.clone()),
            detail,
            action_taken: action_taken.to_string(),
        };
        if let Ok(mut ring) = self.security_events.lock() {
            if ring.len() >= MAX_SECURITY_EVENTS {
                ring.pop_front();
            }
            ring.push_back(evt.clone());
        }

        // Dispatch proactive alert with cooldown deduplication for high-severity events
        {
            let hot = self.hot.load();
            let cfg = &hot.config;
            let should_alert = match kind {
                "dga" | "tunnel" => cfg.alerts.alert_on_dga_tunnel,
                "rebinding" => cfg.alerts.alert_on_rebinding,
                "upstream_outage" => cfg.alerts.alert_on_upstream_outage,
                _ => false,
            };
            if should_alert {
                let proc_tag = evt.process_name.as_deref().unwrap_or("未知进程");
                let dedup = format!("{}:{}", proc_tag, domain);
                let title = match kind {
                    "dga" => format!("检测到疑似 DGA 恶意爆发 ({})", proc_tag),
                    "tunnel" => format!("检测到疑似 DNS 隧道 ({})", proc_tag),
                    "rebinding" => format!("已拦截 DNS Rebinding 攻击 ({})", domain),
                    _ => format!("安全预警 ({})", proc_tag),
                };
                self.alerts.trigger_async(
                    &cfg.alerts,
                    kind,
                    &dedup,
                    title,
                    format!("域名: {} | 详情: {}", domain, evt.detail),
                    self.native_notify.clone(),
                );
            }
        }
    }

    fn rule_engine_stats(&self) -> RuleEngineStats {
        let snap = self.rule_engine.snapshot();
        RuleEngineStats {
            total_rules: snap.total_rules,
            block_rules: snap.block_rules,
            allow_rules: snap.allow_rules,
            regex_rules: snap.regex_count,
            trie_nodes: snap.trie_nodes,
        }
    }

    fn policy_for_process(&self, process_key: &str) -> Option<AppProcessPolicy> {
        self.app_policies
            .lock()
            .ok()
            .and_then(|map| map.get(&process_key.to_ascii_lowercase()).cloned())
    }

    fn record_app_hit(
        &self,
        attr: &AttributedProcess,
        domain: &str,
        action: &str,
        measured_latency_ms: Option<f64>,
        timestamp: &str,
    ) {
        let key = attr.profile.process_key.clone();
        let dom_norm = domain.to_ascii_lowercase();
        self.apps_dirty.store(true, Ordering::Relaxed);
        let is_observed_only = measured_latency_ms.is_none();
        // Mark `(process_key, domain)` recently attributed so direct ETW callback doesn't double count
        if !is_observed_only {
            if self.etw_direct_dedup.len() > 4096 {
                let cutoff = Instant::now() - Duration::from_secs(5);
                self.etw_direct_dedup.retain(|_, ts| *ts >= cutoff);
            }
            self.etw_direct_dedup
                .insert((key.clone(), dom_norm.clone()), Instant::now());
        }

        let bucket_ref = self.app_buckets.entry(key).or_insert_with(|| {
            Mutex::new(AppTrafficBucket {
                profile: attr.profile.clone(),
                recent_pids: vec![attr.profile.pid],
                total_queries: 0,
                measured_queries: 0,
                observed_events: 0,
                blocked_queries: 0,
                cache_hits: 0,
                error_queries: 0,
                etw_attributed: 0,
                socket_attributed: 0,
                latency_sum_x10: 0,
                new_domain_count: 0,
                last_seen_at: timestamp.to_string(),
                domains: HashMap::new(),
                timeline: VecDeque::with_capacity(32),
            })
        });

        let (source_label, confidence) = match (action, attr.source, is_observed_only) {
            ("system_proxy", _, _) => ("system_proxy", "low"),
            (_, "socket", false) => ("socket", "high"),
            (_, "etw", false) => ("etw", "high"),
            (_, "etw", true) => ("etw_observed", "medium"),
            _ => (attr.source, "medium"),
        };

        if let Ok(mut b) = bucket_ref.lock() {
            b.total_queries += 1;
            if let Some(lat) = measured_latency_ms {
                b.measured_queries += 1;
                let lat_x10 = (lat * 10.0).round().max(0.0) as u64;
                b.latency_sum_x10 += lat_x10;
            } else {
                b.observed_events += 1;
            }
            b.last_seen_at = timestamp.to_string();
            if !b.recent_pids.contains(&attr.profile.pid) {
                if b.recent_pids.len() >= 8 {
                    b.recent_pids.remove(0);
                }
                b.recent_pids.push(attr.profile.pid);
            }
            if attr.source == "etw" {
                b.etw_attributed += 1;
            } else {
                b.socket_attributed += 1;
            }
            match action {
                "block" => b.blocked_queries += 1,
                "cache" | "stale_cache" => b.cache_hits += 1,
                "error" => b.error_queries += 1,
                _ => {}
            }
            // Keep domain stats bounded at 256 per process
            let is_new = !b.domains.contains_key(&dom_norm);
            if is_new {
                b.new_domain_count += 1;
                if b.domains.len() >= 256 {
                    if let Some(evict_key) = b
                        .domains
                        .iter()
                        .min_by_key(|(_, st)| st.queries)
                        .map(|(k, _)| k.clone())
                    {
                        b.domains.remove(&evict_key);
                    }
                }
            }
            let dstat = b.domains.entry(dom_norm.clone()).or_insert_with(|| AppDomainStat {
                domain: dom_norm.clone(),
                queries: 0,
                blocked: 0,
                last_action: action.to_string(),
                last_seen_at: timestamp.to_string(),
                first_seen_at: timestamp.to_string(),
                is_new_domain: true,
                attribution_source: source_label.to_string(),
            });
            dstat.queries += 1;
            if action == "block" {
                dstat.blocked += 1;
            }
            dstat.last_action = action.to_string();
            dstat.last_seen_at = timestamp.to_string();
            dstat.attribution_source = source_label.to_string();
            if dstat.queries > 3 {
                dstat.is_new_domain = false;
            }

            if b.timeline.len() >= 30 {
                b.timeline.pop_front();
            }
            b.timeline.push_back(AppTimelineEvent {
                timestamp: timestamp.to_string(),
                domain: dom_norm,
                action: action.to_string(),
                source: source_label.to_string(),
                confidence: confidence.to_string(),
                latency_ms: measured_latency_ms.map(round2),
                is_new_domain: is_new,
            });
        };
    }

    /// Invoked directly by the Windows ETW (`Microsoft-Windows-DNS-Client` 3006/3008/3018/3020)
    /// consumer whenever a real non-svchost application resolves a domain:
    /// 1. Retroactively upgrades any recent `127.0.0.1:53` / `[::1]:53` log entry that had
    ///    `None` or `svchost.exe` because the ETW kernel buffer flushed after the UDP packet.
    /// 2. Records the application & domain directly into `app_buckets` (deduplicated within 2s)
    ///    even when Windows `Dnscache` or IPv6 answered it without hitting `127.0.0.1:53`.
    fn record_etw_direct_event(&self, profile: ProcessProfile, domain: String, _qtype: u16, _eid: u16) {
        let dom_norm = domain.to_ascii_lowercase();
        if dom_norm.is_empty()
            || dom_norm.ends_with(".arpa")
            || dom_norm == "localhost"
            || dom_norm == "wpad"
        {
            return;
        }
        let now = Instant::now();
        let dedup_key = (profile.process_key.clone(), dom_norm.clone());

        // 1. Attempt retroactive backfill on recent unattributed / svchost proxy logs
        let mut backfilled_lat: Option<f64> = None;
        let mut backfilled_action = String::new();
        if let Ok(mut ring) = self.logs.lock() {
            for entry in ring.iter_mut().rev().take(24) {
                let is_svchost_or_none = entry
                    .process_name
                    .as_deref()
                    .map(process_info::is_system_dns_host_process)
                    .unwrap_or(true);
                if is_svchost_or_none && entry.domain.eq_ignore_ascii_case(&dom_norm) {
                    entry.process_pid = Some(profile.pid);
                    entry.process_name = Some(profile.name.clone());
                    entry.process_key = Some(profile.process_key.clone());
                    entry.process_path = profile.exe_path.clone();
                    entry.process_company = profile.company.clone();
                    entry.process_signed = Some(profile.signed);
                    entry.process_signer = profile.signer.clone();
                    entry.attribution_source = Some("etw".to_string());
                    backfilled_lat = Some(entry.latency_ms);
                    backfilled_action = entry.action.clone();
                    break;
                }
            }
        }

        if let Some(lat) = backfilled_lat {
            self.correlator.inc_etw_matched();
            let attr = AttributedProcess {
                profile,
                source: "etw",
            };
            self.record_app_hit(
                &attr,
                &dom_norm,
                &backfilled_action,
                Some(lat),
                &Utc::now().to_rfc3339(),
            );
            return;
        }

        // 2. Deduplicate bursts (3006 + 3008 + 3018 for the same single resolution) within 2 seconds
        if let Some(prev) = self.etw_direct_dedup.get(&dedup_key) {
            if now.duration_since(*prev) < Duration::from_secs(2) {
                return;
            }
        }
        if self.etw_direct_dedup.len() > 4096 {
            let cutoff = now - Duration::from_secs(5);
            self.etw_direct_dedup.retain(|_, ts| *ts >= cutoff);
        }
        self.etw_direct_dedup.insert(dedup_key, now);

        self.correlator.inc_etw_matched();
        let attr = AttributedProcess {
            profile,
            source: "etw",
        };
        // Observed ETW cache hit: pass `None` latency so it NEVER pollutes measured average latency!
        self.record_app_hit(&attr, &dom_norm, "etw", None, &Utc::now().to_rfc3339());
    }

    /// Observes active apps (Chrome, Edge, Steam, etc.) tunneling directly through the Windows
    /// System Proxy port (e.g. Clash Verge `127.0.0.1:7897`), ensuring they appear in App Profiles.
    fn poll_system_proxy_clients(&self) {
        let proxy_url = self.hot.load().coexist.system_proxy.clone();
        let Some(url) = proxy_url else {
            return;
        };
        let Some(port) = etw_dns::parse_local_proxy_port(&url) else {
            return;
        };
        let clients =
            etw_dns::scan_active_proxy_client_connections(port, &self.correlator.process_cache());
        if clients.is_empty() {
            return;
        }
        let now = Instant::now();
        let label = format!("经系统代理 (127.0.0.1:{})", port);
        for prof in clients {
            let should_record = match self.proxy_obs_dedup.get(&prof.process_key) {
                Some(prev) => now.duration_since(*prev) >= Duration::from_secs(30),
                None => true,
            };
            if should_record {
                self.proxy_obs_dedup.insert(prof.process_key.clone(), now);
                let attr = AttributedProcess {
                    profile: prof,
                    source: "socket",
                };
                // Observed System Proxy TCP connection: pass `None` latency so it never pollutes avg!
                self.record_app_hit(
                    &attr,
                    &label,
                    "system_proxy",
                    None,
                    &Utc::now().to_rfc3339(),
                );
            }
        }
    }

    fn snapshot_app_profiles(&self) -> Vec<AppProcessSummary> {
        let policies = self
            .app_policies
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();

        let mut list = Vec::new();
        for entry in self.app_buckets.iter() {
            if let Ok(b) = entry.value().lock() {
                let mut top_domains: Vec<AppDomainStat> = b.domains.values().cloned().collect();
                top_domains.sort_by(|a, c| c.queries.cmp(&a.queries).then_with(|| a.domain.cmp(&c.domain)));
                top_domains.truncate(15);

                let has_measured_latency = b.measured_queries > 0;
                let avg_ms = if has_measured_latency {
                    ((b.latency_sum_x10 as f64 / 10.0) / (b.measured_queries as f64) * 10.0)
                        .round()
                        / 10.0
                } else {
                    0.0
                };
                let confidence = if b.measured_queries > 0 {
                    "high"
                } else if b.etw_attributed > 0 {
                    "medium"
                } else {
                    "low"
                };
                let key_low = b.profile.process_key.to_ascii_lowercase();
                let policy = policies
                    .get(&key_low)
                    .cloned()
                    .unwrap_or_else(|| AppProcessPolicy::default_for(&key_low, &b.profile.name));

                list.push(AppProcessSummary {
                    process_key: key_low,
                    name: b.profile.name.clone(),
                    product_name: b.profile.product_name.clone(),
                    company: b.profile.company.clone(),
                    exe_path: b.profile.exe_path.clone(),
                    signed: b.profile.signed,
                    signer: b.profile.signer.clone(),
                    icon_data_url: b.profile.icon_data_url.clone(),
                    recent_pids: b.recent_pids.clone(),
                    total_queries: b.total_queries,
                    measured_queries: b.measured_queries,
                    observed_events: b.observed_events,
                    blocked_queries: b.blocked_queries,
                    cache_hits: b.cache_hits,
                    error_queries: b.error_queries,
                    etw_attributed: b.etw_attributed,
                    socket_attributed: b.socket_attributed,
                    avg_latency_ms: avg_ms,
                    has_measured_latency,
                    confidence: confidence.to_string(),
                    new_domain_count: b.new_domain_count,
                    last_seen_at: b.last_seen_at.clone(),
                    top_domains,
                    recent_timeline: b.timeline.iter().rev().cloned().collect(),
                    policy,
                });
            }
        }
        list.sort_by(|a, b| {
            b.total_queries
                .cmp(&a.total_queries)
                .then_with(|| b.blocked_queries.cmp(&a.blocked_queries))
                .then_with(|| a.name.cmp(&b.name))
        });
        list
    }

    #[allow(clippy::too_many_arguments)]
    fn build_log_entry(
        &self,
        domain: String,
        qtype: String,
        upstream: String,
        action: &str,
        rcode: String,
        latency_ms: f64,
        answers: Vec<String>,
        attr: Option<&AttributedProcess>,
    ) -> ProxyQueryLogEntry {
        let timestamp = Utc::now().to_rfc3339();
        if let Some(a) = attr {
            self.record_app_hit(a, &domain, action, Some(latency_ms), &timestamp);
        }
        ProxyQueryLogEntry {
            id: self.log_seq.fetch_add(1, Ordering::Relaxed),
            timestamp,
            domain,
            qtype,
            upstream,
            action: action.to_string(),
            rcode,
            latency_ms,
            answers,
            process_pid: attr.map(|a| a.profile.pid),
            process_name: attr.map(|a| a.profile.name.clone()),
            process_key: attr.map(|a| a.profile.process_key.clone()),
            process_path: attr.and_then(|a| a.profile.exe_path.clone()),
            process_company: attr.and_then(|a| a.profile.company.clone()),
            process_signed: attr.map(|a| a.profile.signed),
            process_signer: attr.and_then(|a| a.profile.signer.clone()),
            attribution_source: attr.map(|a| a.source.to_string()),
        }
    }

    fn record_log(&self, entry: ProxyQueryLogEntry) {
        trace::finish(&entry);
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
            pending.push(entry.clone());
        }
        if let Some(ref tx) = self.db_tx {
            let _ = tx.try_send(entry);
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
        let (speed_pick_hits, speed_pick_avg_saved_ms) = self.speed_pick.stats();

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
            speed_pick_hits,
            speed_pick_avg_saved_ms,
            singleflight_merged: self.singleflight.merged_count(),
            aaaa_suppressed: self.aaaa_suppressed.load(Ordering::Relaxed),
            https_rewritten: self.https_rewritten.load(Ordering::Relaxed),
            threats_blocked: self.threats_blocked.load(Ordering::Relaxed),
            qps_throttled: self.qps_throttled.load(Ordering::Relaxed),
        }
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

    async fn process_dns_query(
        self: &Arc<Self>,
        raw_query: &[u8],
        peer: SocketAddr,
        is_tcp: bool,
    ) -> Vec<u8> {
        let started = Instant::now();
        let Ok(query) = parse_incoming_query(raw_query) else {
            return Vec::new();
        };

        // ── v3.0 Dual-Path Process Attribution (ETW 3006/3008 + Direct Socket Table) ──
        let attr = self
            .correlator
            .attribute_query(&query.qname, query.qtype, peer, is_tcp);
        let app_policy = attr
            .as_ref()
            .and_then(|a| self.policy_for_process(&a.profile.process_key));

        // Lock-free atomic read of hot-path config, presets, resolved upstreams, and coexist state
        let hot = self.hot.load();
        let cfg = &hot.config;
        let presets = &hot.presets;
        let dhcp_up = self.dhcp_upstream.lock().ok().and_then(|g| g.clone());

        let allow_block = app_policy.as_ref().map(|p| p.block_trackers).unwrap_or(true);
        let boost = BOOST.load_full();
        let accelerated = boost.as_ref().is_some_and(|b| b.matches(&query.qname));
        let focus_suppressed = boost.as_ref().is_some_and(|b| b.is_suppressed(&query.qname));
        if accelerated {
            BOOST_ACCEL_HITS.fetch_add(1, Ordering::Relaxed);
        }
        if let (Some(profile), Some(b)) = (&attr, &boost) {
            if !accelerated
                && b.deferred
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(&profile.profile.name))
            {
                BOOST_DEFERRED_HITS.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
        let mut custom_upstream_override = app_policy
            .as_ref()
            .and_then(|p| p.custom_upstream_preset_id.as_deref())
            .filter(|s| !s.trim().is_empty())
            .and_then(|id| presets.iter().find(|p| p.id == id))
            .and_then(ResolvedUpstream::from_preset)
            .or_else(|| {
                let id = boost.as_ref().filter(|_| accelerated)?.upstream.as_ref()?;
                presets.iter().find(|p| &p.id == id).and_then(ResolvedUpstream::from_preset)
            });

        // ── Stage 0: Per-Process QPS Protection & DNS Tunneling Pre-Check (< 0.02ms) ──
        let actor_key = attr
            .as_ref()
            .map(|a| a.profile.process_key.clone())
            .unwrap_or_else(|| peer.ip().to_string());
        let proc_name_for_hook = attr
            .as_ref()
            .map(|a| a.profile.name.as_str())
            .unwrap_or("");
        let mut hook_pre_tag: Option<String> = None;
        if let Some(cur_qps) = self
            .threats
            .check_qps_limit(&actor_key, cfg.security.qps_limit_per_process)
        {
            self.qps_throttled.fetch_add(1, Ordering::Relaxed);
            if cur_qps == cfg.security.qps_limit_per_process + 1 {
                self.record_security_event(
                    "qps_flood",
                    "medium",
                    &query.qname,
                    attr.as_ref(),
                    format!(
                        "单进程 1 秒内查询频率达到 {} QPS（超过阈值 {}），已触发限流防自爆",
                        cur_qps, cfg.security.qps_limit_per_process
                    ),
                    "REFUSED 限流",
                );
            }
            let entry = self.build_log_entry(
                query.qname.clone(),
                query.qtype_name.clone(),
                format!("QPS 限流保护 ({}/s)", cur_qps),
                "block",
                "REFUSED".to_string(),
                round2(started.elapsed().as_secs_f64() * 1000.0),
                Vec::new(),
                attr.as_ref(),
            );
            self.record_log(entry);
            return build_refused_response(&query);
        }

        if cfg.security.tunnel_detection {
            if let Some(tunnel_reason) = detect_dns_tunnel(&query.qname, query.qtype) {
                self.threats_blocked.fetch_add(1, Ordering::Relaxed);
                self.record_security_event(
                    "tunnel",
                    "high",
                    &query.qname,
                    attr.as_ref(),
                    tunnel_reason,
                    "告警并记录",
                );
            }
        }

        // ── Stage 0.5: Sandboxed Rhai Pre-Request Hook (zero cost when disabled) ──
        if let Some(pre) = hooks::run_pre_request(
            &query.qname,
            &query.qtype_name,
            proc_name_for_hook,
            is_tcp,
        ) {
            if let Some(tag) = pre.tag {
                hook_pre_tag = Some(tag);
            }
            match pre.action {
                hooks::PreHookAction::Block => {
                    let (pkt, rcode, answers) = build_blocked_response(&query, cfg.block_mode);
                    self.blocked_queries.fetch_add(1, Ordering::Relaxed);
                    let label = hook_pre_tag
                        .as_deref()
                        .map(|t| format!("脚本拦截 · {}", t))
                        .unwrap_or_else(|| format!("脚本拦截 [{}]", pre.script_name));
                    let entry = self.build_log_entry(
                        query.qname,
                        query.qtype_name,
                        label,
                        "block",
                        rcode.to_string(),
                        round2(started.elapsed().as_secs_f64() * 1000.0),
                        answers,
                        attr.as_ref(),
                    );
                    self.record_log(entry);
                    return pkt;
                }
                hooks::PreHookAction::NoData => {
                    let pkt = build_nodata_response(&query);
                    let label = hook_pre_tag
                        .as_deref()
                        .map(|t| format!("脚本 NODATA · {}", t))
                        .unwrap_or_else(|| format!("脚本 NODATA [{}]", pre.script_name));
                    let entry = self.build_log_entry(
                        query.qname,
                        query.qtype_name,
                        label,
                        "cache",
                        "NOERROR".to_string(),
                        round2(started.elapsed().as_secs_f64() * 1000.0),
                        vec!["NODATA (Hook)".to_string()],
                        attr.as_ref(),
                    );
                    self.record_log(entry);
                    return pkt;
                }
                hooks::PreHookAction::Redirect(ip, ttl) => {
                    let pkt = build_static_answer_response(&query, ip, ttl);
                    let ans = if (query.qtype == 1 && ip.is_ipv4())
                        || (query.qtype == 28 && ip.is_ipv6())
                    {
                        vec![ip.to_string()]
                    } else {
                        Vec::new()
                    };
                    let label = hook_pre_tag
                        .as_deref()
                        .map(|t| format!("脚本重定向 · {}", t))
                        .unwrap_or_else(|| format!("脚本重定向 [{}]", pre.script_name));
                    let entry = self.build_log_entry(
                        query.qname,
                        query.qtype_name,
                        label,
                        "hosts",
                        "NOERROR".to_string(),
                        round2(started.elapsed().as_secs_f64() * 1000.0),
                        ans,
                        attr.as_ref(),
                    );
                    self.record_log(entry);
                    return pkt;
                }
                hooks::PreHookAction::Allow => {
                    if let Some(ref preset_id) = pre.upstream_preset_id {
                        if let Some(resolved) = presets
                            .iter()
                            .find(|p| p.id == *preset_id)
                            .and_then(ResolvedUpstream::from_preset)
                        {
                            custom_upstream_override = Some(resolved);
                        }
                    }
                }
            }
        }

        // ── Stage 1: 100k+ Reversed-Label Trie Rule Engine (ArcSwap) & Hosts Override (< 0.05ms) ──
        trace::mark("域名过滤");
        let threat = allow_block && !filters::paused() && attr.as_ref().is_some_and(|a| {
            !a.profile.signed && a.profile.exe_path.is_some()
                && !rustdns_win::process_info::is_system_dns_host_process(&a.profile.name)
                && risk::deny(&query.qname)
        });
        if focus_suppressed {
            BOOST_SUPPRESSED_HITS.fetch_add(1, Ordering::Relaxed);
            let (pkt, rcode, answers) = build_blocked_response(&query, cfg.block_mode);
            self.blocked_queries.fetch_add(1, Ordering::Relaxed);
            let entry = self.build_log_entry(
                query.qname,
                query.qtype_name,
                "专注模式压制".to_string(),
                "block",
                rcode.to_string(),
                round2(started.elapsed().as_secs_f64() * 1000.0),
                answers,
                attr.as_ref(),
            );
            self.record_log(entry);
            return pkt;
        }

        if threat || (allow_block && !filters::paused() && self.rule_engine.is_blocked(&query.qname)) {
            let (pkt, rcode, answers) = build_blocked_response(&query, cfg.block_mode);
            self.blocked_queries.fetch_add(1, Ordering::Relaxed);
            let entry = self.build_log_entry(
                query.qname,
                query.qtype_name,
                if threat { "威胁情报" } else { FILTER_BLOCK_LABEL }.to_string(),
                "block",
                rcode.to_string(),
                round2(started.elapsed().as_secs_f64() * 1000.0),
                answers,
                attr.as_ref(),
            );
            self.record_log(entry);
            return pkt;
        }

        trace::mark("Hosts");
        let hosts_suspended = hot.coexist.hosts_suspended;

        // Security checks precede static DNS overrides. No cache or upstream on a local hit.
        let local_answer = self.local.load().as_ref().and_then(|rules| {
            rules.answer(&query, |name| {
                if cfg.enable_hosts_override && !hosts_suspended {
                    self.lookup_hosts_ip(name).map(|(ip, _)| ip)
                } else {
                    None
                }
            })
        });
        if let Some(hit) = local_answer {
            let action = match hit.rcode {
                "NXDOMAIN" => {
                    self.blocked_queries.fetch_add(1, Ordering::Relaxed);
                    "block"
                }
                "SERVFAIL" => "error",
                _ => {
                    self.hosts_overrides.fetch_add(1, Ordering::Relaxed);
                    "hosts"
                }
            };
            let entry = self.build_log_entry(
                query.qname, query.qtype_name, hit.label, action, hit.rcode.into(),
                round2(started.elapsed().as_secs_f64() * 1000.0), hit.answers, attr.as_ref(),
            );
            self.record_log(entry);
            return hit.wire;
        }

        if cfg.enable_hosts_override && !hosts_suspended && (query.qtype == 1 || query.qtype == 28) {
            if let Some((ip, grp_name)) = self.lookup_hosts_ip(&query.qname) {
                let pkt = build_static_answer_response(&query, ip, 60);
                self.hosts_overrides.fetch_add(1, Ordering::Relaxed);
                let ans = if (query.qtype == 1 && ip.is_ipv4()) || (query.qtype == 28 && ip.is_ipv6()) {
                    vec![ip.to_string()]
                } else {
                    Vec::new()
                };
                let entry = self.build_log_entry(
                    query.qname,
                    query.qtype_name,
                    format!("Hosts [{}]", grp_name),
                    "hosts",
                    "NOERROR".to_string(),
                    round2(started.elapsed().as_secs_f64() * 1000.0),
                    ans,
                    attr.as_ref(),
                );
                self.record_log(entry);
                return pkt;
            }
        }

        // ── Stage 1.5: Smart Dual-Stack & Rule-Level `drop_aaaa` Suppression ──
        trace::mark("双栈选择");
        let rule_drop_aaaa = is_blocked_domain(&query.qname, &cfg.drop_aaaa_rules);
        let dynamic_prefer_v4 = cfg.smart_dual_stack_enabled
            && self
                .speed_pick
                .should_prefer_ipv4_over_ipv6(&query.qname, cfg.ipv4_advantage_ms);
        let suppress_ipv6 = rule_drop_aaaa || dynamic_prefer_v4;

        if query.qtype == 28 && suppress_ipv6 {
            let pkt = build_nodata_response(&query);
            self.aaaa_suppressed.fetch_add(1, Ordering::Relaxed);
            let reason = if rule_drop_aaaa {
                "规则禁 IPv6 (drop_aaaa)"
            } else {
                "智能双栈 · IPv4 更快 (抑制 AAAA)"
            };
            let entry = self.build_log_entry(
                query.qname,
                query.qtype_name,
                reason.to_string(),
                "cache",
                "NOERROR".to_string(),
                round2(started.elapsed().as_secs_f64() * 1000.0),
                vec!["NODATA -> IPv4".to_string()],
                attr.as_ref(),
            );
            self.record_log(entry);
            return pkt;
        }

        let prefer_strict_race = accelerated || cfg.speed_pick.mode == SpeedPickMode::StrictRace
            || is_blocked_domain(&query.qname, &cfg.speed_pick.strict_domains)
            || app_policy
                .as_ref()
                .map(|p| p.prefer_speed_pick)
                .unwrap_or(false);

        // ── Stage 2: In-Memory Optimistic Cache (Fresh + Hot-Domain Prefetch + Adaptive Stale Grace) ──
        trace::mark("缓存");
        if !accelerated && cfg.cache_enabled && custom_upstream_override.is_none() {
            let upstream_degraded = !self.health.allow_request(&hot.primary.label);
            let effective_grace =
                OptimisticDnsCache::adaptive_stale_grace(cfg.stale_grace_secs, upstream_degraded);
            let lookup = self
                .cache
                .lock()
                .map(|mut c| c.lookup(&query.qname, query.qtype, effective_grace))
                .unwrap_or(CacheLookup::Miss);

            match lookup {
                CacheLookup::Fresh {
                    raw_wire,
                    elapsed_secs,
                    rcode_name,
                    mut answers,
                    mut upstream_label,
                    should_prefetch_bg,
                } => {
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    if should_prefetch_bg {
                        let rt_bg = Arc::clone(self);
                        let q_bytes_bg = raw_query.to_vec();
                        let dom_bg = query.qname.clone();
                        let qt_bg = query.qtype;
                        tokio::spawn(async move {
                            let _ = rt_bg
                                .resolve_via_upstream(&q_bytes_bg, &dom_bg, qt_bg, true, None)
                                .await;
                            if let Ok(mut c) = rt_bg.cache.lock() {
                                c.finish_bg_refresh(&dom_bg, qt_bg);
                            }
                        });
                    }
                    let mut resp =
                        rewrite_response_txid_and_ttl(&raw_wire, query.txid, elapsed_secs, None);
                    if (accelerated || cfg.speed_pick.enabled) && (query.qtype == 1 || query.qtype == 28) {
                        if let Some(picked) = self.speed_pick.lookup_cached(
                            &query.qname,
                            query.qtype == 28,
                            cfg.speed_pick.cache_ttl_secs,
                        ) {
                            let max_keep = if prefer_strict_race { Some(2) } else { None };
                            if let Some(reordered) =
                                rewrite_answer_ips_order(&resp, &query, &picked.ordered_ips, max_keep)
                            {
                                resp = reordered;
                                answers = picked
                                    .ordered_ips
                                    .iter()
                                    .take(max_keep.unwrap_or(3))
                                    .map(|ip| ip.to_string())
                                    .collect();
                                upstream_label = format!(
                                    "优选缓存 {:.0}ms ({})",
                                    picked.fastest_rtt_ms, upstream_label
                                );
                            }
                        }
                    } else if (query.qtype == 65 || query.qtype == 64)
                        && ((cfg.strip_https_ipv6hint && suppress_ipv6) || cfg.strip_https_ech)
                    {
                        if let Some(rewritten) = rewrite_https_svcb_params(
                            &resp,
                            cfg.strip_https_ipv6hint && suppress_ipv6,
                            cfg.strip_https_ech,
                        ) {
                            resp = rewritten;
                            self.https_rewritten.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    let entry = self.build_log_entry(
                        query.qname,
                        query.qtype_name,
                        format!("缓存 ({})", upstream_label),
                        "cache",
                        rcode_name,
                        round2(started.elapsed().as_secs_f64() * 1000.0),
                        answers,
                        attr.as_ref(),
                    );
                    self.record_log(entry);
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
                                .resolve_via_upstream(&q_bytes_bg, &dom_bg, qt_bg, true, None)
                                .await;
                            if let Ok(mut c) = rt_bg.cache.lock() {
                                c.finish_bg_refresh(&dom_bg, qt_bg);
                            }
                        });
                    }

                    let entry = self.build_log_entry(
                        query.qname,
                        query.qtype_name,
                        format!("乐观缓存 · 后台刷新 ({})", upstream_label),
                        "stale_cache",
                        rcode_name,
                        round2(started.elapsed().as_secs_f64() * 1000.0),
                        answers,
                        attr.as_ref(),
                    );
                    self.record_log(entry);
                    return resp;
                }
                CacheLookup::Miss => {}
            }
        }

        // ── Stages 3 & 4: Singleflight Coalesced Upstream + Circuit Breaker + SpeedPick + HTTPS Rewrite ──
        trace::mark("上游查询与应答处理");
        let _ = (presets, dhcp_up);
        let route_key = custom_upstream_override
            .as_ref()
            .map(|u| u.label.as_str())
            .unwrap_or("default");
        let sf_key = format!(
            "{}:{}:{}",
            query.qname.to_ascii_lowercase(),
            query.qtype,
            route_key
        );

        let rt_sf = Arc::clone(self);
        let q_bytes_sf = raw_query.to_vec();
        let dom_sf = query.qname.clone();
        let qt_sf = query.qtype;
        let custom_sf = custom_upstream_override;

        let (sf_res, was_merged) = self
            .singleflight
            .work(&sf_key, || async move {
                rt_sf
                    .resolve_via_upstream(&q_bytes_sf, &dom_sf, qt_sf, false, custom_sf)
                    .await
            })
            .await;

        match sf_res {
            Ok((raw_resp, mut upstream_label, rcode_name, mut answers)) => {
                let mut final_resp = rewrite_response_txid_and_ttl(&raw_resp, query.txid, 0, None);

                // ── v3.2 Post-Resolve Threat Heuristics: DNS Rebinding & DGA Burst Detection ──
                if cfg.security.rebinding_protection && (query.qtype == 1 || query.qtype == 28) {
                    let resolved_ips = extract_answer_ips(&final_resp);
                    if let Some(priv_ip) = detect_dns_rebinding(&query.qname, &resolved_ips) {
                        self.threats_blocked.fetch_add(1, Ordering::Relaxed);
                        self.record_security_event(
                            "rebinding",
                            "high",
                            &query.qname,
                            attr.as_ref(),
                            format!(
                                "公网域名解析出内网/回环地址 {}，疑似 DNS Rebinding 攻击，已拦截",
                                priv_ip
                            ),
                            "REFUSED 拦截",
                        );
                        let entry = self.build_log_entry(
                            query.qname.clone(),
                            query.qtype_name.clone(),
                            format!("防重绑定拦截 ({})", priv_ip),
                            "block",
                            "REFUSED".to_string(),
                            round2(started.elapsed().as_secs_f64() * 1000.0),
                            Vec::new(),
                            attr.as_ref(),
                        );
                        self.record_log(entry);
                        return build_refused_response(&query);
                    }
                }

                if cfg.security.dga_detection && rcode_name == "NXDOMAIN" {
                    if let Some(entropy) = suspicious_dga_entropy(&query.qname) {
                        if let Some(burst_cnt) = self.threats.record_dga_nxdomain(&actor_key) {
                            self.threats_blocked.fetch_add(1, Ordering::Relaxed);
                            self.record_security_event(
                                "dga",
                                "critical",
                                &query.qname,
                                attr.as_ref(),
                                format!(
                                    "60 秒内出现 {} 次高熵值 NXDOMAIN（熵值 {:.2} > 3.8），高度疑似恶意软件 DGA 域名生成",
                                    burst_cnt, entropy
                                ),
                                "高危预警",
                            );
                        }
                    }
                }

                // Strip `ipv6hint` / `ech` from Type 65 HTTPS / Type 64 SVCB records when enabled
                if (query.qtype == 65 || query.qtype == 64)
                    && ((cfg.strip_https_ipv6hint && suppress_ipv6) || cfg.strip_https_ech)
                {
                    if let Some(rewritten) = rewrite_https_svcb_params(
                        &final_resp,
                        cfg.strip_https_ipv6hint && suppress_ipv6,
                        cfg.strip_https_ech,
                    ) {
                        final_resp = rewritten;
                        self.https_rewritten.fetch_add(1, Ordering::Relaxed);
                        upstream_label = format!("{} · 清理 ipv6hint", upstream_label);
                    }
                }

                // SmartDNS-grade Fastest IP Selection (FastFirst or StrictRace)
                if (accelerated || cfg.speed_pick.enabled) && (query.qtype == 1 || query.qtype == 28) {
                    let is_v6 = query.qtype == 28;
                    let ips = extract_answer_ips(&final_resp);
                    if !ips.is_empty() {
                        if let Some(picked) = self.speed_pick.lookup_cached(
                            &query.qname,
                            is_v6,
                            cfg.speed_pick.cache_ttl_secs,
                        ) {
                            let max_keep = if prefer_strict_race { Some(2) } else { None };
                            if let Some(reordered) = rewrite_answer_ips_order(
                                &final_resp,
                                &query,
                                &picked.ordered_ips,
                                max_keep,
                            ) {
                                final_resp = reordered;
                                answers = picked
                                    .ordered_ips
                                    .iter()
                                    .take(max_keep.unwrap_or(3))
                                    .map(|ip| ip.to_string())
                                    .collect();
                                upstream_label = format!(
                                    "{} · 优选 {:.0}ms",
                                    upstream_label, picked.fastest_rtt_ms
                                );
                            }
                        } else if prefer_strict_race && ips.len() > 1 {
                            let budget = Duration::from_millis(cfg.speed_pick.strict_budget_ms.clamp(40, 500));
                            if let Some(picked) = self
                                .speed_pick
                                .probe_and_cache(&query.qname, is_v6, &ips, &cfg.speed_pick, budget)
                                .await
                            {
                                if let Some(reordered) = rewrite_answer_ips_order(
                                    &final_resp,
                                    &query,
                                    &picked.ordered_ips,
                                    Some(2),
                                ) {
                                    final_resp = reordered;
                                    answers = picked
                                        .ordered_ips
                                        .iter()
                                        .take(2)
                                        .map(|ip| ip.to_string())
                                        .collect();
                                    upstream_label = format!(
                                        "{} · 竞速 {:.0}ms",
                                        upstream_label, picked.fastest_rtt_ms
                                    );
                                }
                            }
                        } else {
                            // FastFirst: return immediately with zero首包延迟, probe in background
                            self.speed_pick.spawn_background_probe(
                                query.qname.clone(),
                                is_v6,
                                ips,
                                cfg.speed_pick.clone(),
                            );
                        }
                    }
                }

                if let Some(ref pre_tag) = hook_pre_tag {
                    upstream_label = format!("{} · {}", upstream_label, pre_tag);
                }

                // ── Stage 4.5: Sandboxed Rhai Post-Response Hook (zero cost when disabled) ──
                if let Some(post) = hooks::run_post_response(
                    &query.qname,
                    &query.qtype_name,
                    proc_name_for_hook,
                    &rcode_name,
                    &upstream_label,
                    &answers,
                ) {
                    if post.block {
                        let (pkt, rcode, blk_ans) = build_blocked_response(&query, cfg.block_mode);
                        self.blocked_queries.fetch_add(1, Ordering::Relaxed);
                        let label = post
                            .tag
                            .as_deref()
                            .map(|t| format!("脚本响应拦截 · {}", t))
                            .unwrap_or_else(|| format!("脚本响应拦截 [{}]", post.script_name));
                        let entry = self.build_log_entry(
                            query.qname,
                            query.qtype_name,
                            label,
                            "block",
                            rcode.to_string(),
                            round2(started.elapsed().as_secs_f64() * 1000.0),
                            blk_ans,
                            attr.as_ref(),
                        );
                        self.record_log(entry);
                        return pkt;
                    }
                    if let Some(ttl) = post.override_ttl {
                        final_resp =
                            rewrite_response_txid_and_ttl(&final_resp, query.txid, 0, Some(ttl));
                        upstream_label = format!("{} · TTL={}s", upstream_label, ttl);
                    }
                    if let Some(ref tag) = post.tag {
                        upstream_label = format!("{} · {}", upstream_label, tag);
                    }
                }

                if was_merged {
                    upstream_label = format!("{} · 合并", upstream_label);
                }

                let entry = self.build_log_entry(
                    query.qname,
                    query.qtype_name,
                    upstream_label,
                    "proxy",
                    rcode_name,
                    round2(started.elapsed().as_secs_f64() * 1000.0),
                    answers,
                    attr.as_ref(),
                );
                self.record_log(entry);
                final_resp
            }
            Err(err_msg) => {
                self.upstream_errors.fetch_add(1, Ordering::Relaxed);
                let entry = self.build_log_entry(
                    query.qname.clone(),
                    query.qtype_name.clone(),
                    err_msg,
                    "error",
                    "SERVFAIL".to_string(),
                    round2(started.elapsed().as_secs_f64() * 1000.0),
                    Vec::new(),
                    attr.as_ref(),
                );
                self.record_log(entry);
                build_servfail_response(&query)
            }
        }
    }

    fn get_or_build_proxy_http_client(&self, proxy_url: &str) -> Option<reqwest::Client> {
        if let Ok(mut guard) = self.proxy_http_cache.lock() {
            if guard.0.as_deref() == Some(proxy_url) {
                return guard.1.clone();
            }
            let built = build_doh_http_client_with_proxy(4000, proxy_url);
            guard.0 = Some(proxy_url.to_string());
            guard.1 = built.clone();
            return built;
        }
        None
    }

    async fn resolve_via_upstream(
        &self,
        raw_query: &[u8],
        domain: &str,
        qtype: u16,
        is_bg_refresh: bool,
        custom_override: Option<ResolvedUpstream>,
    ) -> Result<UpstreamFlightResult, String> {
        let hot = self.hot.load();
        let cfg = &hot.config;
        let presets = &hot.presets;
        let coexist = &hot.coexist;
        let primary = &hot.primary;
        let secondary = &hot.secondary;
        let global = &hot.global;
        let dhcp_up = self.dhcp_upstream.lock().ok().and_then(|g| g.clone());
        let query_epoch = self
            .cache
            .lock()
            .map(|c| c.current_epoch())
            .unwrap_or(1);

        let is_custom = custom_override.is_some();
        let route = if let Some(target) = custom_override {
            RouteDecision::Single(target)
        } else {
            decide_upstream_route_ex(
                domain,
                cfg,
                presets,
                dhcp_up.as_ref(),
                primary,
                secondary.as_ref(),
                global.as_ref(),
                coexist.force_geo_split,
            )
        };

        let timeout = Duration::from_millis(3000);
        let req_started = Instant::now();
        let (raw_resp, upstream_label, won_hedge) = match route {
            RouteDecision::GlobalSplit(mut target) => {
                // When System Proxy (Clash Verge / v2rayN) is active and overseas DoH proxying is enabled,
                // tunnel global DoH queries through the System Proxy to bypass GFW pollution & timeouts!
                let proxied_client = if coexist.proxy_global_doh && target.doh_url.is_some() {
                    coexist
                        .system_proxy
                        .as_deref()
                        .and_then(|u| self.get_or_build_proxy_http_client(u))
                } else {
                    None
                };

                let (client_ref, label_suffix) = if let Some(ref pc) = proxied_client {
                    target.protocol = DnsProtocol::Doh;
                    (pc, " · 经代理海外分流")
                } else {
                    (&self.http_client, " · 海外分流")
                };

                match forward_to_upstream(client_ref, &target, raw_query, timeout).await {
                    Ok(bytes) => {
                        self.health
                            .record_success(&target.label, req_started.elapsed().as_secs_f64() * 1000.0);
                        (bytes, format!("{}{}", target.label, label_suffix), false)
                    }
                    Err(global_err) => {
                        self.health.record_failure(&target.label);
                        // Automatic graceful fallback: if overseas proxied/direct DoH hits a transient
                        // TLS/proxy hiccup, fall back to primary/secondary instead of returning SERVFAIL!
                        match forward_with_hedged_race(
                            &self.http_client,
                            primary,
                            secondary.as_ref(),
                            cfg.hedged_enabled,
                            cfg.hedged_delay_ms,
                            raw_query,
                            timeout,
                        )
                        .await
                        {
                            Ok((bytes, label, _)) => {
                                self.health.record_success(
                                    &label,
                                    req_started.elapsed().as_secs_f64() * 1000.0,
                                );
                                (bytes, format!("{} · 分流降级备援", label), true)
                            }
                            Err(_) => return Err(global_err),
                        }
                    }
                }
            }
            RouteDecision::Single(target) => {
                match forward_to_upstream(&self.http_client, &target, raw_query, timeout).await {
                    Ok(bytes) => {
                        self.health
                            .record_success(&target.label, req_started.elapsed().as_secs_f64() * 1000.0);
                        (bytes, target.label, false)
                    }
                    Err(e) => {
                        self.health.record_failure(&target.label);
                        return Err(e);
                    }
                }
            }
            RouteDecision::PrimaryWithHedge => {
                let primary_allowed = self.health.allow_request(&primary.label);
                let secondary_allowed = secondary
                    .as_ref()
                    .map(|s| self.health.allow_request(&s.label))
                    .unwrap_or(false);

                // Adaptive Circuit Breaker failover: if primary circuit is OPEN and secondary is healthy,
                // immediately shift traffic to secondary without waiting!
                if !primary_allowed && secondary_allowed {
                    if let Some(sec) = secondary.as_ref() {
                        match forward_to_upstream(&self.http_client, sec, raw_query, timeout).await {
                            Ok(bytes) => {
                                self.health.record_success(
                                    &sec.label,
                                    req_started.elapsed().as_secs_f64() * 1000.0,
                                );
                                (bytes, format!("{} · 熔断切换", sec.label), true)
                            }
                            Err(e) => {
                                self.health.record_failure(&sec.label);
                                return Err(e);
                            }
                        }
                    } else {
                        return Err("主上游熔断且无备用上游".to_string());
                    }
                } else {
                    let effective_sec = if secondary_allowed {
                        secondary.as_ref()
                    } else {
                        None
                    };
                    match forward_with_hedged_race(
                        &self.http_client,
                        primary,
                        effective_sec,
                        cfg.hedged_enabled,
                        cfg.hedged_delay_ms,
                        raw_query,
                        timeout,
                    )
                    .await
                    {
                        Ok((bytes, label, won)) => {
                            self.health
                                .record_success(&label, req_started.elapsed().as_secs_f64() * 1000.0);
                            (bytes, label, won)
                        }
                        Err(e) => {
                            self.health.record_failure(&primary.label);
                            if let Some(sec) = effective_sec {
                                self.health.record_failure(&sec.label);
                            }
                            return Err(e);
                        }
                    }
                }
            }
        };

        if won_hedge && !is_bg_refresh {
            self.hedged_wins.fetch_add(1, Ordering::Relaxed);
        }

        let (rcode_name, min_ttl, answers) = extract_response_summary(&raw_resp);

        if cfg.cache_enabled
            && !is_custom
            && (rcode_name == "NOERROR" || rcode_name == "NXDOMAIN")
        {
            if let Ok(mut c) = self.cache.lock() {
                // Epoch-checked write: discard stale pre-switch responses so they never pollute new cache!
                c.insert_checked(
                    query_epoch,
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
    on_batch: Option<ProxyLogCallback>,
}

pub struct LocalProxyManager {
    local: local_rules::Controller,
    store: AppStore,
    session: Mutex<Option<RunningSession>>,
    stopping: AtomicBool,
    process_cache: Arc<process_info::ProcessCache>,
    alerts: Arc<AlertDispatcher>,
    native_notify: Mutex<Option<NativeNotifyCallback>>,
    paused_for_tun: Mutex<Option<(String, Option<ProxyLogCallback>)>>,
    filter_sync:tokio::sync::Mutex<()>,
    last_coexist_msg: Mutex<Option<String>>,
}

impl LocalProxyManager {
    pub fn new(store: AppStore) -> Self {
        hooks::init_hooks_from_store(&store);
        Self {
            store,
            local: local_rules::Controller::default(),
            session: Mutex::new(None),
            stopping: AtomicBool::new(false),
            process_cache: Arc::new(process_info::ProcessCache::new()),
            alerts: Arc::new(AlertDispatcher::new()),
            native_notify: Mutex::new(None),
            paused_for_tun: Mutex::new(None),
            filter_sync:tokio::sync::Mutex::new(()),
            last_coexist_msg: Mutex::new(None),
        }
    }

    pub fn save_local_rules(&self, cfg: local_rules::Config) -> Result<(), String> {
        self.local.save(&self.store, cfg)
    }

    pub fn get_coexist_status(&self) -> ProxyCoexistStatus {
        let paused = self
            .paused_for_tun
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false);
        let cfg_geo = load_proxy_config(&self.store).enable_geo_split;
        let last_msg = self
            .last_coexist_msg
            .lock()
            .ok()
            .and_then(|g| g.clone());
        proxy_coexist::inspect_proxy_coexist_status(&self.store, paused, cfg_geo, last_msg)
    }

    pub fn refresh_live_coexist(&self) {
        let next = compute_live_coexist_runtime(&self.store);
        if let Ok(guard) = self.session.lock() {
            if let Some(sess) = guard.as_ref() {
                let cur = sess.runtime.hot.load();
                let changed = cur.coexist.hosts_suspended != next.hosts_suspended
                    || cur.coexist.force_geo_split != next.force_geo_split
                    || cur.coexist.proxy_global_doh != next.proxy_global_doh
                    || cur.coexist.system_proxy != next.system_proxy;
                if changed {
                    let swapped = build_hot_snapshot(
                        cur.config.clone(),
                        cur.presets.clone(),
                        next,
                    );
                    let new_ns = swapped.cache_namespace;
                    sess.runtime.hot.store(swapped);
                    if let Ok(mut c) = sess.runtime.cache.lock() {
                        c.switch_namespace(new_ns);
                    }
                }
            }
        }
    }

    /// Synchronizes all v3.4 Proxy Coexistence actions:
    /// 1. Auto-suspend / auto-restore managed Hosts when System Proxy or TUN toggles.
    /// 2. Auto-pause local 127.0.0.1:53 proxy when TUN activates, and auto-resume once TUN turns off.
    /// 3. Refresh live local proxy geo-split / proxied-DoH / Hosts-suspend flags in memory.
    ///
    /// Returns `(latest_status, optional_notification_message, hosts_changed, proxy_changed)`.
    pub async fn sync_coexistence(&self) -> (ProxyCoexistStatus, Option<String>, bool, bool) {
        let settings = self.store.load_settings();
        let cfg = settings.proxy_coexist.clone();
        let mut messages: Vec<String> = Vec::new();
        let mut hosts_changed = false;
        let mut proxy_changed = false;

        // 1. Hosts auto-suspend / auto-resume
        let store_for_hosts = self.store.clone();
        if let Ok(Some((ok, msg, changed))) =
            tokio::task::spawn_blocking(move || proxy_coexist::sync_hosts_coexistence(&store_for_hosts))
                .await
        {
            if changed {
                hosts_changed = true;
            }
            if ok || !msg.is_empty() {
                messages.push(msg);
            }
        }

        // 2. TUN mode auto-yield & auto-resume for 127.0.0.1:53 local proxy
        if cfg.enabled && cfg.auto_pause_local_proxy_on_tun {
            let tun_adapters =
                tokio::task::spawn_blocking(windows_net::detect_active_vpn_or_tun_adapters)
                    .await
                    .unwrap_or_default();
            let tun_active = !tun_adapters.is_empty();

            if tun_active && self.is_running() {
                let saved = self.session.lock().ok().and_then(|g| {
                    g.as_ref()
                        .map(|s| (s.bound_adapter.clone(), s.on_batch.clone()))
                });
                if let Some((adapter, cb)) = saved {
                    if let Ok(out) = self.stop().await {
                        if out.ok {
                            if let Ok(mut p) = self.paused_for_tun.lock() {
                                *p = Some((adapter, cb));
                            }
                            proxy_changed = true;
                            messages.push(format!(
                                "检测到 TUN 虚拟网卡活跃 ({})，已自动退让停止本地 53 端口代理并还原物理网卡 DNS 以防冲突",
                                tun_adapters[0]
                            ));
                        }
                    }
                }
            } else if !tun_active && !self.is_running() {
                let pending = self.paused_for_tun.lock().ok().and_then(|mut g| g.take());
                if let Some((adapter, cb)) = pending {
                    let check = tokio::task::spawn_blocking(|| port_guard::check_port_availability(53))
                        .await
                        .ok();
                    if check.map(|c| c.available).unwrap_or(false) {
                        if let Ok(out) = self.start(adapter, cb).await {
                            if out.ok {
                                proxy_changed = true;
                                messages.push("TUN 模式已关闭，已自动恢复 RustDNS 本地 53 端口代理".to_string());
                            }
                        }
                    }
                }
            }
        }

        // 3. Refresh live local proxy runtime flags (geo-split + overseas DoH via System Proxy)
        self.refresh_live_coexist();

        let combined_msg = if messages.is_empty() {
            None
        } else {
            let joined = messages.join("；");
            if let Ok(mut m) = self.last_coexist_msg.lock() {
                *m = Some(joined.clone());
            }
            Some(joined)
        };

        let status = self.get_coexist_status();
        (status, combined_msg, hosts_changed, proxy_changed)
    }

    pub fn set_native_notify(&self, cb: NativeNotifyCallback) {
        if let Ok(mut guard) = self.native_notify.lock() {
            *guard = Some(cb);
        }
    }

    pub fn get_hourly_metrics(&self, hours: u32) -> Result<Vec<HourlyMetricPoint>, String> {
        let db = TelemetryDb::new(telemetry_db_path(&self.store))?;
        db.query_hourly_metrics(hours)
    }

    pub fn search_query_history(
        &self,
        filter: &HistoryQueryFilter,
    ) -> Result<Vec<ProxyQueryLogEntry>, String> {
        let db = TelemetryDb::new(telemetry_db_path(&self.store))?;
        db.search_history(filter)
    }

    pub fn get_telemetry_db_stats(&self) -> Result<TelemetryDbStats, String> {
        let cfg = load_proxy_config(&self.store);
        let db = TelemetryDb::new(telemetry_db_path(&self.store))?;
        db.stats_with_privacy(&cfg.telemetry_privacy)
    }

    pub fn update_telemetry_privacy(
        &self,
        privacy: TelemetryPrivacyConfig,
    ) -> Result<TelemetryDbStats, String> {
        let mut cfg = load_proxy_config(&self.store);
        cfg.telemetry_privacy = privacy.clone();
        let _ = self.update_config(cfg)?;
        let db = TelemetryDb::new(telemetry_db_path(&self.store))?;
        let _ = db.prune_with_privacy(&privacy);
        db.stats_with_privacy(&privacy)
    }

    pub fn purge_telemetry_range(&self, hours_ago: Option<u32>) -> Result<u64, String> {
        let db = TelemetryDb::new(telemetry_db_path(&self.store))?;
        db.purge_range(hours_ago)
    }

    pub fn export_telemetry_history(
        &self,
        filter: &HistoryQueryFilter,
        format: &str,
    ) -> Result<String, String> {
        let db = TelemetryDb::new(telemetry_db_path(&self.store))?;
        db.export_history(filter, format)
    }

    pub fn get_alert_history(&self) -> Vec<AlertDispatchRecord> {
        self.alerts.history()
    }

    pub fn clear_alert_history(&self) {
        self.alerts.clear_history();
    }

    pub async fn send_test_alert(&self) -> AlertDispatchRecord {
        let cfg = load_proxy_config(&self.store);
        let cb = self.native_notify.lock().ok().and_then(|g| g.clone());
        self.alerts
            .dispatch_now(
                &cfg.alerts,
                "test",
                "RustDNS 主动告警通道测试".to_string(),
                format!(
                    "这是一条来自 RustDNS v{} 的测试告警，用于验证 Windows 通知 / Webhook / Bark / Server酱 推送链路正常。",
                    env!("CARGO_PKG_VERSION")
                ),
                cb,
            )
            .await
    }

    pub fn inspect_process(&self, pid: u32) -> ProcessProfile {
        self.process_cache.resolve_pid(pid)
    }

    pub fn get_app_profiles(&self) -> Vec<AppProcessSummary> {
        if let Ok(guard) = self.session.lock() {
            if let Some(sess) = guard.as_ref() {
                return sess.runtime.snapshot_app_profiles();
            }
        }
        // When proxy is stopped, still surface any saved per-app policies so user can manage them
        let policies = load_app_policies(&self.store);
        let mut list: Vec<AppProcessSummary> = policies
            .into_values()
            .map(|pol| AppProcessSummary {
                process_key: pol.process_key.clone(),
                name: if pol.display_name.is_empty() {
                    pol.process_key.clone()
                } else {
                    pol.display_name.clone()
                },
                product_name: None,
                company: None,
                exe_path: if pol.process_key.contains('\\') || pol.process_key.contains('/') {
                    Some(pol.process_key.clone())
                } else {
                    None
                },
                signed: false,
                signer: None,
                icon_data_url: None,
                recent_pids: Vec::new(),
                total_queries: 0,
                measured_queries: 0,
                observed_events: 0,
                blocked_queries: 0,
                cache_hits: 0,
                error_queries: 0,
                etw_attributed: 0,
                socket_attributed: 0,
                avg_latency_ms: 0.0,
                has_measured_latency: false,
                confidence: "low".to_string(),
                new_domain_count: 0,
                last_seen_at: String::new(),
                top_domains: Vec::new(),
                recent_timeline: Vec::new(),
                policy: pol,
            })
            .collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        list
    }

    pub fn save_app_policy(&self, mut policy: AppProcessPolicy) -> Result<Vec<AppProcessSummary>, String> {
        let key = policy.process_key.trim().to_ascii_lowercase();
        if key.is_empty() {
            return Err("应用标识不能为空".to_string());
        }
        policy.process_key = key.clone();
        let mut all = load_app_policies(&self.store);
        all.insert(key.clone(), policy.clone());
        save_app_policies(&self.store, &all)?;

        if let Ok(guard) = self.session.lock() {
            if let Some(sess) = guard.as_ref() {
                if let Ok(mut live_map) = sess.runtime.app_policies.lock() {
                    live_map.insert(key, policy);
                }
            }
        }
        Ok(self.get_app_profiles())
    }

    pub fn reset_app_profiles(&self) {
        if let Ok(guard) = self.session.lock() {
            if let Some(sess) = guard.as_ref() {
                sess.runtime.app_buckets.clear();
            }
        }
    }

    pub fn reset_upstream_health(&self) {
        if let Ok(guard) = self.session.lock() {
            if let Some(sess) = guard.as_ref() {
                sess.runtime.health.reset_all();
            }
        }
    }

    pub fn get_security_events(&self) -> Vec<SecurityEvent> {
        if let Ok(guard) = self.session.lock() {
            if let Some(sess) = guard.as_ref() {
                if let Ok(ring) = sess.runtime.security_events.lock() {
                    return ring.iter().rev().cloned().collect();
                }
            }
        }
        Vec::new()
    }

    pub fn clear_security_events(&self) {
        if let Ok(guard) = self.session.lock() {
            if let Some(sess) = guard.as_ref() {
                if let Ok(mut ring) = sess.runtime.security_events.lock() {
                    ring.clear();
                }
            }
        }
    }

    pub fn scan_dns_bypass(&self) -> Vec<DnsBypassFinding> {
        anti_leak::scan_dns_bypass_events(&self.process_cache)
    }

    pub fn get_anti_leak_status(&self) -> AntiLeakStatus {
        let whitelist = self.whitelisted_bypass_paths();
        anti_leak::get_anti_leak_status(whitelist)
    }

    pub fn set_anti_leak_lock(&self, enabled: bool) -> Result<OperationOutcome, String> {
        if enabled {
            let whitelist = self.whitelisted_bypass_paths();
            anti_leak::enable_anti_leak_lock(&whitelist)
        } else {
            Ok(anti_leak::cleanup_anti_leak_rules())
        }
    }

    fn whitelisted_bypass_paths(&self) -> Vec<String> {
        let mut paths: Vec<String> = load_app_policies(&self.store)
            .into_values()
            .filter(|p| p.allow_direct_bypass)
            .filter(|p| p.process_key.contains('\\') || p.process_key.contains('/'))
            .map(|p| p.process_key)
            .collect();

        // v3.4: Automatically whitelist detected Clash Verge / Mihomo / v2rayN / Xray / Sing-box
        // processes so enabling Anti-Leak strict lock never cuts off the user's proxy client!
        let settings = self.store.load_settings();
        if settings.proxy_coexist.enabled && settings.proxy_coexist.auto_whitelist_proxy_clients {
            for client in proxy_coexist::detect_running_proxy_clients() {
                if let Some(exe) = client.exe_path {
                    if !paths.iter().any(|p| p.eq_ignore_ascii_case(&exe)) {
                        paths.push(exe);
                    }
                }
            }
        }
        paths
    }

    pub fn is_running(&self) -> bool {
        self.session
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    pub fn is_bound_to_adapter(&self, adapter_name: &str) -> bool {
        self.session
            .lock()
            .ok()
            .and_then(|g| {
                g.as_ref()
                    .map(|s| s.bound_adapter.eq_ignore_ascii_case(adapter_name))
            })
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
                    etw: sess.runtime.correlator.telemetry(),
                    upstream_health: sess.runtime.health.summaries(),
                    rule_engine: sess.runtime.rule_engine_stats(),
                    anti_leak_locked: anti_leak::get_anti_leak_status(Vec::new()).locked,
                    config,
                };
            }
        }

        // If NOT running, check if a stale `proxy_active.lock` was left behind by a crash/power cut!
        let stale_lock = port_guard::read_active_lock(&self.store);
        let offline_compiled = compile_combined_rule_engine(&self.store, &config);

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
                speed_pick_hits: 0,
                speed_pick_avg_saved_ms: 0.0,
                singleflight_merged: 0,
                aaaa_suppressed: 0,
                https_rewritten: 0,
                threats_blocked: 0,
                qps_throttled: 0,
            },
            etw: EtwTelemetry {
                active: false,
                events_captured: 0,
                etw_matched: 0,
                socket_matched: 0,
                status_message: "启动本地代理后自动启用 ETW 进程级归因".to_string(),
            },
            upstream_health: Vec::new(),
            rule_engine: RuleEngineStats {
                total_rules: offline_compiled.total_rules,
                block_rules: offline_compiled.block_rules,
                allow_rules: offline_compiled.allow_rules,
                regex_rules: offline_compiled.regex_count,
                trie_nodes: offline_compiled.trie_nodes,
            },
            anti_leak_locked: anti_leak::get_anti_leak_status(Vec::new()).locked,
            config,
        }
    }

    pub fn update_config(&self, next: LocalProxyConfig) -> Result<LocalProxyStatus, String> {
        let saved = save_proxy_config(&self.store, &next)?;
        // Compile new rule trie OFF the hot path, then lock-free ArcSwap into live runtime!
        let compiled = compile_combined_rule_engine(&self.store, &saved);
        if let Ok(guard) = self.session.lock() {
            if let Some(sess) = guard.as_ref() {
                sess.runtime.rule_engine.hot_swap(compiled);
                let cur_coexist = sess.runtime.hot.load().coexist.clone();
                let new_presets = self.store.list_all_presets();
                let swapped = build_hot_snapshot(saved, new_presets, cur_coexist);
                let new_ns = swapped.cache_namespace;
                sess.runtime.hot.store(swapped);
                // Switch namespace & bump epoch so stale pre-switch responses are rejected
                if let Ok(mut c) = sess.runtime.cache.lock() {
                    c.clear();
                    c.switch_namespace(new_ns);
                }
                sess.runtime.speed_pick.clear();
                sess.runtime.health.reset_all();
                if let Ok(mut hc) = sess.runtime.proxy_http_cache.lock() {
                    *hc = (None, None);
                }
                let _ = windows_net::flush_dns_cache_with_settle();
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
                sess.runtime.speed_pick.clear();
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

        // v3.4 Safeguard 0: TUN mode coexistence check (avoid fighting Clash Verge / v2rayN TUN)
        let app_settings = self.store.load_settings();
        if app_settings.proxy_coexist.enabled
            && app_settings.proxy_coexist.auto_pause_local_proxy_on_tun
        {
            let tun_adapters =
                tokio::task::spawn_blocking(windows_net::detect_active_vpn_or_tun_adapters)
                    .await
                    .unwrap_or_default();
            if !tun_adapters.is_empty() {
                return Ok(OperationOutcome {
                    ok: false,
                    message: format!(
                        "检测到 TUN 虚拟网卡活跃 ({})，已自动避让以防止与 Clash Verge / v2rayN 冲突",
                        tun_adapters.join(", ")
                    ),
                    detail: Some(
                        "TUN 模式下全流量与 DNS 分流已由代理内核接管；关闭 TUN 模式，或在「场景自动切 → 代理共存」中关闭自动退让后即可启动"
                            .to_string(),
                    ),
                    snapshot_id: None,
                });
            }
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

        // Bind UDP & TCP 127.0.0.1:<port> FIRST (and best-effort IPv6 [::1]:<port> so Windows
        // IPv6 DNS queries from browsers/Steam also route through RustDNS instead of leaking!)
        let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let udp_sock = Arc::new(
            UdpSocket::bind(bind_addr)
                .await
                .map_err(|e| format!("绑定 UDP {} 失败: {}", bind_addr, e))?,
        );
        let tcp_listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| format!("绑定 TCP {} 失败: {}", bind_addr, e))?;

        let bind_v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
        let udp_sock_v6 = UdpSocket::bind(bind_v6).await.ok().map(Arc::new);
        let tcp_listener_v6 = TcpListener::bind(bind_v6).await.ok();
        let has_ipv6_listener = udp_sock_v6.is_some();

        let correlator = Arc::new(DnsProcessCorrelator::new());
        let notify_cb = self.native_notify.lock().ok().and_then(|g| g.clone());
        let mut runtime = LiveRuntime::new(
            self.store.clone(),
            config.clone(),
            dhcp_upstream_ip.clone(),
            Arc::clone(&correlator),
            Arc::clone(&self.alerts),
            notify_cb,
            true,
        );
        runtime.local = self.local.attach(&self.store)?;
        let runtime = Arc::new(runtime);
        let rt_for_etw = Arc::downgrade(&runtime);
        correlator.set_event_callback(Arc::new(move |profile, domain, qtype, eid| {
            if let Some(rt) = rt_for_etw.upgrade() {
                rt.record_etw_direct_event(profile, domain, qtype, eid);
            }
        }));
        correlator.start_etw();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let on_batch_saved = on_batch.clone();
        spawn_proxy_listeners(
            Arc::clone(&runtime),
            udp_sock,
            tcp_listener,
            udp_sock_v6,
            tcp_listener_v6,
            shutdown_rx,
            on_batch,
        );

        // ── Safeguard 2: Mandatory Self-Test against 127.0.0.1:<port> BEFORE touching NIC ──
        tokio::time::sleep(Duration::from_millis(60)).await;
        let self_test_ok = run_proxy_self_test(port).await;
        if let Err(reason) = self_test_ok {
            let _ = shutdown_tx.send(true);
            correlator.stop_etw();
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

            let has_routable_ipv6 = adapter_for_switch
                .ipv6_addresses
                .iter()
                .any(|ip| !ip.to_ascii_lowercase().starts_with("fe80:"))
                || !adapter_for_switch.ipv6_dns.is_empty();
            let route_ipv6_loopback = has_ipv6_listener && has_routable_ipv6;
            let req = ApplyDnsRequest {
                adapter_name: adapter_for_switch.name.clone(),
                ipv4_primary: Some("127.0.0.1".to_string()),
                ipv4_secondary: None,
                ipv6_primary: if route_ipv6_loopback {
                    Some("::1".to_string())
                } else {
                    None
                },
                ipv6_secondary: None,
                ipv4_reset_dhcp: false,
                ipv6_reset_dhcp: !route_ipv6_loopback
                    && adapter_for_switch.ipv6_dns_mode == DnsMode::Static,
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
                let _ = windows_net::flush_dns_cache_with_settle();
            } else {
                port_guard::remove_active_lock(&store_clone);
            }
            Ok::<(String, OperationOutcome), String>((snap.id, outcome))
        })
        .await
        .map_err(|e| e.to_string())??;

        if !apply_outcome.ok {
            let _ = shutdown_tx.send(true);
            correlator.stop_etw();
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
                on_batch: on_batch_saved,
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

    /// Detaches and shuts down the local 53-port proxy listeners without restoring the old
    /// adapter DNS, used when the user explicitly applies another DNS preset or resets DHCP
    /// directly on the bound adapter.
    pub fn detach_session_for_direct_switch(&self, adapter_name: &str) -> bool {
        let taken = self.session.lock().ok().and_then(|mut guard| {
            let matches = guard
                .as_ref()
                .map(|s| s.bound_adapter.eq_ignore_ascii_case(adapter_name))
                .unwrap_or(false);
            if matches {
                guard.take()
            } else {
                None
            }
        });
        if let Some(sess) = taken {
            let _ = sess.shutdown_tx.send(true);
            sess.runtime.correlator.stop_etw();
            port_guard::remove_active_lock(&self.store);
            if let Ok(mut p) = self.paused_for_tun.lock() {
                *p = None;
            }
            return true;
        }
        false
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
        sess.runtime.correlator.stop_etw();
        let store_clone = self.store.clone();
        let snap_id = sess.snapshot_id.clone();
        let adapter_name = sess.bound_adapter.clone();

        tokio::task::spawn_blocking(move || {
            let _ = anti_leak::cleanup_anti_leak_rules();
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
            sess.runtime.correlator.stop_etw();
            let _ = anti_leak::cleanup_anti_leak_rules();
            let _ = restore_from_snapshot_or_dhcp(&self.store, &sess.snapshot_id, &sess.bound_adapter);
            port_guard::remove_active_lock(&self.store);
        } else {
            let _ = anti_leak::cleanup_anti_leak_rules();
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
    udp_sock_v6: Option<Arc<UdpSocket>>,
    tcp_listener_v6: Option<TcpListener>,
    mut shutdown_rx: watch::Receiver<bool>,
    on_batch: Option<ProxyLogCallback>,
) {
    // 1. IPv4 UDP listener task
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
                            let resp = rt_c.process_dns_query(&req_bytes, peer, false).await;
                            if !resp.is_empty() {
                                let _ = sock_c.send_to(&resp, peer).await;
                            }
                        });
                    }
                }
            }
        }
    });

    // 1b. Optional IPv6 [::1]:53 UDP listener task
    if let Some(udp6) = udp_sock_v6 {
        let rt_udp6 = Arc::clone(&runtime);
        let mut rx_udp6 = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                tokio::select! {
                    _ = rx_udp6.changed() => {
                        if *rx_udp6.borrow() {
                            break;
                        }
                    }
                    recv = udp6.recv_from(&mut buf) => {
                        if let Ok((len, peer)) = recv {
                            let req_bytes = buf[..len].to_vec();
                            let sock_c = Arc::clone(&udp6);
                            let rt_c = Arc::clone(&rt_udp6);
                            tokio::spawn(async move {
                                let resp = rt_c.process_dns_query(&req_bytes, peer, false).await;
                                if !resp.is_empty() {
                                    let _ = sock_c.send_to(&resp, peer).await;
                                }
                            });
                        }
                    }
                }
            }
        });
    }

    // 2. IPv4 TCP listener task (RFC 1035 2-byte length prefix)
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
                    if let Ok((mut stream, peer)) = accepted {
                        let rt_c = Arc::clone(&rt_tcp);
                        tokio::spawn(async move {
                            let mut len_buf = [0u8; 2];
                            if stream.read_exact(&mut len_buf).await.is_err() {
                                return;
                            }
                            let qlen = u16::from_be_bytes(len_buf) as usize;
                            if !(12..=65535).contains(&qlen) {
                                return;
                            }
                            let mut qbuf = vec![0u8; qlen];
                            if stream.read_exact(&mut qbuf).await.is_err() {
                                return;
                            }
                            let resp = rt_c.process_dns_query(&qbuf, peer, true).await;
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

    // 2b. Optional IPv6 [::1]:53 TCP listener task
    if let Some(tcp6) = tcp_listener_v6 {
        let rt_tcp6 = Arc::clone(&runtime);
        let mut rx_tcp6 = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx_tcp6.changed() => {
                        if *rx_tcp6.borrow() {
                            break;
                        }
                    }
                    accepted = tcp6.accept() => {
                        if let Ok((mut stream, peer)) = accepted {
                            let rt_c = Arc::clone(&rt_tcp6);
                            tokio::spawn(async move {
                                let mut len_buf = [0u8; 2];
                                if stream.read_exact(&mut len_buf).await.is_err() {
                                    return;
                                }
                                let qlen = u16::from_be_bytes(len_buf) as usize;
                                if !(12..=65535).contains(&qlen) {
                                    return;
                                }
                                let mut qbuf = vec![0u8; qlen];
                                if stream.read_exact(&mut qbuf).await.is_err() {
                                    return;
                                }
                                let resp = rt_c.process_dns_query(&qbuf, peer, true).await;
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
    }

    // 3. Lightweight Active System-Proxy Client Observer (discovers Chrome/Edge/Steam tunneling
    //    directly through Clash Verge 127.0.0.1:7897 or v2rayN 127.0.0.1:10809 every 2.5s)
    let rt_obs = Arc::clone(&runtime);
    let mut rx_obs = shutdown_rx.clone();
    tokio::spawn(async move {
        let mut obs_tick = tokio::time::interval(Duration::from_millis(2500));
        loop {
            tokio::select! {
                _ = rx_obs.changed() => {
                    if *rx_obs.borrow() {
                        break;
                    }
                }
                _ = obs_tick.tick() => {
                    let rt_blocking = Arc::clone(&rt_obs);
                    let _ = tokio::task::spawn_blocking(move || {
                        rt_blocking.poll_system_proxy_clients();
                    })
                    .await;
                }
            }
        }
    });

    // 4. Anti-jank 180ms Batched Live Query Log + Real-time ETW App Profile Heartbeat Emitter
    if let Some(callback) = on_batch {
        let rt_log = Arc::clone(&runtime);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(LOG_FLUSH_INTERVAL_MS));
            let mut tick_count: u64 = 0;
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        tick_count = tick_count.wrapping_add(1);
                        let batch: Vec<ProxyQueryLogEntry> = rt_log
                            .pending_batch
                            .lock()
                            .map(|mut b| std::mem::take(&mut *b))
                            .unwrap_or_default();
                        let apps_changed = if tick_count.is_multiple_of(5) {
                            rt_log.apps_dirty.swap(false, Ordering::Relaxed)
                        } else {
                            false
                        };
                        if !batch.is_empty() || apps_changed {
                            let stats = rt_log.snapshot_stats();
                            let etw = rt_log.correlator.telemetry();
                            let upstream_health = rt_log.health.summaries();
                            callback(ProxyLogBatch {
                                entries: batch,
                                stats,
                                etw,
                                upstream_health,
                                apps_updated: apps_changed,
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

        let correlator = Arc::new(DnsProcessCorrelator::new());
        let runtime = Arc::new(LiveRuntime::new(
            store,
            cfg,
            None,
            correlator,
            Arc::new(AlertDispatcher::new()),
            None,
            false,
        ));
        let (tx, rx) = watch::channel(false);
        spawn_proxy_listeners(Arc::clone(&runtime), udp, tcp, None, None, rx, None);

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

        #[cfg(windows)]
        {
            let apps = runtime.snapshot_app_profiles();
            assert!(
                !apps.is_empty(),
                "Windows localhost socket attribution should identify our test runner process"
            );
            assert_eq!(apps[0].blocked_queries, 1);
            assert_eq!(apps[0].total_queries, 1);
        }

        let _ = tx.send(true);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn drop_aaaa_rule_suppresses_aaaa_with_clean_nodata() {
        let dir = std::env::temp_dir().join(format!("rustdns_v31_aaaa_{}", rand::random::<u32>()));
        let store = AppStore::new(dir.clone());
        let cfg = LocalProxyConfig {
            listen_port: 0,
            drop_aaaa_rules: vec!["*.slowv6.test".to_string()],
            ..LocalProxyConfig::default()
        };

        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port = udp.local_addr().unwrap().port();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();

        let correlator = Arc::new(DnsProcessCorrelator::new());
        let runtime = Arc::new(LiveRuntime::new(
            store,
            cfg,
            None,
            correlator,
            Arc::new(AlertDispatcher::new()),
            None,
            false,
        ));
        let (tx, rx) = watch::channel(false);
        spawn_proxy_listeners(Arc::clone(&runtime), udp, tcp, None, None, rx, None);

        let (parsed, _ms) = query_udp(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            "cdn.slowv6.test",
            RecordType::Aaaa,
            Duration::from_secs(2),
        )
        .await
        .unwrap();

        assert_eq!(parsed.rcode, 0);
        assert!(parsed.records.is_empty());
        assert_eq!(runtime.snapshot_stats().aaaa_suppressed, 1);

        let _ = tx.send(true);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn perf_benchmark_cache_hit_p99_qps_and_memory_cap() {
        let mut cache = OptimisticDnsCache::new();
        let ep = cache.switch_namespace(0xCAFE_BABE);

        // Insert 6,000 distinct domains (> MAX_CACHE_ENTRIES = 4096) to verify bounded memory cap
        let sample_wire = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        for i in 0..6000usize {
            cache.insert_checked(
                ep,
                &format!("svc-{}.bench.local", i),
                1,
                sample_wire.clone(),
                "NOERROR".to_string(),
                vec!["10.0.0.1".to_string()],
                "Bench".to_string(),
                300,
            );
        }
        assert!(
            cache.len() <= cache::MAX_CACHE_ENTRIES,
            "cache size {} must stay bounded <= {}",
            cache.len(),
            cache::MAX_CACHE_ENTRIES
        );

        // Benchmark 5,000 hot cache hits and compute P99 latency & QPS
        let mut latencies_us: Vec<u128> = Vec::with_capacity(5000);
        let t_total = Instant::now();
        let mut hits = 0usize;
        for i in 0..5000usize {
            let dom = format!("svc-{}.bench.local", 5900 + (i % 100));
            let t0 = Instant::now();
            if matches!(cache.lookup(&dom, 1, 3600), CacheLookup::Fresh { .. }) {
                hits += 1;
            }
            latencies_us.push(t0.elapsed().as_micros());
        }
        let elapsed_s = t_total.elapsed().as_secs_f64().max(1e-6);
        let qps = (5000.0 / elapsed_s) as u64;
        latencies_us.sort_unstable();
        let p99_us = latencies_us[(latencies_us.len() * 99) / 100];

        assert_eq!(hits, 5000);
        assert!(
            p99_us < 5000,
            "cache hit P99 latency should be < 5ms, got {}us (QPS={})",
            p99_us,
            qps
        );
    }
}
mod trace;

#[cfg(test)]
mod scene_tests {
    use super::*;
    #[test]
    fn temporary_whitelist_and_telemetry_suppression() {
        let b = Boost {
            domains: vec!["*.example.com".into(), "host.lan".into()],
            suppressed_domains: vec![
                "telemetry.microsoft.com".into(),
                "*.example.com".into(),
                "host.lan".into(),
            ],
            deferred: vec!["updater.exe".into()],
            upstream: None,
        };
        assert!(b.matches("game.example.com"));
        assert!(!b.matches("game.example.com.invalid"));
        assert!(!b.matches("host.lan"));

        // Suppressed telemetry domains match, while accelerated whitelist & intranet are immune
        assert!(b.is_suppressed("telemetry.microsoft.com"));
        assert!(!b.is_suppressed("game.example.com"));
        assert!(!b.is_suppressed("host.lan"));

        set_boost(Some(b));
        assert!(is_boost_active());
        set_boost(None);
        assert!(!is_boost_active());
        assert_eq!(boost_counters(), (0, 0, 0));
    }
}
