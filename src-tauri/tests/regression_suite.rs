//! Automated Integration Regression Suite for RustDNS (Point 5 Hard Redlines):
//! 1. Disconnect / DNS snapshot & full-config rollback integrity
//! 2. Port 53 UDP/TCP conflict detection & stale proxy lock crash recovery
//! 3. WFP dynamic session safety & GeoIP MMDB lazy release
//! 4. Cold-start resource budget & zero-overhead optional module invariants

use chrono::Utc;
use rust_dns_tool_lib::{
    dns_switch, firewall::Firewall, platform, port_guard, presets::AppStore, risk::Guard,
    runtime_budget, windows_net, AppState,
};
use rustdns_core::models::{DnsMode, DnsSnapshot, ProxyActiveLock};
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::Mutex;

static NETDIAG_TEST_LOCK: Mutex<()> = Mutex::new(());

fn temp_store(tag: &str) -> AppStore {
    let dir = std::env::temp_dir().join(format!(
        "rustdns-regression-{}-{}",
        tag,
        rand::random::<u64>()
    ));
    let _ = fs::create_dir_all(&dir);
    AppStore::new(dir)
}

#[test]
fn regression_disconnect_and_snapshot_rollback() {
    let store = temp_store("rollback");

    // 1. Mismatched adapter snapshot rollback must ALWAYS be rejected before touching Win32 DNS
    let snap = DnsSnapshot {
        id: "snap-mismatch-test".to_string(),
        created_at: Utc::now().to_rfc3339(),
        adapter_name: "NonExistentAdapter-Regression".to_string(),
        adapter_guid: Some("{00000000-0000-0000-0000-000000000000}".to_string()),
        reason: "regression-test".to_string(),
        ipv4_mode: DnsMode::Static,
        ipv4_dns: vec!["223.5.5.5".to_string()],
        ipv6_mode: DnsMode::Dhcp,
        ipv6_dns: vec![],
        doh_enabled: false,
        doh_url: None,
        target_summary: Some("223.5.5.5".to_string()),
        native_v4: None,
        native_v6: None,
    };
    store.add_snapshot(snap.clone()).unwrap();
    let res = dns_switch::execute_snapshot_rollback(&store, &snap.id, Some("OtherAdapter"), false);
    assert!(
        res.is_err(),
        "rollback must refuse when snapshot adapter does not match target adapter"
    );

    // 2. Full platform config snapshot + template apply + 1-click rollback round-trip
    let orig_proxy = rustdns_proxy::load_proxy_config(&store);
    let (backup, _) = platform::apply_builtin_template(&store, "tpl-privacy-adblock").unwrap();
    let modified = rustdns_proxy::load_proxy_config(&store);
    assert_eq!(modified.telemetry_privacy.mode, "stats_only");

    platform::restore_local_backup(&store, &backup.id).unwrap();
    let restored = rustdns_proxy::load_proxy_config(&store);
    assert_eq!(
        restored.telemetry_privacy.mode,
        orig_proxy.telemetry_privacy.mode
    );

    // 3. Rollback safety drill verifies E2EE tamper rejection, Rhai DoS breaker, and redaction
    let drill = platform::run_rollback_drill_core(&store);
    assert!(drill.steps.len() >= 5);
    for step in drill.steps.iter().take(4) {
        assert!(step.passed, "drill step {} failed: {}", step.id, step.detail);
    }

    let _ = fs::remove_dir_all(&store.base_dir);
}

#[test]
fn regression_port53_conflict_and_stale_lock_recovery() {
    let store = temp_store("port53");

    // 1. Bind a real loopback UDP + TCP ephemeral port to simulate a port 53 conflict
    let udp = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind ephemeral udp");
    let port = udp.local_addr().unwrap().port();
    let tcp = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).ok();

    let busy_check = port_guard::check_port_availability(port);
    assert!(
        !busy_check.available,
        "port_guard must report port {} unavailable while occupied",
        port
    );
    assert!(
        !busy_check.conflicts.is_empty(),
        "port_guard must identify at least one conflicting owner"
    );

    drop(tcp);
    drop(udp);

    let free_check = port_guard::check_port_availability(port);
    assert!(
        free_check.available,
        "port_guard must report port {} available after release: {}",
        port,
        free_check.message
    );

    // 2. Simulated crash stale proxy_active.lock detection & recovery cleanup
    let lock = ProxyActiveLock {
        adapter_name: "Ethernet".to_string(),
        adapter_guid: "{REGRESSION-GUID}".to_string(),
        snapshot_id: "snap-crash-recovery".to_string(),
        dhcp_upstream: Some("192.168.1.1".to_string()),
        started_at: Utc::now().to_rfc3339(),
        pid: 999_999,
    };
    port_guard::write_active_lock(&store, &lock).unwrap();
    let loaded = port_guard::read_active_lock(&store).expect("lock must be readable after crash");
    assert_eq!(loaded.snapshot_id, "snap-crash-recovery");
    assert_eq!(loaded.pid, 999_999);

    port_guard::remove_active_lock(&store);
    assert!(
        port_guard::read_active_lock(&store).is_none(),
        "stale lock must be completely removed after recovery"
    );

    // 3. Conflict hint classification for known proxy/service holders
    assert!(port_guard::process_conflict_hint("clash-verge.exe").is_some());
    assert!(port_guard::process_conflict_hint("svchost.exe").is_some());

    let _ = fs::remove_dir_all(&store.base_dir);
}

#[test]
fn regression_wfp_dynamic_session_and_lazy_geoip_release() {
    // 1. Fresh Firewall must NOT eagerly decompress GeoIP/ASN MMDB into RAM
    let fw = Firewall::default();
    let (loaded, rules) = fw.memory_state();
    assert!(!loaded, "GeoIP MMDB must remain unloaded on cold start");
    assert_eq!(rules, 0, "no WFP dynamic sessions may exist on cold start");

    // 2. Calling release_idle_cache on an idle Firewall is safe & idempotent
    assert!(!fw.release_idle_cache());

    // 3. Verify real Windows adapter enumeration works without elevation crash
    let adapters = windows_net::list_adapters();
    assert!(adapters.is_ok(), "adapter enumeration must succeed cleanly");
}

#[test]
fn regression_resource_budget_cold_start_redlines() {
    let _guard = NETDIAG_TEST_LOCK.lock().unwrap();
    rust_dns_tool_lib::links::shutdown_on_exit();
    let state = AppState::new();
    let fw = Firewall::default();
    let risk_guard = Guard::default();

    let snap = runtime_budget::collect_runtime_budget(&state, &fw, &risk_guard);
    assert_eq!(snap.memory_budget_mb, runtime_budget::MEMORY_BUDGET_MB);
    assert_eq!(snap.cpu_budget_pct, runtime_budget::CPU_BUDGET_PCT);
    assert_eq!(snap.modules.len(), 7);

    // Optional heavy modules must be unloaded & inactive by default
    for id in ["wfp-firewall", "netdiag", "fault-center", "local-proxy", "risk-baseline"] {
        let m = snap
            .modules
            .iter()
            .find(|x| x.id == id)
            .unwrap_or_else(|| panic!("missing module {}", id));
        assert!(
            !m.active && !m.loaded_in_memory,
            "module {} must stay unloaded at cold start, got: {:?}",
            id,
            m
        );
    }

    // Releasing idle memory on disabled risk guard is safe & returns cleanly
    assert!(!risk_guard.release_if_disabled());
}

#[test]
fn regression_route_b_netdiag_mtr_focus_arp_and_bufferbloat() {
    let _guard = NETDIAG_TEST_LOCK.lock().unwrap();
    use rust_dns_tool_lib::{links, updater};
    use rustdns_netdiag::{
        arp_guard::ArpBaselineTracker,
        bufferbloat::grade_inflation,
        focus_mode::builtin_presets,
        mtr::{probe_hop_batch, probe_pmtu, resolve_ipv4, ICMP_SUCCESS},
    };
    use std::sync::Arc;

    // 1. Driverless Win32 ICMP MTR + shared lazy GeoIP release (no permanent OnceLock leak)
    let fw = Arc::new(Firewall::default());
    assert!(!fw.memory_state().0, "GeoIP must stay unloaded before MTR runs");
    let dst = resolve_ipv4("127.0.0.1").unwrap();
    let hops = probe_hop_batch(dst, 1, 4, |ip| fw.lookup_asn_info(ip)).unwrap();
    assert_eq!(hops.len(), 1);
    assert_eq!(hops[0].status, ICMP_SUCCESS);
    assert!(fw.memory_state().0, "GeoIP loads lazily on first MTR ASN lookup");
    assert!(
        fw.release_idle_cache(),
        "shared GeoIP cache must be releasable once idle"
    );
    assert!(!fw.memory_state().0, "GeoIP cache must be zero after release");

    let pmtu = probe_pmtu("127.0.0.1").unwrap();
    assert_eq!(pmtu.estimated_mtu, Some(1500));

    // 2. Focus Mode built-in presets, telemetry suppression, whitelist immunity & exit self-heal
    let presets = builtin_presets();
    assert!(presets.len() >= 6);
    let gaming = presets.iter().find(|p| p.id == "steam").unwrap();
    let valid = gaming.scene.validate().unwrap();
    rustdns_proxy::set_boost(Some(rustdns_proxy::Boost {
        domains: valid.domains.clone(),
        suppressed_domains: valid.suppressed_domains.clone(),
        deferred: valid.background.clone(),
        upstream: None,
    }));
    assert!(rustdns_proxy::is_boost_active());
    links::shutdown_on_exit();
    assert!(
        !rustdns_proxy::is_boost_active(),
        "shutdown_on_exit must immediately clear Focus Mode overlay"
    );

    // 3. ARP Gateway MAC jump detection & explicit trust baseline
    let mut tracker = ArpBaselineTracker::default();
    assert!(!tracker
        .evaluate("{ADAPTER}", "LabWiFi", "192.168.1.1", Some("11-22-33-44-55-66".into()))
        .changed);
    let jump = tracker.evaluate("{ADAPTER}", "LabWiFi", "192.168.1.1", Some("AA-BB-CC-DD-EE-FF".into()));
    assert!(jump.changed && jump.alert_message.is_some());
    tracker.trust_mac("{ADAPTER}", "LabWiFi", "192.168.1.1", "AA-BB-CC-DD-EE-FF");
    assert!(!tracker
        .evaluate("{ADAPTER}", "LabWiFi", "192.168.1.1", Some("AA-BB-CC-DD-EE-FF".into()))
        .changed);

    // 4. Bufferbloat grade thresholds & Stable/Beta update channel normalization
    assert_eq!(grade_inflation(3.0), "A+");
    assert_eq!(grade_inflation(25.0), "A");
    assert_eq!(grade_inflation(250.0), "F");
    assert_eq!(updater::normalize_update_channel("beta"), "beta");
    assert_eq!(updater::normalize_update_channel("stable"), "stable");
    assert_eq!(updater::normalize_update_channel("other"), "stable");
}

#[test]
fn regression_v440_network_profiles_precision_scoring_quality_and_focus_fix() {
    use rust_dns_tool_lib::{build_network_profile_meta_for_adapter, insights};
    use rustdns_core::models::{
        AdapterInfo, BenchmarkConfig, BenchmarkResult, DnsMode, DomainProbeStat, RecommendMode,
        RecordType,
    };
    use rustdns_core::scoring;
    use std::collections::HashMap;

    // 1. Focus Mode Tencent gaming preset with space in exe ("league of legends.exe") must validate cleanly
    let gaming_preset = rustdns_netdiag::focus_mode::builtin_presets()
        .into_iter()
        .find(|p| p.id == "tencent_game")
        .expect("builtin tencent_game focus preset exists");
    let validated_focus = gaming_preset
        .scene
        .validate()
        .expect("gaming preset containing 'league of legends.exe' must pass validation");
    assert!(validated_focus
        .apps
        .iter()
        .any(|a| a == "league of legends.exe"));

    // 2. Isolated per-network profiles + honest route labeling + >24h staleness + legacy separation
    let store = temp_store("v440_profiles");
    let dir = store.base_dir.clone();
    let presets = store.list_all_presets();

    let home_adapter = AdapterInfo {
        name: "WLAN".into(),
        description: "Intel Wi-Fi 6E".into(),
        guid: "{HOME-NIC}".into(),
        if_index: 8,
        adapter_type: "Wi-Fi".into(),
        connected: true,
        mac_address: "AA-BB-CC-11-22-33".into(),
        ipv4_addresses: vec!["192.168.1.100".into()],
        ipv6_addresses: vec!["2409:8a00::1".into()],
        ipv4_dns_mode: DnsMode::Static,
        ipv4_dns: vec!["223.5.5.5".into()],
        ipv6_dns_mode: DnsMode::Dhcp,
        ipv6_dns: vec![],
        doh_enabled: false,
        dns_suffix: Some("lan".into()),
        gateway_ip: Some("192.168.1.1".into()),
        gateway_mac: Some("11-22-33-44-55-66".into()),
        wifi_ssid: Some("Home-5G".into()),
        wifi_bssid: None,
    };
    let mut hotspot_adapter = home_adapter.clone();
    hotspot_adapter.wifi_ssid = Some("iPhone-Hotspot".into());
    hotspot_adapter.gateway_ip = Some("172.20.10.1".into());
    hotspot_adapter.ipv6_addresses.clear();

    let home_direct = build_network_profile_meta_for_adapter(Some(&home_adapter), None, &[]);
    let home_tun = build_network_profile_meta_for_adapter(
        Some(&home_adapter),
        None,
        &["Mihomo".to_string()],
    );
    let hotspot = build_network_profile_meta_for_adapter(Some(&hotspot_adapter), None, &[]);

    assert_ne!(home_direct.profile_id, hotspot.profile_id);
    assert_ne!(home_direct.profile_id, home_tun.profile_id);
    assert_eq!(home_direct.route_label, "系统默认路由");
    assert!(home_tun.route_label.contains("TUN"));
    assert!(home_direct.ipv6_available);
    assert!(!hotspot.ipv6_available);

    let cfg = BenchmarkConfig {
        precision_mode: "precise".into(),
        rounds: 30,
        ..Default::default()
    };
    let sample_res = BenchmarkResult {
        preset_id: presets[0].id.clone(),
        target: presets[0].primary.clone(),
        protocol: presets[0].protocol,
        avg_ms: Some(12.0),
        min_ms: Some(9.0),
        max_ms: Some(18.0),
        jitter_ms: Some(1.6),
        p50_ms: Some(11.5),
        p95_ms: Some(17.0),
        outlier_count: 0,
        first_ms: Some(18.0),
        warm_avg_ms: Some(11.0),
        cdn_tcp_ms: Some(20.0),
        cdn_probes: vec![],
        domain_probes: vec![
            DomainProbeStat {
                domain: "github.com".into(),
                ok_count: 5,
                total_count: 5,
                avg_ms: Some(12.0),
            },
            DomainProbeStat {
                domain: "registry.npmjs.org".into(),
                ok_count: 5,
                total_count: 5,
                avg_ms: Some(13.0),
            },
        ],
        suspected_pollution: false,
        success_count: 10,
        total_count: 10,
        loss_percent: 0.0,
        resolved_ips: vec!["140.82.113.4".into()],
        rcode: Some("NOERROR".into()),
        error: None,
        tested_at: chrono::Utc::now().to_rfc3339(),
        network_profile_id: Some(home_direct.profile_id.clone()),
        route_label: Some(home_direct.route_label.clone()),
        scenario: Some("dev".into()),
        query_type: Some(RecordType::A),
        precision_mode: Some("standard".into()),
    };

    store
        .record_network_benchmark(home_direct.clone(), &[sample_res.clone()], &cfg, &presets)
        .expect("record home benchmark");
    assert!(store.load_network_profile(&home_direct.profile_id).is_some());
    assert!(
        store.load_network_profile(&hotspot.profile_id).is_none(),
        "hotspot must remain isolated from home wifi results"
    );

    // 3. Scoring confidence & Dev mode reachability distinction
    let mut res_map = HashMap::new();
    res_map.insert(presets[0].id.clone(), sample_res.clone());
    let mut partial_dev = sample_res.clone();
    partial_dev.preset_id = presets[1].id.clone();
    partial_dev.avg_ms = Some(6.0);
    partial_dev.success_count = 3;
    partial_dev.total_count = 3;
    partial_dev.p95_ms = None;
    partial_dev.domain_probes = vec![
        DomainProbeStat {
            domain: "github.com".into(),
            ok_count: 1,
            total_count: 3,
            avg_ms: Some(6.0),
        },
        DomainProbeStat {
            domain: "hub.docker.com".into(),
            ok_count: 0,
            total_count: 3,
            avg_ms: None,
        },
    ];
    res_map.insert(presets[1].id.clone(), partial_dev);
    let ranked = scoring::rank_presets(
        &presets[..2],
        &res_map,
        &HashMap::new(),
        RecommendMode::Dev,
    );
    assert_eq!(ranked[0].preset_id, presets[0].id);
    assert_eq!(ranked[0].confidence, "high");
    assert_ne!(ranked[1].confidence, "high");

    // 4. Long-Term Quality Analysis 2.0 (3–10 candidates, 4 time-of-day slots, evening congestion, cap)
    let mut qprof = insights::Profile::default();
    qprof.plan.candidates = vec![
        "223.5.5.5".into(),
        "119.29.29.29".into(),
        "180.76.76.76".into(),
        "180.184.1.1".into(),
    ];
    qprof.plan.normalize();
    assert!(qprof.plan.validate().is_ok());

    let mut too_many = qprof.plan.clone();
    too_many.candidates = (1..=11).map(|i| format!("1.1.1.{i}")).collect();
    assert!(too_many.validate().is_err(), ">10 candidates must be rejected");

    let analytics = insights::compute_long_term_analytics(&qprof, 168, chrono::Utc::now().timestamp());
    assert_eq!(analytics.candidates.len(), 4);
    assert_eq!(analytics.candidates[0].slots.len(), 4);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn regression_v450_cache_manager_temp_allow_subscriptions_and_trace_jumps() {
    use rustdns_core::models::LocalProxyConfig;
    use rustdns_core::proxy_cache::OptimisticDnsCache;
    use rustdns_proxy::{
        filters, plan_config_cache_invalidation, save_proxy_config, CacheInvalidationPlan,
        LocalProxyManager,
    };

    // 1. Selective config invalidation preserves unaffected cache entries
    let base = LocalProxyConfig::default();
    let mut budget_only = base.clone();
    budget_only.cache_max_entries = 2048;
    budget_only.cache_max_memory_kb = 4096;
    assert_eq!(
        plan_config_cache_invalidation(&base, &budget_only),
        CacheInvalidationPlan::None
    );

    let mut rule_only = base.clone();
    rule_only.block_rules.push("||ads.v450.test^".into());
    assert!(matches!(
        plan_config_cache_invalidation(&base, &rule_only),
        CacheInvalidationPlan::Selective { .. }
    ));

    // 2. Cache manager granular operations (negative cache, suffix purge, memory budget, epoch guard)
    let mut cache = OptimisticDnsCache::new();
    cache.set_budget(128, 256 * 1024);
    let ep1 = cache.current_epoch();
    cache.insert_checked(
        ep1,
        "a.service.test",
        1,
        vec![0; 64],
        "NOERROR".into(),
        vec!["1.1.1.1".into()],
        "Primary".into(),
        120,
    );
    cache.insert_checked(
        ep1,
        "nx.service.test",
        1,
        vec![0; 64],
        "NXDOMAIN".into(),
        vec![],
        "Primary".into(),
        600,
    );
    let snap = cache.snapshot_view(3600, None, None, false, 50);
    assert_eq!(snap.total_entries, 2);
    assert_eq!(snap.negative_entries, 1);

    let removed_neg = cache.remove_filtered(None, None, true);
    assert_eq!(removed_neg, 1);
    assert!(cache.peek("a.service.test", 1).is_some());

    let ep2 = cache.bump_epoch();
    assert!(!cache.insert_checked(
        ep1,
        "stale.test",
        1,
        vec![0; 32],
        "NOERROR".into(),
        vec!["2.2.2.2".into()],
        "Old".into(),
        60,
    ));
    assert!(cache.insert_checked(
        ep2,
        "fresh.test",
        1,
        vec![0; 32],
        "NOERROR".into(),
        vec!["2.2.2.2".into()],
        "New".into(),
        60,
    ));

    // 3. Temporary allowlist (app-scoped + global) reflected in live match & trace simulator with jump targets
    filters::clear_temp_allows_for_test();
    let store = temp_store("v450_filters");
    let dir = store.base_dir.clone();
    let mut cfg = LocalProxyConfig::default();
    cfg.block_rules.push("||blocked.v450.test^".into());
    cfg.block_rules.push("@@||conflict.v450.test^".into());
    cfg.block_rules.push("||conflict.v450.test^".into());
    save_proxy_config(&store, &cfg).unwrap();

    let mgr = LocalProxyManager::new(store);
    let before_steps = mgr.explain("blocked.v450.test", false, "c:\\app\\tool.exe", "");
    let filter_step = before_steps
        .iter()
        .find(|s| s["name"] == "域名过滤")
        .expect("filter step exists");
    assert!(filter_step["result"]
        .as_str()
        .unwrap_or("")
        .starts_with("拦截"));
    assert_eq!(filter_step["jumpTab"].as_str(), Some("security"));

    // Grant 5-minute app-scoped temp allow
    let allows = mgr
        .add_temp_allow(
            "blocked.v450.test",
            5,
            Some("c:\\app\\tool.exe".into()),
            Some("tool.exe".into()),
        )
        .unwrap();
    assert_eq!(allows.len(), 1);
    let after_same_app = mgr.explain("blocked.v450.test", false, "c:\\app\\tool.exe", "");
    assert!(after_same_app
        .iter()
        .find(|s| s["name"] == "域名过滤")
        .unwrap()["result"]
        .as_str()
        .unwrap()
        .contains("临时放行"));
    // Different app must still remain blocked!
    let after_other_app = mgr.explain("blocked.v450.test", false, "c:\\app\\other.exe", "");
    assert!(after_other_app
        .iter()
        .find(|s| s["name"] == "域名过滤")
        .unwrap()["result"]
        .as_str()
        .unwrap()
        .starts_with("拦截"));

    // 4. Subscription conflict audit & batch common-site testing
    let audit = mgr.audit_subscriptions();
    assert!(audit.conflicts.iter().any(|c| c.domain == "conflict.v450.test"));
    let batch = mgr.batch_test_sites(vec!["blocked.v450.test".into(), "github.com".into()], "");
    assert_eq!(batch.len(), 2);
    assert!(batch[0].blocked);
    assert_eq!(batch[0].jump_tab.as_deref(), Some("security"));
    assert!(!batch[1].blocked);

    filters::clear_temp_allows_for_test();
    drop(mgr);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn regression_v460_fault_timeline_site_doctor2_mtr_v6_and_sanitized_export() {
    use rust_dns_tool_lib::fault_center::{
        build_daily_quality_report, db_path_for, export_diagnostic_report, list_monitor_sites,
        list_mtr_history, preview_diagnostic_export, query_timeline, record_event,
        save_monitor_sites, save_mtr_snapshot, NewFaultEvent, RedactionOptions, SiteMonitorTarget,
    };
    use rustdns_netdiag::mtr::{
        analyze_mtr_hops, probe_hop_batch_v6, resolve_ipv6, MtrHopSnapshot, ICMP_SUCCESS,
    };
    use rustdns_proxy::LocalProxyManager;
    use std::net::Ipv6Addr;
    use std::sync::Arc;

    let store = temp_store("v460_fault_center");
    let dir = store.base_dir.clone();
    let proxy = Arc::new(LocalProxyManager::new(store.clone()));

    // 1. Lazy on-demand SQLite guarantee: DB does not exist until first write/query
    assert!(!db_path_for(&store).exists());
    let empty_tl = query_timeline(&store, 24, None).unwrap();
    assert!(empty_tl.events.is_empty());
    assert!(!db_path_for(&store).exists());

    // 2. Record 7-second failover episode + isolated sparse episode (honest unknown cause)
    let base_ts = chrono::Utc::now().timestamp() - 400;
    record_event(
        &store,
        NewFaultEvent {
            category: "dns".into(),
            severity: "error".into(),
            title: "主 DNS 连续三次超时".into(),
            detail: "223.5.5.5 查询超时，网关可达".into(),
            domain: Some("secret.corp.local".into()),
            ip: Some("10.88.99.77".into()),
            ssid: Some("Corp-Private-5G".into()),
            process_path: Some("C:\\Users\\Dev\\secret_client.exe".into()),
            ts_override: Some(base_ts),
            ..Default::default()
        },
    )
    .unwrap();
    record_event(
        &store,
        NewFaultEvent {
            category: "dns".into(),
            severity: "ok".into(),
            title: "备用 DNS 解析正常".into(),
            detail: "119.29.29.29 解析正常".into(),
            ts_override: Some(base_ts + 2),
            ..Default::default()
        },
    )
    .unwrap();
    record_event(
        &store,
        NewFaultEvent {
            category: "fix".into(),
            severity: "info".into(),
            title: "已切换至备用 DNS".into(),
            detail: "执行备用切换".into(),
            ts_override: Some(base_ts + 4),
            ..Default::default()
        },
    )
    .unwrap();
    record_event(
        &store,
        NewFaultEvent {
            category: "recovery".into(),
            severity: "ok".into(),
            title: "系统解析复测成功".into(),
            detail: "解析恢复正常".into(),
            ts_override: Some(base_ts + 7),
            ..Default::default()
        },
    )
    .unwrap();
    record_event(
        &store,
        NewFaultEvent {
            category: "doctor".into(),
            severity: "error".into(),
            title: "孤立单次异常".into(),
            detail: "无同步对照".into(),
            ts_override: Some(base_ts + 300),
            ..Default::default()
        },
    )
    .unwrap();

    assert!(db_path_for(&store).exists());
    let tl = query_timeline(&store, 24, None).unwrap();
    assert_eq!(tl.episodes.len(), 2);
    assert_eq!(tl.episodes[0].confidence, "low");
    assert!(tl.episodes[0].probable_cause.contains("原因未知"));
    assert_eq!(tl.episodes[1].duration_secs, 7);
    assert!(tl.episodes[1].recovered);
    assert_eq!(tl.episodes[1].confidence, "high");

    // 3. WinMTR Pro IPv6 loopback + intermediate ICMP rate-limit awareness + SQLite route history
    assert_eq!(resolve_ipv6("::1").unwrap(), Ipv6Addr::LOCALHOST);
    #[cfg(windows)]
    {
        let batch = probe_hop_batch_v6(Ipv6Addr::LOCALHOST, 1, 4, |_| None).unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].status, ICMP_SUCCESS);
        assert_eq!(batch[0].ip.as_deref(), Some("::1"));
    }
    let mtr_hops = vec![
        MtrHopSnapshot {
            ttl: 1,
            ip: Some("fe80::1".into()),
            org: "LAN".into(),
            sent: 10,
            received: 10,
            loss_percent: 0.0,
            avg_ms: Some(1.0),
            min_ms: Some(0.8),
            max_ms: Some(1.5),
            jitter_ms: Some(0.1),
            reached_destination: false,
            route_changes: 0,
        },
        MtrHopSnapshot {
            ttl: 2,
            ip: Some("240e::1".into()),
            org: "ISP Edge".into(),
            sent: 10,
            received: 2,
            loss_percent: 80.0,
            avg_ms: Some(8.0),
            min_ms: Some(7.0),
            max_ms: Some(9.0),
            jitter_ms: Some(0.5),
            reached_destination: false,
            route_changes: 0,
        },
        MtrHopSnapshot {
            ttl: 3,
            ip: Some("2400:3200::1".into()),
            org: "AS37963 Alibaba".into(),
            sent: 10,
            received: 10,
            loss_percent: 0.0,
            avg_ms: Some(16.0),
            min_ms: Some(15.0),
            max_ms: Some(18.0),
            jitter_ms: Some(0.4),
            reached_destination: true,
            route_changes: 0,
        },
    ];
    let mtr_analysis = analyze_mtr_hops(&mtr_hops);
    assert_eq!(mtr_analysis.verdict, "rate_limit_only");
    assert!(mtr_analysis.has_icmp_rate_limit_hint);
    assert_eq!(mtr_analysis.icmp_rate_limited_hops, vec![2]);
    assert!(!mtr_analysis.real_dest_loss);

    let saved_mtr = save_mtr_snapshot(
        &store,
        "2400:3200::1".into(),
        "2400:3200::1".into(),
        "ipv6".into(),
        10,
        mtr_hops,
    )
    .unwrap();
    let history = list_mtr_history(&store, Some("2400:3200::1".into()), 10).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].id, saved_mtr.id);

    // 4. Site monitor target persistence + 24h daily quality report + pre-export sensitive preview & redacted export
    let sites = list_monitor_sites(&store).unwrap();
    assert!(!sites.is_empty());
    let updated_sites = save_monitor_sites(
        &store,
        vec![SiteMonitorTarget {
            id: "corp".into(),
            name: "内网测试".into(),
            domain: "secret.corp.local".into(),
            enabled: true,
        }],
    )
    .unwrap();
    assert_eq!(updated_sites.len(), 1);

    let daily = build_daily_quality_report(&store, &proxy, 24).unwrap();
    assert_eq!(daily.episode_count, 2);
    assert_eq!(daily.total_outage_secs, 7);

    let opts = RedactionOptions::default();
    let preview = preview_diagnostic_export(&store, &proxy, &opts).unwrap();
    assert!(preview.domains.iter().any(|d| d == "secret.corp.local"));
    assert!(preview.ips.iter().any(|i| i == "10.88.99.77"));
    assert!(preview.ssids.iter().any(|s| s == "Corp-Private-5G"));
    assert!(preview.paths.iter().any(|p| p == "C:\\Users\\Dev\\secret_client.exe"));

    for fmt in ["csv", "json", "html"] {
        let exported = export_diagnostic_report(&store, &proxy, fmt, opts.clone()).unwrap();
        assert!(!exported.content.contains("secret.corp.local"), "{fmt} leaked domain");
        assert!(!exported.content.contains("10.88.99.77"), "{fmt} leaked IP");
        assert!(!exported.content.contains("Corp-Private-5G"), "{fmt} leaked SSID");
        assert!(!exported.content.contains("C:\\Users\\Dev\\secret_client.exe"), "{fmt} leaked path");
        assert!(std::path::Path::new(&exported.saved_path).exists());
    }

    drop(proxy);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn regression_v470_focus_4stage_reports_and_firewall_experience() {
    let _guard = NETDIAG_TEST_LOCK.lock().unwrap();
    use rust_dns_tool_lib::{firewall::ip_matches_nets, links};
    use rustdns_netdiag::focus_mode::{builtin_presets, FocusSessionReport};
    use rustdns_proxy::{
        boost_counters_detailed, did_ip_order_change, record_boost_dns_latency_us,
        record_boost_stage_event, set_boost, Boost, LocalProxyManager,
    };
    use std::net::IpAddr;
    use std::sync::Arc;

    // 1. All 6 v4.7.0 Focus Mode built-in profiles exist & validate cleanly
    let presets = builtin_presets();
    assert_eq!(presets.len(), 6);
    for id in ["steam", "tencent_game", "discord", "tencent_meeting", "zoom", "streaming"] {
        let p = presets
            .iter()
            .find(|x| x.id == id)
            .unwrap_or_else(|| panic!("missing v4.7.0 focus preset {id}"));
        assert!(p.scene.validate().is_ok());
    }

    // 2. 4-stage Focus Mode telemetry separates rule match vs probe vs pick vs order change
    set_boost(Some(Boost {
        domains: vec!["*.steampowered.com".into()],
        suppressed_domains: vec!["telemetry.microsoft.com".into()],
        deferred: vec!["tiworker.exe".into()],
        upstream: None,
    }));
    record_boost_stage_event(true, false, false, false);
    record_boost_stage_event(true, true, false, false);
    record_boost_stage_event(true, true, true, false);
    record_boost_stage_event(true, true, true, true);
    record_boost_dns_latency_us(10_000);
    record_boost_dns_latency_us(14_000);

    let c = boost_counters_detailed();
    assert_eq!(c.matched_hits, 4);
    assert_eq!(c.probe_started_hits, 3);
    assert_eq!(c.pick_succeeded_hits, 2);
    assert_eq!(c.order_changed_hits, 1);
    assert_eq!(c.focus_dns_avg_ms, Some(12.0));

    let a: IpAddr = "1.1.1.1".parse().unwrap();
    let b: IpAddr = "2.2.2.2".parse().unwrap();
    assert!(!did_ip_order_change(&[a, b], &[a, b], Some(2)));
    assert!(did_ip_order_change(&[a, b], &[b, a], Some(2)));
    set_boost(None);

    // 3. Focus session end report atomic persistence & honest DNS vs game-server note
    let store = temp_store("v470_focus_fw");
    let dir = store.base_dir.clone();
    let report = FocusSessionReport {
        id: "focus-test-1".into(),
        preset_id: "steam".into(),
        preset_name: "Steam 游戏模式".into(),
        matched_process: "cs2.exe".into(),
        started_at: chrono::Utc::now().to_rfc3339(),
        ended_at: chrono::Utc::now().to_rfc3339(),
        duration_secs: 8160,
        matched_hits: 186,
        probe_started_hits: 62,
        pick_succeeded_hits: 58,
        order_changed_hits: 23,
        suppressed_hits: 235,
        deferred_hits: 87,
        baseline_dns_avg_ms: Some(28.0),
        focus_dns_avg_ms: Some(12.0),
        dns_latency_samples: 186,
        active_upstream: Some("阿里 DNS".into()),
        end_reason: "process_exited".into(),
        honest_note: "仅统计本机 DNS 解析耗时，游戏服务器延迟需单独测量".into(),
    };
    links::save_focus_report(&store, report).unwrap();
    let loaded_reports = links::load_focus_reports(&store);
    assert_eq!(loaded_reports.len(), 1);
    assert_eq!(loaded_reports[0].order_changed_hits, 23);
    assert_eq!(loaded_reports[0].probe_started_hits, 62);
    assert!(loaded_reports[0].honest_note.contains("单独测量"));

    // 4. WFP Firewall v4.7.0: CIDR matching, read-only rule preview, timed/until_exit rules, batch & undo
    assert!(ip_matches_nets("8.8.8.8".parse().unwrap(), &[]));
    assert!(ip_matches_nets(
        "8.8.8.8".parse().unwrap(),
        &[("8.8.8.0".parse().unwrap(), 24)]
    ));
    assert!(!ip_matches_nets(
        "8.8.4.4".parse().unwrap(),
        &[("8.8.8.0".parse().unwrap(), 24)]
    ));

    let fw = Arc::new(Firewall::default());
    let proxy = LocalProxyManager::new(store.clone());
    let cmd_exe = std::env::var("ComSpec").unwrap_or_else(|_| "C:\\Windows\\System32\\cmd.exe".into());
    if std::path::Path::new(&cmd_exe).is_file() {
        let preview = fw.preview_rule_internal(&proxy, &cmd_exe, "1.1.1.1");
        assert!(preview.valid);
        assert_eq!(preview.range_count, 1);
        assert!(preview.observation_note.contains("UDP"));

        let s1 = fw
            .upsert_rule_internal(cmd_exe.clone(), "1.1.1.1".into(), true, Some(5), false, "".into(), false)
            .unwrap();
        assert_eq!(s1.rules.len(), 1);
        assert_eq!(s1.rules[0].mode, "timed");
        assert!(s1.can_undo);

        let s2 = fw
            .upsert_rule_internal(cmd_exe.clone(), "8.8.8.8".into(), true, None, true, "".into(), false)
            .unwrap();
        assert_eq!(s2.rules.len(), 2);
        assert!(s2.rules.iter().any(|r| r.mode == "until_exit" && r.release_on_exit));

        let ids: Vec<String> = s2.rules.iter().map(|r| r.id.clone()).collect();
        let s3 = fw.batch_rules_internal("disable", &ids, false).unwrap();
        assert!(s3.rules.iter().all(|r| !r.enabled));

        let s4 = fw.undo_last_internal(false).unwrap();
        assert!(s4.rules.iter().all(|r| r.enabled));

        let s5 = fw.batch_rules_internal("delete", &ids, false).unwrap();
        assert!(s5.rules.is_empty());
    }

    drop(proxy);
    let _ = fs::remove_dir_all(&dir);
}
