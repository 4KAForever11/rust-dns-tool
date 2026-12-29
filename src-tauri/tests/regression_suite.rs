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
    let state = AppState::new();
    let fw = Firewall::default();
    let risk_guard = Guard::default();

    let snap = runtime_budget::collect_runtime_budget(&state, &fw, &risk_guard);
    assert_eq!(snap.memory_budget_mb, runtime_budget::MEMORY_BUDGET_MB);
    assert_eq!(snap.cpu_budget_pct, runtime_budget::CPU_BUDGET_PCT);
    assert_eq!(snap.modules.len(), 5);

    // Optional heavy modules must be unloaded & inactive by default
    for id in ["wfp-firewall", "local-proxy", "risk-baseline"] {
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
