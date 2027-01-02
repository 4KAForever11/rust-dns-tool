pub use rustdns_core::{benchmark, diagnostics, dns_protocol, mirror, models, presets, scoring};
pub use rustdns_proxy as local_proxy;
pub use rustdns_win::{dns_switch, hosts_manager, net_watcher, port_guard, single_instance, windows_net};
pub mod fault_center;
pub mod firewall;
pub mod insights;
pub mod links;
pub mod platform;
pub mod risk;
pub mod runtime_budget;
pub mod health_doctor;
pub mod safe_apply;
pub mod updater;

use chrono::Utc;
use models::{
    AdapterInfo, AlertDispatchRecord, AntiLeakStatus, AppProcessPolicy, AppProcessSummary,
    AppSettings, ApplyDnsRequest, AutomationEventLog, BatchSiteTestRow, BenchmarkConfig,
    BenchmarkProgressEvent, BenchmarkResult, CacheEntryView, CacheManagerSnapshot,
    ConnectivityCheckResult, DnsBypassFinding, DnsMode, DnsPreset, DnsProtocol, DnsSnapshot,
    DownloadedUpdateInfo, HistoryQueryFilter, HostsGroup, HostsMatchInfo, HostsSyncOutcome,
    HostsSyntaxIssue, HostsWorkbenchState, HourlyMetricPoint, LocalProxyConfig, LocalProxyStatus,
    LookupResult, NetworkBenchmarkProfile, NetworkContextSnapshot, NetworkProfileSummary,
    NetworkRule, OperationOutcome, PortCheckResult, PresetScore, PresetStabilityRecord,
    ProcessProfile, ProxyCoexistStatus, ProxyQueryLogEntry, RecommendMode, RecordType,
    SafeApplyStateEvent, SecurityEvent, SubscriptionAuditReport, SubscriptionUpdatePreview,
    SystemEnvInfo, TelemetryDbStats, TelemetryPrivacyConfig, TempAllowEntry, UpdateCheckResult,
    UpdateNetworkProfile,
};
use presets::AppStore;
use single_instance::SingleInstanceGuard;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::window::{Effect, EffectsBuilder};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, Theme, WindowEvent};
use tokio::sync::Notify;

const TRAY_ID: &str = "rustdns-main-tray";

pub struct AppState {
    pub store: AppStore,
    pub cancel_token: Mutex<Arc<AtomicBool>>,
    pub selected_adapter: Arc<Mutex<Option<String>>>,
    pub automation_dedup: Arc<Mutex<Option<String>>>,
    pub watcher_notify: Arc<Notify>,
    pub local_proxy: Arc<local_proxy::LocalProxyManager>,
    switch_gate:Arc<tokio::sync::Mutex<()>>,
    pub safe_apply: Arc<safe_apply::SafeApplyManager>,
}

impl AppState {
    pub fn new() -> Self {
        let store = AppStore::new(AppStore::default_app_dir());
        let local_proxy = Arc::new(local_proxy::LocalProxyManager::new(store.clone()));
        let safe_apply = Arc::new(safe_apply::SafeApplyManager::new(store.clone(),local_proxy.clone()));
        Self {
            store,
            cancel_token: Mutex::new(Arc::new(AtomicBool::new(false))),
            selected_adapter: Arc::new(Mutex::new(None)),
            automation_dedup: Arc::new(Mutex::new(None)),
            watcher_notify: Arc::new(Notify::new()),
            local_proxy,
            switch_gate:Arc::new(tokio::sync::Mutex::new(())),
            safe_apply,
        }
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

pub struct TrayStrings {
    pub tooltip: &'static str,
    pub adapter_prefix: &'static str,
    pub no_adapter: &'static str,
    pub mode_dhcp: &'static str,
    pub mode_static: &'static str,
    pub reset_dhcp: &'static str,
    pub show: &'static str,
    pub flush: &'static str,
    pub quit: &'static str,
}

pub fn tray_strings_for_lang(lang: &str) -> TrayStrings {
    if lang.eq_ignore_ascii_case("en") {
        TrayStrings {
            tooltip: "RustDNS — Windows DNS Benchmark & Utility",
            adapter_prefix: "Adapter",
            no_adapter: "No active adapter detected",
            mode_dhcp: "DHCP",
            mode_static: "Static",
            reset_dhcp: "Restore Auto (DHCP)",
            show: "Show RustDNS",
            flush: "Flush System DNS Cache",
            quit: "Quit RustDNS",
        }
    } else {
        TrayStrings {
            tooltip: "RustDNS — Windows DNS 测速与配置工具",
            adapter_prefix: "网卡",
            no_adapter: "未检测到活动网卡",
            mode_dhcp: "DHCP",
            mode_static: "静态",
            reset_dhcp: "恢复自动获取 (DHCP)",
            show: "显示 RustDNS 主窗口",
            flush: "刷新系统 DNS 缓存",
            quit: "退出 RustDNS",
        }
    }
}

fn pick_active_adapter<'a>(
    adapters: &'a [AdapterInfo],
    preferred_name: Option<&str>,
) -> Option<&'a AdapterInfo> {
    if let Some(pref) = preferred_name {
        if let Some(found) = adapters.iter().find(|a| a.name == pref) {
            return Some(found);
        }
    }
    adapters
        .iter()
        .find(|a| a.connected && !a.adapter_type.eq_ignore_ascii_case("Virtual"))
        .or_else(|| adapters.iter().find(|a| a.connected))
        .or_else(|| adapters.first())
}

fn format_tray_status_line(adapter: Option<&AdapterInfo>, labels: &TrayStrings) -> String {
    let Some(a) = adapter else {
        return labels.no_adapter.to_string();
    };
    let dns_summary = if let Some(first_v4) = a.ipv4_dns.first() {
        first_v4.clone()
    } else if let Some(first_v6) = a.ipv6_dns.first() {
        first_v6.clone()
    } else {
        labels.mode_dhcp.to_string()
    };
    let mode_tag = if a.ipv4_dns_mode == DnsMode::Static || a.ipv6_dns_mode == DnsMode::Static {
        labels.mode_static
    } else {
        labels.mode_dhcp
    };
    let doh_tag = if a.doh_enabled { " · DoH" } else { "" };
    format!(
        "{}: {} · {} ({}{})",
        labels.adapter_prefix, a.name, dns_summary, mode_tag, doh_tag
    )
}

fn is_preset_active_on_adapter(preset: &DnsPreset, adapter: &AdapterInfo) -> bool {
    if preset.protocol == DnsProtocol::Dot || preset.protocol == DnsProtocol::Doq {
        return false;
    }
    let target_v4 = preset
        .primary
        .trim()
        .parse::<std::net::Ipv4Addr>()
        .ok()
        .map(|ip| ip.to_string());
    let target_v6 = preset
        .ipv6_primary
        .as_deref()
        .or_else(|| {
            if preset.primary.contains(':') {
                Some(preset.primary.as_str())
            } else {
                None
            }
        })
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let primary_match = if let Some(v4) = target_v4 {
        adapter.ipv4_dns.first().map(|s| s.as_str()) == Some(v4.as_str())
    } else if let Some(v6) = target_v6 {
        adapter.ipv6_dns.first().map(|s| s.as_str()) == Some(v6)
    } else {
        false
    };

    if !primary_match || matches!(preset.protocol,DnsProtocol::Dot|DnsProtocol::Doq|DnsProtocol::Tcp) {
        return false;
    }
    if preset.protocol == DnsProtocol::Doh {
        adapter.doh_enabled
    } else {
        true
    }
}

fn build_tray_menu(
    app: &AppHandle,
    store: &AppStore,
    preferred_adapter: Option<&str>,
) -> tauri::Result<(Menu<tauri::Wry>, &'static str)> {
    let settings = store.load_settings();
    let labels = tray_strings_for_lang(&settings.language);
    let adapters = windows_net::list_adapters().unwrap_or_default();
    let active = pick_active_adapter(&adapters, preferred_adapter);

    let menu = Menu::new(app)?;

    let status_text = format_tray_status_line(active, &labels);
    let status_item = MenuItem::with_id(app, "status", status_text, false, None::<&str>)?;
    menu.append(&status_item)?;
    if let Some(pending)=app.try_state::<AppState>().and_then(|s|s.safe_apply.current_state()){
        for (action,title) in [("keep","确认保留"),("undo","立即撤销")]{
            menu.append(&MenuItem::with_id(app,format!("sa-{action}-{}",pending.session_id),format!("{title} · {}",pending.label),true,None::<&str>)?)?;
        }
    }
    menu.append(&PredefinedMenuItem::separator(app)?)?;

    // Up to 5 favorite presets for one-click switching without opening the main window
    let all_presets = store.list_all_presets();
    let proxy=app.try_state::<AppState>().map(|state|state.local_proxy.get_status()).filter(|s|s.running);
    let mut fav_added = 0usize;
    for fav_id in settings.favorite_ids.iter().take(5) {
        if let Some(preset) = all_presets.iter().find(|p| &p.id == fav_id) {
            let is_active = active
                .map(|a| if a.ipv4_dns.first().is_some_and(|ip|ip=="127.0.0.1"){
                    proxy.as_ref().is_some_and(|p|p.bound_adapter.as_ref()==Some(&a.name)&&p.config.primary_preset_id==preset.id)
                }else{is_preset_active_on_adapter(preset,a)})
                .unwrap_or(false);
            let marker = if is_active { "✓" } else { "★" };
            let proto_suffix = match preset.protocol {
                DnsProtocol::Doh => "DoH",
                DnsProtocol::Dot => "DoT",
                DnsProtocol::Doq => "DoQ",
                DnsProtocol::Tcp => "TCP",
                _ => preset.primary.as_str(),
            };
            let label = format!("{} {} ({})", marker, preset.name, proto_suffix);
            let id = format!("fav:{}", preset.id);
            let item = MenuItem::with_id(app, id, label, true, None::<&str>)?;
            menu.append(&item)?;
            fav_added += 1;
        }
    }
    if fav_added > 0 {
        menu.append(&PredefinedMenuItem::separator(app)?)?;
    }

    let reset_item = MenuItem::with_id(app, "reset_dhcp", labels.reset_dhcp, true, None::<&str>)?;
    let flush_item = MenuItem::with_id(app, "flush", labels.flush, true, None::<&str>)?;
    menu.append(&reset_item)?;
    menu.append(&flush_item)?;
    menu.append(&PredefinedMenuItem::separator(app)?)?;

    let show_item = MenuItem::with_id(app, "show", labels.show, true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", labels.quit, true, None::<&str>)?;
    menu.append(&show_item)?;
    menu.append(&quit_item)?;

    Ok((menu, labels.tooltip))
}

fn refresh_tray_menu_async(app: AppHandle) {
    std::thread::spawn(move || {
        let state = app.state::<AppState>();
        let preferred = state
            .selected_adapter
            .lock()
            .ok()
            .and_then(|g| g.clone());
        let store = state.store.clone();
        if let Ok((menu, tooltip)) = build_tray_menu(&app, &store, preferred.as_deref()) {
            if let Some(tray) = app.tray_by_id(TRAY_ID) {
                let _ = tray.set_menu(Some(menu));
                let _ = tray.set_tooltip(Some(tooltip));
            }
        }
    });
}

fn build_apply_request_from_preset(
    adapter_name: String,
    preset: &DnsPreset,
    doh_allow_fallback: bool,
) -> ApplyDnsRequest {
    let is_v6_only = preset.primary.contains(':');
    let ipv4_primary = if is_v6_only {
        None
    } else {
        Some(preset.primary.clone())
    };
    let ipv4_secondary = if is_v6_only {
        None
    } else {
        preset.secondary.clone()
    };
    let ipv6_primary = if is_v6_only {
        Some(preset.primary.clone())
    } else {
        preset.ipv6_primary.clone()
    };
    let ipv6_secondary = if is_v6_only {
        preset.secondary.clone()
    } else {
        preset.ipv6_secondary.clone()
    };
    let doh_url = if preset.protocol == DnsProtocol::Doh {
        preset.doh_url.clone()
    } else {
        None
    };

    ApplyDnsRequest {
        adapter_name,
        ipv4_primary,
        ipv4_secondary,
        ipv6_primary: ipv6_primary.clone(),
        ipv6_secondary,
        ipv4_reset_dhcp: false,
        ipv6_reset_dhcp: !is_v6_only && ipv6_primary.is_none(),
        doh_url,
        doh_allow_fallback: Some(doh_allow_fallback),
        clear_doh_ips: Vec::new(),
        label: preset.name.clone(),
    }
}

fn handle_tray_quick_action(app: AppHandle, action_id: String) {
    std::thread::spawn(move || {
        if !windows_net::is_admin() {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.unminimize();
                let _ = win.set_focus();
            }
            let _ = app.emit("tray-action-result", serde_json::json!({
                "ok": false,
                "needsAdmin": true,
                "message": "托盘快捷切换 DNS 需要管理员权限，请点击提权重启"
            }));
            return;
        }

        let state = app.state::<AppState>();
        let store = state.store.clone();
        let settings = store.load_settings();
        let preferred = state
            .selected_adapter
            .lock()
            .ok()
            .and_then(|g| g.clone());

        let adapters = match windows_net::list_adapters() {
            Ok(a) => a,
            Err(_) => return,
        };
        let Some(adapter) = pick_active_adapter(&adapters, preferred.as_deref()) else {
            return;
        };
        let adapter_name = adapter.name.clone();

        if action_id == "reset_dhcp" {
            let Ok(_lock)=state.switch_gate.try_lock() else{return};
            if state.safe_apply.pending(){return}
            let was_proxy = state.local_proxy.is_bound_to_adapter(&adapter_name);
            if let Ok(outcome) = dns_switch::execute_dns_reset(
                &store,
                &adapter_name,
                settings.auto_backup_before_apply,
                settings.auto_flush_cache,
            ) {
                if outcome.ok && was_proxy {
                    let _ = state
                        .local_proxy
                        .detach_session_for_direct_switch(&adapter_name);
                }
                let _ = app.emit("adapter-updated", serde_json::json!({
                    "ok": outcome.ok,
                    "message": outcome.message
                }));
            }
            refresh_tray_menu_async(app.clone());
            return;
        }

        if let Some(id)=action_id.strip_prefix("fav:"){
            let result=tauri::async_runtime::block_on(apply_preset_smart(app.clone(),state,adapter_name,id.into()));
            let (ok,message)=match result{Ok(out)=>(out.ok,out.message),Err(e)=>(false,e)};
            let _=app.emit("adapter-updated",serde_json::json!({"ok":ok,"message":message}));
        }
    });
}

fn apply_native_window_appearance(window: &tauri::WebviewWindow, resolved_theme: &str) {
    let is_dark = resolved_theme == "dark";
    let theme = if is_dark { Theme::Dark } else { Theme::Light };
    let _ = window.set_theme(Some(theme));

    #[cfg(windows)]
    {
        let env = windows_net::get_system_env();
        if env.backdrop_material == "mica" {
            let effect = if is_dark {
                Effect::MicaDark
            } else {
                Effect::MicaLight
            };
            let _ = window.set_effects(EffectsBuilder::new().effect(effect).build());
        }
    }
}

#[tauri::command]
fn sync_window_appearance(app: AppHandle, resolved_theme: String) {
    if let Some(win) = app.get_webview_window("main") {
        apply_native_window_appearance(&win, &resolved_theme);
    }
}

#[tauri::command]
fn show_main_window(window: tauri::WebviewWindow) {
    let _ = window.show();
    let _ = window.set_focus();
}

#[tauri::command]
fn get_system_env() -> SystemEnvInfo {
    windows_net::get_system_env()
}

#[tauri::command]
async fn list_adapters() -> Result<Vec<AdapterInfo>, String> {
    tokio::task::spawn_blocking(windows_net::list_adapters)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn list_presets(state: State<'_, AppState>) -> Vec<DnsPreset> {
    state.store.list_all_presets()
}

pub fn build_network_profile_meta_for_adapter(
    adapter: Option<&AdapterInfo>,
    system_proxy: Option<&str>,
    tun_adapters: &[String],
) -> NetworkBenchmarkProfile {
    let has_proxy = system_proxy.is_some();
    let has_tun = !tun_adapters.is_empty();
    let (proxy_state, route_label) = match (has_proxy, has_tun) {
        (true, true) => (
            "tun_and_system_proxy".to_string(),
            format!(
                "系统代理 + TUN 隧道活跃（{} · 按系统路由探测）",
                tun_adapters.join("、")
            ),
        ),
        (false, true) => (
            "tun".to_string(),
            format!(
                "TUN 隧道活跃（{} · 按系统路由探测）",
                tun_adapters.join("、")
            ),
        ),
        (true, false) => (
            "system_proxy".to_string(),
            "系统代理活跃（按系统路由探测）".to_string(),
        ),
        (false, false) => ("direct".to_string(), "系统默认路由".to_string()),
    };

    let Some(a) = adapter else {
        return NetworkBenchmarkProfile {
            profile_id: format!("offline-{}", proxy_state),
            label: "未连接网卡".to_string(),
            adapter_name: "未连接".to_string(),
            adapter_guid: String::new(),
            wifi_ssid: None,
            gateway_ip: None,
            proxy_state,
            route_label,
            ipv4_available: false,
            ipv6_available: false,
            ..Default::default()
        };
    };

    let profile_id = AppStore::compute_network_profile_id(
        &a.guid,
        a.wifi_ssid.as_deref(),
        a.gateway_ip.as_deref(),
        a.gateway_mac.as_deref(),
        a.dns_suffix.as_deref(),
        &proxy_state,
    );

    let base_name = if let Some(ssid) = a.wifi_ssid.as_deref().filter(|s| !s.trim().is_empty()) {
        format!("{} · {}", ssid.trim(), a.name)
    } else {
        a.name.clone()
    };
    let label = match proxy_state.as_str() {
        "tun_and_system_proxy" => format!("{base_name} (代理+TUN)"),
        "tun" => format!("{base_name} (TUN)"),
        "system_proxy" => format!("{base_name} (系统代理)"),
        _ => base_name,
    };

    let ipv4_available = !a.ipv4_addresses.is_empty();
    let ipv6_available = a
        .ipv6_addresses
        .iter()
        .any(|ip| !ip.to_ascii_lowercase().starts_with("fe80:"));

    NetworkBenchmarkProfile {
        profile_id,
        label,
        adapter_name: a.name.clone(),
        adapter_guid: a.guid.clone(),
        wifi_ssid: a.wifi_ssid.clone(),
        gateway_ip: a.gateway_ip.clone(),
        proxy_state,
        route_label,
        ipv4_available,
        ipv6_available,
        ..Default::default()
    }
}

pub(crate) fn resolve_active_network_profile_meta(
    preferred_adapter: Option<&str>,
) -> NetworkBenchmarkProfile {
    let adapters = windows_net::list_adapters().unwrap_or_default();
    let active = pick_active_adapter(&adapters, preferred_adapter);
    let system_proxy = windows_net::read_system_proxy();
    let tun = windows_net::detect_active_vpn_or_tun_adapters();
    build_network_profile_meta_for_adapter(active, system_proxy.as_deref(), &tun)
}

fn load_profile_for_scope(
    store: &AppStore,
    preferred_adapter: Option<&str>,
    profile_id: Option<&str>,
) -> NetworkBenchmarkProfile {
    if let Some(pid) = profile_id.map(str::trim).filter(|s| !s.is_empty()) {
        if pid == "legacy-unscoped" {
            return store.load_legacy_unscoped_profile().unwrap_or_default();
        }
        if let Some(found) = store.load_network_profile(pid) {
            return found;
        }
    }
    let meta = resolve_active_network_profile_meta(preferred_adapter);
    if let Some(mut saved) = store.load_network_profile(&meta.profile_id) {
        saved.label = meta.label;
        saved.adapter_name = meta.adapter_name;
        saved.wifi_ssid = meta.wifi_ssid;
        saved.gateway_ip = meta.gateway_ip;
        saved.proxy_state = meta.proxy_state;
        saved.route_label = meta.route_label;
        saved.ipv4_available = meta.ipv4_available;
        saved.ipv6_available = meta.ipv6_available;
        saved
    } else {
        meta
    }
}

#[tauri::command]
async fn get_active_network_profile(
    state: State<'_, AppState>,
    adapter_name: Option<String>,
) -> Result<NetworkBenchmarkProfile, String> {
    let store = state.store.clone();
    let preferred = adapter_name.or_else(|| {
        state
            .selected_adapter
            .lock()
            .ok()
            .and_then(|g| g.clone())
    });
    tokio::task::spawn_blocking(move || {
        load_profile_for_scope(&store, preferred.as_deref(), None)
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_network_profiles(state: State<'_, AppState>) -> Vec<NetworkProfileSummary> {
    state.store.list_network_profiles()
}

#[tauri::command]
fn get_network_profile_by_id(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<NetworkBenchmarkProfile, String> {
    if profile_id == "legacy-unscoped" {
        return state
            .store
            .load_legacy_unscoped_profile()
            .ok_or_else(|| "暂无历史未分网测速记录".to_string());
    }
    state
        .store
        .load_network_profile(&profile_id)
        .ok_or_else(|| "未找到对应的网络测速档案".to_string())
}

#[tauri::command]
fn delete_network_profile(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<Vec<NetworkProfileSummary>, String> {
    state.store.delete_network_profile(&profile_id)?;
    Ok(state.store.list_network_profiles())
}

#[tauri::command]
async fn get_benchmark_cache(
    state: State<'_, AppState>,
    adapter_name: Option<String>,
    profile_id: Option<String>,
) -> Result<HashMap<String, BenchmarkResult>, String> {
    let store = state.store.clone();
    let preferred = adapter_name.or_else(|| {
        state
            .selected_adapter
            .lock()
            .ok()
            .and_then(|g| g.clone())
    });
    tokio::task::spawn_blocking(move || {
        load_profile_for_scope(&store, preferred.as_deref(), profile_id.as_deref()).results
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn start_benchmark(
    app: AppHandle,
    state: State<'_, AppState>,
    preset_ids: Vec<String>,
    config: BenchmarkConfig,
    adapter_name: Option<String>,
) -> Result<Vec<BenchmarkResult>, String> {
    let cancel = {
        let mut guard = state
            .cancel_token
            .lock()
            .map_err(|_| "内部锁异常".to_string())?;
        guard.store(true, Ordering::SeqCst);
        let fresh = Arc::new(AtomicBool::new(false));
        *guard = fresh.clone();
        fresh
    };

    let preferred = adapter_name.or_else(|| {
        state
            .selected_adapter
            .lock()
            .ok()
            .and_then(|g| g.clone())
    });
    // Capture the starting network profile BEFORE running probes so late results from a
    // mid-benchmark network switch can NEVER pollute the newly connected network's profile.
    let started_meta = tokio::task::spawn_blocking(move || {
        resolve_active_network_profile_meta(preferred.as_deref())
    })
    .await
    .map_err(|e| e.to_string())?;

    let started_profile_id = started_meta.profile_id.clone();
    let started_route_label = started_meta.route_label.clone();

    let all_presets = state.store.list_all_presets();
    let targets: Vec<DnsPreset> = if preset_ids.is_empty() {
        all_presets.clone()
    } else {
        all_presets
            .iter()
            .filter(|p| preset_ids.iter().any(|id| id == &p.id))
            .cloned()
            .collect()
    };

    let app_for_emit = app.clone();
    let pid_for_emit = started_profile_id.clone();
    let route_for_emit = started_route_label.clone();
    let mut results = benchmark::run_benchmark_batch(
        targets,
        config.clone(),
        cancel,
        move |done, total, mut res| {
            res.network_profile_id = Some(pid_for_emit.clone());
            res.route_label = Some(route_for_emit.clone());
            let _ = app_for_emit.emit(
                "benchmark-progress",
                BenchmarkProgressEvent {
                    done,
                    total,
                    result: res,
                },
            );
        },
    )
    .await;

    for r in &mut results {
        r.network_profile_id = Some(started_profile_id.clone());
        r.route_label = Some(started_route_label.clone());
    }

    if !results.is_empty() {
        let _ = state.store.record_network_benchmark(
            started_meta,
            &results,
            &config,
            &all_presets,
        );
    }

    Ok(results)
}

#[tauri::command]
async fn get_benchmark_stability(
    state: State<'_, AppState>,
    adapter_name: Option<String>,
    profile_id: Option<String>,
) -> Result<HashMap<String, PresetStabilityRecord>, String> {
    let store = state.store.clone();
    let preferred = adapter_name.or_else(|| {
        state
            .selected_adapter
            .lock()
            .ok()
            .and_then(|g| g.clone())
    });
    tokio::task::spawn_blocking(move || {
        load_profile_for_scope(&store, preferred.as_deref(), profile_id.as_deref()).stability
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn rank_benchmark_presets(
    state: State<'_, AppState>,
    results: HashMap<String, BenchmarkResult>,
    mode: RecommendMode,
    adapter_name: Option<String>,
    profile_id: Option<String>,
) -> Result<Vec<PresetScore>, String> {
    let store = state.store.clone();
    let preferred = adapter_name.or_else(|| {
        state
            .selected_adapter
            .lock()
            .ok()
            .and_then(|g| g.clone())
    });
    tokio::task::spawn_blocking(move || {
        let presets = store.list_all_presets();
        let stability =
            load_profile_for_scope(&store, preferred.as_deref(), profile_id.as_deref()).stability;
        scoring::rank_presets(&presets, &results, &stability, mode)
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn cancel_benchmark(state: State<'_, AppState>) -> Result<(), String> {
    if let Ok(guard) = state.cancel_token.lock() {
        guard.store(true, Ordering::SeqCst);
    }
    Ok(())
}

#[tauri::command]
fn set_active_adapter(app: AppHandle, state: State<'_, AppState>, adapter_name: String) {
    if let Ok(mut guard) = state.selected_adapter.lock() {
        *guard = Some(adapter_name);
    }
    refresh_tray_menu_async(app);
}

#[tauri::command]
async fn verify_dns_connectivity(
    target_ip: Option<String>,
    doh_url: Option<String>,
    domains: Vec<String>,
) -> ConnectivityCheckResult {
    benchmark::verify_connectivity(target_ip, doh_url, domains).await
}

#[tauri::command]
async fn apply_dns(
    app: AppHandle,
    state: State<'_, AppState>,
    request: ApplyDnsRequest,
) -> Result<OperationOutcome, String> {
    let gate=state.switch_gate.clone();
    let _lock=gate.try_lock().map_err(|_|"已有切换正在执行")?;
    if state.safe_apply.pending(){return Err("请先完成上一次安全切换".into())}
    let settings = state.store.load_settings();
    let store = state.store.clone();
    if let Ok(mut guard) = state.selected_adapter.lock() {
        *guard = Some(request.adapter_name.clone());
    }
    let mut req_clone = request.clone();
    if req_clone.doh_allow_fallback.is_none() {
        req_clone.doh_allow_fallback = Some(settings.doh_allow_fallback);
    }

    let is_loopback_target = req_clone.ipv4_primary.as_deref() == Some("127.0.0.1");
    let was_local_proxy_running =
        !is_loopback_target && state.local_proxy.is_bound_to_adapter(&req_clone.adapter_name);
    let use_safe_apply = settings.safe_apply_enabled && !is_loopback_target;

    // IMPORTANT: Keep local proxy alive in standby until new DNS is verified & confirmed!
    let outcome = tokio::task::spawn_blocking(move || {
        dns_switch::execute_dns_switch(
            &store,
            &req_clone,
            settings.auto_backup_before_apply,
            use_safe_apply,
            settings.auto_flush_cache,
        )
    })
    .await
    .map_err(|e| e.to_string())??;

    if outcome.ok {
        if use_safe_apply {
            if let Some(snap_id) = outcome.snapshot_id.clone() {
                let target_ip = request.ipv4_primary.clone().or(request.ipv6_primary.clone());
                let _ = state.safe_apply.start_session(
                    app.clone(),
                    request.adapter_name.clone(),
                    request.label.clone(),
                    snap_id,
                    target_ip,
                    request.doh_url.clone(),
                    was_local_proxy_running,None,false,
                )?;
            }
        } else if was_local_proxy_running {
            let _ = state
                .local_proxy
                .detach_session_for_direct_switch(&request.adapter_name);
        }
    }

    fault_center::record_event_async(
        state.store.clone(),
        fault_center::NewFaultEvent {
            category: if outcome.ok { "fix" } else { "dns" }.into(),
            severity: if outcome.ok { "info" } else { "error" }.into(),
            title: format!(
                "{}：{}",
                if outcome.ok { "已切换 DNS 配置" } else { "DNS 切换失败" },
                request.label
            ),
            detail: outcome.message.clone(),
            adapter_name: Some(request.adapter_name.clone()),
            ip: request.ipv4_primary.clone().or(request.ipv6_primary.clone()),
            ..Default::default()
        },
    );

    refresh_tray_menu_async(app);
    Ok(outcome)
}

fn needs_proxy(p:&DnsPreset,native_doh:bool)->bool{
    match p.protocol{
        DnsProtocol::Udp=>false,
        DnsProtocol::Doh=>!native_doh||p.doh_url.as_deref().is_none_or(|s|s.trim().is_empty()),
        _=>true
    }
}

// Query this exact transport, bypassing the local cache, route rules and hedge.
async fn validate_upstream(p: &DnsPreset, sys_proxy: Option<&str>) -> Result<(), String> {
    let upstream = rustdns_core::proxy_router::ResolvedUpstream::from_preset(p)
        .ok_or("上游预设无效")?;
    let direct_client = benchmark::build_doh_http_client_direct(4000);
    let limit = std::time::Duration::from_millis(4000);

    let probe_once = |client: reqwest::Client, up: rustdns_core::proxy_router::ResolvedUpstream, dom: &'static str| async move {
        let id = rand::random::<u16>();
        let packet = dns_protocol::build_dns_query(id, dom, RecordType::A)
            .map_err(|e| e.to_string())?;
        let response = tokio::time::timeout(
            limit,
            rustdns_core::proxy_router::forward_to_upstream(&client, &up, &packet, limit),
        )
        .await
        .map_err(|_| "连接超时".to_string())??;
        let parsed = dns_protocol::parse_dns_response(&response, Some(id))
            .map_err(|e| e.to_string())?;
        if parsed.rcode_name != "NOERROR"
            || !parsed
                .records
                .iter()
                .any(|r| r.record_type == "A" && !dns_protocol::is_polluted_or_bogon_ip(&r.value))
        {
            return Err(format!("返回状态 {}", parsed.rcode_name));
        }
        Ok::<(), String>(())
    };

    // Race domestic + neutral probe concurrently so domestic resolvers aren't falsely rejected
    let mut set = tokio::task::JoinSet::new();
    for dom in ["www.baidu.com", "example.com"] {
        set.spawn(probe_once(direct_client.clone(), upstream.clone(), dom));
    }
    let mut last_err = String::new();
    while let Some(res) = set.join_next().await {
        match res {
            Ok(Ok(())) => {
                set.abort_all();
                return Ok(());
            }
            Ok(Err(e)) => last_err = e,
            Err(_) => {}
        }
    }

    // If direct probe failed for an overseas DoH preset while System Proxy is active, test via proxy too
    if p.protocol == DnsProtocol::Doh {
        if let (Some(proxy_url), Some(url)) = (sys_proxy, p.doh_url.as_deref()) {
            let host = local_proxy::extract_url_host(url).unwrap_or_default();
            if !host.is_empty() && !rustdns_core::proxy_router::is_domestic_cn_domain(&host) {
                if let Some(pc) = benchmark::build_doh_http_client_with_proxy(4000, proxy_url) {
                    if probe_once(pc, upstream.clone(), "example.com").await.is_ok() {
                        return Ok(());
                    }
                }
            }
        }
    }

    let proto_hint = match p.protocol {
        DnsProtocol::Doq => "（DoQ 需 UDP 853 放行，部分宽带/校园网会拦截）",
        DnsProtocol::Dot => "（DoT 需 TCP 853 放行）",
        DnsProtocol::Doh => "（若为海外 DoH，请确认当前网络或系统代理可达）",
        _ => "",
    };
    Err(format!(
        "候选上游「{} ({:?})」预检失败：{}，原配置未变{}",
        p.name, p.protocol, last_err, proto_hint
    ))
}

/// Unified protocol-aware preset application:
/// - `Udp` -> direct system adapter DNS (with Safe Apply)
/// - `Doh` -> Windows 11 native DoH when supported; auto-routes via local 53-port proxy on Win10
/// - `Dot` / `Doq` / `Tcp` -> auto-configures and starts (or hot-swaps) the local 53-port proxy
///   so the effective protocol strictly matches what was benchmarked.
#[tauri::command]
async fn apply_preset_smart(
    app: AppHandle,
    state: State<'_, AppState>,
    adapter_name: String,
    preset_id: String,
) -> Result<OperationOutcome, String> {
    let presets = state.store.list_all_presets();
    let preset = presets
        .into_iter()
        .find(|p| p.id == preset_id)
        .ok_or_else(|| format!("未找到预设 ({})", preset_id))?;

    let env = tokio::task::spawn_blocking(windows_net::get_system_env)
        .await
        .map_err(|e| e.to_string())?;

    let needs_local_proxy=needs_proxy(&preset,env.doh_supported);
    let selected=adapter_name.clone();
    let adapter=tokio::task::spawn_blocking(move||windows_net::list_adapters()?.into_iter().find(|a|a.name==selected&&a.connected).ok_or_else(||"所选网卡未连接".to_string())).await.map_err(|e|e.to_string())??;
    if !needs_local_proxy {
        let settings = state.store.load_settings();
        let mut req = build_apply_request_from_preset(
            adapter_name,
            &preset,
            settings.doh_allow_fallback,
        );
        req.ipv6_reset_dhcp &= adapter.ipv6_dns_mode==DnsMode::Static;
        if req.doh_url.is_none()&&adapter.doh_enabled{req.clear_doh_ips=adapter.ipv4_dns.into_iter().chain(adapter.ipv6_dns).collect();}
        return apply_dns(app, state, req).await;
    }

    if !windows_net::is_admin() {
        return Ok(OperationOutcome {
            ok: false,
            message: format!(
                "启用 {} 协议预设「{}」需自动启动本地 53 端口代理，请先点击右上角「提权重启」",
                format!("{:?}", preset.protocol).to_uppercase(),
                preset.name
            ),
            detail: None,
            snapshot_id: None,
        });
    }

    let _lock=state.switch_gate.try_lock().map_err(|_|"已有切换正在执行")?;
    if state.safe_apply.pending(){return Err("请先完成上一次安全切换".into())}
    let lp=&state.local_proxy;
    let hot=lp.is_running();
    if hot&&(!lp.is_bound_to_adapter(&adapter_name)||!adapter.ipv4_dns.iter().any(|ip|ip=="127.0.0.1")){
       return Err("当前代理未接管所选网卡，请先停止旧代理".into())
    }
    let old=local_proxy::load_proxy_config(&state.store);
    if hot && old.listen_port!=53{return Err("当前代理未监听 53 端口".into())}
    let coexist_proxy = lp.get_coexist_status().system_proxy;
    validate_upstream(&preset, coexist_proxy.as_deref()).await?;
    let mut cfg=old.clone();
    cfg.primary_preset_id=preset.id.clone();
    cfg.listen_port=53;
    lp.update_config(cfg)?;
    let label=format!("{} · {:?}",preset.name,preset.protocol);
    let mut outcome=if hot{
       OperationOutcome{ok:true,message:String::new(),detail:None,snapshot_id:None}
    }else{
       let emit=app.clone();
       let cb:local_proxy::ProxyLogCallback=Arc::new(move|batch|{let _=emit.emit("proxy-log-batch",&batch);});
       match lp.start(adapter_name.clone(),Some(cb)).await{
           Ok(out) if out.ok=>out,
           failed=>{lp.update_config(old)?;return failed}
       }
    };
    outcome.message=format!("已验证并切换主上游 · {label}");
    if state.store.load_settings().safe_apply_enabled{
        state.safe_apply.start_session(app.clone(),adapter_name,label,outcome.snapshot_id.clone().unwrap_or_default(),Some("127.0.0.1".into()),None,false,Some(old),hot)?;
    }
    refresh_tray_menu_async(app);
    Ok(outcome)
}

#[tauri::command]
fn get_safe_apply_state(state: State<'_, AppState>) -> Option<SafeApplyStateEvent> {
    state.safe_apply.current_state()
}

#[tauri::command]
async fn confirm_safe_apply(
    app: AppHandle,
    state: State<'_, AppState>,
    session_id: Option<String>,
) -> Result<OperationOutcome, String> {
    let sa = state.safe_apply.clone();
    let lp = state.local_proxy.clone();
    let outcome = tokio::task::spawn_blocking(move || sa.confirm_keep(session_id.as_deref(), &lp))
        .await
        .map_err(|e| e.to_string())??;
    refresh_tray_menu_async(app);
    Ok(outcome)
}

#[tauri::command]
async fn rollback_safe_apply(
    app: AppHandle,
    state: State<'_, AppState>,
    session_id: Option<String>,
    reason: Option<String>,
) -> Result<OperationOutcome, String> {
    let sa = state.safe_apply.clone();
    let msg = reason.unwrap_or_else(|| "已手动回滚至切换前配置".to_string());
    let outcome =
        tokio::task::spawn_blocking(move || sa.trigger_rollback(session_id.as_deref(), &msg))
            .await
            .map_err(|e| e.to_string())??;
    refresh_tray_menu_async(app);
    Ok(outcome)
}

#[tauri::command]
async fn reset_dns(
    app: AppHandle,
    state: State<'_, AppState>,
    adapter_name: String,
) -> Result<OperationOutcome, String> {
    let _lock=state.switch_gate.try_lock().map_err(|_|"已有切换正在执行")?;
    if state.safe_apply.pending(){return Err("请先完成上一次安全切换".into())}
    let settings = state.store.load_settings();
    let store = state.store.clone();
    if let Ok(mut guard) = state.selected_adapter.lock() {
        *guard = Some(adapter_name.clone());
    }
    let was_proxy = state.local_proxy.is_bound_to_adapter(&adapter_name);
    let adapter_for_detach = adapter_name.clone();

    let outcome = tokio::task::spawn_blocking(move || {
        dns_switch::execute_dns_reset(
            &store,
            &adapter_name,
            settings.auto_backup_before_apply,
            settings.auto_flush_cache,
        )
    })
    .await
    .map_err(|e| e.to_string())??;

    if outcome.ok && was_proxy {
        let _ = state
            .local_proxy
            .detach_session_for_direct_switch(&adapter_for_detach);
    }

    fault_center::record_event_async(
        state.store.clone(),
        fault_center::NewFaultEvent {
            category: if outcome.ok { "recovery" } else { "dns" }.into(),
            severity: if outcome.ok { "ok" } else { "error" }.into(),
            title: if outcome.ok {
                "已恢复网卡 DHCP 自动获取 DNS".into()
            } else {
                "恢复网卡 DHCP 失败".into()
            },
            detail: outcome.message.clone(),
            adapter_name: Some(adapter_for_detach),
            ..Default::default()
        },
    );

    refresh_tray_menu_async(app);
    Ok(outcome)
}

#[tauri::command]
async fn flush_dns_cache() -> Result<OperationOutcome, String> {
    tokio::task::spawn_blocking(windows_net::flush_dns_cache)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn relaunch_as_admin(app: AppHandle) -> Result<OperationOutcome, String> {
    let was_admin = windows_net::is_admin();
    let outcome = tokio::task::spawn_blocking(windows_net::relaunch_as_admin)
        .await
        .map_err(|e| e.to_string())??;

    if outcome.ok && !was_admin {
        windows_net::cleanup_automation_notify_icon();
        let app_clone = app.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            app_clone.exit(0);
        });
    }
    Ok(outcome)
}

#[tauri::command]
fn save_custom_preset(
    state: State<'_, AppState>,
    preset: DnsPreset,
) -> Result<Vec<DnsPreset>, String> {
    state.store.save_custom_preset(preset)
}

#[tauri::command]
fn delete_custom_preset(
    state: State<'_, AppState>,
    preset_id: String,
) -> Result<Vec<DnsPreset>, String> {
    state.store.delete_custom_preset(&preset_id)
}

#[tauri::command]
fn import_presets_json(
    state: State<'_, AppState>,
    json_text: String,
) -> Result<Vec<DnsPreset>, String> {
    state.store.import_presets_json(&json_text)
}

#[tauri::command]
fn export_custom_presets_json(state: State<'_, AppState>) -> Result<String, String> {
    state.store.export_custom_presets_json()
}

#[tauri::command]
fn list_snapshots(state: State<'_, AppState>) -> Vec<DnsSnapshot> {
    state.store.load_snapshots()
}

#[tauri::command]
async fn create_manual_snapshot(
    state: State<'_, AppState>,
    adapter_name: String,
) -> Result<Vec<DnsSnapshot>, String> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || {
        dns_switch::capture_adapter_snapshot(&store, &adapter_name, "手动创建快照".to_string(), None)
            .map(|(_, all)| all)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn rollback_snapshot(
    app: AppHandle,
    state: State<'_, AppState>,
    snapshot_id: String,
) -> Result<OperationOutcome, String> {
    let _lock=state.switch_gate.try_lock().map_err(|_|"已有切换正在执行")?;
    if state.safe_apply.pending(){return Err("请先完成上一次安全切换".into())}
    let store = state.store.clone();
    let settings = state.store.load_settings();
    let outcome = tokio::task::spawn_blocking(move || {
        dns_switch::execute_snapshot_rollback(&store, &snapshot_id, None, settings.auto_flush_cache)
    })
    .await
    .map_err(|e| e.to_string())??;

    fault_center::record_event_async(
        state.store.clone(),
        fault_center::NewFaultEvent {
            category: if outcome.ok { "recovery" } else { "fix" }.into(),
            severity: if outcome.ok { "ok" } else { "error" }.into(),
            title: if outcome.ok {
                "已回滚至历史 DNS 快照".into()
            } else {
                "DNS 快照回滚失败".into()
            },
            detail: outcome.message.clone(),
            ..Default::default()
        },
    );

    refresh_tray_menu_async(app);
    Ok(outcome)
}

#[tauri::command]
fn delete_snapshot(
    state: State<'_, AppState>,
    snapshot_id: String,
) -> Result<Vec<DnsSnapshot>, String> {
    state.store.delete_snapshot(&snapshot_id)
}

#[tauri::command]
async fn run_dns_lookup(
    domain: String,
    record_type: RecordType,
    server: String,
    server_label: String,
    protocol: DnsProtocol,
    tls_server_name: Option<String>,
    ecs: Option<String>,
) -> LookupResult {
    diagnostics::lookup_domain(
        &domain,
        record_type,
        &server,
        &server_label,
        protocol,
        tls_server_name.as_deref(),
        ecs.as_deref(),
        3500,
    )
    .await
}

#[tauri::command]
async fn compare_dns_resolvers(
    domain: String,
    record_type: RecordType,
    adapter_name: Option<String>,
    ecs: Option<String>,
) -> Vec<LookupResult> {
    let sys_ip = tokio::task::spawn_blocking(move || {
        let adapters = windows_net::list_adapters().ok()?;
        let adapter = if let Some(name) = adapter_name {
            adapters.into_iter().find(|a| a.name == name)
        } else {
            adapters.into_iter().find(|a| a.connected)
        }?;
        adapter
            .ipv4_dns
            .into_iter()
            .next()
            .or_else(|| adapter.ipv6_dns.into_iter().next())
    })
    .await
    .ok()
    .flatten();

    diagnostics::compare_resolvers(&domain, record_type, sys_ip, ecs, 3500).await
}

#[tauri::command]
fn get_settings(state: State<'_, AppState>) -> AppSettings {
    state.store.load_settings()
}

#[tauri::command]
fn save_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: AppSettings,
) -> Result<AppSettings, String> {
    let prev = state.store.load_settings();
    let saved = state.store.save_settings(&settings)?;
    if saved.automation_enabled != prev.automation_enabled
        || saved.proxy_coexist != prev.proxy_coexist
    {
        state.watcher_notify.notify_one();
    }
    state.local_proxy.refresh_live_coexist();
    refresh_tray_menu_async(app);
    Ok(saved)
}

#[tauri::command]
async fn clear_benchmark_cache(
    state: State<'_, AppState>,
    adapter_name: Option<String>,
    profile_id: Option<String>,
) -> Result<(), String> {
    let store = state.store.clone();
    let preferred = adapter_name.or_else(|| {
        state
            .selected_adapter
            .lock()
            .ok()
            .and_then(|g| g.clone())
    });
    tokio::task::spawn_blocking(move || {
        if let Some(pid) = profile_id.filter(|s| !s.trim().is_empty()) {
            return store.delete_network_profile(&pid);
        }
        let meta = resolve_active_network_profile_meta(preferred.as_deref());
        store.delete_network_profile(&meta.profile_id)
    })
    .await
    .map_err(|e| e.to_string())?
}

// ── v2.0 Auto-Profile Network Sensing & Rules Commands ──

#[tauri::command]
async fn get_network_context(state: State<'_, AppState>) -> Result<NetworkContextSnapshot, String> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || net_watcher::inspect_network_context(&store, true))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_network_rules(state: State<'_, AppState>) -> Vec<NetworkRule> {
    state.store.load_rules()
}

#[tauri::command]
fn save_network_rule(
    state: State<'_, AppState>,
    rule: NetworkRule,
) -> Result<Vec<NetworkRule>, String> {
    let updated = state.store.save_rule(rule)?;
    state.watcher_notify.notify_one();
    Ok(updated)
}

#[tauri::command]
fn delete_network_rule(
    state: State<'_, AppState>,
    rule_id: String,
) -> Result<Vec<NetworkRule>, String> {
    let rules = state.store.delete_rule(&rule_id)?;
    state.watcher_notify.notify_one();
    Ok(rules)
}

#[tauri::command]
async fn evaluate_network_rules_now(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(NetworkContextSnapshot, Option<AutomationEventLog>), String> {
    let store = state.store.clone();
    let dedup = state.automation_dedup.clone();
    let (ctx, evt) = tokio::task::spawn_blocking(move || {
        net_watcher::evaluate_and_execute_rules(&store, true, &dedup)
    })
    .await
    .map_err(|e| e.to_string())?;

    if let Some(ref e) = evt {
        if e.status == "applied" {
            refresh_tray_menu_async(app.clone());
        }
        let _ = app.emit("automation-triggered", e);
    }
    Ok((ctx, evt))
}

#[tauri::command]
fn list_automation_logs(state: State<'_, AppState>) -> Vec<AutomationEventLog> {
    state.store.load_automation_logs()
}

#[tauri::command]
fn clear_automation_logs(state: State<'_, AppState>) -> Result<(), String> {
    state.store.clear_automation_logs()
}

// ── v2.0 Smart In-App Updater & External Browser Commands ──

#[tauri::command]
async fn open_external_url(url: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || windows_net::open_external_url(&url))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn detect_update_route(
    state: State<'_, AppState>,
    route_mode: Option<String>,
    mirror_url: Option<String>,
) -> Result<UpdateNetworkProfile, String> {
    let settings = state.store.load_settings();
    let mode = route_mode.unwrap_or(settings.update_route_mode);
    let mirror = mirror_url.unwrap_or(settings.update_mirror_url);
    Ok(updater::detect_update_network_profile(&mode, &mirror).await)
}

#[tauri::command]
async fn startup_update(state: State<'_, AppState>) -> Result<bool, String> {
    let settings = state.store.load_settings();
    updater::startup_version(
        &settings.update_route_mode,
        &settings.update_mirror_url,
        &settings.update_channel,
    )
    .await
}

#[tauri::command]
async fn check_app_update(
    state: State<'_, AppState>,
    route_mode: Option<String>,
    mirror_url: Option<String>,
    channel: Option<String>,
) -> Result<UpdateCheckResult, String> {
    let settings = state.store.load_settings();
    let mode = route_mode.unwrap_or(settings.update_route_mode);
    let mirror = mirror_url.unwrap_or(settings.update_mirror_url);
    let ch = channel.unwrap_or(settings.update_channel);
    updater::check_for_updates(&mode, &mirror, &ch).await
}

#[tauri::command]
async fn download_app_update(
    app: AppHandle,
    state: State<'_, AppState>,
    github_download_url: String,
    version: String,
    route_mode: Option<String>,
    mirror_url: Option<String>,
    channel: Option<String>,
) -> Result<DownloadedUpdateInfo, String> {
    let settings = state.store.load_settings();
    let mode = route_mode.unwrap_or(settings.update_route_mode);
    let mirror = mirror_url.unwrap_or(settings.update_mirror_url);
    let ch = channel.unwrap_or(settings.update_channel);
    let app_for_emit = app.clone();

    updater::download_update_binary(
        &github_download_url,
        &version,
        &mode,
        &mirror,
        &ch,
        move |prog| {
            let _ = app_for_emit.emit("update-download-progress", prog);
        },
    )
    .await
}

#[tauri::command]
async fn install_app_update(
    app: AppHandle,
    downloaded_path: String,
) -> Result<OperationOutcome, String> {
    let outcome = tokio::task::spawn_blocking(move || {
        updater::apply_downloaded_update_and_spawn(&downloaded_path)
    })
    .await
    .map_err(|e| e.to_string())??;

    if outcome.ok {
        windows_net::cleanup_automation_notify_icon();
        let app_clone = app.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            app_clone.exit(0);
        });
    }
    Ok(outcome)
}

// ── v2.1 Local Resolution Governance: Hosts Group Workbench Commands ──

#[tauri::command]
async fn get_hosts_workbench(state: State<'_, AppState>) -> Result<HostsWorkbenchState, String> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || hosts_manager::get_workbench_state(&store))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn save_hosts_group(
    state: State<'_, AppState>,
    group: HostsGroup,
) -> Result<HostsWorkbenchState, String> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || {
        hosts_manager::save_single_group(&store, group)?;
        Ok(hosts_manager::get_workbench_state(&store))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn delete_hosts_group(
    state: State<'_, AppState>,
    group_id: String,
) -> Result<HostsWorkbenchState, String> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || {
        hosts_manager::delete_group(&store, &group_id)?;
        Ok(hosts_manager::get_workbench_state(&store))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn reorder_hosts_groups(
    state: State<'_, AppState>,
    ordered_ids: Vec<String>,
) -> Result<HostsWorkbenchState, String> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || {
        hosts_manager::reorder_groups(&store, &ordered_ids)?;
        Ok(hosts_manager::get_workbench_state(&store))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn validate_hosts_text(content: String) -> Vec<HostsSyntaxIssue> {
    hosts_manager::parse_and_validate_hosts(&content).1
}

#[tauri::command]
async fn sync_remote_hosts_group(
    state: State<'_, AppState>,
    group_id: String,
) -> Result<HostsSyncOutcome, String> {
    let store = state.store.clone();
    hosts_manager::sync_remote_group(&store, &group_id).await
}

#[tauri::command]
async fn apply_hosts_workbench(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<OperationOutcome, String> {
    let store = state.store.clone();
    let outcome = tokio::task::spawn_blocking(move || hosts_manager::apply_hosts_to_system(&store))
        .await
        .map_err(|e| e.to_string())??;
    if outcome.ok {
        let _ = app.emit("hosts-updated", &outcome);
    }
    Ok(outcome)
}

#[tauri::command]
async fn restore_original_hosts_file(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<OperationOutcome, String> {
    let store = state.store.clone();
    let outcome = tokio::task::spawn_blocking(move || hosts_manager::restore_original_hosts(&store))
        .await
        .map_err(|e| e.to_string())??;
    if outcome.ok {
        let _ = app.emit("hosts-updated", &outcome);
    }
    Ok(outcome)
}

#[tauri::command]
async fn check_hosts_takeover(
    state: State<'_, AppState>,
    domain: String,
) -> Result<Option<HostsMatchInfo>, String> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || hosts_manager::lookup_hosts_takeover(&store, &domain))
        .await
        .map_err(|e| e.to_string())
}

// ── v2.2 Built-in Lightweight Local DNS Proxy (127.0.0.1:53) Commands ──

#[tauri::command]
async fn import_acrylic(path: Option<String>) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use windows_sys::Win32::UI::Controls::Dialogs::*;
        let path = if let Some(p) = path { p } else {
            let mut buf = vec![0u16; 32768];
            let filter:Vec<_>="Acrylic Hosts (*.txt)\0*.txt\0\0".encode_utf16().collect();
            let mut dlg:OPENFILENAMEW=unsafe { std::mem::zeroed() };
            dlg.lStructSize=std::mem::size_of::<OPENFILENAMEW>() as u32;
            dlg.lpstrFilter=filter.as_ptr();
            dlg.lpstrFile=buf.as_mut_ptr();
            dlg.nMaxFile=buf.len() as u32;
            dlg.Flags=OFN_FILEMUSTEXIST|OFN_NOCHANGEDIR|OFN_PATHMUSTEXIST;
            if unsafe { GetOpenFileNameW(&mut dlg) } == 0 { return Ok(None) }
            String::from_utf16_lossy(&buf[..buf.iter().position(|&c|c==0).unwrap_or(buf.len())])
        };
        local_proxy::rule_files::import(std::path::Path::new(&path)).map(Some)
    }).await.map_err(|e| e.to_string())?
}

#[tauri::command]
fn get_local_rules(state: State<'_, AppState>) -> Result<local_proxy::local_rules::Config, String> {
    local_proxy::local_rules::load(&state.store)
}

#[tauri::command]
async fn save_local_rules(state: State<'_, AppState>, config: local_proxy::local_rules::Config) -> Result<(), String> {
    let proxy = state.local_proxy.clone();
    tauri::async_runtime::spawn_blocking(move || proxy.save_local_rules(config))
        .await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn preview_local_rules(state: State<'_, AppState>, text: String, host: String, qtype: u16) -> Result<String, String> {
    let dir=state.store.base_dir.clone();
    tauri::async_runtime::spawn_blocking(move || {
        local_proxy::local_rules::Rules::parse_at(&text,&dir)?.preview(&host, qtype)
    }).await.map_err(|e| e.to_string())?
}

#[tauri::command]
fn get_local_proxy_status(state: State<'_, AppState>) -> LocalProxyStatus {
    state.local_proxy.get_status()
}

#[tauri::command]
async fn check_proxy_port(
    state: State<'_, AppState>,
    port: Option<u16>,
) -> Result<PortCheckResult, String> {
    let mgr = state.local_proxy.clone();
    tokio::task::spawn_blocking(move || mgr.check_port(port))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn update_local_proxy_config(
    state: State<'_, AppState>,
    config: LocalProxyConfig,
) -> Result<LocalProxyStatus, String> {
    let _lock=state.switch_gate.try_lock().map_err(|_|"已有切换正在执行")?;
    if state.safe_apply.pending(){return Err("请先完成上一次安全切换".into())}
    if state.local_proxy.is_running(){
        let old=local_proxy::load_proxy_config(&state.store);
        if old.primary_preset_id!=config.primary_preset_id{
            let p=state.store.list_all_presets().into_iter().find(|p|p.id==config.primary_preset_id).ok_or("找不到指定的主上游")?;
            let coexist_proxy = state.local_proxy.get_coexist_status().system_proxy;
            validate_upstream(&p, coexist_proxy.as_deref()).await?;
        }
    }
    state.local_proxy.update_config(config)
}

#[tauri::command]
async fn start_local_proxy(
    app: AppHandle,
    state: State<'_, AppState>,
    adapter_name: String,
) -> Result<OperationOutcome, String> {
    let _lock=state.switch_gate.try_lock().map_err(|_|"已有切换正在执行")?;
    if state.safe_apply.pending(){return Err("请先完成上一次安全切换".into())}
    let app_for_emit = app.clone();
    let on_batch: local_proxy::ProxyLogCallback = Arc::new(move |batch| {
        let _ = app_for_emit.emit("proxy-log-batch", &batch);
    });
    let outcome = state
        .local_proxy
        .start(adapter_name, Some(on_batch))
        .await?;
    if outcome.ok {
        refresh_tray_menu_async(app);
    }
    Ok(outcome)
}

#[tauri::command]
async fn stop_local_proxy(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<OperationOutcome, String> {
    let _lock=state.switch_gate.try_lock().map_err(|_|"已有切换正在执行")?;
    if state.safe_apply.pending(){return Err("请先完成上一次安全切换".into())}
    let outcome = state.local_proxy.stop().await?;
    refresh_tray_menu_async(app);
    Ok(outcome)
}

#[tauri::command]
async fn recover_stale_proxy_lock(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<OperationOutcome, String> {
    let outcome = state.local_proxy.recover_stale_lock().await?;
    if outcome.ok {
        refresh_tray_menu_async(app);
    }
    Ok(outcome)
}

#[tauri::command]
fn get_proxy_logs(state: State<'_, AppState>) -> Vec<ProxyQueryLogEntry> {
    state.local_proxy.get_logs()
}

#[tauri::command]
fn clear_proxy_logs(state: State<'_, AppState>) {
    state.local_proxy.clear_logs();
}

#[tauri::command]
fn clear_proxy_cache(state: State<'_, AppState>) {
    state.local_proxy.clear_cache();
}

#[tauri::command]
fn get_proxy_cache_snapshot(
    state: State<'_, AppState>,
    query: Option<String>,
    qtype: Option<String>,
    only_negative: Option<bool>,
    limit: Option<usize>,
) -> CacheManagerSnapshot {
    state.local_proxy.get_cache_snapshot(
        query.as_deref(),
        qtype.as_deref(),
        only_negative.unwrap_or(false),
        limit.unwrap_or(200),
    )
}

#[tauri::command]
fn delete_proxy_cache_entry(state: State<'_, AppState>, domain: String, qtype: u16) -> bool {
    state.local_proxy.delete_cache_entry(&domain, qtype)
}

#[tauri::command]
fn purge_proxy_cache_filtered(
    state: State<'_, AppState>,
    suffix: Option<String>,
    qtype: Option<String>,
    only_negative: Option<bool>,
) -> usize {
    state.local_proxy.purge_cache_filtered(
        suffix.as_deref(),
        qtype.as_deref(),
        only_negative.unwrap_or(false),
    )
}

#[tauri::command]
async fn refresh_proxy_cache_entry(
    state: State<'_, AppState>,
    domain: String,
    qtype: u16,
) -> Result<CacheEntryView, String> {
    state.local_proxy.refresh_cache_entry(&domain, qtype).await
}

#[tauri::command]
async fn warmup_proxy_cache(
    state: State<'_, AppState>,
    domains: Vec<String>,
) -> Result<serde_json::Value, String> {
    state.local_proxy.warmup_cache(domains).await
}

#[tauri::command]
fn list_temp_allows() -> Vec<TempAllowEntry> {
    local_proxy::filters::list_temp_allows()
}

#[tauri::command]
fn add_temp_allow(
    state: State<'_, AppState>,
    domain: String,
    duration_mins: u32,
    process_key: Option<String>,
    process_name: Option<String>,
) -> Result<Vec<TempAllowEntry>, String> {
    state
        .local_proxy
        .add_temp_allow(&domain, duration_mins, process_key, process_name)
}

#[tauri::command]
fn revoke_temp_allow(state: State<'_, AppState>, id: String) -> Vec<TempAllowEntry> {
    state.local_proxy.revoke_temp_allow(&id)
}

#[tauri::command]
async fn audit_filter_subscriptions(
    state: State<'_, AppState>,
) -> Result<SubscriptionAuditReport, String> {
    let mgr = state.local_proxy.clone();
    tokio::task::spawn_blocking(move || mgr.audit_subscriptions())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn preview_subscription_update(
    state: State<'_, AppState>,
    sub_id: String,
) -> Result<SubscriptionUpdatePreview, String> {
    state.local_proxy.preview_subscription_update(&sub_id).await
}

#[tauri::command]
async fn restore_subscription_version(
    state: State<'_, AppState>,
    sub_id: String,
    version_id: String,
) -> Result<LocalProxyStatus, String> {
    let mgr = state.local_proxy.clone();
    tokio::task::spawn_blocking(move || mgr.restore_subscription_version(&sub_id, &version_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn batch_test_filter_sites(
    state: State<'_, AppState>,
    domains: Vec<String>,
    process: Option<String>,
) -> Result<Vec<BatchSiteTestRow>, String> {
    let mgr = state.local_proxy.clone();
    let proc_str = process.unwrap_or_default();
    tokio::task::spawn_blocking(move || mgr.batch_test_sites(domains, &proc_str))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_app_profiles(state: State<'_, AppState>) -> Vec<AppProcessSummary> {
    state.local_proxy.get_app_profiles()
}

#[tauri::command]
fn save_app_process_policy(
    state: State<'_, AppState>,
    policy: AppProcessPolicy,
) -> Result<Vec<AppProcessSummary>, String> {
    state.local_proxy.save_app_policy(policy)
}

#[tauri::command]
fn reset_app_profiles(state: State<'_, AppState>) {
    state.local_proxy.reset_app_profiles();
}

#[tauri::command]
fn reset_upstream_health(state: State<'_, AppState>) {
    state.local_proxy.reset_upstream_health();
}

#[tauri::command]
fn get_security_events(state: State<'_, AppState>) -> Vec<SecurityEvent> {
    state.local_proxy.get_security_events()
}

#[tauri::command]
fn clear_security_events(state: State<'_, AppState>) {
    state.local_proxy.clear_security_events();
}

#[tauri::command]
async fn scan_dns_bypass(state: State<'_, AppState>) -> Result<Vec<DnsBypassFinding>, String> {
    let mgr = state.local_proxy.clone();
    tokio::task::spawn_blocking(move || mgr.scan_dns_bypass())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_anti_leak_status(state: State<'_, AppState>) -> Result<AntiLeakStatus, String> {
    let mgr = state.local_proxy.clone();
    tokio::task::spawn_blocking(move || mgr.get_anti_leak_status())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn set_anti_leak_lock(
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<OperationOutcome, String> {
    let mgr = state.local_proxy.clone();
    tokio::task::spawn_blocking(move || mgr.set_anti_leak_lock(enabled))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn filter_tools(state:State<'_,AppState>, action:String, value:String)->Result<serde_json::Value,String>{
 let mgr=state.local_proxy.clone();
 tokio::task::spawn_blocking(move||mgr.filter_tools(&action,&value)).await.map_err(|e|e.to_string())?
}

#[tauri::command]
async fn sync_rule_subscription(
    state: State<'_, AppState>,
    sub_id: String,
) -> Result<LocalProxyStatus, String> {
    state.local_proxy.sync_rule_subscription(&sub_id).await
}

#[tauri::command]
async fn get_hourly_metrics(
    state: State<'_, AppState>,
    hours: Option<u32>,
) -> Result<Vec<HourlyMetricPoint>, String> {
    let mgr = state.local_proxy.clone();
    let h = hours.unwrap_or(24);
    tokio::task::spawn_blocking(move || mgr.get_hourly_metrics(h))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn search_query_history(
    state: State<'_, AppState>,
    filter: HistoryQueryFilter,
) -> Result<Vec<ProxyQueryLogEntry>, String> {
    let mgr = state.local_proxy.clone();
    tokio::task::spawn_blocking(move || mgr.search_query_history(&filter))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_telemetry_db_stats(
    state: State<'_, AppState>,
) -> Result<TelemetryDbStats, String> {
    let mgr = state.local_proxy.clone();
    tokio::task::spawn_blocking(move || mgr.get_telemetry_db_stats())
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn update_telemetry_privacy(
    state: State<'_, AppState>,
    privacy: TelemetryPrivacyConfig,
) -> Result<TelemetryDbStats, String> {
    let mgr = state.local_proxy.clone();
    tokio::task::spawn_blocking(move || mgr.update_telemetry_privacy(privacy))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn purge_telemetry_range(
    state: State<'_, AppState>,
    hours_ago: Option<u32>,
) -> Result<u64, String> {
    let mgr = state.local_proxy.clone();
    tokio::task::spawn_blocking(move || mgr.purge_telemetry_range(hours_ago))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn export_telemetry_history(
    state: State<'_, AppState>,
    filter: HistoryQueryFilter,
    format: String,
) -> Result<String, String> {
    let mgr = state.local_proxy.clone();
    tokio::task::spawn_blocking(move || mgr.export_telemetry_history(&filter, &format))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn get_alert_history(state: State<'_, AppState>) -> Vec<AlertDispatchRecord> {
    state.local_proxy.get_alert_history()
}

#[tauri::command]
fn clear_alert_history(state: State<'_, AppState>) {
    state.local_proxy.clear_alert_history();
}

#[tauri::command]
async fn send_test_alert(state: State<'_, AppState>) -> Result<AlertDispatchRecord, String> {
    Ok(state.local_proxy.send_test_alert().await)
}

// ── v3.4 Proxy Coexistence (Clash Verge / v2rayN / System Proxy / TUN) Commands ──

#[tauri::command]
async fn get_proxy_coexist_status(state: State<'_, AppState>) -> Result<ProxyCoexistStatus, String> {
    let mgr = state.local_proxy.clone();
    tokio::task::spawn_blocking(move || mgr.get_coexist_status())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn sync_proxy_coexistence(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<ProxyCoexistStatus, String> {
    let (status, msg, hosts_changed, proxy_changed) = state.local_proxy.sync_coexistence().await;
    let _ = app.emit("proxy-coexist-updated", &status);
    if hosts_changed {
        let _ = app.emit(
            "hosts-updated",
            serde_json::json!({
                "ok": true,
                "message": msg.clone().unwrap_or_else(|| "受管 Hosts 状态已随代理环境同步".to_string())
            }),
        );
    }
    if proxy_changed {
        let _ = app.emit(
            "adapter-updated",
            serde_json::json!({
                "ok": true,
                "message": msg.clone().unwrap_or_else(|| "本地代理状态已随 TUN 环境同步".to_string())
            }),
        );
        refresh_tray_menu_async(app);
    }
    Ok(status)
}

#[tauri::command]
async fn suspend_hosts_for_proxy(
    app: AppHandle,
    state: State<'_, AppState>,
    reason: Option<String>,
) -> Result<OperationOutcome, String> {
    let store = state.store.clone();
    let r = reason.unwrap_or_else(|| "手动暂停受管 Hosts 以适配代理".to_string());
    let outcome = tokio::task::spawn_blocking(move || {
        hosts_manager::suspend_managed_hosts_for_proxy(&store, &r)
    })
    .await
    .map_err(|e| e.to_string())??;
    state.local_proxy.refresh_live_coexist();
    if outcome.ok {
        let _ = app.emit("hosts-updated", &outcome);
    }
    let st = state.local_proxy.get_coexist_status();
    let _ = app.emit("proxy-coexist-updated", &st);
    Ok(outcome)
}

#[tauri::command]
async fn resume_hosts_after_proxy(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<OperationOutcome, String> {
    let store = state.store.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        hosts_manager::resume_managed_hosts_after_proxy(&store)
    })
    .await
    .map_err(|e| e.to_string())??;
    state.local_proxy.refresh_live_coexist();
    if outcome.ok {
        let _ = app.emit("hosts-updated", &outcome);
    }
    let st = state.local_proxy.get_coexist_status();
    let _ = app.emit("proxy-coexist-updated", &st);
    Ok(outcome)
}

#[tauri::command]
async fn inspect_process_info(
    state: State<'_, AppState>,
    pid: u32,
) -> Result<ProcessProfile, String> {
    let mgr = state.local_proxy.clone();
    tokio::task::spawn_blocking(move || mgr.inspect_process(pid))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_network_health_check(
    state: State<'_, AppState>,
    adapter_name: Option<String>,
) -> Result<health_doctor::NetworkHealthReport, String> {
    let store = state.store.clone();
    let lp = state.local_proxy.clone();
    let report = health_doctor::run_network_health_check(&store, &lp, adapter_name).await;
    if report.score < 85 || report.overall_status != "ok" {
        fault_center::record_event_async(
            store,
            fault_center::NewFaultEvent {
                category: "dns".into(),
                severity: if report.overall_status == "error" {
                    "error"
                } else {
                    "warn"
                }
                .into(),
                title: format!("网络体检发现异常（评分 {} 分）", report.score),
                detail: report.summary.clone(),
                adapter_name: Some(report.adapter_name.clone()),
                ..Default::default()
            },
        );
    }
    Ok(report)
}

#[tauri::command]
async fn apply_health_fixes(
    app: AppHandle,
    state: State<'_, AppState>,
    adapter_name: String,
    fix_ids: Vec<String>,
) -> Result<health_doctor::HealthFixExecutionResult, String> {
    let store = state.store.clone();
    let lp = state.local_proxy.clone();
    let res = health_doctor::apply_health_fixes(&store, &lp, adapter_name.clone(), fix_ids).await;
    fault_center::record_event_async(
        store,
        fault_center::NewFaultEvent {
            category: if res.ok { "recovery" } else { "fix" }.into(),
            severity: if res.ok { "ok" } else { "warn" }.into(),
            title: format!("执行一键网络修复：{}", res.summary),
            detail: res
                .results
                .iter()
                .map(|r| format!("{}: {}", r.fix_id, r.message))
                .collect::<Vec<_>>()
                .join(" · "),
            adapter_name: Some(adapter_name),
            ..Default::default()
        },
    );
    refresh_tray_menu_async(app);
    Ok(res)
}

#[tauri::command]
async fn diagnose_website(
    state: State<'_, AppState>,
    domain: String,
    adapter: Option<String>,
    compare_proxy_direct: Option<bool>,
) -> Result<health_doctor::SiteDoctorReport, String> {
    let store = state.store.clone();
    let lp = state.local_proxy.clone();
    health_doctor::diagnose_website(
        &store,
        &lp,
        &domain,
        adapter,
        compare_proxy_direct.unwrap_or(false),
    )
    .await
}

/// Spawns a lightweight hidden Win32 top-level window listening for `WM_QUERYENDSESSION` / `WM_ENDSESSION`
/// so Windows shutdown/logoff synchronously restores the adapter DNS if the local proxy is running.
#[cfg(windows)]
fn spawn_windows_shutdown_guard(
    proxy_mgr: Arc<local_proxy::LocalProxyManager>,
    safe_apply_mgr: Arc<safe_apply::SafeApplyManager>,
) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW,
        TranslateMessage, MSG, WM_ENDSESSION, WM_QUERYENDSESSION, WNDCLASSW, WS_OVERLAPPEDWINDOW,
    };

    static SHUTDOWN_PROXY_REF: OnceLock<Arc<local_proxy::LocalProxyManager>> = OnceLock::new();
    static SHUTDOWN_SAFE_APPLY_REF: OnceLock<Arc<safe_apply::SafeApplyManager>> = OnceLock::new();
    let _ = SHUTDOWN_PROXY_REF.set(proxy_mgr);
    let _ = SHUTDOWN_SAFE_APPLY_REF.set(safe_apply_mgr);

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_QUERYENDSESSION || msg == WM_ENDSESSION {
            windows_net::cleanup_automation_notify_icon();
            if let Some(sa) = SHUTDOWN_SAFE_APPLY_REF.get() {
                sa.rollback_unconfirmed_on_exit();
            }
            if let Some(mgr) = SHUTDOWN_PROXY_REF.get() {
                mgr.restore_sync_on_exit();
            }
            return 1;
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    std::thread::spawn(|| unsafe {
        let class_name: Vec<u16> = OsStr::new("RustDnsShutdownGuardWnd")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let hinst = GetModuleHandleW(std::ptr::null());
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        let _ = RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            class_name.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            return;
        }
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    });
}

#[cfg(not(windows))]
fn spawn_windows_shutdown_guard(
    _proxy_mgr: Arc<local_proxy::LocalProxyManager>,
    _safe_apply_mgr: Arc<safe_apply::SafeApplyManager>,
) {}

pub fn run() {
    // Enforce single-instance on Windows: if already running (even hidden in tray),
    // wake the existing window and exit cleanly.
    let Some(instance_guard) = SingleInstanceGuard::try_acquire_or_wake() else {
        return;
    };
    updater::cleanup_old_update_artifacts();

    let state = AppState::new();
    // Crash-recovery: if the previous process exited abnormally during an unconfirmed Safe Apply,
    // immediately restore the exact bound adapter snapshot on startup.
    let _ = state.safe_apply.recover_pending_on_startup();
    let proxy_for_shutdown = state.local_proxy.clone();
    let safe_apply_for_shutdown = state.safe_apply.clone();
    spawn_windows_shutdown_guard(proxy_for_shutdown, safe_apply_for_shutdown);
    let watcher_notify = state.watcher_notify.clone();
    let watcher_dedup = state.automation_dedup.clone();
    let initial_settings = state.store.load_settings();
    let initial_theme = initial_settings.theme.clone();

    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(state)
        .manage(Arc::new(firewall::Firewall::default()))
        .manage(Arc::new(risk::Guard::default()))
        .setup(move |app| {
            insights::start(app.handle().clone());
            let filter_app=app.handle().clone();
            tauri::async_runtime::spawn(async move{
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                    let lp=filter_app.state::<AppState>().local_proxy.clone();
                    if lp.refresh_due_filters().await {
                        let _=filter_app.emit("filters-updated",());
                    }
                }
            });
            // Wake primary window when a second EXE launch signals the Win32 event
            let app_for_wake = app.handle().clone();
            instance_guard.spawn_wake_listener(move || {
                if let Some(win) = app_for_wake.get_webview_window("main") {
                    let _ = win.show();
                    let _ = win.unminimize();
                    let _ = win.set_focus();
                }
            });
            // Keep mutex/event handles alive for the entire process lifetime
            app.manage(instance_guard);

            // Wire proactive security alert native Windows balloon & UI toast notification
            let app_for_alert = app.handle().clone();
            app.state::<AppState>().local_proxy.set_native_notify(Arc::new(move |title, body| {
                let _ = app_for_alert.emit(
                    "security-alert",
                    serde_json::json!({ "title": title, "body": body }),
                );
                #[cfg(windows)]
                if let Some(win) = app_for_alert.get_webview_window("main") {
                    if let Ok(hwnd) = win.hwnd() {
                        windows_net::notify_automation(hwnd.0 as usize, &format!("{} — {}", title, body));
                    }
                }
            }));

            // Register zero-polling Win32 IP/Route/WLAN/Proxy-Registry callbacks + 1500ms debounced Auto-Profile & Proxy Coexistence engine
            net_watcher::register_os_network_callbacks(watcher_notify.clone());
            let app_for_watcher = app.handle().clone();
            let store_for_watcher = app.state::<AppState>().store.clone();
            let proxy_for_watcher = app.state::<AppState>().local_proxy.clone();
            tauri::async_runtime::spawn(async move {
                // Initial evaluation shortly after startup
                tokio::time::sleep(std::time::Duration::from_millis(1800)).await;
                watcher_notify.notify_one();
                let mut last_notified_coexist_msg: Option<String> = None;

                loop {
                    watcher_notify.notified().await;
                    // 1500ms debounce loop to coalesce rapid Windows Wi-Fi/adapter/proxy/resume event bursts
                    loop {
                        tokio::select! {
                            _ = watcher_notify.notified() => {
                                continue;
                            }
                            _ = tokio::time::sleep(std::time::Duration::from_millis(net_watcher::DEBOUNCE_MS)) => {
                                break;
                            }
                        }
                    }

                    // 1. v3.4 Proxy Coexistence synchronization (System Proxy / TUN / Clash Verge / v2rayN)
                    let (coexist_st, coexist_msg, hosts_changed, proxy_changed) =
                        proxy_for_watcher.sync_coexistence().await;
                    let _ = app_for_watcher.emit("proxy-coexist-updated", &coexist_st);
                    if let Some(ref msg) = coexist_msg {
                        if hosts_changed {
                            let _ = app_for_watcher.emit(
                                "hosts-updated",
                                serde_json::json!({ "ok": true, "message": msg.clone() }),
                            );
                        }
                        if proxy_changed {
                            let _ = app_for_watcher.emit(
                                "adapter-updated",
                                serde_json::json!({ "ok": true, "message": msg.clone() }),
                            );
                            refresh_tray_menu_async(app_for_watcher.clone());
                        }
                        let should_notify = hosts_changed
                            || proxy_changed
                            || last_notified_coexist_msg.as_deref() != Some(msg.as_str());
                        if should_notify {
                            last_notified_coexist_msg = Some(msg.clone());
                            fault_center::record_event_async(
                                store_for_watcher.clone(),
                                fault_center::NewFaultEvent {
                                    category: "proxy".into(),
                                    severity: "info".into(),
                                    title: format!("代理共存状态变化 ({})", coexist_st.mode),
                                    detail: msg.clone(),
                                    ..Default::default()
                                },
                            );
                            #[cfg(windows)]
                            if let Some(win) = app_for_watcher.get_webview_window("main") {
                                if let Ok(hwnd) = win.hwnd() {
                                    windows_net::notify_automation(hwnd.0 as usize, msg);
                                }
                            }
                        }
                    } else if !coexist_st.proxy_active {
                        last_notified_coexist_msg = None;
                    }

                    // 2. Auto-Profile network fingerprint rules evaluation
                    let st = store_for_watcher.clone();
                    let dd = watcher_dedup.clone();
                    if let Ok((ctx, evt)) = tokio::task::spawn_blocking(move || {
                        net_watcher::evaluate_and_execute_rules(&st, false, &dd)
                    })
                    .await
                    {
                        let _ = app_for_watcher.emit("network-context-updated", &ctx);
                        if let Some(entry) = evt {
                            if entry.status == "applied" {
                                let _ = app_for_watcher.emit(
                                    "adapter-updated",
                                    serde_json::json!({
                                        "ok": true,
                                        "message": entry.message.clone()
                                    }),
                                );
                                refresh_tray_menu_async(app_for_watcher.clone());
                            }
                            if matches!(entry.status.as_str(), "needs_admin" | "skipped_vpn" | "error") {
                                if let Some(tray) = app_for_watcher.tray_by_id(TRAY_ID) {
                                    let _ = tray.set_tooltip(Some(&entry.message));
                                }
                                #[cfg(windows)]
                                if let Some(win) = app_for_watcher.get_webview_window("main") {
                                    if let Ok(hwnd) = win.hwnd() {
                                        windows_net::notify_automation(hwnd.0 as usize, &entry.message);
                                    }
                                }
                            }
                            let _ = app_for_watcher.emit("automation-triggered", &entry);
                            fault_center::record_event_async(
                                store_for_watcher.clone(),
                                fault_center::NewFaultEvent {
                                    category: "adapter".into(),
                                    severity: if entry.status == "error" {
                                        "error"
                                    } else if matches!(entry.status.as_str(), "needs_admin" | "skipped_vpn") {
                                        "warn"
                                    } else {
                                        "info"
                                    }
                                    .into(),
                                    title: format!("网络环境规则触发：{}", entry.rule_name),
                                    detail: entry.message.clone(),
                                    adapter_name: Some(entry.adapter_name.clone()),
                                    ssid: ctx.primary_interface.as_ref().and_then(|p| p.wifi_ssid.clone()),
                                    ..Default::default()
                                },
                            );
                        }
                    }
                }
            });

            let store = app.state::<AppState>().store.clone();

            // Background scheduled remote Hosts subscription refresher (ETag / If-Modified-Since)
            let app_for_hosts = app.handle().clone();
            let store_for_hosts = store.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(12)).await;
                loop {
                    let now = Utc::now();
                    let due_ids: Vec<String> = hosts_manager::load_groups(&store_for_hosts)
                        .into_iter()
                        .filter(|g| hosts_manager::is_group_due_for_refresh(g, now))
                        .map(|g| g.id)
                        .collect();

                    let mut any_changed = false;
                    for gid in due_ids {
                        if let Ok(sync_res) =
                            hosts_manager::sync_remote_group(&store_for_hosts, &gid).await
                        {
                            if sync_res.ok && sync_res.changed {
                                any_changed = true;
                            }
                        }
                    }

                    let hosts_suspended = hosts_manager::read_hosts_suspend_state(&store_for_hosts)
                        .map(|s| s.suspended)
                        .unwrap_or(false);
                    if any_changed && !hosts_suspended && windows_net::is_admin() {
                        let st = store_for_hosts.clone();
                        if let Ok(Ok(outcome)) = tokio::task::spawn_blocking(move || {
                            hosts_manager::apply_hosts_to_system(&st)
                        })
                        .await
                        {
                            if outcome.ok {
                                let _ = app_for_hosts.emit("hosts-updated", &outcome);
                            }
                        }
                    }

                    tokio::time::sleep(std::time::Duration::from_secs(15 * 60)).await;
                }
            });

            let (menu, tooltip) = build_tray_menu(app.handle(), &store, None)?;

            let mut builder = TrayIconBuilder::with_id(TRAY_ID)
                .menu(&menu)
                .tooltip(tooltip)
                .on_menu_event(|app, event| {
                    let id = event.id.as_ref();
                    match id {
                        "show" => {
                            if let Some(win) = app.get_webview_window("main") {
                                let _ = win.show();
                                let _ = win.unminimize();
                                let _ = win.set_focus();
                            }
                        }
                        "flush" => {
                            std::thread::spawn(|| {
                                let _ = windows_net::flush_dns_cache();
                            });
                        }
                        "reset_dhcp" => {
                            handle_tray_quick_action(app.clone(), id.to_string());
                        }
                        "quit" => {
                            windows_net::cleanup_automation_notify_icon();
                            app.state::<AppState>().safe_apply.rollback_unconfirmed_on_exit();
                            app.state::<AppState>().local_proxy.restore_sync_on_exit();
                            app.exit(0);
                        }
                        other if other.starts_with("sa-")=>{
                            let action=other.to_string();
                            let handle=app.clone();
                            tauri::async_runtime::spawn(async move{
                                let state=handle.state::<AppState>();
                                let result=if let Some(sid)=action.strip_prefix("sa-keep-"){
                                    confirm_safe_apply(handle.clone(),state,Some(sid.to_string())).await
                                }else{
                                    rollback_safe_apply(handle.clone(),state,Some(action.trim_start_matches("sa-undo-").to_string()),None).await
                                };
                                let (ok,message)=match result{Ok(out)=>(out.ok,out.message),Err(e)=>(false,e)};
                                let _=handle.emit("adapter-updated",serde_json::json!({"ok":ok,"message":message}));
                                let _=handle.emit("tray-session-ended",());
                            });
                        }
                        other if other.starts_with("fav:") => {
                            handle_tray_quick_action(app.clone(), other.to_string());
                        }
                        _ => {}
                    }
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        if let Some(win) = tray.app_handle().get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.unminimize();
                            let _ = win.set_focus();
                        }
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                builder = builder.icon(icon.clone());
            }
            let _ = builder.build(app);

            if let Some(win) = app.get_webview_window("main") {
                if initial_theme == "dark" || initial_theme == "light" {
                    apply_native_window_appearance(&win, &initial_theme);
                } else {
                    #[cfg(windows)]
                    {
                        let env = windows_net::get_system_env();
                        if env.backdrop_material == "mica" {
                            let _ = win.set_effects(
                                EffectsBuilder::new().effect(Effect::Mica).build(),
                            );
                        }
                    }
                }
                let win_fallback = win.clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(650)).await;
                    if !win_fallback.is_visible().unwrap_or(true) {
                        let _ = win_fallback.show();
                    }
                });
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<AppState>();
                let settings = state.store.load_settings();
                if settings.minimize_to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            sync_window_appearance,
            show_main_window,
            set_active_adapter,
            get_system_env,
            list_adapters,
            list_presets,
            get_active_network_profile,
            list_network_profiles,
            get_network_profile_by_id,
            delete_network_profile,
            get_benchmark_cache,
            get_benchmark_stability,
            rank_benchmark_presets,
            start_benchmark,
            cancel_benchmark,
            verify_dns_connectivity,
            apply_dns,
            apply_preset_smart,
            get_safe_apply_state,
            confirm_safe_apply,
            rollback_safe_apply,
            reset_dns,
            flush_dns_cache,
            relaunch_as_admin,
            save_custom_preset,
            delete_custom_preset,
            import_presets_json,
            export_custom_presets_json,
            list_snapshots,
            create_manual_snapshot,
            rollback_snapshot,
            delete_snapshot,
            run_dns_lookup,
            compare_dns_resolvers,
            get_settings,
            save_settings,
            clear_benchmark_cache,
            get_network_context,
            list_network_rules,
            save_network_rule,
            delete_network_rule,
            evaluate_network_rules_now,
            list_automation_logs,
            clear_automation_logs,
            open_external_url,
            detect_update_route,
            startup_update,
            check_app_update,
            download_app_update,
            install_app_update,
            get_hosts_workbench,
            save_hosts_group,
            delete_hosts_group,
            reorder_hosts_groups,
            validate_hosts_text,
            sync_remote_hosts_group,
            apply_hosts_workbench,
            restore_original_hosts_file,
            check_hosts_takeover,
            get_local_proxy_status, import_acrylic, get_local_rules, save_local_rules, preview_local_rules,
            check_proxy_port,
            update_local_proxy_config,
            start_local_proxy,
            stop_local_proxy,
            recover_stale_proxy_lock,
            get_proxy_logs,
            clear_proxy_logs,
            clear_proxy_cache,
            get_proxy_cache_snapshot,
            delete_proxy_cache_entry,
            purge_proxy_cache_filtered,
            refresh_proxy_cache_entry,
            warmup_proxy_cache,
            list_temp_allows,
            add_temp_allow,
            revoke_temp_allow,
            audit_filter_subscriptions,
            preview_subscription_update,
            restore_subscription_version,
            batch_test_filter_sites,
            get_app_profiles,
            save_app_process_policy,
            reset_app_profiles,
            reset_upstream_health,
            get_security_events,
            clear_security_events,
            scan_dns_bypass,
            get_anti_leak_status,
            set_anti_leak_lock,
            filter_tools, sync_rule_subscription,
            get_hourly_metrics,
            search_query_history,
            get_telemetry_db_stats,
            update_telemetry_privacy,
            purge_telemetry_range,
            export_telemetry_history,
            get_alert_history,
            clear_alert_history,
            send_test_alert,
            get_proxy_coexist_status,
            sync_proxy_coexistence,
            suspend_hosts_for_proxy,
            resume_hosts_after_proxy,
            inspect_process_info,
            links::boost,
            links::netdiag_focus_presets,
            links::netdiag_focus_status,
            links::netdiag_focus_start,
            links::netdiag_focus_stop,
            links::netdiag_focus_reports,
            links::netdiag_focus_reports_clear,
            links::hop_batch,
            links::hop_batch_v6,
            links::analyze_mtr,
            links::link_check,
            links::load_test,
            links::cancel_load_test,
            links::stack,
            links::gateway,
            links::arp_check,
            links::arp_trust,
            links::arp_reset,
            links::arp_set_watching,
            risk::risk_set, risk::risk_view, risk::risk_sync,
            firewall::fw_scan,
            firewall::fw_strict,
            firewall::fw_rule,
            firewall::fw_rules_list,
            firewall::fw_rule_upsert,
            firewall::fw_rules_batch,
            firewall::fw_undo_last,
            firewall::fw_preview_rule,
            firewall::fw_app_timeline,
            firewall::fw_reset,
            insights::trace_path, insights::quality,
            platform::platform_hooks_get,
            platform::platform_hooks_save,
            platform::platform_hooks_test,
            platform::platform_sync_config_get,
            platform::platform_sync_config_save,
            platform::platform_sync_test,
            platform::platform_sync_push,
            platform::platform_sync_pull_preview,
            platform::platform_sync_pull_apply,
            platform::platform_share_export,
            platform::platform_share_preview,
            platform::platform_share_apply,
            platform::platform_templates_list,
            platform::platform_template_apply,
            platform::platform_backups_list,
            platform::platform_backup_restore,
            platform::platform_rollback_drill,
            runtime_budget::get_runtime_budget,
            runtime_budget::release_idle_memory,
            run_network_health_check,
            apply_health_fixes,
            diagnose_website,
            fault_center::get_fault_timeline,
            fault_center::clear_fault_timeline,
            fault_center::get_monitor_sites,
            fault_center::save_monitor_sites_cmd,
            fault_center::run_site_monitor_cmd,
            fault_center::get_monitor_samples_cmd,
            fault_center::get_daily_quality_report,
            fault_center::preview_diagnostic_export_cmd,
            fault_center::export_diagnostic_report_cmd,
            fault_center::save_mtr_snapshot_cmd,
            fault_center::list_mtr_history_cmd,
        ])
        .build(tauri::generate_context!())
        .expect("error while building RustDNS application")
        .run(|app_handle, event| {
            if matches!(event, RunEvent::Exit | RunEvent::ExitRequested { .. }) {
                links::shutdown_on_exit();
                windows_net::cleanup_automation_notify_icon();
                app_handle.state::<AppState>().safe_apply.rollback_unconfirmed_on_exit();
                app_handle.state::<AppState>().local_proxy.restore_sync_on_exit();
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smart_routes_respect_protocol(){
        let store=AppStore::new(std::env::temp_dir().join(format!("rustdns-route-{}",std::process::id())));
        let mut p=store.list_all_presets().remove(0);
        p.doh_url=Some("https://example.test/dns-query".into());
        for proto in [DnsProtocol::Dot,DnsProtocol::Doq,DnsProtocol::Tcp]{p.protocol=proto;assert!(needs_proxy(&p,true))}
        p.protocol=DnsProtocol::Doh;
        assert!(needs_proxy(&p,false));assert!(!needs_proxy(&p,true));
        p.protocol=DnsProtocol::Udp;
        assert!(!needs_proxy(&p,false));
    }
    #[test]
    fn tray_strings_switch_between_chinese_and_english() {
        let zh = tray_strings_for_lang("zh");
        assert!(zh.show.contains("显示"));
        assert!(zh.reset_dhcp.contains("DHCP"));
        assert!(zh.quit.contains("退出"));

        let en = tray_strings_for_lang("en");
        assert!(en.show.contains("Show"));
        assert!(en.reset_dhcp.contains("DHCP"));
        assert!(en.quit.contains("Quit"));
    }

    #[test]
    fn tray_status_line_formats_adapter_and_doh_state() {
        let adapter = AdapterInfo {
            name: "以太网".to_string(),
            description: "Realtek".to_string(),
            guid: "{TEST}".to_string(),
            if_index: 1,
            adapter_type: "Ethernet".to_string(),
            connected: true,
            mac_address: "AA-BB-CC-DD-EE-FF".to_string(),
            ipv4_addresses: vec!["192.168.1.2".to_string()],
            ipv6_addresses: vec![],
            ipv4_dns_mode: DnsMode::Static,
            ipv4_dns: vec!["223.5.5.5".to_string()],
            ipv6_dns_mode: DnsMode::Dhcp,
            ipv6_dns: vec![],
            doh_enabled: true,
            dns_suffix: None,
            gateway_ip: None,
            gateway_mac: None,
            wifi_ssid: None,
            wifi_bssid: None,
        };
        let zh = tray_strings_for_lang("zh");
        let line = format_tray_status_line(Some(&adapter), &zh);
        assert!(line.contains("以太网"));
        assert!(line.contains("223.5.5.5"));
        assert!(line.contains("DoH"));
    }
}
