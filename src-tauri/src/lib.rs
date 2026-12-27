pub use rustdns_core::{benchmark, diagnostics, dns_protocol, mirror, models, presets};
pub use rustdns_proxy as local_proxy;
pub use rustdns_win::{hosts_manager, net_watcher, port_guard, single_instance, windows_net};
pub mod updater;

use chrono::Utc;
use models::{
    AdapterInfo, AlertDispatchRecord, AntiLeakStatus, AppProcessPolicy, AppProcessSummary,
    AppSettings, ApplyDnsRequest, AutomationEventLog, BenchmarkConfig, BenchmarkProgressEvent,
    BenchmarkResult, ConnectivityCheckResult, DnsBypassFinding, DnsMode, DnsPreset, DnsProtocol,
    DnsSnapshot, DownloadedUpdateInfo, HistoryQueryFilter, HostsGroup, HostsMatchInfo,
    HostsSyncOutcome, HostsSyntaxIssue, HostsWorkbenchState, HourlyMetricPoint, LocalProxyConfig,
    LocalProxyStatus, LookupResult, NetworkContextSnapshot, NetworkRule, OperationOutcome,
    PortCheckResult, ProcessProfile, ProxyCoexistStatus, ProxyQueryLogEntry, RecordType,
    SecurityEvent, SystemEnvInfo, TelemetryDbStats, UpdateCheckResult, UpdateNetworkProfile,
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
    pub selected_adapter: Mutex<Option<String>>,
    pub automation_dedup: Arc<Mutex<Option<String>>>,
    pub watcher_notify: Arc<Notify>,
    pub local_proxy: Arc<local_proxy::LocalProxyManager>,
}

impl AppState {
    pub fn new() -> Self {
        let store = AppStore::new(AppStore::default_app_dir());
        let local_proxy = Arc::new(local_proxy::LocalProxyManager::new(store.clone()));
        Self {
            store,
            cancel_token: Mutex::new(Arc::new(AtomicBool::new(false))),
            selected_adapter: Mutex::new(None),
            automation_dedup: Arc::new(Mutex::new(None)),
            watcher_notify: Arc::new(Notify::new()),
            local_proxy,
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

    if !primary_match {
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
    menu.append(&PredefinedMenuItem::separator(app)?)?;

    // Up to 5 favorite presets for one-click switching without opening the main window
    let all_presets = store.list_all_presets();
    let mut fav_added = 0usize;
    for fav_id in settings.favorite_ids.iter().take(5) {
        if let Some(preset) = all_presets.iter().find(|p| &p.id == fav_id) {
            let is_active = active
                .map(|a| is_preset_active_on_adapter(preset, a))
                .unwrap_or(false);
            let marker = if is_active { "✓" } else { "★" };
            let proto_suffix = match preset.protocol {
                DnsProtocol::Doh => "DoH",
                DnsProtocol::Dot => "DoT",
                DnsProtocol::Doq => "DoQ",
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
            if settings.auto_backup_before_apply {
                let _ = snapshot_adapter(
                    &store,
                    &adapter_name,
                    "托盘快捷恢复 DHCP".to_string(),
                    Some("DHCP 自动获取".to_string()),
                );
            }
            if let Ok(outcome) = windows_net::reset_dns(&adapter_name) {
                if outcome.ok && settings.auto_flush_cache {
                    let _ = windows_net::flush_dns_cache();
                }
                let _ = app.emit("adapter-updated", serde_json::json!({
                    "ok": outcome.ok,
                    "message": outcome.message
                }));
            }
            refresh_tray_menu_async(app);
            return;
        }

        if let Some(preset_id) = action_id.strip_prefix("fav:") {
            let presets = store.list_all_presets();
            let Some(preset) = presets.into_iter().find(|p| p.id == preset_id) else {
                return;
            };
            if settings.auto_backup_before_apply {
                let _ = snapshot_adapter(
                    &store,
                    &adapter_name,
                    format!("托盘切换至 {}", preset.name),
                    Some(preset.primary.clone()),
                );
            }
            let req = build_apply_request_from_preset(
                adapter_name,
                &preset,
                settings.doh_allow_fallback,
            );
            if let Ok(outcome) = windows_net::apply_dns(&req) {
                if outcome.ok && settings.auto_flush_cache {
                    let _ = windows_net::flush_dns_cache();
                }
                let _ = app.emit("adapter-updated", serde_json::json!({
                    "ok": outcome.ok,
                    "message": outcome.message
                }));
            }
            refresh_tray_menu_async(app);
        }
    });
}

fn snapshot_adapter(
    store: &AppStore,
    adapter_name: &str,
    reason: String,
    target_summary: Option<String>,
) -> Result<(DnsSnapshot, Vec<DnsSnapshot>), String> {
    let adapters = windows_net::list_adapters()?;
    let target = adapters
        .into_iter()
        .find(|a| a.name == adapter_name)
        .ok_or_else(|| format!("未找到名为「{}」的网络适配器", adapter_name))?;

    let (doh_enabled, doh_url) =
        windows_net::detect_adapter_doh_state(&target.guid, &target.ipv4_dns, &target.ipv6_dns);
    let (native_v4, native_v6) = windows_net::capture_native_interface_backup(&target.guid);

    let snap = DnsSnapshot {
        id: format!("snap-{:08x}", rand::random::<u32>()),
        created_at: Utc::now().to_rfc3339(),
        adapter_name: target.name,
        adapter_guid: Some(target.guid),
        reason,
        ipv4_mode: target.ipv4_dns_mode,
        ipv4_dns: target.ipv4_dns,
        ipv6_mode: target.ipv6_dns_mode,
        ipv6_dns: target.ipv6_dns,
        doh_enabled,
        doh_url,
        target_summary,
        native_v4,
        native_v6,
    };
    let all = store.add_snapshot(snap.clone())?;
    Ok((snap, all))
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

#[tauri::command]
fn get_benchmark_cache(state: State<'_, AppState>) -> HashMap<String, BenchmarkResult> {
    state.store.load_cache()
}

#[tauri::command]
async fn start_benchmark(
    app: AppHandle,
    state: State<'_, AppState>,
    preset_ids: Vec<String>,
    config: BenchmarkConfig,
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

    let all_presets = state.store.list_all_presets();
    let targets: Vec<DnsPreset> = if preset_ids.is_empty() {
        all_presets
    } else {
        all_presets
            .into_iter()
            .filter(|p| preset_ids.iter().any(|id| id == &p.id))
            .collect()
    };

    let app_for_emit = app.clone();
    let results = benchmark::run_benchmark_batch(targets, config, cancel, move |done, total, res| {
        let _ = app_for_emit.emit(
            "benchmark-progress",
            BenchmarkProgressEvent {
                done,
                total,
                result: res,
            },
        );
    })
    .await;

    if !results.is_empty() {
        let mut cache = state.store.load_cache();
        for r in &results {
            cache.insert(r.preset_id.clone(), r.clone());
        }
        let _ = state.store.save_cache(&cache);
    }

    Ok(results)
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
    if !is_loopback_target {
        state
            .local_proxy
            .detach_session_for_direct_switch(&req_clone.adapter_name);
    }

    let outcome = tokio::task::spawn_blocking(move || {
        let mut created_snap_id: Option<String> = None;
        if windows_net::is_admin() && settings.auto_backup_before_apply {
            let reason = format!("切换至 {}", req_clone.label);
            let mut parts: Vec<String> = Vec::new();
            if let Some(p4) = req_clone
                .ipv4_primary
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                parts.push(p4.trim().to_string());
            }
            if let Some(s4) = req_clone
                .ipv4_secondary
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                parts.push(s4.trim().to_string());
            }
            if parts.is_empty() {
                if let Some(p6) = req_clone
                    .ipv6_primary
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                {
                    parts.push(p6.trim().to_string());
                }
            }
            let target_summary = if parts.is_empty() {
                Some(req_clone.label.clone())
            } else {
                Some(parts.join(", "))
            };
            if let Ok((snap, _)) =
                snapshot_adapter(&store, &req_clone.adapter_name, reason, target_summary)
            {
                created_snap_id = Some(snap.id);
            }
        }
        let mut outcome = windows_net::apply_dns(&req_clone)?;
        if outcome.ok {
            outcome.snapshot_id = created_snap_id;
            if settings.auto_flush_cache {
                let _ = windows_net::flush_dns_cache_with_settle();
                outcome.message = format!("{}，并已刷新系统 DNS 缓存", outcome.message);
            }
        }
        Ok::<OperationOutcome, String>(outcome)
    })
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
    let settings = state.store.load_settings();
    let store = state.store.clone();
    if let Ok(mut guard) = state.selected_adapter.lock() {
        *guard = Some(adapter_name.clone());
    }

    state
        .local_proxy
        .detach_session_for_direct_switch(&adapter_name);

    let outcome = tokio::task::spawn_blocking(move || {
        let mut created_snap_id: Option<String> = None;
        if windows_net::is_admin() && settings.auto_backup_before_apply {
            if let Ok((snap, _)) = snapshot_adapter(
                &store,
                &adapter_name,
                "恢复 DHCP 自动获取".to_string(),
                Some("DHCP 自动获取".to_string()),
            ) {
                created_snap_id = Some(snap.id);
            }
        }
        let mut outcome = windows_net::reset_dns(&adapter_name)?;
        if outcome.ok {
            outcome.snapshot_id = created_snap_id;
            if settings.auto_flush_cache {
                let _ = windows_net::flush_dns_cache_with_settle();
                outcome.message = format!("{}，并已刷新系统 DNS 缓存", outcome.message);
            }
        }
        Ok::<OperationOutcome, String>(outcome)
    })
    .await
    .map_err(|e| e.to_string())??;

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
        snapshot_adapter(&store, &adapter_name, "手动创建快照".to_string(), None)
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
    let store = state.store.clone();
    let settings = state.store.load_settings();
    let outcome = tokio::task::spawn_blocking(move || {
        let snaps = store.load_snapshots();
        let snap = snaps
            .into_iter()
            .find(|s| s.id == snapshot_id)
            .ok_or_else(|| "未找到对应的配置快照".to_string())?;

        // v2.0 Primary rollback path: restore raw Win32 DNS_INTERFACE_SETTINGS3 directly if captured
        if snap.native_v4.is_some() || snap.native_v6.is_some() {
            let guid = snap.adapter_guid.clone().or_else(|| {
                windows_net::list_adapters()
                    .ok()
                    .and_then(|list| list.into_iter().find(|a| a.name == snap.adapter_name))
                    .map(|a| a.guid)
            });
            if let Some(guid_str) = guid.filter(|g| !g.trim().is_empty()) {
                if let Ok(native_outcome) = windows_net::restore_native_interface_backup(
                    &snap.adapter_name,
                    &guid_str,
                    snap.native_v4.as_ref(),
                    snap.native_v6.as_ref(),
                ) {
                    if native_outcome.ok {
                        let _ = windows_net::flush_dns_cache_with_settle();
                        return Ok(native_outcome);
                    }
                }
                // If native Win32 rollback reported an error, fall through smoothly to legacy rollback below!
            }
        }

        // Legacy fallback for pre-v2.0 snapshots or older Windows 10 builds
        let current_ips: Vec<String> = windows_net::list_adapters()
            .ok()
            .and_then(|list| list.into_iter().find(|a| a.name == snap.adapter_name))
            .map(|a| a.ipv4_dns.into_iter().chain(a.ipv6_dns).collect())
            .unwrap_or_default();

        let ipv4_is_static = snap.ipv4_mode == DnsMode::Static && !snap.ipv4_dns.is_empty();
        let ipv6_is_static = snap.ipv6_mode == DnsMode::Static && !snap.ipv6_dns.is_empty();

        let req = ApplyDnsRequest {
            adapter_name: snap.adapter_name.clone(),
            ipv4_primary: if ipv4_is_static {
                snap.ipv4_dns.first().cloned()
            } else {
                None
            },
            ipv4_secondary: if ipv4_is_static {
                snap.ipv4_dns.get(1).cloned()
            } else {
                None
            },
            ipv6_primary: if ipv6_is_static {
                snap.ipv6_dns.first().cloned()
            } else {
                None
            },
            ipv6_secondary: if ipv6_is_static {
                snap.ipv6_dns.get(1).cloned()
            } else {
                None
            },
            ipv4_reset_dhcp: !ipv4_is_static,
            ipv6_reset_dhcp: !ipv6_is_static,
            doh_url: if snap.doh_enabled {
                snap.doh_url.clone()
            } else {
                None
            },
            doh_allow_fallback: Some(settings.doh_allow_fallback),
            clear_doh_ips: if !snap.doh_enabled {
                current_ips
            } else {
                Vec::new()
            },
            label: format!("快照 ({})", snap.reason),
        };

        let outcome = windows_net::apply_dns(&req)?;
        if outcome.ok {
            let _ = windows_net::flush_dns_cache();
        }
        Ok::<OperationOutcome, String>(outcome)
    })
    .await
    .map_err(|e| e.to_string())??;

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
fn clear_benchmark_cache(state: State<'_, AppState>) -> Result<(), String> {
    state.store.clear_cache()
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
async fn check_app_update(
    state: State<'_, AppState>,
    route_mode: Option<String>,
    mirror_url: Option<String>,
) -> Result<UpdateCheckResult, String> {
    let settings = state.store.load_settings();
    let mode = route_mode.unwrap_or(settings.update_route_mode);
    let mirror = mirror_url.unwrap_or(settings.update_mirror_url);
    updater::check_for_updates(&mode, &mirror).await
}

#[tauri::command]
async fn download_app_update(
    app: AppHandle,
    state: State<'_, AppState>,
    github_download_url: String,
    version: String,
    route_mode: Option<String>,
    mirror_url: Option<String>,
) -> Result<DownloadedUpdateInfo, String> {
    let settings = state.store.load_settings();
    let mode = route_mode.unwrap_or(settings.update_route_mode);
    let mirror = mirror_url.unwrap_or(settings.update_mirror_url);
    let app_for_emit = app.clone();

    updater::download_update_binary(
        &github_download_url,
        &version,
        &mode,
        &mirror,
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
fn update_local_proxy_config(
    state: State<'_, AppState>,
    config: LocalProxyConfig,
) -> Result<LocalProxyStatus, String> {
    state.local_proxy.update_config(config)
}

#[tauri::command]
async fn start_local_proxy(
    app: AppHandle,
    state: State<'_, AppState>,
    adapter_name: String,
) -> Result<OperationOutcome, String> {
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

/// Spawns a lightweight hidden Win32 top-level window listening for `WM_QUERYENDSESSION` / `WM_ENDSESSION`
/// so Windows shutdown/logoff synchronously restores the adapter DNS if the local proxy is running.
#[cfg(windows)]
fn spawn_windows_shutdown_guard(proxy_mgr: Arc<local_proxy::LocalProxyManager>) {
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
    let _ = SHUTDOWN_PROXY_REF.set(proxy_mgr);

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_QUERYENDSESSION || msg == WM_ENDSESSION {
            windows_net::cleanup_automation_notify_icon();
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
fn spawn_windows_shutdown_guard(_proxy_mgr: Arc<local_proxy::LocalProxyManager>) {}

pub fn run() {
    // Enforce single-instance on Windows: if already running (even hidden in tray),
    // wake the existing window and exit cleanly.
    let Some(instance_guard) = SingleInstanceGuard::try_acquire_or_wake() else {
        return;
    };
    updater::cleanup_old_update_artifacts();

    let state = AppState::new();
    let proxy_for_shutdown = state.local_proxy.clone();
    spawn_windows_shutdown_guard(proxy_for_shutdown);
    let watcher_notify = state.watcher_notify.clone();
    let watcher_dedup = state.automation_dedup.clone();
    let initial_settings = state.store.load_settings();
    let initial_theme = initial_settings.theme.clone();

    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(state)
        .setup(move |app| {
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
                            app.state::<AppState>().local_proxy.restore_sync_on_exit();
                            app.exit(0);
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
            get_benchmark_cache,
            start_benchmark,
            cancel_benchmark,
            verify_dns_connectivity,
            apply_dns,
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
            get_local_proxy_status,
            check_proxy_port,
            update_local_proxy_config,
            start_local_proxy,
            stop_local_proxy,
            recover_stale_proxy_lock,
            get_proxy_logs,
            clear_proxy_logs,
            clear_proxy_cache,
            get_app_profiles,
            save_app_process_policy,
            reset_app_profiles,
            reset_upstream_health,
            get_security_events,
            clear_security_events,
            scan_dns_bypass,
            get_anti_leak_status,
            set_anti_leak_lock,
            sync_rule_subscription,
            get_hourly_metrics,
            search_query_history,
            get_telemetry_db_stats,
            get_alert_history,
            clear_alert_history,
            send_test_alert,
            get_proxy_coexist_status,
            sync_proxy_coexistence,
            suspend_hosts_for_proxy,
            resume_hosts_after_proxy,
            inspect_process_info,
        ])
        .build(tauri::generate_context!())
        .expect("error while building RustDNS application")
        .run(|app_handle, event| {
            if matches!(event, RunEvent::Exit | RunEvent::ExitRequested { .. }) {
                windows_net::cleanup_automation_notify_icon();
                app_handle.state::<AppState>().local_proxy.restore_sync_on_exit();
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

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
