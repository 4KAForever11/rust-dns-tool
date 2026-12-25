pub mod benchmark;
pub mod diagnostics;
pub mod dns_protocol;
pub mod models;
pub mod presets;
pub mod windows_net;

use chrono::Utc;
use models::{
    AdapterInfo, AppSettings, ApplyDnsRequest, BenchmarkConfig, BenchmarkProgressEvent,
    BenchmarkResult, DnsMode, DnsPreset, DnsProtocol, DnsSnapshot, LookupResult, OperationOutcome,
    RecordType, SystemEnvInfo,
};
use presets::AppStore;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};

pub struct AppState {
    pub store: AppStore,
    pub cancel_token: Mutex<Arc<AtomicBool>>,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            store: AppStore::new(AppStore::default_app_dir()),
            cancel_token: Mutex::new(Arc::new(AtomicBool::new(false))),
        }
    }
}

fn snapshot_adapter(store: &AppStore, adapter_name: &str, reason: String) -> Result<Vec<DnsSnapshot>, String> {
    let adapters = windows_net::list_adapters()?;
    let target = adapters
        .into_iter()
        .find(|a| a.name == adapter_name)
        .ok_or_else(|| format!("未找到名为「{}」的网络适配器", adapter_name))?;

    let snap = DnsSnapshot {
        id: format!("snap-{:08x}", rand::random::<u32>()),
        created_at: Utc::now().to_rfc3339(),
        adapter_name: target.name,
        reason,
        ipv4_mode: target.ipv4_dns_mode,
        ipv4_dns: target.ipv4_dns,
        ipv6_mode: target.ipv6_dns_mode,
        ipv6_dns: target.ipv6_dns,
    };
    store.add_snapshot(snap)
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
async fn apply_dns(
    state: State<'_, AppState>,
    request: ApplyDnsRequest,
) -> Result<OperationOutcome, String> {
    let settings = state.store.load_settings();
    let store = state.store.clone();
    let req_clone = request.clone();

    tokio::task::spawn_blocking(move || {
        if windows_net::is_admin() && settings.auto_backup_before_apply {
            let reason = format!("切换至 {} 前自动备份", req_clone.label);
            let _ = snapshot_adapter(&store, &req_clone.adapter_name, reason);
        }
        let mut outcome = windows_net::apply_dns(&req_clone)?;
        if outcome.ok && settings.auto_flush_cache {
            let _ = windows_net::flush_dns_cache();
            outcome.message = format!("{}，并已刷新系统 DNS 缓存", outcome.message);
        }
        Ok(outcome)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn reset_dns(
    state: State<'_, AppState>,
    adapter_name: String,
) -> Result<OperationOutcome, String> {
    let settings = state.store.load_settings();
    let store = state.store.clone();

    tokio::task::spawn_blocking(move || {
        if windows_net::is_admin() && settings.auto_backup_before_apply {
            let _ = snapshot_adapter(&store, &adapter_name, "恢复 DHCP 前自动备份".to_string());
        }
        let mut outcome = windows_net::reset_dns(&adapter_name)?;
        if outcome.ok && settings.auto_flush_cache {
            let _ = windows_net::flush_dns_cache();
            outcome.message = format!("{}，并已刷新系统 DNS 缓存", outcome.message);
        }
        Ok(outcome)
    })
    .await
    .map_err(|e| e.to_string())?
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
        snapshot_adapter(&store, &adapter_name, "手动创建快照".to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn rollback_snapshot(
    state: State<'_, AppState>,
    snapshot_id: String,
) -> Result<OperationOutcome, String> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || {
        let snaps = store.load_snapshots();
        let snap = snaps
            .into_iter()
            .find(|s| s.id == snapshot_id)
            .ok_or_else(|| "未找到对应的配置快照".to_string())?;

        if snap.ipv4_mode == DnsMode::Dhcp && snap.ipv6_mode == DnsMode::Dhcp {
            let outcome = windows_net::reset_dns(&snap.adapter_name)?;
            if outcome.ok {
                let _ = windows_net::flush_dns_cache();
            }
            return Ok(outcome);
        }

        let req = ApplyDnsRequest {
            adapter_name: snap.adapter_name.clone(),
            ipv4_primary: if snap.ipv4_mode == DnsMode::Static {
                snap.ipv4_dns.first().cloned()
            } else {
                None
            },
            ipv4_secondary: if snap.ipv4_mode == DnsMode::Static {
                snap.ipv4_dns.get(1).cloned()
            } else {
                None
            },
            ipv6_primary: if snap.ipv6_mode == DnsMode::Static {
                snap.ipv6_dns.first().cloned()
            } else {
                None
            },
            ipv6_secondary: if snap.ipv6_mode == DnsMode::Static {
                snap.ipv6_dns.get(1).cloned()
            } else {
                None
            },
            doh_url: None,
            label: format!("快照 ({})", snap.reason),
        };

        let outcome = if req.ipv4_primary.is_some() || req.ipv6_primary.is_some() {
            windows_net::apply_dns(&req)?
        } else {
            windows_net::reset_dns(&snap.adapter_name)?
        };
        if outcome.ok {
            let _ = windows_net::flush_dns_cache();
        }
        Ok(outcome)
    })
    .await
    .map_err(|e| e.to_string())?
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
) -> LookupResult {
    diagnostics::lookup_domain(&domain, record_type, &server, &server_label, protocol, 3000).await
}

#[tauri::command]
async fn compare_dns_resolvers(
    domain: String,
    record_type: RecordType,
    adapter_name: Option<String>,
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

    diagnostics::compare_resolvers(&domain, record_type, sys_ip, 3000).await
}

#[tauri::command]
fn get_settings(state: State<'_, AppState>) -> AppSettings {
    state.store.load_settings()
}

#[tauri::command]
fn save_settings(
    state: State<'_, AppState>,
    settings: AppSettings,
) -> Result<AppSettings, String> {
    state.store.save_settings(&settings)
}

#[tauri::command]
fn clear_benchmark_cache(state: State<'_, AppState>) -> Result<(), String> {
    state.store.clear_cache()
}

pub fn run() {
    let state = AppState::new();
    tauri::Builder::default()
        .manage(state)
        .setup(|app| {
            let show_item = MenuItem::with_id(app, "show", "显示 RustDNS 主窗口", true, None::<&str>)?;
            let flush_item = MenuItem::with_id(app, "flush", "刷新系统 DNS 缓存", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "退出 RustDNS", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &flush_item, &quit_item])?;

            let mut builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("RustDNS — Windows DNS 测速与配置工具")
                .on_menu_event(|app, event| match event.id.as_ref() {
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
                    "quit" => {
                        app.exit(0);
                    }
                    _ => {}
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
            get_system_env,
            list_adapters,
            list_presets,
            get_benchmark_cache,
            start_benchmark,
            cancel_benchmark,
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
        ])
        .run(tauri::generate_context!())
        .expect("error while running RustDNS application");
}
