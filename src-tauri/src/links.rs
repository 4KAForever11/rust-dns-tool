//! Route B Tauri bridge over the independent `crates/rustdns-netdiag` crate:
//! - Driverless Win32 `IcmpSendEcho2` MTR + PMTU (reuses shared lazy GeoIP/ASN from Firewall)
//! - Process-aware Game & Meeting Focus Mode (StrictRace + updater/telemetry suppression + auto-revert)
//! - Bufferbloat unloaded-vs-loaded benchmark with cancellation
//! - Native Win32 `SendARP` Gateway MAC Jump Monitor
//! - NIC advanced stack inspection & snapshot-backed tuning

use chrono::Utc;
use rustdns_netdiag::{
    arp_guard::{probe_gateway_mac_sendarp, ArpBaselineTracker, ArpProbeResult},
    bufferbloat::{run_bufferbloat_test, BufferbloatReport},
    focus_mode::{
        builtin_presets, find_matching_process, list_running_process_names, FocusPreset,
        FocusSceneConfig, FocusStatus,
    },
    mtr::{probe_hop_batch, probe_pmtu, resolve_ipv4, EchoReply, PmtuReport},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};

#[derive(Default)]
struct FocusRuntime {
    generation: u64,
    listening: bool,
    preset_id: String,
    scene: Option<FocusSceneConfig>,
    matched_process: Option<String>,
    proxy_running: bool,
    active_upstream: Option<String>,
    activated_at: Option<String>,
    summary: String,
}

static FOCUS: Mutex<FocusRuntime> = Mutex::new(FocusRuntime {
    generation: 0,
    listening: false,
    preset_id: String::new(),
    scene: None,
    matched_process: None,
    proxy_running: false,
    active_upstream: None,
    activated_at: None,
    summary: String::new(),
});

static MTR_INFLIGHT: AtomicUsize = AtomicUsize::new(0);
static ARP_WATCHING: AtomicBool = AtomicBool::new(false);
static BUFFERBLOAT_CANCEL: OnceLock<Mutex<Option<Arc<AtomicBool>>>> = OnceLock::new();
static ARP_TRACKER: OnceLock<Mutex<ArpBaselineTracker>> = OnceLock::new();

fn arp_tracker() -> &'static Mutex<ArpBaselineTracker> {
    ARP_TRACKER.get_or_init(|| Mutex::new(ArpBaselineTracker::default()))
}

fn bufferbloat_cancel_slot() -> &'static Mutex<Option<Arc<AtomicBool>>> {
    BUFFERBLOAT_CANCEL.get_or_init(|| Mutex::new(None))
}

/// Reports live on-demand module activity to `runtime_budget.rs` (zero overhead when idle).
pub fn netdiag_runtime_state() -> (bool, bool, String) {
    let focus_listening = FOCUS.lock().map(|g| g.listening).unwrap_or(false);
    let focus_active = rustdns_proxy::is_boost_active();
    let mtr_running = MTR_INFLIGHT.load(Ordering::Relaxed) > 0;
    let arp_watching = ARP_WATCHING.load(Ordering::Relaxed);
    let arp_loaded = ARP_TRACKER
        .get()
        .and_then(|m| m.lock().ok())
        .is_some_and(|t| !t.history().is_empty());

    let active = focus_listening || mtr_running || arp_watching;
    let loaded = active || arp_loaded;

    if !active {
        return (
            false,
            loaded,
            "按需未启动 · 0 后台线程 · 0 额外内存".to_string(),
        );
    }

    let mut parts = Vec::new();
    if focus_active {
        parts.push("游戏/专注加速生效中 (StrictRace)");
    } else if focus_listening {
        parts.push("游戏/专注进程监听中");
    }
    if mtr_running {
        parts.push("无驱动 MTR 探测中");
    }
    if arp_watching {
        parts.push("网关 ARP 守护中");
    }
    (true, true, parts.join(" · "))
}

/// Invoked on application exit so ephemeral Focus Mode overlays and listeners clean up immediately.
pub fn shutdown_on_exit() {
    if let Ok(mut guard) = FOCUS.lock() {
        guard.generation = guard.generation.wrapping_add(1);
        guard.listening = false;
        guard.scene = None;
        guard.matched_process = None;
        guard.active_upstream = None;
        guard.activated_at = None;
        guard.summary.clear();
    }
    rustdns_proxy::set_boost(None);
    ARP_WATCHING.store(false, Ordering::Relaxed);
    if let Ok(guard) = bufferbloat_cancel_slot().lock() {
        if let Some(flag) = guard.as_ref() {
            flag.store(true, Ordering::Relaxed);
        }
    }
}

fn snapshot_focus_status() -> FocusStatus {
    let (accel, suppressed, deferred) = rustdns_proxy::boost_counters();
    let boost_active = rustdns_proxy::is_boost_active();
    let Ok(guard) = FOCUS.lock() else {
        return FocusStatus::default();
    };
    let suppressed_domain_count = guard
        .scene
        .as_ref()
        .map(|s| s.suppressed_domains.len())
        .unwrap_or(0);
    FocusStatus {
        listening: guard.listening,
        active: boost_active,
        preset_id: guard.preset_id.clone(),
        matched_process: guard.matched_process.clone(),
        proxy_running: guard.proxy_running,
        active_upstream: guard.active_upstream.clone(),
        strict_race_active: boost_active,
        suppressed_domain_count,
        accelerated_hits: accel,
        suppressed_hits: suppressed,
        deferred_hits: deferred,
        activated_at: guard.activated_at.clone(),
        summary: guard.summary.clone(),
    }
}

/// Backward-compatible Scene payload accepted by legacy `boost` command.
#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct LegacyScene {
    #[serde(default)]
    pub preset_id: Option<String>,
    pub apps: Vec<String>,
    pub domains: Vec<String>,
    #[serde(default)]
    pub background: Vec<String>,
    #[serde(default = "default_true_opt")]
    pub suppress_telemetry: bool,
    #[serde(default)]
    pub suppressed_domains: Vec<String>,
    #[serde(default = "default_auto")]
    pub upstream: String,
}

fn default_true_opt() -> bool {
    true
}
fn default_auto() -> String {
    "auto".to_string()
}

impl From<LegacyScene> for FocusSceneConfig {
    fn from(s: LegacyScene) -> Self {
        Self {
            preset_id: s.preset_id.unwrap_or_else(|| "custom".into()),
            apps: s.apps,
            domains: s.domains,
            background: s.background,
            suppress_telemetry: s.suppress_telemetry,
            suppressed_domains: s.suppressed_domains,
            upstream: s.upstream,
        }
    }
}

fn stop_focus_internal() -> Result<FocusStatus, String> {
    let mut slot = FOCUS.lock().map_err(|e| e.to_string())?;
    slot.generation = slot.generation.wrapping_add(1);
    slot.listening = false;
    slot.scene = None;
    slot.matched_process = None;
    slot.active_upstream = None;
    slot.activated_at = None;
    slot.summary.clear();
    rustdns_proxy::set_boost(None);
    drop(slot);
    Ok(snapshot_focus_status())
}

fn start_focus_internal(
    state: &crate::AppState,
    raw_cfg: FocusSceneConfig,
) -> Result<FocusStatus, String> {
    let cfg = raw_cfg.validate()?;
    let mut slot = FOCUS.lock().map_err(|e| e.to_string())?;
    slot.generation = slot.generation.wrapping_add(1);
    let generation = slot.generation;
    rustdns_proxy::set_boost(None);

    slot.listening = true;
    slot.preset_id = cfg.preset_id.clone();
    slot.scene = Some(cfg.clone());
    slot.matched_process = None;
    slot.proxy_running = state.local_proxy.is_running();
    slot.active_upstream = None;
    slot.activated_at = None;
    slot.summary = "等待白名单进程启动…".into();
    drop(slot);

    let proxy = state.local_proxy.clone();
    let store = state.store.clone();
    tauri::async_runtime::spawn(async move {
        let mut previous: Option<(bool, Option<String>)> = None;
        loop {
            let running = proxy.is_running();
            let found = list_running_process_names()
                .ok()
                .and_then(|list| find_matching_process(&list, &cfg.apps));
            let current = (running, found.clone());

            if previous.as_ref() != Some(&current) {
                let mut summary = "等待白名单进程启动…".to_string();
                let mut active_upstream: Option<String> = None;
                let mut activated_at: Option<String> = None;
                let mut overlay = None;

                if let Some(app) = found.clone() {
                    summary = format!("{app} 已运行 · 等待本地代理开启");
                    if running {
                        let presets = store.list_all_presets();
                        let cache = store.load_cache();
                        let chosen = if cfg.upstream == "auto" {
                            presets
                                .iter()
                                .filter_map(|p| {
                                    let b = cache.get(&p.id)?;
                                    if b.success_count < 2
                                        || b.loss_percent > 0.0
                                        || b.suspected_pollution
                                    {
                                        return None;
                                    }
                                    Some((p, b.jitter_ms? * 2.0 + b.avg_ms?))
                                })
                                .min_by(|a, b| a.1.total_cmp(&b.1))
                                .map(|v| v.0)
                        } else if cfg.upstream == "default" {
                            None
                        } else {
                            presets.iter().find(|p| p.id == cfg.upstream)
                        };

                        let up_label = chosen
                            .map(|p| p.name.clone())
                            .unwrap_or_else(|| "沿用原上游".to_string());
                        active_upstream = Some(up_label.clone());
                        activated_at = Some(Utc::now().to_rfc3339());
                        let suppress_note = if !cfg.suppressed_domains.is_empty() {
                            format!(" · 压制 {} 条遥测/更新域", cfg.suppressed_domains.len())
                        } else {
                            String::new()
                        };
                        summary = format!("{app} · StrictRace · {up_label}{suppress_note}");
                        overlay = Some(rustdns_proxy::Boost {
                            domains: cfg.domains.clone(),
                            suppressed_domains: cfg.suppressed_domains.clone(),
                            deferred: cfg.background.clone(),
                            upstream: chosen.map(|p| p.id.clone()),
                        });
                    }
                }

                let Ok(mut guard) = FOCUS.lock() else { break };
                if guard.generation != generation {
                    break;
                }
                rustdns_proxy::set_boost(overlay);
                guard.matched_process = found;
                guard.proxy_running = running;
                guard.active_upstream = active_upstream;
                if activated_at.is_some() {
                    if guard.activated_at.is_none() {
                        guard.activated_at = activated_at;
                    }
                } else {
                    guard.activated_at = None;
                }
                guard.summary = summary;
                previous = Some(current);
            }

            tokio::time::sleep(Duration::from_secs(2)).await;
            if !FOCUS.lock().is_ok_and(|s| s.generation == generation) {
                break;
            }
        }
    });

    Ok(snapshot_focus_status())
}

#[tauri::command]
pub fn netdiag_focus_presets() -> Vec<FocusPreset> {
    builtin_presets()
}

#[tauri::command]
pub fn netdiag_focus_status() -> FocusStatus {
    snapshot_focus_status()
}

#[tauri::command]
pub async fn netdiag_focus_start(
    state: tauri::State<'_, crate::AppState>,
    scene: FocusSceneConfig,
) -> Result<FocusStatus, String> {
    start_focus_internal(&state, scene)
}

#[tauri::command]
pub async fn netdiag_focus_stop() -> Result<FocusStatus, String> {
    stop_focus_internal()
}

/// Backward-compatible command delegating into the upgraded Focus Mode engine.
#[tauri::command]
pub async fn boost(
    state: tauri::State<'_, crate::AppState>,
    action: String,
    scene: Option<LegacyScene>,
) -> Result<String, String> {
    match action.as_str() {
        "status" => Ok(snapshot_focus_status().summary),
        "stop" => Ok(stop_focus_internal()?.summary),
        _ => {
            let cfg: FocusSceneConfig = scene.ok_or("缺少场景配置")?.into();
            Ok(start_focus_internal(&state, cfg)?.summary)
        }
    }
}

/// Driverless Win32 `IcmpSendEcho2` MTR hop-batch probe sharing Firewall's lazy, releasable GeoIP/ASN.
#[tauri::command]
pub async fn hop_batch(
    fw: tauri::State<'_, Arc<crate::firewall::Firewall>>,
    host: String,
    start: u8,
) -> Result<(Ipv4Addr, Vec<EchoReply>), String> {
    let fw = fw.inner().clone();
    MTR_INFLIGHT.fetch_add(1, Ordering::Relaxed);
    let result = tauri::async_runtime::spawn_blocking(move || {
        let dst = resolve_ipv4(&host)?;
        let replies = probe_hop_batch(dst, start, 4, |ip| fw.lookup_asn_info(ip))?;
        Ok::<(Ipv4Addr, Vec<EchoReply>), String>((dst, replies))
    })
    .await
    .map_err(|e| e.to_string())?;
    MTR_INFLIGHT.fetch_sub(1, Ordering::Relaxed);
    result
}

/// Path MTU & PMTU blackhole probe via DF-bit Win32 ICMP.
#[tauri::command]
pub async fn link_check(host: String) -> Result<PmtuReport, String> {
    tauri::async_runtime::spawn_blocking(move || probe_pmtu(&host))
        .await
        .map_err(|e| e.to_string())?
}

/// Lightweight gateway info & native Win32 `SendARP` probe with MAC jump tracking.
#[tauri::command]
pub async fn arp_check(index: u32) -> Result<ArpProbeResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let adapter = crate::windows_net::list_adapters()?
            .into_iter()
            .find(|a| a.if_index == index)
            .ok_or_else(|| "所选网卡不可用".to_string())?;
        let ssid = adapter.wifi_ssid.clone().unwrap_or_default();
        let gw_str = adapter.gateway_ip.clone().unwrap_or_default();
        let src_ip = adapter
            .ipv4_addresses
            .first()
            .and_then(|s| s.parse::<Ipv4Addr>().ok());

        let observed_mac = if let Ok(gw_ip) = gw_str.parse::<Ipv4Addr>() {
            probe_gateway_mac_sendarp(gw_ip, src_ip)
                .ok()
                .flatten()
                .or_else(|| adapter.gateway_mac.clone())
        } else {
            adapter.gateway_mac.clone()
        };

        let mut tracker = arp_tracker().lock().map_err(|e| e.to_string())?;
        Ok(tracker.evaluate(&adapter.guid, &ssid, &gw_str, observed_mac))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn arp_trust(adapter_guid: String, ssid: String, gateway_ip: String, mac: String) -> Result<(), String> {
    let mut tracker = arp_tracker().lock().map_err(|e| e.to_string())?;
    tracker.trust_mac(&adapter_guid, &ssid, &gateway_ip, &mac);
    Ok(())
}

#[tauri::command]
pub fn arp_reset() -> Result<(), String> {
    ARP_WATCHING.store(false, Ordering::Relaxed);
    let mut tracker = arp_tracker().lock().map_err(|e| e.to_string())?;
    tracker.clear();
    Ok(())
}

#[tauri::command]
pub fn arp_set_watching(watching: bool) {
    ARP_WATCHING.store(watching, Ordering::Relaxed);
}

/// Backward-compatible gateway readout command.
#[tauri::command]
pub async fn gateway(index: u32) -> Result<Value, String> {
    let probe = arp_check(index).await?;
    Ok(json!({
        "guid": probe.adapter_guid,
        "ssid": probe.ssid,
        "ip": probe.gateway_ip,
        "mac": probe.current_mac,
    }))
}

#[tauri::command]
pub async fn stack(action: String, index: u32, guid: String) -> Result<Value, String> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = LOCK.lock().await;
    if action != "inspect"
        && (!matches!(action.as_str(), "tune" | "restore") || !crate::windows_net::is_admin())
    {
        return Err("调优或恢复需管理员权限".into());
    }
    let path = std::path::PathBuf::from(std::env::var_os("SystemRoot").ok_or("找不到 Windows")?)
        .join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let out = tokio::process::Command::new(path)
        .creation_flags(0x08000000)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            include_str!("stack.ps1"),
        ])
        .env("LINK_ACTION", action)
        .env("LINK_INDEX", index.to_string())
        .env("LINK_GUID", guid)
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn load_test(domestic: bool) -> Result<BufferbloatReport, String> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = LOCK.try_lock().map_err(|_| "缓冲膨胀测试正在进行中")?;
    let cancel = Arc::new(AtomicBool::new(false));
    if let Ok(mut slot) = bufferbloat_cancel_slot().lock() {
        *slot = Some(cancel.clone());
    }
    let res = run_bufferbloat_test(domestic, Some(cancel)).await;
    if let Ok(mut slot) = bufferbloat_cancel_slot().lock() {
        *slot = None;
    }
    res
}

#[tauri::command]
pub fn cancel_load_test() {
    if let Ok(slot) = bufferbloat_cancel_slot().lock() {
        if let Some(flag) = slot.as_ref() {
            flag.store(true, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netdiag_lifecycle_idle_and_shutdown_clears_state() {
        let _ = stop_focus_internal();
        let _ = arp_reset();
        let (active, _loaded, detail) = netdiag_runtime_state();
        assert!(!active);
        assert!(detail.contains("按需未启动"));

        rustdns_proxy::set_boost(Some(rustdns_proxy::Boost {
            domains: vec!["*.example.com".into()],
            suppressed_domains: vec!["telemetry.microsoft.com".into()],
            deferred: vec![],
            upstream: None,
        }));
        ARP_WATCHING.store(true, Ordering::Relaxed);
        assert!(rustdns_proxy::is_boost_active());
        assert!(netdiag_runtime_state().0);

        shutdown_on_exit();
        assert!(!rustdns_proxy::is_boost_active());
        assert!(!ARP_WATCHING.load(Ordering::Relaxed));
        assert!(!netdiag_runtime_state().0);
    }

    #[tokio::test]
    async fn local_icmp_and_pmtu_via_netdiag_crate() {
        let fw = Arc::new(crate::firewall::Firewall::default());
        let dst = resolve_ipv4("127.0.0.1").unwrap();
        let replies = probe_hop_batch(dst, 1, 4, |ip| fw.lookup_asn_info(ip)).unwrap();
        assert_eq!(replies[0].status, 0);
        assert!(replies[0].ms.is_some());

        let report = link_check("127.0.0.1".into()).await.unwrap();
        assert_eq!(report.large, Some(0));
        assert_eq!(report.estimated_mtu, Some(1500));

        // Verify shared GeoIP cache can be cleanly released once idle!
        assert!(fw.release_idle_cache());
        assert!(!fw.memory_state().0);
    }
}
