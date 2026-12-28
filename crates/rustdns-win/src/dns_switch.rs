//! Unified transactional DNS switch & snapshot rollback engine.
//!
//! Shared across GUI (`src-tauri`), System Tray quick switches, Auto-Profile rules,
//! and headless CLI (`rustdns-cli`) so every entry point uses the exact same
//! adapter-bound snapshot, apply, settle-flush, and verified rollback logic.

use crate::windows_net;
use chrono::Utc;
use rustdns_core::models::{ApplyDnsRequest, DnsMode, DnsSnapshot, OperationOutcome};
use rustdns_core::presets::AppStore;

/// Captures a fresh adapter-bound snapshot (including raw Win32 `DNS_INTERFACE_SETTINGS3`
/// backup for IPv4 & IPv6) and persists it into `AppStore`.
pub fn capture_adapter_snapshot(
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

    let (doh_enabled, doh_url) = if !target.guid.trim().is_empty() {
        windows_net::detect_adapter_doh_state(&target.guid, &target.ipv4_dns, &target.ipv6_dns)
    } else {
        (target.doh_enabled, None)
    };
    let (native_v4, native_v6) = if !target.guid.trim().is_empty() {
        windows_net::capture_native_interface_backup(&target.guid)
    } else {
        (None, None)
    };

    let snap = DnsSnapshot {
        id: format!("snap-{}", Utc::now().timestamp_millis()),
        created_at: Utc::now().to_rfc3339(),
        adapter_name: target.name,
        adapter_guid: if target.guid.trim().is_empty() {
            None
        } else {
            Some(target.guid)
        },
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

fn summarize_apply_target(req: &ApplyDnsRequest) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(p4) = req.ipv4_primary.as_deref().filter(|s| !s.trim().is_empty()) {
        parts.push(p4.trim().to_string());
    }
    if let Some(s4) = req
        .ipv4_secondary
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        parts.push(s4.trim().to_string());
    }
    if parts.is_empty() {
        if let Some(p6) = req.ipv6_primary.as_deref().filter(|s| !s.trim().is_empty()) {
            parts.push(p6.trim().to_string());
        }
    }
    if parts.is_empty() {
        req.label.clone()
    } else {
        parts.join(", ")
    }
}

/// Executes a unified DNS switch:
/// 1. Optionally (or mandatorily when `require_snapshot` is true) captures a fresh snapshot strictly
///    bound to `req.adapter_name` BEFORE modifying the adapter.
/// 2. Applies DNS via `windows_net::apply_dns`.
/// 3. Runs `flush_dns_cache_with_settle()` if `auto_flush` is enabled.
pub fn execute_dns_switch(
    store: &AppStore,
    req: &ApplyDnsRequest,
    auto_backup: bool,
    require_snapshot: bool,
    auto_flush: bool,
) -> Result<OperationOutcome, String> {
    if !windows_net::is_admin() {
        return Ok(OperationOutcome {
            ok: false,
            message: "需要管理员权限才能修改网卡 DNS，请点击右上角「提权重启」".to_string(),
            detail: None,
            snapshot_id: None,
        });
    }

    let mut created_snap_id: Option<String> = None;
    if auto_backup || require_snapshot {
        let reason = format!("切换至 {}", req.label);
        let summary = Some(summarize_apply_target(req));
        match capture_adapter_snapshot(store, &req.adapter_name, reason, summary) {
            Ok((snap, _)) => created_snap_id = Some(snap.id),
            Err(e) if require_snapshot => {
                return Err(format!("安全切换前无法创建网卡快照，已中止修改: {}", e));
            }
            Err(_) => {}
        }
    }

    let mut outcome = windows_net::apply_dns(req)?;
    if outcome.ok {
        outcome.snapshot_id = created_snap_id;
        if auto_flush {
            let _ = windows_net::flush_dns_cache_with_settle();
            outcome.message = format!("{}，并已刷新系统 DNS 缓存", outcome.message);
        }
    }
    Ok(outcome)
}

/// Executes a unified adapter-bound DHCP reset with snapshot capture & settle flush.
pub fn execute_dns_reset(
    store: &AppStore,
    adapter_name: &str,
    auto_backup: bool,
    auto_flush: bool,
) -> Result<OperationOutcome, String> {
    if !windows_net::is_admin() {
        return Ok(OperationOutcome {
            ok: false,
            message: "需要管理员权限才能恢复 DHCP，请点击右上角「提权重启」".to_string(),
            detail: None,
            snapshot_id: None,
        });
    }

    let mut created_snap_id: Option<String> = None;
    if auto_backup {
        if let Ok((snap, _)) = capture_adapter_snapshot(
            store,
            adapter_name,
            "恢复 DHCP 自动获取".to_string(),
            Some("DHCP 自动获取".to_string()),
        ) {
            created_snap_id = Some(snap.id);
        }
    }

    let mut outcome = windows_net::reset_dns(adapter_name)?;
    if outcome.ok {
        outcome.snapshot_id = created_snap_id;
        if auto_flush {
            let _ = windows_net::flush_dns_cache_with_settle();
            outcome.message = format!("{}，并已刷新系统 DNS 缓存", outcome.message);
        }
    }
    Ok(outcome)
}

/// Unified authoritative rollback path.
/// If `expected_adapter` is supplied, strictly verifies the snapshot belongs to that adapter
/// so a stale or mismatched snapshot can never be applied to the wrong NIC.
pub fn execute_snapshot_rollback(
    store: &AppStore,
    snapshot_id: &str,
    expected_adapter: Option<&str>,
    auto_flush: bool,
) -> Result<OperationOutcome, String> {
    let snaps = store.load_snapshots();
    let snap = snaps
        .into_iter()
        .find(|s| s.id == snapshot_id)
        .ok_or_else(|| format!("未找到对应的配置快照 ({})", snapshot_id))?;

    if let Some(exp) = expected_adapter {
        if !snap.adapter_name.eq_ignore_ascii_case(exp) {
            return Err(format!(
                "快照「{}」属于网卡「{}」，与当前目标网卡「{}」不匹配，已拒绝回滚",
                snapshot_id, snap.adapter_name, exp
            ));
        }
    }

    // 1. Primary path: Native Win32 DNS_INTERFACE_SETTINGS3/V1 restore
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
                    if auto_flush {
                        let _ = windows_net::flush_dns_cache_with_settle();
                    }
                    return Ok(native_outcome);
                }
            }
        }
    }

    // 2. Fallback path: reconstruct ApplyDnsRequest / reset_dns from snapshot fields
    let settings = store.load_settings();
    let v4_is_dhcp = snap.ipv4_mode == DnsMode::Dhcp || snap.ipv4_dns.is_empty();
    let v6_is_dhcp = snap.ipv6_mode == DnsMode::Dhcp || snap.ipv6_dns.is_empty();

    let mut outcome = if v4_is_dhcp && v6_is_dhcp {
        windows_net::reset_dns(&snap.adapter_name)?
    } else {
        let clear_doh_ips: Vec<String> = if !snap.doh_enabled {
            windows_net::list_adapters()
                .ok()
                .and_then(|list| list.into_iter().find(|a| a.name == snap.adapter_name))
                .map(|a| a.ipv4_dns.into_iter().chain(a.ipv6_dns).collect())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let req = ApplyDnsRequest {
            adapter_name: snap.adapter_name.clone(),
            ipv4_primary: if v4_is_dhcp {
                None
            } else {
                snap.ipv4_dns.first().cloned()
            },
            ipv4_secondary: if v4_is_dhcp {
                None
            } else {
                snap.ipv4_dns.get(1).cloned()
            },
            ipv6_primary: if v6_is_dhcp {
                None
            } else {
                snap.ipv6_dns.first().cloned()
            },
            ipv6_secondary: if v6_is_dhcp {
                None
            } else {
                snap.ipv6_dns.get(1).cloned()
            },
            ipv4_reset_dhcp: v4_is_dhcp,
            ipv6_reset_dhcp: v6_is_dhcp,
            doh_url: if snap.doh_enabled { snap.doh_url } else { None },
            doh_allow_fallback: Some(settings.doh_allow_fallback),
            clear_doh_ips,
            label: format!("快照 {}", &snap.created_at[..19.min(snap.created_at.len())]),
        };
        windows_net::apply_dns(&req)?
    };

    if outcome.ok {
        if auto_flush {
            let _ = windows_net::flush_dns_cache_with_settle();
        }
        outcome.message = format!("已回滚「{}」至快照配置", snap.adapter_name);
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_mismatched_adapter_snapshot_rollback() {
        let dir = std::env::temp_dir().join(format!(
            "rustdns-switch-test-{}",
            rand::random::<u32>()
        ));
        let store = AppStore::new(dir.clone());
        let snap = DnsSnapshot {
            id: "snap-adapter-a".to_string(),
            created_at: "2026-12-28T00:00:00Z".to_string(),
            adapter_name: "以太网".to_string(),
            adapter_guid: None,
            reason: "test".to_string(),
            ipv4_mode: DnsMode::Dhcp,
            ipv4_dns: Vec::new(),
            ipv6_mode: DnsMode::Dhcp,
            ipv6_dns: Vec::new(),
            doh_enabled: false,
            doh_url: None,
            target_summary: None,
            native_v4: None,
            native_v6: None,
        };
        store.add_snapshot(snap).unwrap();

        let err = execute_snapshot_rollback(&store, "snap-adapter-a", Some("WLAN"), false)
            .unwrap_err();
        assert!(err.contains("不匹配"));

        let _ = std::fs::remove_dir_all(dir);
    }
}
