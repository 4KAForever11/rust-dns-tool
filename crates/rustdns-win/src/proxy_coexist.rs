//! Proxy Client & System Proxy / TUN Coexistence Engine (v3.4.0).
//!
//! Seamlessly adapts RustDNS when users run third-party proxy/VPN tools such as
//! **Clash Verge (Rev)**, **Mihomo / Clash Meta**, **v2rayN**, **Xray / v2ray**,
//! **Sing-box**, **NekoBox**, **FlClash**, or **Hiddify** in either System Proxy or TUN mode:
//! - Detects running proxy clients & executable paths (for automatic Anti-Leak Firewall whitelisting).
//! - Watches Windows `HKCU\...\Internet Settings` registry changes via zero-polling
//!   `RegNotifyChangeKeyValue` so toggling System Proxy / PAC reacts immediately.
//! - Computes coexistence mode (`none` / `system_proxy` / `tun` / `tun_and_system_proxy`)
//!   and drives automatic managed Hosts suspension/restoration, DNS geo-split, and TUN yield.

use crate::{hosts_manager, windows_net};
use rustdns_core::models::{
    DetectedProxyClient, ProxyCoexistConfig, ProxyCoexistStatus,
};
use rustdns_core::presets::AppStore;
use std::sync::Arc;
use tokio::sync::Notify;

/// Classifies a Windows process executable name into `(display_name, family)` if it is a known
/// proxy client or core binary (Clash Verge, Mihomo, v2rayN, Xray, Sing-box, etc.).
pub fn classify_proxy_client_process(exe_name: &str) -> Option<(&'static str, &'static str)> {
    let low = exe_name.trim().to_ascii_lowercase();
    let stem = low.strip_suffix(".exe").unwrap_or(&low);

    match stem {
        // Clash Verge / Clash Verge Rev / Mihomo / Clash Nyanpasu / Clash Party / FlClash
        "clash-verge" | "clash_verge" | "clash-verge-service" => {
            Some(("Clash Verge", "clash"))
        }
        "verge-mihomo" | "verge-mihomo-alpha" | "clash-meta" | "mihomo" | "mihomo-alpha"
        | "mihomo-windows-amd64" | "mihomo-windows-amd64-compatible" => {
            Some(("Mihomo / Clash Verge 内核", "clash"))
        }
        "clash" | "clash-win64" | "clash-nyanpasu" | "nyanpasu-service" | "mihomo-party"
        | "clash-party" => Some(("Clash 客户端 / 内核", "clash")),
        "flclash" | "flclashcore" => Some(("FlClash", "clash")),

        // v2rayN / Xray / v2ray / Hysteria / Trojan / Naive
        "v2rayn" => Some(("v2rayN", "v2ray")),
        "xray" | "wxray" => Some(("Xray (v2rayN 内核)", "v2ray")),
        "v2ray" | "wv2ray" => Some(("v2ray 内核", "v2ray")),

        // Sing-box / NekoBox / NekoRay / Hiddify / Karing
        "sing-box" | "singbox" => Some(("Sing-box 内核", "sing-box")),
        "nekobox" | "nekobox_core" | "nekoray" => Some(("NekoBox / NekoRay", "sing-box")),
        "hiddify" | "hiddifycli" => Some(("Hiddify", "sing-box")),
        "karing" | "karingservice" => Some(("Karing", "sing-box")),
        "dae" | "sslocal" | "shadowsocks" | "trojan" | "hysteria" => {
            Some(("代理客户端内核", "other"))
        }
        _ => {
            if stem.contains("clash-verge") || stem.contains("verge-mihomo") {
                Some(("Clash Verge", "clash"))
            } else if stem.contains("mihomo") {
                Some(("Mihomo 内核", "clash"))
            } else if stem.contains("v2rayn") {
                Some(("v2rayN", "v2ray"))
            } else if stem.starts_with("sing-box") {
                Some(("Sing-box 内核", "sing-box"))
            } else {
                None
            }
        }
    }
}

/// Computes the canonical coexistence mode string from `(system_proxy_or_pac, tun_active)`.
pub fn derive_coexist_mode(has_system_proxy: bool, tun_active: bool) -> &'static str {
    match (has_system_proxy, tun_active) {
        (true, true) => "tun_and_system_proxy",
        (false, true) => "tun",
        (true, false) => "system_proxy",
        (false, false) => "none",
    }
}

/// Builds a concise, human-friendly strategy summary for the current coexistence state.
pub fn build_recommended_summary(
    mode: &str,
    system_proxy: Option<&str>,
    clients: &[DetectedProxyClient],
    cfg: &ProxyCoexistConfig,
) -> String {
    let client_names: Vec<&str> = {
        let mut seen = Vec::new();
        for c in clients {
            if !seen.contains(&c.display_name.as_str()) {
                seen.push(c.display_name.as_str());
            }
        }
        seen
    };
    let client_hint = if client_names.is_empty() {
        String::new()
    } else {
        format!("（识别到 {}）", client_names.join(" / "))
    };

    match mode {
        "tun" | "tun_and_system_proxy" => {
            let mut notes = vec![format!(
                "已检测到 TUN 虚拟网卡活跃{}，全流量分流由代理 TUN 内核接管",
                client_hint
            )];
            if cfg.auto_suspend_hosts_on_proxy {
                notes.push("受管 Hosts 自动暂停避免干扰 Fake-IP/路由".to_string());
            }
            if cfg.auto_pause_local_proxy_on_tun {
                notes.push("本地 53 端口代理自动退让防冲突".to_string());
            }
            notes.join("；")
        }
        "system_proxy" => {
            let px = system_proxy.unwrap_or("PAC");
            let mut notes = vec![format!("已检测到系统代理 {}{}", px, client_hint)];
            if cfg.auto_suspend_hosts_on_proxy {
                notes.push("受管 Hosts 自动暂停恢复默认".to_string());
            }
            if cfg.auto_geo_split_on_proxy {
                if cfg.route_global_doh_via_system_proxy && system_proxy.is_some() {
                    notes.push(
                        "本地代理自动激活国内外 DNS 分流（国内直连低延迟 + 海外 DoH 经由系统代理防污染）"
                            .to_string(),
                    );
                } else {
                    notes.push("本地代理自动激活国内外 DNS 分流".to_string());
                }
            }
            notes.join("；")
        }
        _ => {
            if !client_names.is_empty() {
                format!(
                    "检测到 {} 正在运行，但系统代理与 TUN 均未开启；当前由 RustDNS 正常托管",
                    client_names.join(" / ")
                )
            } else {
                "当前未开启外部系统代理或 TUN 虚拟网卡，RustDNS 全功能直连运行中".to_string()
            }
        }
    }
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegNotifyChangeKeyValue, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, KEY_NOTIFY,
        REG_NOTIFY_CHANGE_LAST_SET,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use winreg::enums::HKEY_CURRENT_USER as WINREG_HKCU;
    use winreg::RegKey;

    pub fn read_system_pac_url() -> Option<String> {
        let hkcu = RegKey::predef(WINREG_HKCU);
        let key = hkcu
            .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
            .ok()?;
        let pac: String = key.get_value("AutoConfigURL").ok()?;
        let trimmed = pac.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    fn query_process_exe_path(pid: u32) -> Option<String> {
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return None;
            }
            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(handle);
            if ok != 0 && len > 0 {
                Some(String::from_utf16_lossy(&buf[..len as usize]))
            } else {
                None
            }
        }
    }

    /// Scans active Windows processes via ToolHelp32 in <2ms to identify running proxy clients
    /// (Clash Verge, Mihomo, v2rayN, Xray, Sing-box, NekoBox, FlClash, Hiddify, etc.).
    pub fn detect_running_proxy_clients() -> Vec<DetectedProxyClient> {
        let mut results = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return results;
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let nul = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let exe_name = String::from_utf16_lossy(&entry.szExeFile[..nul]);
                    if let Some((display, family)) = classify_proxy_client_process(&exe_name) {
                        let exe_path = query_process_exe_path(entry.th32ProcessID);
                        results.push(DetectedProxyClient {
                            process_name: exe_name,
                            display_name: display.to_string(),
                            family: family.to_string(),
                            pid: entry.th32ProcessID,
                            exe_path,
                        });
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        results.sort_by(|a, b| a.family.cmp(&b.family).then_with(|| a.process_name.cmp(&b.process_name)));
        results
    }

    /// Spawns a zero-polling Win32 registry watcher thread on
    /// `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`.
    /// Fires `notify.notify_one()` immediately whenever Clash Verge / v2rayN toggles System Proxy or PAC.
    pub fn spawn_windows_proxy_registry_watcher(notify: Arc<Notify>) {
        std::thread::spawn(move || {
            let subkey: Vec<u16> =
                OsStr::new(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();

            loop {
                unsafe {
                    let mut hkey: HKEY = std::ptr::null_mut();
                    let ret = RegOpenKeyExW(
                        HKEY_CURRENT_USER,
                        subkey.as_ptr(),
                        0,
                        KEY_NOTIFY,
                        &mut hkey,
                    );
                    if ret != 0 || hkey.is_null() {
                        std::thread::sleep(std::time::Duration::from_secs(10));
                        continue;
                    }

                    // Blocks with 0% CPU until ProxyEnable / ProxyServer / AutoConfigURL changes
                    let wait_ret = RegNotifyChangeKeyValue(
                        hkey,
                        0,
                        REG_NOTIFY_CHANGE_LAST_SET,
                        std::ptr::null_mut(),
                        0,
                    );
                    RegCloseKey(hkey);

                    if wait_ret == 0 {
                        notify.notify_one();
                    } else {
                        std::thread::sleep(std::time::Duration::from_secs(5));
                    }
                }
            }
        });
    }
}

#[cfg(not(windows))]
mod win_impl {
    use super::*;

    pub fn read_system_pac_url() -> Option<String> {
        None
    }

    pub fn detect_running_proxy_clients() -> Vec<DetectedProxyClient> {
        Vec::new()
    }

    pub fn spawn_windows_proxy_registry_watcher(_notify: Arc<Notify>) {}
}

pub use win_impl::{
    detect_running_proxy_clients, read_system_pac_url, spawn_windows_proxy_registry_watcher,
};

/// Inspects the complete real-time proxy coexistence environment (System Proxy, PAC, TUN adapters,
/// running Clash Verge / v2rayN / Sing-box processes, Hosts suspension state, and effective geo-split).
pub fn inspect_proxy_coexist_status(
    store: &AppStore,
    local_proxy_paused_for_tun: bool,
    local_proxy_geo_split_configured: bool,
    last_action_message: Option<String>,
) -> ProxyCoexistStatus {
    let settings = store.load_settings();
    let cfg = settings.proxy_coexist;

    let system_proxy = windows_net::read_system_proxy();
    let pac_url = read_system_pac_url();
    let tun_adapters = windows_net::detect_active_vpn_or_tun_adapters();
    let tun_active = !tun_adapters.is_empty();
    let detected_clients = detect_running_proxy_clients();

    let has_sys_proxy = system_proxy.is_some() || pac_url.is_some();
    let mode = derive_coexist_mode(has_sys_proxy, tun_active).to_string();
    let proxy_active = has_sys_proxy || tun_active;

    let suspend_state = hosts_manager::read_hosts_suspend_state(store);
    let hosts_suspended = suspend_state.as_ref().map(|s| s.suspended).unwrap_or(false);
    let hosts_suspended_at = suspend_state
        .as_ref()
        .filter(|s| s.suspended)
        .map(|s| s.suspended_at.clone());
    let hosts_suspended_reason = suspend_state
        .as_ref()
        .filter(|s| s.suspended)
        .map(|s| s.reason.clone());

    let effective_geo_split = local_proxy_geo_split_configured
        || (cfg.enabled && cfg.auto_geo_split_on_proxy && has_sys_proxy && !tun_active);
    let global_doh_proxied = cfg.enabled
        && cfg.route_global_doh_via_system_proxy
        && system_proxy.is_some()
        && !tun_active
        && effective_geo_split;

    let recommended_summary =
        build_recommended_summary(&mode, system_proxy.as_deref(), &detected_clients, &cfg);

    ProxyCoexistStatus {
        mode,
        proxy_active,
        system_proxy,
        pac_url,
        tun_active,
        tun_adapters,
        detected_clients,
        hosts_suspended,
        hosts_suspended_at,
        hosts_suspended_reason,
        local_proxy_paused_for_tun,
        effective_geo_split,
        global_doh_proxied,
        recommended_summary,
        last_action_message,
        config: cfg,
    }
}

/// Synchronizes the system Hosts auto-suspend / auto-restore policy against the live proxy environment.
/// Returns `Some((ok, message, hosts_changed))` if a transition action was performed or needed elevation.
pub fn sync_hosts_coexistence(store: &AppStore) -> Option<(bool, String, bool)> {
    let settings = store.load_settings();
    let cfg = settings.proxy_coexist;
    if !cfg.enabled || !cfg.auto_suspend_hosts_on_proxy {
        return None;
    }

    let system_proxy = windows_net::read_system_proxy();
    let pac_url = read_system_pac_url();
    let tun_adapters = windows_net::detect_active_vpn_or_tun_adapters();
    let tun_active = !tun_adapters.is_empty();
    let proxy_active = system_proxy.is_some() || pac_url.is_some() || tun_active;

    let suspended_now = hosts_manager::read_hosts_suspend_state(store)
        .map(|s| s.suspended)
        .unwrap_or(false);

    if proxy_active && !suspended_now {
        let reason = if tun_active {
            format!(
                "检测到 TUN 模式开启 ({})",
                tun_adapters.first().cloned().unwrap_or_else(|| "VPN/TUN".into())
            )
        } else if let Some(px) = system_proxy {
            format!("检测到系统代理开启 ({})", px)
        } else {
            "检测到系统 PAC 自动代理开启".to_string()
        };

        // Only act if system hosts currently has a RustDNS managed block OR user has enabled groups
        if !hosts_manager::has_active_managed_hosts(store) {
            return None;
        }
        match hosts_manager::suspend_managed_hosts_for_proxy(store, &reason) {
            Ok(out) => Some((out.ok, out.message, out.ok)),
            Err(e) => Some((false, e, false)),
        }
    } else if !proxy_active && suspended_now {
        match hosts_manager::resume_managed_hosts_after_proxy(store) {
            Ok(out) => Some((out.ok, out.message, out.ok)),
            Err(e) => Some((false, e, false)),
        }
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_major_proxy_clients_accurately() {
        assert_eq!(
            classify_proxy_client_process("clash-verge.exe"),
            Some(("Clash Verge", "clash"))
        );
        assert_eq!(
            classify_proxy_client_process("verge-mihomo.exe"),
            Some(("Mihomo / Clash Verge 内核", "clash"))
        );
        assert_eq!(
            classify_proxy_client_process("v2rayN.exe"),
            Some(("v2rayN", "v2ray"))
        );
        assert_eq!(
            classify_proxy_client_process("xray.exe"),
            Some(("Xray (v2rayN 内核)", "v2ray"))
        );
        assert_eq!(
            classify_proxy_client_process("sing-box.exe"),
            Some(("Sing-box 内核", "sing-box"))
        );
        assert_eq!(
            classify_proxy_client_process("FlClashCore.exe"),
            Some(("FlClash", "clash"))
        );
        assert_eq!(classify_proxy_client_process("chrome.exe"), None);
    }

    #[test]
    fn derives_coexistence_modes_and_summaries() {
        assert_eq!(derive_coexist_mode(false, false), "none");
        assert_eq!(derive_coexist_mode(true, false), "system_proxy");
        assert_eq!(derive_coexist_mode(false, true), "tun");
        assert_eq!(derive_coexist_mode(true, true), "tun_and_system_proxy");

        let cfg = ProxyCoexistConfig::default();
        let clients = vec![DetectedProxyClient {
            process_name: "clash-verge.exe".to_string(),
            display_name: "Clash Verge".to_string(),
            family: "clash".to_string(),
            pid: 4242,
            exe_path: None,
        }];
        let msg = build_recommended_summary(
            "system_proxy",
            Some("http://127.0.0.1:7897"),
            &clients,
            &cfg,
        );
        assert!(msg.contains("127.0.0.1:7897"));
        assert!(msg.contains("Clash Verge"));
        assert!(msg.contains("分流"));
    }
}
