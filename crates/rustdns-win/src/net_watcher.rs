use crate::windows_net;
use rustdns_core::models::{
    ActionKind, AdapterInfo, ApplyDnsRequest, AutomationEventLog, DnsMode, DnsPreset, DnsProtocol,
    DnsSnapshot, MatcherKind, NetworkContextSnapshot, NetworkRule, ObservedNetworkInterface,
};
use rustdns_core::presets::AppStore;
use chrono::Utc;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::Notify;

pub const DEBOUNCE_MS: u64 = 1500;

/// Normalizes any MAC / BSSID string (`AA:BB:CC:DD:EE:FF` or `aa-bb-cc-dd-ee-ff`)
/// to uppercase 12-hex-char canonical form for reliable matching.
pub fn normalize_mac(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub fn rule_matches_interface(rule: &NetworkRule, iface: &ObservedNetworkInterface) -> bool {
    if !rule.enabled {
        return false;
    }
    if let Some(target_filter) = rule
        .target_adapter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !iface.adapter_name.eq_ignore_ascii_case(target_filter) {
            return false;
        }
    }

    let expected = rule.matcher.value.trim();
    if expected.is_empty() {
        return false;
    }

    match rule.matcher.kind {
        MatcherKind::Ssid => iface
            .wifi_ssid
            .as_deref()
            .map(|s| s.trim().eq_ignore_ascii_case(expected))
            .unwrap_or(false),
        MatcherKind::Bssid => iface
            .wifi_bssid
            .as_deref()
            .map(|b| {
                let nb = normalize_mac(b);
                let ne = normalize_mac(expected);
                !nb.is_empty() && nb == ne
            })
            .unwrap_or(false),
        MatcherKind::GatewayMac => iface
            .gateway_mac
            .as_deref()
            .map(|m| {
                let nm = normalize_mac(m);
                let ne = normalize_mac(expected);
                !nm.is_empty() && nm == ne
            })
            .unwrap_or(false),
        MatcherKind::DnsSuffix => iface
            .dns_suffix
            .as_deref()
            .map(|sfx| {
                let s_low = sfx.trim().trim_end_matches('.').to_ascii_lowercase();
                let e_low = expected
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                !s_low.is_empty() && (s_low == e_low || s_low.ends_with(&format!(".{}", e_low)))
            })
            .unwrap_or(false),
        MatcherKind::AdapterName => iface.adapter_name.trim().eq_ignore_ascii_case(expected),
    }
}

/// Evaluates sorted rules against currently connected physical interfaces, returning the highest-priority match.
pub fn find_matching_rule<'a>(
    rules: &'a [NetworkRule],
    interfaces: &'a [ObservedNetworkInterface],
) -> Option<(&'a NetworkRule, &'a ObservedNetworkInterface)> {
    let mut ordered: Vec<&NetworkRule> = rules.iter().filter(|r| r.enabled).collect();
    ordered.sort_by_key(|r| r.priority);

    for rule in ordered {
        for iface in interfaces {
            if rule_matches_interface(rule, iface) {
                return Some((rule, iface));
            }
        }
    }
    None
}

pub fn inspect_network_context(store: &AppStore, active_arp_probe: bool) -> NetworkContextSnapshot {
    let adapters = windows_net::list_adapters().unwrap_or_default();
    let vpn_adapters = windows_net::detect_active_vpn_or_tun_adapters();
    let vpn_active = !vpn_adapters.is_empty();
    let system_proxy = windows_net::read_system_proxy();

    let mut interfaces = Vec::new();
    for a in &adapters {
        if !a.connected || a.adapter_type.eq_ignore_ascii_case("Virtual") {
            continue;
        }
        let mut gw_mac = a.gateway_mac.clone();
        if gw_mac.is_none() && active_arp_probe {
            if let Some(gw_ip_str) = &a.gateway_ip {
                if let Ok(ip4) = gw_ip_str.parse::<Ipv4Addr>() {
                    gw_mac = windows_net::probe_gateway_arp_mac(ip4);
                }
            }
        }

        interfaces.push(ObservedNetworkInterface {
            adapter_name: a.name.clone(),
            adapter_guid: a.guid.clone(),
            adapter_type: a.adapter_type.clone(),
            ipv4_addresses: a.ipv4_addresses.clone(),
            dns_suffix: a.dns_suffix.clone(),
            gateway_ip: a.gateway_ip.clone(),
            gateway_mac: gw_mac,
            wifi_ssid: a.wifi_ssid.clone(),
            wifi_bssid: a.wifi_bssid.clone(),
        });
    }

    let rules = store.load_rules();
    let matched = find_matching_rule(&rules, &interfaces);
    let matched_rule_id = matched.map(|(r, _)| r.id.clone());
    let matched_rule_name = matched.map(|(r, _)| r.name.clone());
    let primary_interface = interfaces.first().cloned();

    NetworkContextSnapshot {
        captured_at: Utc::now().to_rfc3339(),
        vpn_active,
        vpn_adapters,
        system_proxy,
        primary_interface,
        interfaces,
        matched_rule_id,
        matched_rule_name,
    }
}

fn is_adapter_already_matching_action(
    adapter: &AdapterInfo,
    rule: &NetworkRule,
    presets: &[DnsPreset],
) -> bool {
    match rule.action.kind {
        ActionKind::EnableLocalProxy => {
            adapter.ipv4_dns_mode == DnsMode::Static
                && adapter.ipv4_dns == ["127.0.0.1"]
                && !adapter.doh_enabled
        }
        ActionKind::ResetDhcp => {
            adapter.ipv4_dns_mode == DnsMode::Dhcp
                && adapter.ipv6_dns_mode != DnsMode::Static
                && !adapter.doh_enabled
        }
        ActionKind::ApplyPreset => {
            let Some(pid) = rule.action.preset_id.as_deref() else {
                return false;
            };
            let Some(preset) = presets.iter().find(|p| p.id == pid) else {
                return false;
            };
            let request = build_preset_apply_request(adapter, preset, true);
            let matches_stack = |mode: DnsMode,
                                 actual: &[String],
                                 first: Option<String>,
                                 second: Option<String>| {
                if first.is_none() {
                    return true;
                }
                mode == DnsMode::Static
                    && actual
                        .iter()
                        .map(|ip| ip.parse::<std::net::IpAddr>().ok())
                        .eq(first.into_iter().chain(second).map(|ip| ip.parse().ok()))
            };
            matches_stack(
                adapter.ipv4_dns_mode,
                &adapter.ipv4_dns,
                request.ipv4_primary,
                request.ipv4_secondary,
            ) && matches_stack(
                adapter.ipv6_dns_mode,
                &adapter.ipv6_dns,
                request.ipv6_primary,
                request.ipv6_secondary,
            ) && !request.ipv6_reset_dhcp
                && adapter.doh_enabled == request.doh_url.is_some()
        }
    }
}

fn build_preset_apply_request(
    adapter: &AdapterInfo,
    preset: &DnsPreset,
    doh_allow_fallback: bool,
) -> ApplyDnsRequest {
    let is_pure_v6 = preset.primary.contains(':');
    let has_v6_target = is_pure_v6 || preset.ipv6_primary.is_some();
    let is_doh = preset.protocol == DnsProtocol::Doh && preset.doh_url.is_some();

    ApplyDnsRequest {
        adapter_name: adapter.name.clone(),
        ipv4_primary: if is_pure_v6 {
            None
        } else {
            Some(preset.primary.clone())
        },
        ipv4_secondary: if is_pure_v6 {
            None
        } else {
            preset.secondary.clone()
        },
        ipv6_primary: if is_pure_v6 {
            Some(preset.primary.clone())
        } else {
            preset.ipv6_primary.clone()
        },
        ipv6_secondary: if is_pure_v6 {
            preset.secondary.clone()
        } else {
            preset.ipv6_secondary.clone()
        },
        ipv4_reset_dhcp: false,
        ipv6_reset_dhcp: !has_v6_target && adapter.ipv6_dns_mode == DnsMode::Static,
        doh_url: if is_doh { preset.doh_url.clone() } else { None },
        doh_allow_fallback: Some(doh_allow_fallback),
        clear_doh_ips: if !is_doh && adapter.doh_enabled {
            adapter
                .ipv4_dns
                .iter()
                .chain(adapter.ipv6_dns.iter())
                .cloned()
                .collect()
        } else {
            Vec::new()
        },
        label: format!("{} (自动规则)", preset.name),
    }
}

/// Evaluates rules against current network state and applies DNS if needed.
/// Returns `(context, Option<AutomationEventLog>)`.
pub fn evaluate_and_execute_rules(
    store: &AppStore,
    manual_trigger: bool,
    dedup_key_state: &Mutex<Option<String>>,
) -> (NetworkContextSnapshot, Option<AutomationEventLog>) {
    let settings = store.load_settings();
    let ctx = inspect_network_context(store, true);

    if !manual_trigger && !settings.automation_enabled {
        return (ctx, None);
    }

    let rules = store.load_rules();
    let Some((rule, iface)) = find_matching_rule(&rules, &ctx.interfaces) else {
        if let Ok(mut g) = dedup_key_state.lock() {
            *g = None;
        }
        return (ctx, None);
    };

    let adapters = windows_net::list_adapters().unwrap_or_default();
    let Some(adapter) = adapters.iter().find(|a| a.name == iface.adapter_name) else {
        return (ctx, None);
    };
    let presets = store.list_all_presets();

    // 1. Idempotency check: prevent feedback loop when SetInterfaceDnsSettings fires interface notifications
    if is_adapter_already_matching_action(adapter, rule, &presets) {
        if manual_trigger {
            let entry = AutomationEventLog {
                id: format!("auto-{:08x}", rand::random::<u32>()),
                timestamp: Utc::now().to_rfc3339(),
                rule_id: Some(rule.id.clone()),
                rule_name: rule.name.clone(),
                adapter_name: adapter.name.clone(),
                status: "already_active".to_string(),
                message: format!(
                    "命中规则「{}」，网卡「{}」已处于目标 DNS 状态",
                    rule.name, adapter.name
                ),
            };
            return (ctx, Some(entry));
        }
        return (ctx, None);
    }

    // 2. VPN / TUN / System Proxy coexistence avoidance
    let skip_due_to_sys_proxy = rule.skip_if_vpn_active
        && settings.proxy_coexist.enabled
        && settings.proxy_coexist.skip_auto_profile_on_system_proxy
        && ctx.system_proxy.is_some();

    if (rule.skip_if_vpn_active && ctx.vpn_active) || skip_due_to_sys_proxy {
        let state_sig = format!("vpn:{}:{}:{}", rule.id, iface.adapter_guid, ctx.vpn_active);
        if !manual_trigger {
            if let Ok(mut g) = dedup_key_state.lock() {
                if g.as_deref() == Some(state_sig.as_str()) {
                    return (ctx, None);
                }
                *g = Some(state_sig);
            }
        }
        let reason_tag = if ctx.vpn_active {
            format!("TUN/VPN 活跃 ({})", ctx.vpn_adapters.join(", "))
        } else {
            format!(
                "系统代理活跃 ({})",
                ctx.system_proxy.as_deref().unwrap_or("已开启")
            )
        };
        let entry = AutomationEventLog {
            id: format!("auto-{:08x}", rand::random::<u32>()),
            timestamp: Utc::now().to_rfc3339(),
            rule_id: Some(rule.id.clone()),
            rule_name: rule.name.clone(),
            adapter_name: adapter.name.clone(),
            status: "skipped_vpn".to_string(),
            message: format!(
                "命中规则「{}」，检测到 {}，已自动避让不改写物理网卡",
                rule.name, reason_tag
            ),
        };
        store.append_automation_log(entry.clone());
        return (ctx, Some(entry));
    }

    // 3. Privilege collaboration: prompt user gently when non-admin
    if !windows_net::is_admin() {
        let state_sig = format!("noadmin:{}:{}", rule.id, iface.adapter_guid);
        if !manual_trigger {
            if let Ok(mut g) = dedup_key_state.lock() {
                if g.as_deref() == Some(state_sig.as_str()) {
                    return (ctx, None);
                }
                *g = Some(state_sig);
            }
        }
        let entry = AutomationEventLog {
            id: format!("auto-{:08x}", rand::random::<u32>()),
            timestamp: Utc::now().to_rfc3339(),
            rule_id: Some(rule.id.clone()),
            rule_name: rule.name.clone(),
            adapter_name: adapter.name.clone(),
            status: "needs_admin".to_string(),
            message: format!(
                "检测到网络匹配规则「{}」，当前为只读权限，请点击提权一键应用",
                rule.name
            ),
        };
        store.append_automation_log(entry.clone());
        return (ctx, Some(entry));
    }

    let result = (|| -> Result<rustdns_core::models::OperationOutcome, String> {
        if rule.action.kind == ActionKind::EnableLocalProxy {
            let probe = tokio::runtime::Handle::current().block_on(
                rustdns_core::dns_protocol::query_udp(
                    Ipv4Addr::LOCALHOST.into(),
                    53,
                    "example.com",
                    rustdns_core::models::RecordType::A,
                    std::time::Duration::from_secs(2),
                ),
            );
            if !matches!(probe, Ok((answer,_)) if answer.rcode == 0 && !answer.records.is_empty()) {
                return Err("本地代理 127.0.0.1:53 未通过 DNS 探测，已保留原配置".into());
            }
        }
        // 4. Snapshot before automatic switch if enabled
        if settings.auto_backup_before_apply {
            let (doh_enabled, doh_url) = windows_net::detect_adapter_doh_state(
                &adapter.guid,
                &adapter.ipv4_dns,
                &adapter.ipv6_dns,
            );
            let (native_v4, native_v6) =
                windows_net::capture_native_interface_backup(&adapter.guid);
            let snap = DnsSnapshot {
                id: format!("snap-{:08x}", rand::random::<u32>()),
                created_at: Utc::now().to_rfc3339(),
                adapter_name: adapter.name.clone(),
                adapter_guid: Some(adapter.guid.clone()),
                reason: format!("自动规则「{}」触发前备份", rule.name),
                ipv4_mode: adapter.ipv4_dns_mode,
                ipv4_dns: adapter.ipv4_dns.clone(),
                ipv6_mode: adapter.ipv6_dns_mode,
                ipv6_dns: adapter.ipv6_dns.clone(),
                doh_enabled,
                doh_url,
                target_summary: Some(rule.name.clone()),
                native_v4,
                native_v6,
            };
            store.add_snapshot(snap)?;
        }

        // 5. Execute DNS switch via unified dns_switch engine (consistent with GUI/Tray/CLI)
        match rule.action.kind {
            ActionKind::EnableLocalProxy => crate::dns_switch::execute_dns_switch(
                store,
                &ApplyDnsRequest {
                    adapter_name: adapter.name.clone(),
                    ipv4_primary: Some("127.0.0.1".into()),
                    ipv4_secondary: None,
                    ipv6_primary: None,
                    ipv6_secondary: None,
                    ipv4_reset_dhcp: false,
                    ipv6_reset_dhcp: false,
                    doh_url: None,
                    doh_allow_fallback: None,
                    clear_doh_ips: adapter.ipv4_dns.clone(),
                    label: "本地 DNS 代理 (IPv4)".into(),
                },
                false,
                false,
                settings.auto_flush_cache,
            ),
            ActionKind::ResetDhcp => crate::dns_switch::execute_dns_reset(
                store,
                &adapter.name,
                false,
                settings.auto_flush_cache,
            ),
            ActionKind::ApplyPreset => {
                let pid = rule.action.preset_id.as_deref().unwrap_or("");
                if let Some(preset) = presets.iter().find(|p| p.id == pid) {
                    let req =
                        build_preset_apply_request(adapter, preset, settings.doh_allow_fallback);
                    crate::dns_switch::execute_dns_switch(
                        store,
                        &req,
                        false,
                        false,
                        settings.auto_flush_cache,
                    )
                } else {
                    Err(format!("规则关联的预设 ({}) 不存在", pid))
                }
            }
        }
    })();

    match result {
        Ok(outcome) if outcome.ok => {
            if let Ok(mut g) = dedup_key_state.lock() {
                *g = Some(format!("ok:{}:{}", rule.id, iface.adapter_guid));
            }
            let entry = AutomationEventLog {
                id: format!("auto-{:08x}", rand::random::<u32>()),
                timestamp: Utc::now().to_rfc3339(),
                rule_id: Some(rule.id.clone()),
                rule_name: rule.name.clone(),
                adapter_name: adapter.name.clone(),
                status: "applied".to_string(),
                message: format!("自动规则「{}」已生效：{}", rule.name, outcome.message),
            };
            store.append_automation_log(entry.clone());
            (ctx, Some(entry))
        }
        Ok(outcome) => {
            let entry = AutomationEventLog {
                id: format!("auto-{:08x}", rand::random::<u32>()),
                timestamp: Utc::now().to_rfc3339(),
                rule_id: Some(rule.id.clone()),
                rule_name: rule.name.clone(),
                adapter_name: adapter.name.clone(),
                status: "error".to_string(),
                message: format!("自动规则「{}」执行失败：{}", rule.name, outcome.message),
            };
            store.append_automation_log(entry.clone());
            (ctx, Some(entry))
        }
        Err(err) => {
            let entry = AutomationEventLog {
                id: format!("auto-{:08x}", rand::random::<u32>()),
                timestamp: Utc::now().to_rfc3339(),
                rule_id: Some(rule.id.clone()),
                rule_name: rule.name.clone(),
                adapter_name: adapter.name.clone(),
                status: "error".to_string(),
                message: format!("自动规则「{}」异常：{}", rule.name, err),
            };
            store.append_automation_log(entry.clone());
            (ctx, Some(entry))
        }
    }
}

// ── Win32 Event-Driven Zero-Polling Notification Registration ──

static GLOBAL_NET_NOTIFY: OnceLock<Arc<Notify>> = OnceLock::new();

#[cfg(windows)]
mod os_events {
    use super::*;
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        NotifyIpInterfaceChange, NotifyRouteChange2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
        MIB_NOTIFICATION_TYPE,
    };
    use windows_sys::Win32::NetworkManagement::WiFi::{
        WLAN_NOTIFICATION_SOURCE_ACM, WLAN_NOTIFICATION_SOURCE_MSM,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    unsafe extern "system" fn on_ip_interface_change(
        _caller_context: *const c_void,
        _row: *const MIB_IPINTERFACE_ROW,
        _notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if let Some(n) = GLOBAL_NET_NOTIFY.get() {
            n.notify_one();
        }
    }

    unsafe extern "system" fn on_route_change(
        _caller_context: *const c_void,
        _row: *const MIB_IPFORWARD_ROW2,
        _notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if let Some(n) = GLOBAL_NET_NOTIFY.get() {
            n.notify_one();
        }
    }

    unsafe extern "system" fn on_wlan_notification(_data: *const c_void, _context: *const c_void) {
        if let Some(n) = GLOBAL_NET_NOTIFY.get() {
            n.notify_one();
        }
    }

    pub fn register_os_network_callbacks(notify: Arc<Notify>) {
        let _ = GLOBAL_NET_NOTIFY.set(notify.clone());
        crate::proxy_coexist::spawn_windows_proxy_registry_watcher(notify);

        unsafe {
            // 1. IP interface up/down/address changes
            let mut iface_handle: HANDLE = std::ptr::null_mut();
            let _ = NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(on_ip_interface_change),
                std::ptr::null(),
                0,
                &mut iface_handle,
            );

            // 2. Default gateway / route table changes
            let mut route_handle: HANDLE = std::ptr::null_mut();
            let _ = NotifyRouteChange2(
                AF_UNSPEC,
                Some(on_route_change),
                std::ptr::null(),
                0,
                &mut route_handle,
            );

            // 3. Wi-Fi SSID roam / connect / disconnect notifications (dynamic wlanapi.dll)
            type WlanOpenHandleFn =
                unsafe extern "system" fn(u32, *const c_void, *mut u32, *mut HANDLE) -> u32;
            type WlanRegisterNotificationFn = unsafe extern "system" fn(
                HANDLE,
                u32,
                i32,
                Option<unsafe extern "system" fn(*const c_void, *const c_void)>,
                *const c_void,
                *const c_void,
                *mut u32,
            ) -> u32;

            let wide: Vec<u16> = OsStr::new("wlanapi.dll")
                .encode_wide()
                .chain(Some(0))
                .collect();
            // Intentionally keep hmod & wlan client handle alive for process lifetime
            let hmod = LoadLibraryW(wide.as_ptr());
            if !hmod.is_null() {
                let open_p = GetProcAddress(hmod, c"WlanOpenHandle".as_ptr() as *const u8);
                let reg_p = GetProcAddress(hmod, c"WlanRegisterNotification".as_ptr() as *const u8);
                if let (Some(op), Some(rg)) = (open_p, reg_p) {
                    let open_fn: WlanOpenHandleFn = std::mem::transmute(op);
                    let reg_fn: WlanRegisterNotificationFn = std::mem::transmute(rg);
                    let mut neg = 0u32;
                    let mut wlan_handle: HANDLE = std::ptr::null_mut();
                    if open_fn(2, std::ptr::null(), &mut neg, &mut wlan_handle) == ERROR_SUCCESS {
                        let mut prev = 0u32;
                        let _ = reg_fn(
                            wlan_handle,
                            WLAN_NOTIFICATION_SOURCE_ACM | WLAN_NOTIFICATION_SOURCE_MSM,
                            1,
                            Some(on_wlan_notification),
                            std::ptr::null(),
                            std::ptr::null(),
                            &mut prev,
                        );
                    }
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod os_events {
    use super::*;
    pub fn register_os_network_callbacks(notify: Arc<Notify>) {
        let _ = GLOBAL_NET_NOTIFY.set(notify.clone());
        crate::proxy_coexist::spawn_windows_proxy_registry_watcher(notify);
    }
}

pub use os_events::register_os_network_callbacks;

#[cfg(test)]
mod tests {
    use super::*;
    use rustdns_core::models::{NetworkMatcher, ProfileAction};

    fn sample_wifi_iface() -> ObservedNetworkInterface {
        ObservedNetworkInterface {
            adapter_name: "WLAN".to_string(),
            adapter_guid: "{11111111-2222-3333-4444-555555555555}".to_string(),
            adapter_type: "Wi-Fi".to_string(),
            ipv4_addresses: vec!["192.168.31.88".to_string()],
            dns_suffix: Some("home.arpa".to_string()),
            gateway_ip: Some("192.168.31.1".to_string()),
            gateway_mac: Some("AA-BB-CC-11-22-33".to_string()),
            wifi_ssid: Some("MyHome_5G".to_string()),
            wifi_bssid: Some("aa:bb:cc:11:22:34".to_string()),
        }
    }

    fn sample_corp_wired_iface() -> ObservedNetworkInterface {
        ObservedNetworkInterface {
            adapter_name: "以太网".to_string(),
            adapter_guid: "{99999999-2222-3333-4444-555555555555}".to_string(),
            adapter_type: "Ethernet".to_string(),
            ipv4_addresses: vec!["10.18.4.25".to_string()],
            dns_suffix: Some("dev.corp.internal".to_string()),
            gateway_ip: Some("10.18.4.1".to_string()),
            gateway_mac: Some("00:1A:2B:3C:4D:5E".to_string()),
            wifi_ssid: None,
            wifi_bssid: None,
        }
    }

    #[test]
    fn matches_ssid_bssid_gateway_mac_and_dns_suffix_by_priority() {
        let wifi = sample_wifi_iface();
        let wired = sample_corp_wired_iface();

        let rule_corp = NetworkRule {
            id: "r-corp".to_string(),
            name: "公司内网".to_string(),
            enabled: true,
            priority: 10,
            target_adapter: None,
            matcher: NetworkMatcher {
                kind: MatcherKind::DnsSuffix,
                value: "corp.internal".to_string(),
            },
            action: ProfileAction {
                kind: ActionKind::ResetDhcp,
                preset_id: None,
            },
            skip_if_vpn_active: true,
        };

        let rule_home = NetworkRule {
            id: "r-home".to_string(),
            name: "家里 Wi-Fi".to_string(),
            enabled: true,
            priority: 20,
            target_adapter: None,
            matcher: NetworkMatcher {
                kind: MatcherKind::Ssid,
                value: "MyHome_5G".to_string(),
            },
            action: ProfileAction {
                kind: ActionKind::ApplyPreset,
                preset_id: Some("builtin-doh-ali".to_string()),
            },
            skip_if_vpn_active: true,
        };

        let rule_gw = NetworkRule {
            id: "r-gw".to_string(),
            name: "网关指纹".to_string(),
            enabled: true,
            priority: 5,
            target_adapter: None,
            matcher: NetworkMatcher {
                kind: MatcherKind::GatewayMac,
                value: "00-1a-2b-3c-4d-5e".to_string(),
            },
            action: ProfileAction {
                kind: ActionKind::ResetDhcp,
                preset_id: None,
            },
            skip_if_vpn_active: true,
        };

        assert!(rule_matches_interface(&rule_home, &wifi));
        assert!(!rule_matches_interface(&rule_home, &wired));
        assert!(rule_matches_interface(&rule_corp, &wired));
        assert!(rule_matches_interface(&rule_gw, &wired));

        // Priority 5 (`r-gw`) beats Priority 10 (`r-corp`) and Priority 20 (`r-home`)
        let rules = vec![rule_home, rule_corp, rule_gw];
        let ifaces = vec![wifi, wired];
        let (winner, matched_iface) = find_matching_rule(&rules, &ifaces).unwrap();
        assert_eq!(winner.id, "r-gw");
        assert_eq!(matched_iface.adapter_name, "以太网");
    }
}
