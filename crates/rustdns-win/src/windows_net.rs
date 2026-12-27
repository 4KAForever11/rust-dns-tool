use rustdns_core::models::{
    validate_doh_url, validate_ip, AdapterInfo, ApplyDnsRequest, DnsMode, NativeDnsStackBackup,
    NativeServerDohBackup, OperationOutcome, SystemEnvInfo,
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

pub const REPO_URL: &str = "https://github.com/4KAForever11/rust-dns-tool";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StackPlan {
    Static {
        primary: String,
        secondary: Option<String>,
    },
    Dhcp,
    Keep,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyPlan {
    pub ipv4: StackPlan,
    pub ipv6: StackPlan,
    pub doh_targets: Vec<String>,
    pub doh_url: Option<String>,
    pub doh_allow_fallback: bool,
    pub clear_doh_ips: Vec<String>,
}

pub fn parse_registry_dns_mode(static_val: Option<&str>, dhcp_val: Option<&str>) -> DnsMode {
    if let Some(s) = static_val {
        if !s.trim().is_empty() {
            return DnsMode::Static;
        }
    }
    let _ = dhcp_val;
    DnsMode::Dhcp
}

pub fn is_windows_site_local_fallback_ipv6(addr: &str) -> bool {
    let lower = addr.trim().to_ascii_lowercase();
    lower == "fec0:0:0:ffff::1" || lower == "fec0:0:0:ffff::2" || lower == "fec0:0:0:ffff::3"
}

pub fn classify_backdrop_material(windows_build: u32) -> &'static str {
    if windows_build >= 22000 {
        "mica"
    } else {
        "solid"
    }
}

pub fn doh_interface_subkey_path(guid: &str, ipv6: bool) -> String {
    let leaf = if ipv6 { "Doh6" } else { "Doh" };
    format!(
        r"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\{}\DohInterfaceSettings\{}",
        guid, leaf
    )
}

/// Parses a Windows GUID string (`{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` or without braces)
/// into `(data1, data2, data3, data4)`.
pub fn parse_guid_parts(guid_str: &str) -> Result<(u32, u16, u16, [u8; 8]), String> {
    let trimmed = guid_str
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}');
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() != 5
        || parts[0].len() != 8
        || parts[1].len() != 4
        || parts[2].len() != 4
        || parts[3].len() != 4
        || parts[4].len() != 12
    {
        return Err(format!("无效的网卡 GUID 格式: {}", guid_str));
    }

    let d1 = u32::from_str_radix(parts[0], 16)
        .map_err(|_| format!("无效 GUID 段 1: {}", parts[0]))?;
    let d2 = u16::from_str_radix(parts[1], 16)
        .map_err(|_| format!("无效 GUID 段 2: {}", parts[1]))?;
    let d3 = u16::from_str_radix(parts[2], 16)
        .map_err(|_| format!("无效 GUID 段 3: {}", parts[2]))?;

    let mut d4 = [0u8; 8];
    for i in 0..2 {
        d4[i] = u8::from_str_radix(&parts[3][i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("无效 GUID 段 4: {}", parts[3]))?;
    }
    for i in 0..6 {
        d4[2 + i] = u8::from_str_radix(&parts[4][i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("无效 GUID 段 5: {}", parts[4]))?;
    }
    Ok((d1, d2, d3, d4))
}

/// Distinguishes true VPN / Proxy TUN interfaces (Clash, Mihomo, Sing-box, Wintun, WireGuard,
/// Tailscale, ZeroTier, OpenVPN TAP, WARP, PPP/Tunnel) from local VM/container bridges
/// (WSL, Hyper-V, VMware, VirtualBox) so WSL2/VMware never falsely trigger VPN avoidance.
pub fn is_vpn_or_tun_interface(if_type: u32, name: &str, description: &str) -> bool {
    let combined = format!("{} {}", name, description).to_ascii_lowercase();

    // Exclude built-in Windows transition tunnels & hypervisor host bridges
    let hypervisor_or_builtin = [
        "isatap",
        "teredo",
        "6to4",
        "ip-https",
        "vmware",
        "virtualbox",
        "vboxnet",
        "hyper-v",
        "wsl",
        "default switch",
        "docker",
        "npcap",
        "loopback",
        "bluetooth",
    ];
    if hypervisor_or_builtin.iter().any(|kw| combined.contains(kw)) {
        return false;
    }

    let vpn_keywords = [
        "clash",
        "mihomo",
        "sing-box",
        "singbox",
        "wintun",
        "wireguard",
        "tailscale",
        "zerotier",
        "tap-windows",
        "openvpn",
        "v2ray",
        "xray",
        "nekobox",
        "nekoray",
        "meta",
        "warp",
        "cloudflare",
        "anyconnect",
        "fortinet",
        "globalprotect",
        "mullvad",
        "nordlynx",
        "protonvpn",
        "astrill",
        "outline",
        "tun",
    ];
    if vpn_keywords.iter().any(|kw| combined.contains(kw)) {
        return true;
    }

    // IF_TYPE_PPP (23) or IF_TYPE_TUNNEL (131) that isn't a Microsoft transition adapter
    if (if_type == 23 || if_type == 131) && !combined.contains("microsoft") {
        return true;
    }

    false
}

/// Normalizes a Windows `ProxyServer` registry string (e.g. `127.0.0.1:7890` or
/// `http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891`) into a URL usable by `reqwest::Proxy`.
pub fn normalize_windows_proxy_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("socks5://")
        || trimmed.starts_with("socks5h://")
    {
        return Some(trimmed.to_string());
    }

    if trimmed.contains('=') {
        let mut https_val: Option<&str> = None;
        let mut http_val: Option<&str> = None;
        let mut socks_val: Option<&str> = None;

        for seg in trimmed.split(';') {
            if let Some((k, v)) = seg.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim();
                if val.is_empty() {
                    continue;
                }
                match key.as_str() {
                    "https" => https_val = Some(val),
                    "http" => http_val = Some(val),
                    "socks" | "socks5" => socks_val = Some(val),
                    _ => {}
                }
            }
        }
        if let Some(v) = https_val.or(http_val) {
            if v.contains("://") {
                return Some(v.to_string());
            }
            return Some(format!("http://{}", v));
        }
        if let Some(v) = socks_val {
            if v.contains("://") {
                return Some(v.to_string());
            }
            return Some(format!("socks5h://{}", v));
        }
        None
    } else {
        Some(format!("http://{}", trimmed))
    }
}

pub fn build_apply_plan(req: &ApplyDnsRequest) -> Result<ApplyPlan, String> {
    if req.adapter_name.trim().is_empty() {
        return Err("未选择网络适配器".to_string());
    }

    let v4_primary = req
        .ipv4_primary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let v4_secondary = req
        .ipv4_secondary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let v6_primary = req
        .ipv6_primary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let v6_secondary = req
        .ipv6_secondary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let ipv4 = if req.ipv4_reset_dhcp {
        StackPlan::Dhcp
    } else if let Some(p4) = v4_primary {
        let parsed = validate_ip(p4)?;
        if !parsed.is_ipv4() {
            return Err(format!("主 IPv4 DNS 格式错误: {}", p4));
        }
        let sec = if let Some(s4) = v4_secondary {
            let sp = validate_ip(s4)?;
            if !sp.is_ipv4() {
                return Err(format!("备用 IPv4 DNS 格式错误: {}", s4));
            }
            Some(s4.to_string())
        } else {
            None
        };
        StackPlan::Static {
            primary: p4.to_string(),
            secondary: sec,
        }
    } else {
        StackPlan::Keep
    };

    let ipv6 = if req.ipv6_reset_dhcp {
        StackPlan::Dhcp
    } else if let Some(p6) = v6_primary {
        let parsed = validate_ip(p6)?;
        if !parsed.is_ipv6() {
            return Err(format!("主 IPv6 DNS 格式错误: {}", p6));
        }
        let sec = if let Some(s6) = v6_secondary {
            let sp = validate_ip(s6)?;
            if !sp.is_ipv6() {
                return Err(format!("备用 IPv6 DNS 格式错误: {}", s6));
            }
            Some(s6.to_string())
        } else {
            None
        };
        StackPlan::Static {
            primary: p6.to_string(),
            secondary: sec,
        }
    } else {
        StackPlan::Keep
    };

    if ipv4 == StackPlan::Keep && ipv6 == StackPlan::Keep {
        return Err("请至少提供一个有效的 IPv4 或 IPv6 主 DNS 地址".to_string());
    }

    let doh_url = match req.doh_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(validate_doh_url(raw)?),
        None => None,
    };

    let mut doh_targets = Vec::new();
    if doh_url.is_some() {
        if let StackPlan::Static { primary, secondary } = &ipv4 {
            doh_targets.push(primary.clone());
            if let Some(sec) = secondary {
                doh_targets.push(sec.clone());
            }
        }
        if let StackPlan::Static { primary, secondary } = &ipv6 {
            doh_targets.push(primary.clone());
            if let Some(sec) = secondary {
                doh_targets.push(sec.clone());
            }
        }
    }

    let clear_doh_ips: Vec<String> = req
        .clear_doh_ips
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && validate_ip(s).is_ok())
        .collect();

    Ok(ApplyPlan {
        ipv4,
        ipv6,
        doh_targets,
        doh_url,
        doh_allow_fallback: req.doh_allow_fallback.unwrap_or(true),
        clear_doh_ips,
    })
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::{c_void, CStr, OsStr};
    use std::net::Ipv6Addr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{
        FreeLibrary, ERROR_BUFFER_OVERFLOW, ERROR_INVALID_PARAMETER, ERROR_SUCCESS, HANDLE,
    };
    use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_ACP};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        DnsServerDohProperty, GetAdaptersAddresses, GetIpNetTable, SendARP,
        DNS_DOH_SERVER_SETTINGS, DNS_DOH_SERVER_SETTINGS_ENABLE,
        DNS_DOH_SERVER_SETTINGS_FALLBACK_TO_UDP, DNS_INTERFACE_SETTINGS,
        DNS_INTERFACE_SETTINGS3, DNS_INTERFACE_SETTINGS_VERSION1,
        DNS_INTERFACE_SETTINGS_VERSION3, DNS_SERVER_PROPERTY, DNS_SERVER_PROPERTY_TYPES,
        DNS_SERVER_PROPERTY_VERSION1, DNS_SETTING_DOH, DNS_SETTING_DOMAIN, DNS_SETTING_IPV6,
        DNS_SETTING_NAMESERVER, DNS_SETTING_SEARCHLIST, GAA_FLAG_INCLUDE_GATEWAYS,
        GAA_FLAG_INCLUDE_PREFIX, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
        IP_ADAPTER_ADDRESSES_LH, MIB_IPNETTABLE,
    };
    use windows_sys::Win32::NetworkManagement::WiFi::{
        wlan_intf_opcode_current_connection, WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST,
        WLAN_OPCODE_VALUE_TYPE,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows_sys::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    const CREATE_NO_WINDOW: u32 = 0x08000000;
    const IF_TYPE_ETHERNET: u32 = 6;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_TYPE_IEEE80211: u32 = 71;
    const IF_TYPE_TUNNEL: u32 = 131;
    const IF_OPER_STATUS_UP: i32 = 1;
    const WLAN_INTERFACE_STATE_CONNECTED: i32 = 1;

    type GetInterfaceDnsSettingsFn =
        unsafe extern "system" fn(GUID, *mut DNS_INTERFACE_SETTINGS) -> u32;
    type SetInterfaceDnsSettingsFn =
        unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32;
    type FreeInterfaceDnsSettingsFn = unsafe extern "system" fn(*mut DNS_INTERFACE_SETTINGS);

    struct NativeIpHlpDnsApi {
        hmod: *mut c_void,
        get_fn: GetInterfaceDnsSettingsFn,
        set_fn: SetInterfaceDnsSettingsFn,
        free_fn: FreeInterfaceDnsSettingsFn,
    }

    impl NativeIpHlpDnsApi {
        unsafe fn load() -> Option<Self> {
            let dll = to_wide_null("iphlpapi.dll");
            let hmod = LoadLibraryW(dll.as_ptr());
            if hmod.is_null() {
                return None;
            }
            let get_p = GetProcAddress(hmod, c"GetInterfaceDnsSettings".as_ptr() as *const u8);
            let set_p = GetProcAddress(hmod, c"SetInterfaceDnsSettings".as_ptr() as *const u8);
            let free_p = GetProcAddress(hmod, c"FreeInterfaceDnsSettings".as_ptr() as *const u8);

            match (get_p, set_p, free_p) {
                (Some(g), Some(s), Some(f)) => Some(Self {
                    hmod,
                    get_fn: std::mem::transmute::<unsafe extern "system" fn() -> isize, GetInterfaceDnsSettingsFn>(g),
                    set_fn: std::mem::transmute::<unsafe extern "system" fn() -> isize, SetInterfaceDnsSettingsFn>(s),
                    free_fn: std::mem::transmute::<unsafe extern "system" fn() -> isize, FreeInterfaceDnsSettingsFn>(f),
                }),
                _ => {
                    FreeLibrary(hmod);
                    None
                }
            }
        }
    }

    impl Drop for NativeIpHlpDnsApi {
        fn drop(&mut self) {
            unsafe {
                if !self.hmod.is_null() {
                    FreeLibrary(self.hmod);
                }
            }
        }
    }

    pub fn is_native_dns_api_supported(windows_build: u32) -> bool {
        if windows_build < 19041 {
            return false;
        }
        unsafe { NativeIpHlpDnsApi::load().is_some() }
    }

    pub fn parse_win32_guid(guid_str: &str) -> Result<GUID, String> {
        let (d1, d2, d3, d4) = parse_guid_parts(guid_str)?;
        Ok(GUID {
            data1: d1,
            data2: d2,
            data3: d3,
            data4: d4,
        })
    }

    fn format_guid_braced(g: &GUID) -> String {
        format!(
            "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
            g.data1,
            g.data2,
            g.data3,
            g.data4[0],
            g.data4[1],
            g.data4[2],
            g.data4[3],
            g.data4[4],
            g.data4[5],
            g.data4[6],
            g.data4[7]
        )
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    unsafe fn pwstr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        String::from_utf16_lossy(slice)
    }

    unsafe fn opt_pwstr(ptr: *const u16) -> Option<String> {
        let s = pwstr_to_string(ptr);
        if s.trim().is_empty() {
            None
        } else {
            Some(s)
        }
    }

    unsafe fn sockaddr_to_ip(sa: *const SOCKADDR) -> Option<IpAddr> {
        if sa.is_null() {
            return None;
        }
        match (*sa).sa_family {
            AF_INET => {
                let sin = &*(sa as *const SOCKADDR_IN);
                let bytes = sin.sin_addr.S_un.S_addr.to_ne_bytes();
                Some(IpAddr::V4(Ipv4Addr::from(bytes)))
            }
            AF_INET6 => {
                let sin6 = &*(sa as *const SOCKADDR_IN6);
                let bytes = sin6.sin6_addr.u.Byte;
                Some(IpAddr::V6(Ipv6Addr::from(bytes)))
            }
            _ => None,
        }
    }

    fn decode_windows_bytes(bytes: &[u8]) -> String {
        if let Ok(s) = std::str::from_utf8(bytes) {
            return s.trim().to_string();
        }
        if bytes.is_empty() {
            return String::new();
        }
        unsafe {
            let needed = MultiByteToWideChar(
                CP_ACP,
                0,
                bytes.as_ptr(),
                bytes.len() as i32,
                std::ptr::null_mut(),
                0,
            );
            if needed <= 0 {
                return String::from_utf8_lossy(bytes).trim().to_string();
            }
            let mut wide = vec![0u16; needed as usize];
            MultiByteToWideChar(
                CP_ACP,
                0,
                bytes.as_ptr(),
                bytes.len() as i32,
                wide.as_mut_ptr(),
                needed,
            );
            String::from_utf16_lossy(&wide).trim().to_string()
        }
    }

    fn run_hidden_cmd(program: &str, args: &[&str]) -> Result<(i32, String), String> {
        let output = Command::new(program)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("执行 {} 失败: {}", program, e))?;
        let code = output.status.code().unwrap_or(-1);
        let stdout = decode_windows_bytes(&output.stdout);
        let stderr = decode_windows_bytes(&output.stderr);
        let combined = match (stdout.is_empty(), stderr.is_empty()) {
            (false, true) => stdout,
            (true, false) => stderr,
            (false, false) => format!("{}\n{}", stdout, stderr),
            (true, true) => String::new(),
        };
        Ok((code, combined))
    }

    /// Reads active Wi-Fi connections via dynamically loaded `wlanapi.dll`
    /// so systems without Wireless LAN Service never fail to load.
    /// Returns a map of uppercase braced GUID -> `(ssid, bssid)`.
    pub fn query_wlan_connections() -> HashMap<String, (String, String)> {
        type WlanOpenHandleFn =
            unsafe extern "system" fn(u32, *const c_void, *mut u32, *mut HANDLE) -> u32;
        type WlanCloseHandleFn = unsafe extern "system" fn(HANDLE, *const c_void) -> u32;
        type WlanEnumInterfacesFn = unsafe extern "system" fn(
            HANDLE,
            *const c_void,
            *mut *mut WLAN_INTERFACE_INFO_LIST,
        ) -> u32;
        type WlanQueryInterfaceFn = unsafe extern "system" fn(
            HANDLE,
            *const GUID,
            i32,
            *const c_void,
            *mut u32,
            *mut *mut c_void,
            *mut WLAN_OPCODE_VALUE_TYPE,
        ) -> u32;
        type WlanFreeMemoryFn = unsafe extern "system" fn(*const c_void);

        let mut map = HashMap::new();
        unsafe {
            let dll = to_wide_null("wlanapi.dll");
            let hmod = LoadLibraryW(dll.as_ptr());
            if hmod.is_null() {
                return map;
            }

            let open_p = GetProcAddress(hmod, c"WlanOpenHandle".as_ptr() as *const u8);
            let close_p = GetProcAddress(hmod, c"WlanCloseHandle".as_ptr() as *const u8);
            let enum_p = GetProcAddress(hmod, c"WlanEnumInterfaces".as_ptr() as *const u8);
            let query_p = GetProcAddress(hmod, c"WlanQueryInterface".as_ptr() as *const u8);
            let free_p = GetProcAddress(hmod, c"WlanFreeMemory".as_ptr() as *const u8);

            if let (Some(op), Some(cl), Some(en), Some(qu), Some(fr)) =
                (open_p, close_p, enum_p, query_p, free_p)
            {
                let open_fn: WlanOpenHandleFn = std::mem::transmute(op);
                let close_fn: WlanCloseHandleFn = std::mem::transmute(cl);
                let enum_fn: WlanEnumInterfacesFn = std::mem::transmute(en);
                let query_fn: WlanQueryInterfaceFn = std::mem::transmute(qu);
                let free_fn: WlanFreeMemoryFn = std::mem::transmute(fr);

                let mut negotiated = 0u32;
                let mut client: HANDLE = std::ptr::null_mut();
                if open_fn(2, std::ptr::null(), &mut negotiated, &mut client) == ERROR_SUCCESS {
                    let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
                    if enum_fn(client, std::ptr::null(), &mut list_ptr) == ERROR_SUCCESS
                        && !list_ptr.is_null()
                    {
                        let count = (*list_ptr).dwNumberOfItems as usize;
                        let first_ptr = (*list_ptr).InterfaceInfo.as_ptr();
                        for idx in 0..count {
                            let info = &*first_ptr.add(idx);
                            if info.isState == WLAN_INTERFACE_STATE_CONNECTED {
                                let mut data_size = 0u32;
                                let mut data_ptr: *mut c_void = std::ptr::null_mut();
                                let mut opcode_type: WLAN_OPCODE_VALUE_TYPE = 0;
                                if query_fn(
                                    client,
                                    &info.InterfaceGuid,
                                    wlan_intf_opcode_current_connection,
                                    std::ptr::null(),
                                    &mut data_size,
                                    &mut data_ptr,
                                    &mut opcode_type,
                                ) == ERROR_SUCCESS
                                    && !data_ptr.is_null()
                                {
                                    let attr = &*(data_ptr as *const WLAN_CONNECTION_ATTRIBUTES);
                                    let ssid_len = (attr
                                        .wlanAssociationAttributes
                                        .dot11Ssid
                                        .uSSIDLength
                                        as usize)
                                        .min(32);
                                    let ssid_bytes =
                                        &attr.wlanAssociationAttributes.dot11Ssid.ucSSID[..ssid_len];
                                    let ssid = String::from_utf8_lossy(ssid_bytes)
                                        .trim_matches('\0')
                                        .to_string();
                                    let b = attr.wlanAssociationAttributes.dot11Bssid;
                                    let bssid = format!(
                                        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                                        b[0], b[1], b[2], b[3], b[4], b[5]
                                    );
                                    let guid_key = format_guid_braced(&info.InterfaceGuid);
                                    if !ssid.is_empty() {
                                        map.insert(guid_key, (ssid, bssid));
                                    }
                                    free_fn(data_ptr);
                                }
                            }
                        }
                        free_fn(list_ptr as *const c_void);
                    }
                    let _ = close_fn(client, std::ptr::null());
                }
            }
            FreeLibrary(hmod);
        }
        map
    }

    /// Reads the current kernel IPv4 ARP table in <0.2ms without blocking network I/O.
    pub fn read_arp_table_map() -> HashMap<Ipv4Addr, String> {
        let mut map = HashMap::new();
        unsafe {
            let mut size: u32 = 16 * 1024;
            let mut buf = vec![0u8; size as usize];
            for _ in 0..3 {
                let ret = GetIpNetTable(
                    buf.as_mut_ptr() as *mut MIB_IPNETTABLE,
                    &mut size,
                    0,
                );
                if ret == ERROR_SUCCESS {
                    let table = &*(buf.as_ptr() as *const MIB_IPNETTABLE);
                    let count = table.dwNumEntries as usize;
                    let first = table.table.as_ptr();
                    for i in 0..count {
                        let row = &*first.add(i);
                        // dwType: 3 = Dynamic, 4 = Static (2 = Invalid)
                        if row.Anonymous.dwType != 2 && row.dwPhysAddrLen >= 6 {
                            let ip = Ipv4Addr::from(row.dwAddr.to_ne_bytes());
                            let mac = row.bPhysAddr[..6]
                                .iter()
                                .map(|b| format!("{:02X}", b))
                                .collect::<Vec<_>>()
                                .join("-");
                            if mac != "00-00-00-00-00-00" && mac != "FF-FF-FF-FF-FF-FF" {
                                map.insert(ip, mac);
                            }
                        }
                    }
                    break;
                } else if ret == ERROR_BUFFER_OVERFLOW {
                    buf.resize(size as usize, 0);
                } else {
                    break;
                }
            }
        }
        map
    }

    /// Active ARP probe fallback used by background `net_watcher` when gateway MAC is not yet cached.
    pub fn probe_gateway_arp_mac(ip: Ipv4Addr) -> Option<String> {
        if let Some(cached) = read_arp_table_map().remove(&ip) {
            return Some(cached);
        }
        unsafe {
            let dest = u32::from_ne_bytes(ip.octets());
            let mut mac_buf = [0u8; 8];
            let mut mac_len: u32 = 6;
            if SendARP(dest, 0, mac_buf.as_mut_ptr() as *mut c_void, &mut mac_len) == ERROR_SUCCESS
                && mac_len >= 6
            {
                let mac = mac_buf[..6]
                    .iter()
                    .map(|b| format!("{:02X}", b))
                    .collect::<Vec<_>>()
                    .join("-");
                if mac != "00-00-00-00-00-00" {
                    return Some(mac);
                }
            }
        }
        None
    }

    const AUTOMATION_NOTIFY_UID: u32 = 0x5244_4E53; // "RDNS"

    static ACTIVE_NOTIFY_ICON: std::sync::OnceLock<std::sync::Mutex<Option<(usize, u64)>>> =
        std::sync::OnceLock::new();
    static NOTIFY_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

    fn active_notify_slot() -> &'static std::sync::Mutex<Option<(usize, u64)>> {
        ACTIVE_NOTIFY_ICON.get_or_init(|| std::sync::Mutex::new(None))
    }

    unsafe fn delete_notify_icon_raw(hwnd: usize) {
        use windows_sys::Win32::UI::Shell::{Shell_NotifyIconW, NIM_DELETE, NOTIFYICONDATAW};
        let mut data: NOTIFYICONDATAW = std::mem::zeroed();
        data.cbSize = std::mem::size_of_val(&data) as u32;
        data.hWnd = hwnd as _;
        data.uID = AUTOMATION_NOTIFY_UID;
        Shell_NotifyIconW(NIM_DELETE, &data);
    }

    /// Synchronously removes the temporary notification icon if one is currently active.
    /// Must be invoked on app exit / restart / elevation / shutdown so Windows never
    /// leaves orphaned ghost icons in the system tray overflow.
    pub fn cleanup_automation_notify_icon() {
        let active = active_notify_slot()
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some((hwnd, _)) = active {
            unsafe {
                delete_notify_icon_raw(hwnd);
            }
        }
    }

    /// Displays a transient native Windows balloon/toast notification using a SINGLE reused
    /// `uID` with the app's own icon (never stacking multiple random-ID `IDI_INFORMATION` icons)
    /// and automatically removes the icon after 5 seconds (or immediately on app exit).
    pub fn notify_automation(hwnd: usize, message: &str) {
        use std::sync::atomic::Ordering;
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows_sys::Win32::UI::Shell::{
            Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_MODIFY,
            NOTIFYICONDATAW,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{LoadIconW, IDI_APPLICATION};

        if hwnd == 0 || message.trim().is_empty() {
            return;
        }

        let seq = NOTIFY_SEQ.fetch_add(1, Ordering::SeqCst);

        let added_or_modified = {
            let Ok(mut guard) = active_notify_slot().lock() else {
                return;
            };
            unsafe {
                let mut data: NOTIFYICONDATAW = std::mem::zeroed();
                data.cbSize = std::mem::size_of_val(&data) as u32;
                data.hWnd = hwnd as _;
                data.uID = AUTOMATION_NOTIFY_UID;
                data.uFlags = NIF_INFO | NIF_ICON | NIF_TIP;
                data.dwInfoFlags = NIIF_INFO;
                // Prefer embedded app icon (resource ID 1 from tauri-winres); fall back to generic app icon
                let hinst = GetModuleHandleW(std::ptr::null());
                let app_icon = LoadIconW(hinst, std::ptr::without_provenance::<u16>(1));
                data.hIcon = if !app_icon.is_null() {
                    app_icon
                } else {
                    LoadIconW(std::ptr::null_mut(), IDI_APPLICATION)
                };
                for (slot, c) in data.szTip.iter_mut().take(127).zip("RustDNS".encode_utf16()) {
                    *slot = c;
                }
                for (slot, c) in data
                    .szInfoTitle
                    .iter_mut()
                    .take(63)
                    .zip("RustDNS · 提醒".encode_utf16())
                {
                    *slot = c;
                }
                for (slot, c) in data.szInfo.iter_mut().take(255).zip(message.encode_utf16()) {
                    *slot = c;
                }

                let ok = match *guard {
                    Some((prev_hwnd, _)) if prev_hwnd == hwnd => {
                        if Shell_NotifyIconW(NIM_MODIFY, &data) != 0 {
                            true
                        } else {
                            Shell_NotifyIconW(NIM_ADD, &data) != 0
                        }
                    }
                    Some((prev_hwnd, _)) => {
                        delete_notify_icon_raw(prev_hwnd);
                        Shell_NotifyIconW(NIM_ADD, &data) != 0
                    }
                    None => Shell_NotifyIconW(NIM_ADD, &data) != 0,
                };
                if ok {
                    *guard = Some((hwnd, seq));
                }
                ok
            }
        };

        if !added_or_modified {
            return;
        }

        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(5));
            let should_delete = active_notify_slot()
                .lock()
                .ok()
                .map(|mut guard| {
                    if *guard == Some((hwnd, seq)) {
                        *guard = None;
                        true
                    } else {
                        false
                    }
                })
                .unwrap_or(false);
            if should_delete {
                unsafe {
                    delete_notify_icon_raw(hwnd);
                }
            }
        });
    }

    /// Reads Windows System Proxy (`Internet Settings`) or `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`.
    pub fn read_system_proxy() -> Option<String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) =
            hkcu.open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
        {
            let enabled: u32 = key.get_value("ProxyEnable").unwrap_or(0);
            if enabled == 1 {
                if let Ok(server) = key.get_value::<String, _>("ProxyServer") {
                    if let Some(url) = normalize_windows_proxy_string(&server) {
                        return Some(url);
                    }
                }
            }
        }
        for env_key in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"] {
            if let Ok(val) = std::env::var(env_key) {
                if let Some(url) = normalize_windows_proxy_string(&val) {
                    return Some(url);
                }
            }
        }
        None
    }

    /// Detects active (`OperStatus == Up`) VPN or Proxy TUN interfaces across all interface types.
    pub fn detect_active_vpn_or_tun_adapters() -> Vec<String> {
        let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
        let mut buf_len: u32 = 32 * 1024;
        let mut buffer: Vec<u8> = vec![0u8; buf_len as usize];

        for _ in 0..3 {
            let ret = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC as u32,
                    flags,
                    std::ptr::null(),
                    buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                    &mut buf_len,
                )
            };
            if ret == ERROR_SUCCESS {
                break;
            }
            if ret == ERROR_BUFFER_OVERFLOW {
                buffer.resize(buf_len as usize, 0);
                continue;
            }
            return Vec::new();
        }

        let mut active_vpns = Vec::new();
        unsafe {
            let mut cur = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            while !cur.is_null() {
                let a = &*cur;
                if a.OperStatus == IF_OPER_STATUS_UP && a.IfType != IF_TYPE_SOFTWARE_LOOPBACK {
                    let name = pwstr_to_string(a.FriendlyName);
                    let desc = pwstr_to_string(a.Description);
                    if is_vpn_or_tun_interface(a.IfType, &name, &desc) {
                        active_vpns.push(format!("{} ({})", name, desc));
                    }
                }
                cur = a.Next;
            }
        }
        active_vpns
    }

    fn read_registry_dns_mode_and_servers(guid: &str, ipv6: bool) -> (DnsMode, Vec<String>) {
        let sub = if ipv6 {
            format!(
                r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{}",
                guid
            )
        } else {
            format!(
                r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{}",
                guid
            )
        };
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let Ok(key) = hklm.open_subkey(&sub) else {
            return (DnsMode::Unknown, Vec::new());
        };
        let static_ns: Option<String> = key.get_value("NameServer").ok();
        let dhcp_ns: Option<String> = key.get_value("DhcpNameServer").ok();
        let mode = parse_registry_dns_mode(static_ns.as_deref(), dhcp_ns.as_deref());

        let raw_list = match mode {
            DnsMode::Static => static_ns.unwrap_or_default(),
            DnsMode::Dhcp => dhcp_ns.unwrap_or_default(),
            DnsMode::Unknown => String::new(),
        };
        let servers = raw_list
            .split([',', ' ', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty() && !is_windows_site_local_fallback_ipv6(s))
            .map(str::to_string)
            .collect();

        (mode, servers)
    }

    pub fn detect_adapter_doh_state(
        guid: &str,
        ipv4_dns: &[String],
        ipv6_dns: &[String],
    ) -> (bool, Option<String>) {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

        let inspect_iface_key = |path: &str, dns_list: &[String]| -> Option<Option<String>> {
            let key = hklm.open_subkey(path).ok()?;
            for sub_name in key.enum_keys().flatten() {
                if !dns_list.is_empty()
                    && !dns_list
                        .iter()
                        .any(|ip| ip.eq_ignore_ascii_case(&sub_name))
                {
                    continue;
                }
                if let Ok(ip_key) = key.open_subkey(&sub_name) {
                    let flags: u64 = ip_key
                        .get_value::<u64, _>("DohFlags")
                        .or_else(|_| ip_key.get_value::<u32, _>("DohFlags").map(|v| v as u64))
                        .unwrap_or(0);
                    let tpl: Option<String> = ip_key
                        .get_value::<String, _>("DohTemplate")
                        .ok()
                        .filter(|s| !s.trim().is_empty());
                    if flags > 0 || tpl.is_some() {
                        return Some(tpl);
                    }
                }
            }
            None
        };

        if let Some(tpl) = inspect_iface_key(&doh_interface_subkey_path(guid, false), ipv4_dns) {
            return (true, tpl);
        }
        if let Some(tpl) = inspect_iface_key(&doh_interface_subkey_path(guid, true), ipv6_dns) {
            return (true, tpl);
        }

        let all_dns: Vec<&String> = ipv4_dns.iter().chain(ipv6_dns.iter()).collect();
        if all_dns.is_empty() {
            return (false, None);
        }

        let global_roots = [
            r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DohWellKnownServers",
            r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DohAutoUpgrade",
        ];

        for root_path in global_roots {
            if let Ok(root_key) = hklm.open_subkey(root_path) {
                for ip in &all_dns {
                    if let Ok(ip_key) = root_key.open_subkey(ip.as_str()) {
                        let tpl: Option<String> = ip_key
                            .get_value::<String, _>("Template")
                            .or_else(|_| ip_key.get_value::<String, _>("DohTemplate"))
                            .ok()
                            .filter(|s| !s.trim().is_empty());
                        let auto: u32 = ip_key
                            .get_value::<u32, _>("AutoUpgrade")
                            .or_else(|_| ip_key.get_value::<u32, _>("DohFlags"))
                            .unwrap_or(1);
                        if tpl.is_some() && auto > 0 {
                            return (true, tpl);
                        }
                    }
                }
            }
        }

        (false, None)
    }

    pub fn is_admin() -> bool {
        unsafe { IsUserAnAdmin() != 0 }
    }

    pub fn get_system_env() -> SystemEnvInfo {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let (product_name, display_ver, build_num) = hklm
            .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
            .map(|k| {
                let prod: String = k
                    .get_value("ProductName")
                    .unwrap_or_else(|_| "Windows".to_string());
                let disp: String = k
                    .get_value("DisplayVersion")
                    .or_else(|_| k.get_value("ReleaseId"))
                    .unwrap_or_default();
                let build_str: String = k
                    .get_value("CurrentBuildNumber")
                    .unwrap_or_else(|_| "0".to_string());
                let build = build_str.parse::<u32>().unwrap_or(0);
                let normalized_prod = if build >= 22000 && prod.contains("Windows 10") {
                    prod.replace("Windows 10", "Windows 11")
                } else {
                    prod
                };
                (normalized_prod, disp, build)
            })
            .unwrap_or_else(|_| ("Windows".to_string(), String::new(), 0));

        let windows_version = if display_ver.is_empty() {
            format!("{} (Build {})", product_name, build_num)
        } else {
            format!("{} {} (Build {})", product_name, display_ver, build_num)
        };

        SystemEnvInfo {
            is_admin: is_admin(),
            windows_version,
            windows_build: build_num,
            doh_supported: build_num >= 22000,
            native_dns_api_supported: is_native_dns_api_supported(build_num),
            backdrop_material: classify_backdrop_material(build_num).to_string(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            repo_url: REPO_URL.to_string(),
        }
    }

    pub fn list_adapters() -> Result<Vec<AdapterInfo>, String> {
        let flags = GAA_FLAG_INCLUDE_PREFIX
            | GAA_FLAG_INCLUDE_GATEWAYS
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST;
        let mut buf_len: u32 = 32 * 1024;
        let mut buffer: Vec<u8> = vec![0u8; buf_len as usize];

        for _ in 0..3 {
            let ret = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC as u32,
                    flags,
                    std::ptr::null(),
                    buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                    &mut buf_len,
                )
            };
            if ret == ERROR_SUCCESS {
                break;
            }
            if ret == ERROR_BUFFER_OVERFLOW {
                buffer.resize(buf_len as usize, 0);
                continue;
            }
            return Err(format!("Win32 GetAdaptersAddresses 失败 (错误码: {})", ret));
        }

        let wlan_map = query_wlan_connections();
        let arp_map = read_arp_table_map();

        let mut adapters = Vec::new();
        unsafe {
            let mut cur = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            while !cur.is_null() {
                let a = &*cur;
                if a.IfType != IF_TYPE_SOFTWARE_LOOPBACK && a.IfType != IF_TYPE_TUNNEL {
                    let name = pwstr_to_string(a.FriendlyName);
                    let description = pwstr_to_string(a.Description);
                    let guid = if a.AdapterName.is_null() {
                        String::new()
                    } else {
                        CStr::from_ptr(a.AdapterName as *const i8)
                            .to_string_lossy()
                            .into_owned()
                    };

                    let if_index = a.Anonymous1.Anonymous.IfIndex;
                    let connected = a.OperStatus == IF_OPER_STATUS_UP;

                    let desc_lower = description.to_ascii_lowercase();
                    let is_virtual = desc_lower.contains("virtual")
                        || desc_lower.contains("vmware")
                        || desc_lower.contains("hyper-v")
                        || desc_lower.contains("tap-")
                        || desc_lower.contains("wintun")
                        || desc_lower.contains("wireguard")
                        || desc_lower.contains("tailscale")
                        || desc_lower.contains("zerotier")
                        || desc_lower.contains("clash")
                        || desc_lower.contains("mihomo")
                        || desc_lower.contains("sing-box");

                    let adapter_type = if is_virtual {
                        "Virtual".to_string()
                    } else if a.IfType == IF_TYPE_IEEE80211 {
                        "Wi-Fi".to_string()
                    } else if a.IfType == IF_TYPE_ETHERNET {
                        "Ethernet".to_string()
                    } else {
                        "Other".to_string()
                    };

                    let mac_len = (a.PhysicalAddressLength as usize).min(8);
                    let mac_address = a.PhysicalAddress[..mac_len]
                        .iter()
                        .map(|b| format!("{:02X}", b))
                        .collect::<Vec<_>>()
                        .join("-");

                    let dns_suffix = opt_pwstr(a.DnsSuffix);

                    let mut ipv4_addresses = Vec::new();
                    let mut ipv6_addresses = Vec::new();
                    let mut uni = a.FirstUnicastAddress;
                    while !uni.is_null() {
                        if let Some(ip) = sockaddr_to_ip((*uni).Address.lpSockaddr) {
                            match ip {
                                IpAddr::V4(v4) => ipv4_addresses.push(v4.to_string()),
                                IpAddr::V6(v6) => ipv6_addresses.push(v6.to_string()),
                            }
                        }
                        uni = (*uni).Next;
                    }

                    let mut gateway_ip: Option<String> = None;
                    let mut gateway_mac: Option<String> = None;
                    let mut gw_ptr = a.FirstGatewayAddress;
                    while !gw_ptr.is_null() {
                        if let Some(IpAddr::V4(gw_v4)) =
                            sockaddr_to_ip((*gw_ptr).Address.lpSockaddr)
                        {
                            gateway_ip = Some(gw_v4.to_string());
                            gateway_mac = arp_map.get(&gw_v4).cloned();
                            break;
                        }
                        gw_ptr = (*gw_ptr).Next;
                    }

                    let guid_upper = guid.to_ascii_uppercase();
                    let (wifi_ssid, wifi_bssid) = match wlan_map.get(&guid_upper) {
                        Some((s, b)) => (Some(s.clone()), Some(b.clone())),
                        None => (None, None),
                    };

                    let mut live_v4_dns = Vec::new();
                    let mut live_v6_dns = Vec::new();
                    let mut dns_ptr = a.FirstDnsServerAddress;
                    while !dns_ptr.is_null() {
                        if let Some(ip) = sockaddr_to_ip((*dns_ptr).Address.lpSockaddr) {
                            match ip {
                                IpAddr::V4(v4) => live_v4_dns.push(v4.to_string()),
                                IpAddr::V6(v6) => {
                                    let s = v6.to_string();
                                    if !is_windows_site_local_fallback_ipv6(&s) {
                                        live_v6_dns.push(s);
                                    }
                                }
                            }
                        }
                        dns_ptr = (*dns_ptr).Next;
                    }

                    let (v4_mode, reg_v4_dns) = read_registry_dns_mode_and_servers(&guid, false);
                    let (v6_mode, reg_v6_dns) = read_registry_dns_mode_and_servers(&guid, true);

                    let ipv4_dns = if !live_v4_dns.is_empty() {
                        live_v4_dns
                    } else {
                        reg_v4_dns
                    };
                    let ipv6_dns = if !live_v6_dns.is_empty() {
                        live_v6_dns
                    } else {
                        reg_v6_dns
                    };

                    let (doh_enabled, _doh_tpl) =
                        detect_adapter_doh_state(&guid, &ipv4_dns, &ipv6_dns);

                    if !name.is_empty() {
                        adapters.push(AdapterInfo {
                            name,
                            description,
                            guid,
                            if_index,
                            adapter_type,
                            connected,
                            mac_address,
                            ipv4_addresses,
                            ipv6_addresses,
                            ipv4_dns_mode: v4_mode,
                            ipv4_dns,
                            ipv6_dns_mode: v6_mode,
                            ipv6_dns,
                            doh_enabled,
                            dns_suffix,
                            gateway_ip,
                            gateway_mac,
                            wifi_ssid,
                            wifi_bssid,
                        });
                    }
                }
                cur = a.Next;
            }
        }

        adapters.sort_by(|a, b| {
            b.connected
                .cmp(&a.connected)
                .then_with(|| (a.adapter_type == "Virtual").cmp(&(b.adapter_type == "Virtual")))
                .then_with(|| a.name.cmp(&b.name))
        });

        Ok(adapters)
    }

    // ── v2.0 Native Win32 GetInterfaceDnsSettings / SetInterfaceDnsSettings Engine ──

    pub fn capture_native_interface_backup(
        guid_str: &str,
    ) -> (Option<NativeDnsStackBackup>, Option<NativeDnsStackBackup>) {
        let env = get_system_env();
        if env.windows_build < 19041 {
            return (None, None);
        }
        let Ok(guid) = parse_win32_guid(guid_str) else {
            return (None, None);
        };
        unsafe {
            let Some(api) = NativeIpHlpDnsApi::load() else {
                return (None, None);
            };
            let v4 = capture_single_stack(&api, guid, false);
            let v6 = capture_single_stack(&api, guid, true);
            (v4, v6)
        }
    }

    unsafe fn capture_single_stack(
        api: &NativeIpHlpDnsApi,
        guid: GUID,
        ipv6: bool,
    ) -> Option<NativeDnsStackBackup> {
        let base_flags = if ipv6 { DNS_SETTING_IPV6 as u64 } else { 0u64 };

        // Probe DNS_INTERFACE_SETTINGS3 (Version 3: includes DoH ServerProperties)
        let mut s3: DNS_INTERFACE_SETTINGS3 = std::mem::zeroed();
        s3.Version = DNS_INTERFACE_SETTINGS_VERSION3;
        s3.Flags = base_flags;

        let ret3 = (api.get_fn)(guid, &mut s3 as *mut _ as *mut DNS_INTERFACE_SETTINGS);
        if ret3 == ERROR_SUCCESS {
            let name_server = opt_pwstr(s3.NameServer);
            let domain = opt_pwstr(s3.Domain);
            let search_list = opt_pwstr(s3.SearchList);
            let mut doh_properties = Vec::new();

            if s3.cServerProperties > 0 && !s3.ServerProperties.is_null() {
                for idx in 0..(s3.cServerProperties as usize) {
                    let prop = &*s3.ServerProperties.add(idx);
                    if prop.Type == DnsServerDohProperty && !prop.Property.DohSettings.is_null() {
                        let doh = &*prop.Property.DohSettings;
                        doh_properties.push(NativeServerDohBackup {
                            server_index: prop.ServerIndex,
                            template: opt_pwstr(doh.Template),
                            flags: doh.Flags,
                        });
                    }
                }
            }
            let flags = s3.Flags;
            (api.free_fn)(&mut s3 as *mut _ as *mut DNS_INTERFACE_SETTINGS);
            return Some(NativeDnsStackBackup {
                version: DNS_INTERFACE_SETTINGS_VERSION3,
                flags,
                name_server,
                domain,
                search_list,
                doh_properties,
            });
        }

        // Fallback to DNS_INTERFACE_SETTINGS (Version 1: Windows 10 2004 / Build 19041+)
        if ret3 == ERROR_INVALID_PARAMETER {
            let mut s1: DNS_INTERFACE_SETTINGS = std::mem::zeroed();
            s1.Version = DNS_INTERFACE_SETTINGS_VERSION1;
            s1.Flags = base_flags;

            let ret1 = (api.get_fn)(guid, &mut s1);
            if ret1 == ERROR_SUCCESS {
                let name_server = opt_pwstr(s1.NameServer);
                let domain = opt_pwstr(s1.Domain);
                let search_list = opt_pwstr(s1.SearchList);
                let flags = s1.Flags;
                (api.free_fn)(&mut s1);
                return Some(NativeDnsStackBackup {
                    version: DNS_INTERFACE_SETTINGS_VERSION1,
                    flags,
                    name_server,
                    domain,
                    search_list,
                    doh_properties: Vec::new(),
                });
            }
        }

        None
    }

    unsafe fn set_single_stack_native(
        api: &NativeIpHlpDnsApi,
        guid: GUID,
        ipv6: bool,
        servers: &[String],
        doh_url: Option<&str>,
        doh_allow_fallback: bool,
        prefer_v3: bool,
    ) -> Result<(u32, bool), u32> {
        let ns_joined = servers.join(",");
        let mut ns_wide = if ns_joined.is_empty() {
            Vec::new()
        } else {
            to_wide_null(&ns_joined)
        };
        let ns_ptr = if ns_wide.is_empty() {
            std::ptr::null_mut()
        } else {
            ns_wide.as_mut_ptr()
        };

        let base_flags = (DNS_SETTING_NAMESERVER as u64)
            | if ipv6 { DNS_SETTING_IPV6 as u64 } else { 0u64 };

        if prefer_v3 {
            let mut tpl_wide = doh_url.map(to_wide_null).unwrap_or_default();
            let doh_flags: u64 = (DNS_DOH_SERVER_SETTINGS_ENABLE as u64)
                | if doh_allow_fallback {
                    DNS_DOH_SERVER_SETTINGS_FALLBACK_TO_UDP as u64
                } else {
                    0u64
                };

            let mut doh_entries: Vec<DNS_DOH_SERVER_SETTINGS> = Vec::new();
            if doh_url.is_some() && !servers.is_empty() {
                let tpl_ptr = if tpl_wide.is_empty() {
                    std::ptr::null_mut()
                } else {
                    tpl_wide.as_mut_ptr()
                };
                for _ in 0..servers.len() {
                    doh_entries.push(DNS_DOH_SERVER_SETTINGS {
                        Template: tpl_ptr,
                        Flags: doh_flags,
                    });
                }
            }

            let mut props: Vec<DNS_SERVER_PROPERTY> = Vec::with_capacity(doh_entries.len());
            for (idx, entry) in doh_entries.iter_mut().enumerate() {
                props.push(DNS_SERVER_PROPERTY {
                    Version: DNS_SERVER_PROPERTY_VERSION1,
                    ServerIndex: idx as u32,
                    Type: DnsServerDohProperty,
                    Property: DNS_SERVER_PROPERTY_TYPES {
                        DohSettings: entry as *mut DNS_DOH_SERVER_SETTINGS,
                    },
                });
            }

            let mut s3: DNS_INTERFACE_SETTINGS3 = std::mem::zeroed();
            s3.Version = DNS_INTERFACE_SETTINGS_VERSION3;
            s3.Flags = base_flags | (DNS_SETTING_DOH as u64);
            s3.NameServer = ns_ptr;
            s3.cServerProperties = props.len() as u32;
            s3.ServerProperties = if props.is_empty() {
                std::ptr::null_mut()
            } else {
                props.as_mut_ptr()
            };

            let ret3 = (api.set_fn)(guid, &s3 as *const _ as *const DNS_INTERFACE_SETTINGS);
            if ret3 == ERROR_SUCCESS {
                return Ok((DNS_INTERFACE_SETTINGS_VERSION3, !props.is_empty()));
            }
            // Step down to V1 if OS kernel doesn't recognize VERSION3 / DNS_SETTING_DOH (e.g. Win10)
            if ret3 != ERROR_INVALID_PARAMETER {
                return Err(ret3);
            }
        }

        let mut s1: DNS_INTERFACE_SETTINGS = std::mem::zeroed();
        s1.Version = DNS_INTERFACE_SETTINGS_VERSION1;
        s1.Flags = base_flags;
        s1.NameServer = ns_ptr;

        let ret1 = (api.set_fn)(guid, &s1);
        if ret1 == ERROR_SUCCESS {
            Ok((DNS_INTERFACE_SETTINGS_VERSION1, false))
        } else {
            Err(ret1)
        }
    }

    pub fn restore_native_interface_backup(
        adapter_name: &str,
        guid_str: &str,
        v4: Option<&NativeDnsStackBackup>,
        v6: Option<&NativeDnsStackBackup>,
    ) -> Result<OperationOutcome, String> {
        if !is_admin() {
            return Ok(OperationOutcome {
                ok: false,
                message: "需要管理员权限才能回滚网卡 DNS".to_string(),
                detail: None,
                snapshot_id: None,
            });
        }
        let guid = parse_win32_guid(guid_str)?;
        let mut notes: Vec<String> = Vec::new();
        let mut v4_ok = true;

        unsafe {
            let api = NativeIpHlpDnsApi::load()
                .ok_or_else(|| "当前系统不支持原生 SetInterfaceDnsSettings".to_string())?;

            if let Some(b4) = v4 {
                match restore_single_stack_backup(&api, guid, false, b4) {
                    Ok(()) => notes.push("IPv4 原生 Win32 回滚成功".to_string()),
                    Err(code) => {
                        // Fallback to netsh for IPv4 so rollback never leaves IPv4 broken
                        if restore_stack_via_netsh(adapter_name, false, b4).is_ok() {
                            notes.push(format!("IPv4 经 netsh 回滚成功 (Win32 {})", code));
                        } else {
                            v4_ok = false;
                            notes.push(format!("IPv4 回滚失败 (Win32 {})", code));
                        }
                    }
                }
            }

            if let Some(b6) = v6 {
                match restore_single_stack_backup(&api, guid, true, b6) {
                    Ok(()) => notes.push("IPv6 原生 Win32 回滚成功".to_string()),
                    Err(code) => {
                        // NEVER undo a successful IPv4 rollback just because IPv6 failed on Windows 10
                        // or on an IPv6-disabled adapter! Fall back to netsh IPv6 instead.
                        if restore_stack_via_netsh(adapter_name, true, b6).is_ok() {
                            notes.push(format!("IPv6 经 netsh 回滚成功 (Win32 {})", code));
                        } else {
                            let v6_was_empty = b6
                                .name_server
                                .as_deref()
                                .map(|s| s.trim().is_empty())
                                .unwrap_or(true);
                            if v6_was_empty {
                                notes.push(format!(
                                    "IPv6 原为自动/未启用，已跳过 (Win32 {})",
                                    code
                                ));
                            } else {
                                notes.push(format!("IPv6 回滚警告 (Win32 {})", code));
                            }
                        }
                    }
                }
            }
        }

        if !v4_ok {
            return Err(notes.join(" | "));
        }

        Ok(OperationOutcome {
            ok: true,
            message: format!("已回滚「{}」DNS 配置", adapter_name),
            detail: Some(notes.join(" | ")),
            snapshot_id: None,
        })
    }

    fn restore_stack_via_netsh(
        adapter_name: &str,
        ipv6: bool,
        backup: &NativeDnsStackBackup,
    ) -> Result<(), String> {
        let family = if ipv6 { "ipv6" } else { "ipv4" };
        let name_arg = format!("name={}", adapter_name);
        let servers: Vec<String> = backup
            .name_server
            .as_deref()
            .unwrap_or("")
            .split([',', ' ', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty() && !is_windows_site_local_fallback_ipv6(s))
            .map(str::to_string)
            .collect();

        if servers.is_empty() {
            let (code, out) = run_hidden_cmd(
                "netsh",
                &["interface", family, "set", "dnsservers", &name_arg, "source=dhcp"],
            )?;
            if code == 0 {
                Ok(())
            } else {
                Err(out)
            }
        } else {
            let primary_arg = format!("address={}", servers[0]);
            let (code, out) = run_hidden_cmd(
                "netsh",
                &[
                    "interface",
                    family,
                    "set",
                    "dnsservers",
                    &name_arg,
                    "source=static",
                    &primary_arg,
                    "register=primary",
                    "validate=no",
                ],
            )?;
            if code != 0 {
                return Err(out);
            }
            for (idx, srv) in servers.iter().skip(1).enumerate() {
                let sec_arg = format!("address={}", srv);
                let idx_arg = format!("index={}", idx + 2);
                let _ = run_hidden_cmd(
                    "netsh",
                    &[
                        "interface",
                        family,
                        "add",
                        "dnsservers",
                        &name_arg,
                        &sec_arg,
                        &idx_arg,
                        "validate=no",
                    ],
                );
            }
            Ok(())
        }
    }

    unsafe fn restore_single_stack_backup(
        api: &NativeIpHlpDnsApi,
        guid: GUID,
        ipv6: bool,
        backup: &NativeDnsStackBackup,
    ) -> Result<(), u32> {
        // Strip Windows dummy site-local IPv6 DNS (`fec0:0:0:ffff::1/2/3`) that SetInterfaceDnsSettings rejects
        let clean_ns: String = backup
            .name_server
            .as_deref()
            .unwrap_or("")
            .split([',', ' ', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty() && !is_windows_site_local_fallback_ipv6(s))
            .collect::<Vec<_>>()
            .join(",");

        let mut ns_wide = if clean_ns.is_empty() {
            Vec::new()
        } else {
            to_wide_null(&clean_ns)
        };
        let ns_ptr = if ns_wide.is_empty() {
            std::ptr::null_mut()
        } else {
            ns_wide.as_mut_ptr()
        };

        // CRITICAL: Windows `SetInterfaceDnsSettings` rejects `DNS_SETTING_DOMAIN` and
        // `DNS_SETTING_SEARCHLIST` when `DNS_SETTING_IPV6` is set (returns ERROR_INVALID_PARAMETER 87)!
        let domain_str = if ipv6 {
            None
        } else {
            backup.domain.as_deref().map(str::trim).filter(|s| !s.is_empty())
        };
        let search_str = if ipv6 {
            None
        } else {
            backup
                .search_list
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        };

        let mut domain_wide = domain_str.map(to_wide_null).unwrap_or_default();
        let mut search_wide = search_str.map(to_wide_null).unwrap_or_default();

        let base_flags = (DNS_SETTING_NAMESERVER as u64)
            | if ipv6 { DNS_SETTING_IPV6 as u64 } else { 0u64 };
        let mut full_flags = base_flags;
        if domain_str.is_some() {
            full_flags |= DNS_SETTING_DOMAIN as u64;
        }
        if search_str.is_some() {
            full_flags |= DNS_SETTING_SEARCHLIST as u64;
        }

        if backup.version >= DNS_INTERFACE_SETTINGS_VERSION3 && !clean_ns.is_empty() {
            let mut tpl_wides: Vec<Vec<u16>> = backup
                .doh_properties
                .iter()
                .map(|p| p.template.as_deref().map(to_wide_null).unwrap_or_default())
                .collect();

            let mut doh_entries: Vec<DNS_DOH_SERVER_SETTINGS> = backup
                .doh_properties
                .iter()
                .enumerate()
                .map(|(i, p)| DNS_DOH_SERVER_SETTINGS {
                    Template: if tpl_wides[i].is_empty() {
                        std::ptr::null_mut()
                    } else {
                        tpl_wides[i].as_mut_ptr()
                    },
                    Flags: p.flags,
                })
                .collect();

            let mut props: Vec<DNS_SERVER_PROPERTY> = backup
                .doh_properties
                .iter()
                .enumerate()
                .map(|(i, p)| DNS_SERVER_PROPERTY {
                    Version: DNS_SERVER_PROPERTY_VERSION1,
                    ServerIndex: p.server_index,
                    Type: DnsServerDohProperty,
                    Property: DNS_SERVER_PROPERTY_TYPES {
                        DohSettings: &mut doh_entries[i] as *mut DNS_DOH_SERVER_SETTINGS,
                    },
                })
                .collect();

            let mut s3: DNS_INTERFACE_SETTINGS3 = std::mem::zeroed();
            s3.Version = DNS_INTERFACE_SETTINGS_VERSION3;
            s3.Flags = full_flags | (DNS_SETTING_DOH as u64);
            s3.NameServer = ns_ptr;
            s3.Domain = if domain_wide.is_empty() {
                std::ptr::null_mut()
            } else {
                domain_wide.as_mut_ptr()
            };
            s3.SearchList = if search_wide.is_empty() {
                std::ptr::null_mut()
            } else {
                search_wide.as_mut_ptr()
            };
            s3.cServerProperties = props.len() as u32;
            s3.ServerProperties = if props.is_empty() {
                std::ptr::null_mut()
            } else {
                props.as_mut_ptr()
            };

            let ret = (api.set_fn)(guid, &s3 as *const _ as *const DNS_INTERFACE_SETTINGS);
            if ret == ERROR_SUCCESS {
                return Ok(());
            }
            // Fall through smoothly to V1 (works on Windows 10 2004/22H2 and clears DoH cleanly)
        }

        // Try V1 with full flags first
        let mut s1: DNS_INTERFACE_SETTINGS = std::mem::zeroed();
        s1.Version = DNS_INTERFACE_SETTINGS_VERSION1;
        s1.Flags = full_flags;
        s1.NameServer = ns_ptr;
        s1.Domain = if domain_wide.is_empty() {
            std::ptr::null_mut()
        } else {
            domain_wide.as_mut_ptr()
        };
        s1.SearchList = if search_wide.is_empty() {
            std::ptr::null_mut()
        } else {
            search_wide.as_mut_ptr()
        };

        let ret1 = (api.set_fn)(guid, &s1);
        if ret1 == ERROR_SUCCESS {
            return Ok(());
        }

        // Minimal retry: NameServer-only without Domain/SearchList flags
        if full_flags != base_flags {
            let mut s1_min: DNS_INTERFACE_SETTINGS = std::mem::zeroed();
            s1_min.Version = DNS_INTERFACE_SETTINGS_VERSION1;
            s1_min.Flags = base_flags;
            s1_min.NameServer = ns_ptr;
            let ret_min = (api.set_fn)(guid, &s1_min);
            if ret_min == ERROR_SUCCESS {
                return Ok(());
            }
            return Err(ret_min);
        }

        Err(ret1)
    }

    fn find_adapter_guid_by_name(adapter_name: &str) -> Result<String, String> {
        let adapters = list_adapters()?;
        adapters
            .into_iter()
            .find(|a| a.name == adapter_name)
            .map(|a| a.guid)
            .filter(|g| !g.trim().is_empty())
            .ok_or_else(|| format!("未找到名为「{}」的网络适配器 GUID", adapter_name))
    }

    pub fn apply_dns(req: &ApplyDnsRequest) -> Result<OperationOutcome, String> {
        if !is_admin() {
            return Ok(OperationOutcome {
                ok: false,
                message: "需要管理员权限才能修改网卡 DNS，请点击右上角「提权重启」".to_string(),
                detail: None,
                snapshot_id: None,
            });
        }

        let plan = build_apply_plan(req)?;
        let env = get_system_env();

        // Primary v2.0 path: Native Win32 iphlpapi!SetInterfaceDnsSettings (Windows 10 2004 / Build 19041+)
        if env.windows_build >= 19041 {
            let guid = parse_win32_guid(&find_adapter_guid_by_name(&req.adapter_name)?)?;
            let api = unsafe { NativeIpHlpDnsApi::load() }.ok_or("原生 DNS 接口不可用")?;
            return apply_dns_via_native_win32(&api, guid, req, &plan, &env);
        }

        // Smooth legacy fallback for Windows 10 < Build 19041
        apply_dns_via_legacy_netsh(req, &plan, &env)
    }

    fn apply_dns_via_native_win32(
        api: &NativeIpHlpDnsApi,
        guid: GUID,
        req: &ApplyDnsRequest,
        plan: &ApplyPlan,
        env: &SystemEnvInfo,
    ) -> Result<OperationOutcome, String> {
        let prefer_v3 = env.windows_build >= 22000 || plan.doh_url.is_some();
        let mut details = Vec::new();
        let mut doh_bound_servers = 0usize;

        let before_v4 = if !matches!(plan.ipv4, StackPlan::Keep) && !matches!(plan.ipv6, StackPlan::Keep) {
            Some(unsafe { capture_single_stack(api,guid,false) }.ok_or("无法备份 IPv4，已取消双栈写入")?)
        } else { None };

        let mut write_stack = |ipv6: bool, stack: &StackPlan| -> Result<(),String> {
            let family = if ipv6 { "IPv6" } else { "IPv4" };
            let servers = match stack {
                StackPlan::Keep => return Ok(()),
                StackPlan::Dhcp => Vec::new(),
                StackPlan::Static {primary,secondary} => std::iter::once(primary.clone()).chain(secondary.clone()).collect(),
            };
            let template = if servers.is_empty() {None} else {plan.doh_url.as_deref()};
            let (ver,encrypted) = unsafe {
                set_single_stack_native(api,guid,ipv6,&servers,template,plan.doh_allow_fallback,prefer_v3)
            }.map_err(|code|format!("SetInterfaceDnsSettings 写入 {family} 失败 (Win32 {code})"))?;
            if encrypted { doh_bound_servers += servers.len(); }
            let target = if servers.is_empty() { "DHCP".to_string() } else {servers.join(", ")};
            details.push(format!("{family} → {target} (Win32 v{ver})"));
            Ok(())
        };
        write_stack(false,&plan.ipv4)?;
        if let Err(err) = write_stack(true,&plan.ipv6) {
            // If IPv6 was only being reset to DHCP (or adapter has IPv6 disabled), try netsh fallback
            // rather than undoing a valid IPv4 apply!
            let netsh_ok = match &plan.ipv6 {
                StackPlan::Dhcp => {
                    let name_arg = format!("name={}", req.adapter_name);
                    run_hidden_cmd(
                        "netsh",
                        &["interface", "ipv6", "set", "dnsservers", &name_arg, "source=dhcp"],
                    )
                    .map(|(c, _)| c == 0)
                    .unwrap_or(false)
                }
                _ => false,
            };
            if netsh_ok {
                details.push("IPv6 → DHCP (netsh)".to_string());
            } else if matches!(plan.ipv6, StackPlan::Dhcp) {
                details.push("IPv6 未启用，已跳过".to_string());
            } else if let Some(backup) = before_v4 {
                let _ = unsafe { restore_single_stack_backup(api, guid, false, &backup) };
                return Err(format!("{err}，已恢复原 IPv4 配置"));
            } else {
                return Err(err);
            }
        }

        let doh_note = if doh_bound_servers > 0 {
            let policy = if plan.doh_allow_fallback {
                "允许回退明文"
            } else {
                "严格加密"
            };
            format!("，原生绑定 {} 个 DoH 节点（{}）", doh_bound_servers, policy)
        } else {
            String::new()
        };

        Ok(OperationOutcome {
            ok: true,
            message: format!(
                "已将「{}」DNS 切换为 {}{}",
                req.adapter_name, req.label, doh_note
            ),
            detail: Some(details.join(" | ")),
            snapshot_id: None,
        })
    }

    fn apply_dns_via_legacy_netsh(
        req: &ApplyDnsRequest,
        plan: &ApplyPlan,
        env: &SystemEnvInfo,
    ) -> Result<OperationOutcome, String> {
        let name_arg = format!("name={}", req.adapter_name);
        let mut logs = Vec::new();

        match &plan.ipv4 {
            StackPlan::Dhcp => {
                let (code, out) = run_hidden_cmd(
                    "netsh",
                    &[
                        "interface",
                        "ipv4",
                        "set",
                        "dnsservers",
                        &name_arg,
                        "source=dhcp",
                    ],
                )?;
                if code != 0 {
                    return Ok(OperationOutcome {
                        ok: false,
                        message: format!("恢复「{}」IPv4 DHCP 失败", req.adapter_name),
                        detail: Some(out),
                        snapshot_id: None,
                    });
                }
                if !out.is_empty() {
                    logs.push(out);
                }
            }
            StackPlan::Static { primary, secondary } => {
                let addr_arg = format!("address={}", primary);
                let (code, out) = run_hidden_cmd(
                    "netsh",
                    &[
                        "interface",
                        "ipv4",
                        "set",
                        "dnsservers",
                        &name_arg,
                        "source=static",
                        &addr_arg,
                        "register=primary",
                        "validate=no",
                    ],
                )?;
                if code != 0 {
                    return Ok(OperationOutcome {
                        ok: false,
                        message: format!("写入 IPv4 主 DNS ({}) 失败", primary),
                        detail: Some(out),
                        snapshot_id: None,
                    });
                }
                if !out.is_empty() {
                    logs.push(out);
                }
                if let Some(sec) = secondary {
                    let sec_arg = format!("address={}", sec);
                    let (code2, out2) = run_hidden_cmd(
                        "netsh",
                        &[
                            "interface",
                            "ipv4",
                            "add",
                            "dnsservers",
                            &name_arg,
                            &sec_arg,
                            "index=2",
                            "validate=no",
                        ],
                    )?;
                    if code2 != 0 {
                        return Ok(OperationOutcome {
                            ok: false,
                            message: format!("写入 IPv4 备用 DNS ({}) 失败", sec),
                            detail: Some(out2),
                            snapshot_id: None,
                        });
                    }
                    if !out2.is_empty() {
                        logs.push(out2);
                    }
                }
            }
            StackPlan::Keep => {}
        }

        match &plan.ipv6 {
            StackPlan::Dhcp => {
                let (code, out) = run_hidden_cmd(
                    "netsh",
                    &[
                        "interface",
                        "ipv6",
                        "set",
                        "dnsservers",
                        &name_arg,
                        "source=dhcp",
                    ],
                )?;
                if code == 0 && !out.is_empty() {
                    logs.push(out);
                }
            }
            StackPlan::Static { primary, secondary } => {
                let addr_arg = format!("address={}", primary);
                let (code, out) = run_hidden_cmd(
                    "netsh",
                    &[
                        "interface",
                        "ipv6",
                        "set",
                        "dnsservers",
                        &name_arg,
                        "source=static",
                        &addr_arg,
                        "register=primary",
                        "validate=no",
                    ],
                )?;
                if code != 0 {
                    return Ok(OperationOutcome {
                        ok: false,
                        message: format!("写入 IPv6 主 DNS ({}) 失败", primary),
                        detail: Some(out),
                        snapshot_id: None,
                    });
                }
                if let Some(sec) = secondary {
                    let sec_arg = format!("address={}", sec);
                    let (code2, out2) = run_hidden_cmd(
                        "netsh",
                        &[
                            "interface",
                            "ipv6",
                            "add",
                            "dnsservers",
                            &name_arg,
                            &sec_arg,
                            "index=2",
                            "validate=no",
                        ],
                    )?;
                    if code2 != 0 {
                        return Ok(OperationOutcome {
                            ok: false,
                            message: format!("写入 IPv6 备用 DNS ({}) 失败", sec),
                            detail: Some(out2),
                            snapshot_id: None,
                        });
                    }
                }
            }
            StackPlan::Keep => {}
        }

        let mut doh_note = String::new();
        if env.doh_supported {
            if let Some(doh_url) = &plan.doh_url {
                let fallback_arg = if plan.doh_allow_fallback {
                    "udpfallback=yes"
                } else {
                    "udpfallback=no"
                };
                let tpl_arg = format!("dohtemplate={}", doh_url);
                let mut ok_count = 0usize;
                for target_ip in &plan.doh_targets {
                    let srv_arg = format!("server={}", target_ip);
                    if let Ok((0, _)) = run_hidden_cmd(
                        "netsh",
                        &[
                            "dns",
                            "add",
                            "encryption",
                            &srv_arg,
                            &tpl_arg,
                            "autoupgrade=yes",
                            fallback_arg,
                        ],
                    ) {
                        ok_count += 1;
                    }
                }
                if ok_count > 0 {
                    doh_note = format!("，已注册 {} 个 DoH 节点", ok_count);
                }
            } else if !plan.clear_doh_ips.is_empty() {
                for ip in &plan.clear_doh_ips {
                    let srv_arg = format!("server={}", ip);
                    let _ = run_hidden_cmd("netsh", &["dns", "delete", "encryption", &srv_arg]);
                }
            }
        }

        Ok(OperationOutcome {
            ok: true,
            message: format!(
                "已将「{}」DNS 切换为 {}{}",
                req.adapter_name, req.label, doh_note
            ),
            detail: if logs.is_empty() {
                None
            } else {
                Some(logs.join("\n"))
            },
            snapshot_id: None,
        })
    }

    pub fn reset_dns(adapter_name: &str) -> Result<OperationOutcome, String> {
        let req = ApplyDnsRequest {
            adapter_name: adapter_name.to_string(),
            ipv4_primary: None,
            ipv4_secondary: None,
            ipv6_primary: None,
            ipv6_secondary: None,
            ipv4_reset_dhcp: true,
            ipv6_reset_dhcp: true,
            doh_url: None,
            doh_allow_fallback: Some(true),
            clear_doh_ips: Vec::new(),
            label: "自动获取 DNS (DHCP)".to_string(),
        };
        let mut outcome = apply_dns(&req)?;
        if outcome.ok {
            outcome.message = format!("已将「{}」恢复为自动获取 DNS (DHCP)", adapter_name);
        }
        Ok(outcome)
    }

    pub fn flush_dns_cache() -> Result<OperationOutcome, String> {
        let native_ok = unsafe {
            let dll_name = to_wide_null("dnsapi.dll");
            let hmod = LoadLibraryW(dll_name.as_ptr());
            if !hmod.is_null() {
                let proc = GetProcAddress(hmod, c"DnsFlushResolverCache".as_ptr() as *const u8);
                let ok = if let Some(fn_ptr) = proc {
                    let flush_fn: extern "system" fn() -> i32 = std::mem::transmute(fn_ptr);
                    flush_fn() != 0
                } else {
                    false
                };
                FreeLibrary(hmod);
                ok
            } else {
                false
            }
        };

        if native_ok {
            return Ok(OperationOutcome {
                ok: true,
                message: "系统 DNS 解析缓存已清空".to_string(),
                detail: Some("Win32 DnsFlushResolverCache".to_string()),
                snapshot_id: None,
            });
        }

        let (code, out) = run_hidden_cmd("ipconfig", &["/flushdns"])?;
        Ok(OperationOutcome {
            ok: code == 0,
            message: if code == 0 {
                "系统 DNS 解析缓存已清空".to_string()
            } else {
                "刷新 DNS 缓存失败".to_string()
            },
            detail: if out.is_empty() { None } else { Some(out) },
            snapshot_id: None,
        })
    }

    static FLUSH_SETTLE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// Flushes Windows `Dnscache` immediately AND schedules lightweight coalesced settle flushes
    /// at +350ms and +900ms. This eliminates the classic Windows `SetInterfaceDnsSettings` race
    /// where browsers hit the 100–350ms DNS-Client reload window and get stuck on a 60s OS negative
    /// cache entry until manually refreshed later.
    pub fn flush_dns_cache_with_settle() -> Result<OperationOutcome, String> {
        use std::sync::atomic::Ordering;
        let outcome = flush_dns_cache()?;
        let seq = FLUSH_SETTLE_SEQ.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        std::thread::spawn(move || {
            for delay_ms in [350u64, 550u64] {
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                if FLUSH_SETTLE_SEQ.load(Ordering::SeqCst) != seq {
                    return;
                }
                let _ = flush_dns_cache();
            }
        });
        Ok(outcome)
    }

    pub fn open_external_url(url: &str) -> Result<(), String> {
        let trimmed = url.trim();
        if !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
            return Err("仅允许打开 HTTP/HTTPS 链接".to_string());
        }
        let verb = to_wide_null("open");
        let target = to_wide_null(trimmed);
        let ret = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            ) as isize
        };
        if ret > 32 {
            Ok(())
        } else {
            Err(format!("打开外部链接失败 (ShellExecuteW={})", ret))
        }
    }

    pub fn relaunch_as_admin() -> Result<OperationOutcome, String> {
        if is_admin() {
            return Ok(OperationOutcome {
                ok: true,
                message: "当前已处于管理员权限".to_string(),
                detail: None,
                snapshot_id: None,
            });
        }
        let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {}", e))?;
        let verb = to_wide_null("runas");
        let file = to_wide_null(&exe.to_string_lossy());
        let ret = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                to_wide_null(&format!("--wait-parent={}",std::process::id())).as_ptr(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            ) as isize
        };
        if ret > 32 {
            Ok(OperationOutcome {
                ok: true,
                message: "已请求以管理员权限重新启动".to_string(),
                detail: None,
                snapshot_id: None,
            })
        } else {
            Ok(OperationOutcome {
                ok: false,
                message: "提权请求被取消或失败".to_string(),
                detail: Some(format!("ShellExecuteW 返回值: {}", ret)),
                snapshot_id: None,
            })
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn is_admin() -> bool {
        false
    }
    pub fn get_system_env() -> SystemEnvInfo {
        SystemEnvInfo {
            is_admin: false,
            windows_version: "Non-Windows".to_string(),
            windows_build: 0,
            doh_supported: false,
            native_dns_api_supported: false,
            backdrop_material: "solid".to_string(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            repo_url: REPO_URL.to_string(),
        }
    }
    pub fn capture_native_interface_backup(
        _guid_str: &str,
    ) -> (Option<NativeDnsStackBackup>, Option<NativeDnsStackBackup>) {
        (None, None)
    }
    pub fn restore_native_interface_backup(
        _adapter_name: &str,
        _guid_str: &str,
        _v4: Option<&NativeDnsStackBackup>,
        _v6: Option<&NativeDnsStackBackup>,
    ) -> Result<OperationOutcome, String> {
        Err("仅支持 Windows 平台".to_string())
    }
    pub fn detect_adapter_doh_state(
        _guid: &str,
        _ipv4_dns: &[String],
        _ipv6_dns: &[String],
    ) -> (bool, Option<String>) {
        (false, None)
    }
    pub fn detect_active_vpn_or_tun_adapters() -> Vec<String> {
        Vec::new()
    }
    pub fn read_system_proxy() -> Option<String> {
        None
    }
    pub fn probe_gateway_arp_mac(_ip: Ipv4Addr) -> Option<String> {
        None
    }
    pub fn list_adapters() -> Result<Vec<AdapterInfo>, String> {
        Ok(Vec::new())
    }
    pub fn apply_dns(_req: &ApplyDnsRequest) -> Result<OperationOutcome, String> {
        Err("仅支持 Windows 平台修改网卡 DNS".to_string())
    }
    pub fn reset_dns(_adapter_name: &str) -> Result<OperationOutcome, String> {
        Err("仅支持 Windows 平台恢复 DHCP".to_string())
    }
    pub fn flush_dns_cache() -> Result<OperationOutcome, String> {
        Err("仅支持 Windows 平台刷新 DNS 缓存".to_string())
    }
    pub fn flush_dns_cache_with_settle() -> Result<OperationOutcome, String> {
        flush_dns_cache()
    }
    pub fn open_external_url(_url: &str) -> Result<(), String> {
        Err("仅支持 Windows 平台".to_string())
    }
    pub fn relaunch_as_admin() -> Result<OperationOutcome, String> {
        Err("仅支持 Windows 平台提权".to_string())
    }
    pub fn cleanup_automation_notify_icon() {}
}

#[cfg(windows)]
pub use imp::notify_automation;
pub use imp::{
    apply_dns, capture_native_interface_backup, cleanup_automation_notify_icon,
    detect_active_vpn_or_tun_adapters, detect_adapter_doh_state, flush_dns_cache,
    flush_dns_cache_with_settle, get_system_env, is_admin, list_adapters, open_external_url,
    probe_gateway_arp_mac, read_system_proxy, relaunch_as_admin, reset_dns,
    restore_native_interface_backup,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_win32_guid_with_or_without_braces() {
        let (d1, d2, d3, d4) =
            parse_guid_parts("{A8F32B19-74C1-4E2A-9D41-3C8E71B409F2}").unwrap();
        assert_eq!(d1, 0xA8F32B19);
        assert_eq!(d2, 0x74C1);
        assert_eq!(d3, 0x4E2A);
        assert_eq!(d4, [0x9D, 0x41, 0x3C, 0x8E, 0x71, 0xB4, 0x09, 0xF2]);

        assert!(parse_guid_parts("not-a-guid").is_err());
    }

    #[test]
    fn distinguishes_true_vpn_tun_from_wsl_and_vmware() {
        assert!(is_vpn_or_tun_interface(131, "Mihomo", "Meta Tunnel"));
        assert!(is_vpn_or_tun_interface(53, "Clash", "Wintun Userspace Tunnel"));
        assert!(is_vpn_or_tun_interface(131, "wg0", "WireGuard Tunnel"));
        assert!(is_vpn_or_tun_interface(6, "以太网 2", "TAP-Windows Adapter V9"));
        assert!(is_vpn_or_tun_interface(53, "Tailscale", "Tailscale Tunnel"));

        assert!(!is_vpn_or_tun_interface(
            6,
            "vEthernet (WSL)",
            "Hyper-V Virtual Ethernet Adapter"
        ));
        assert!(!is_vpn_or_tun_interface(
            6,
            "VMware Network Adapter VMnet8",
            "VMware Virtual Ethernet Adapter"
        ));
        assert!(!is_vpn_or_tun_interface(
            131,
            " Teredo Tunneling Pseudo-Interface",
            "Microsoft Teredo Tunneling Adapter"
        ));
    }

    #[test]
    fn normalizes_windows_proxy_server_formats() {
        assert_eq!(
            normalize_windows_proxy_string("127.0.0.1:7890"),
            Some("http://127.0.0.1:7890".to_string())
        );
        assert_eq!(
            normalize_windows_proxy_string("http=127.0.0.1:7890;https=127.0.0.1:7891"),
            Some("http://127.0.0.1:7891".to_string())
        );
        assert_eq!(
            normalize_windows_proxy_string("socks=127.0.0.1:10808"),
            Some("socks5h://127.0.0.1:10808".to_string())
        );
        assert_eq!(normalize_windows_proxy_string("   "), None);
    }

    #[test]
    fn classifies_registry_dns_mode_independently_of_os_locale() {
        assert_eq!(
            parse_registry_dns_mode(Some("223.5.5.5,223.6.6.6"), Some("192.168.1.1")),
            DnsMode::Static
        );
        assert_eq!(
            parse_registry_dns_mode(Some(""), Some("192.168.1.1")),
            DnsMode::Dhcp
        );
        assert_eq!(
            parse_registry_dns_mode(None, Some("192.168.1.1")),
            DnsMode::Dhcp
        );
        assert_eq!(parse_registry_dns_mode(None, None), DnsMode::Dhcp);
    }

    #[test]
    fn filters_windows_dummy_site_local_ipv6_dns() {
        assert!(is_windows_site_local_fallback_ipv6("fec0:0:0:ffff::1"));
        assert!(is_windows_site_local_fallback_ipv6("FEC0:0:0:FFFF::2"));
        assert!(!is_windows_site_local_fallback_ipv6("2400:3200::1"));
        assert!(!is_windows_site_local_fallback_ipv6("2606:4700:4700::1111"));
    }

    #[test]
    fn classifies_backdrop_material_by_windows_build() {
        assert_eq!(classify_backdrop_material(19045), "solid");
        assert_eq!(classify_backdrop_material(22000), "mica");
        assert_eq!(classify_backdrop_material(26100), "mica");
    }

    #[test]
    fn distinguishes_ipv4_doh_and_ipv6_doh6_registry_paths() {
        assert!(doh_interface_subkey_path("{GUID}", false).ends_with(r"\DohInterfaceSettings\Doh"));
        assert!(doh_interface_subkey_path("{GUID}", true).ends_with(r"\DohInterfaceSettings\Doh6"));
    }

    #[test]
    fn builds_mixed_mode_rollback_and_dual_stack_doh_plans() {
        let mixed = build_apply_plan(&ApplyDnsRequest {
            adapter_name: "以太网".to_string(),
            ipv4_primary: Some("223.5.5.5".to_string()),
            ipv4_secondary: Some("223.6.6.6".to_string()),
            ipv6_primary: None,
            ipv6_secondary: None,
            ipv4_reset_dhcp: false,
            ipv6_reset_dhcp: true,
            doh_url: None,
            doh_allow_fallback: None,
            clear_doh_ips: vec!["1.1.1.1".to_string()],
            label: "混合快照".to_string(),
        })
        .unwrap();
        assert_eq!(
            mixed.ipv4,
            StackPlan::Static {
                primary: "223.5.5.5".to_string(),
                secondary: Some("223.6.6.6".to_string())
            }
        );
        assert_eq!(mixed.ipv6, StackPlan::Dhcp);
        assert_eq!(mixed.clear_doh_ips, vec!["1.1.1.1".to_string()]);

        let dual_doh = build_apply_plan(&ApplyDnsRequest {
            adapter_name: "以太网".to_string(),
            ipv4_primary: Some("223.5.5.5".to_string()),
            ipv4_secondary: Some("223.6.6.6".to_string()),
            ipv6_primary: Some("2400:3200::1".to_string()),
            ipv6_secondary: Some("2400:3200:baba::1".to_string()),
            ipv4_reset_dhcp: false,
            ipv6_reset_dhcp: false,
            doh_url: Some("https://dns.alidns.com/dns-query".to_string()),
            doh_allow_fallback: Some(false),
            clear_doh_ips: vec![],
            label: "阿里 DoH".to_string(),
        })
        .unwrap();
        assert_eq!(
            dual_doh.doh_targets,
            vec!["223.5.5.5", "223.6.6.6", "2400:3200::1", "2400:3200:baba::1"]
        );
        assert!(!dual_doh.doh_allow_fallback);
    }

    #[test]
    fn enumerates_real_windows_adapters_and_captures_native_dns_backup() {
        let env = get_system_env();
        assert!(
            env.windows_build >= 10240,
            "expected Windows 10/11 build number, got {}",
            env.windows_build
        );
        if env.windows_build >= 19041 {
            assert!(
                env.native_dns_api_supported,
                "expected GetInterfaceDnsSettings/SetInterfaceDnsSettings on Build >= 19041"
            );
        }
        let adapters = list_adapters().expect("list_adapters should succeed on Windows");
        assert!(
            !adapters.is_empty(),
            "expected at least one network adapter on host"
        );
        if env.windows_build >= 19041 {
            let (v4_bak, _v6_bak) = capture_native_interface_backup(&adapters[0].guid);
            assert!(
                v4_bak.is_some(),
                "GetInterfaceDnsSettings should capture live IPv4 DNS settings on Build >= 19041"
            );
        }
    }
}
