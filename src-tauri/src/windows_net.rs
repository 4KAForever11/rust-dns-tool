use crate::models::{
    validate_doh_url, validate_ip, AdapterInfo, ApplyDnsRequest, DnsMode, OperationOutcome,
    SystemEnvInfo,
};
use std::net::IpAddr;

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

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::{CStr, OsStr};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use windows_sys::Win32::Foundation::{FreeLibrary, ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_ACP};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_PREFIX, GAA_FLAG_SKIP_ANYCAST,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows_sys::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    const CREATE_NO_WINDOW: u32 = 0x08000000;
    const IF_TYPE_ETHERNET: u32 = 6;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_TYPE_IEEE80211: u32 = 71;
    const IF_TYPE_TUNNEL: u32 = 131;
    const IF_OPER_STATUS_UP: i32 = 1;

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

    fn read_registry_dns_mode_and_servers(
        guid: &str,
        ipv6: bool,
    ) -> (DnsMode, Vec<String>, bool) {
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
            return (DnsMode::Unknown, Vec::new(), false);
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
            .split(|c: char| c == ',' || c == ' ' || c == ';')
            .map(str::trim)
            .filter(|s| !s.is_empty() && !is_windows_site_local_fallback_ipv6(s))
            .map(str::to_string)
            .collect();

        // Check Windows 11 per-interface DoH subkey if present
        let doh_key_path = format!(
            r"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\{}\DohInterfaceSettings\Doh",
            guid
        );
        let doh_enabled = hklm.open_subkey(&doh_key_path).is_ok();

        (mode, servers, doh_enabled)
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
                // Windows 11 reports "Windows 10 ..." in ProductName even on build >= 22000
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
            app_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }

    pub fn list_adapters() -> Result<Vec<AdapterInfo>, String> {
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
            return Err(format!("Win32 GetAdaptersAddresses 失败 (错误码: {})", ret));
        }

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

                    // Collect Unicast IPv4 / IPv6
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

                    // Collect live DNS servers from IP Helper API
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

                    // Determine DHCP vs Static mode from Windows Registry (locale-independent!)
                    let (v4_mode, reg_v4_dns, doh_v4) =
                        read_registry_dns_mode_and_servers(&guid, false);
                    let (v6_mode, reg_v6_dns, doh_v6) =
                        read_registry_dns_mode_and_servers(&guid, true);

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
                            doh_enabled: doh_v4 || doh_v6,
                        });
                    }
                }
                cur = a.Next;
            }
        }

        // Sort: connected first, physical before virtual, then by name
        adapters.sort_by(|a, b| {
            b.connected
                .cmp(&a.connected)
                .then_with(|| (a.adapter_type == "Virtual").cmp(&(b.adapter_type == "Virtual")))
                .then_with(|| a.name.cmp(&b.name))
        });

        Ok(adapters)
    }

    pub fn apply_dns(req: &ApplyDnsRequest) -> Result<OperationOutcome, String> {
        if !is_admin() {
            return Ok(OperationOutcome {
                ok: false,
                message: "需要管理员权限才能修改网卡 DNS，请点击右上角「提权重启」".to_string(),
                detail: None,
            });
        }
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

        if v4_primary.is_none() && v6_primary.is_none() {
            return Err("请至少提供一个有效的 IPv4 或 IPv6 主 DNS 地址".to_string());
        }

        if let Some(ip) = v4_primary {
            let parsed = validate_ip(ip)?;
            if !parsed.is_ipv4() {
                return Err(format!("主 IPv4 DNS 格式错误: {}", ip));
            }
        }
        if let Some(ip) = v4_secondary {
            let parsed = validate_ip(ip)?;
            if !parsed.is_ipv4() {
                return Err(format!("备用 IPv4 DNS 格式错误: {}", ip));
            }
        }
        if let Some(ip) = v6_primary {
            let parsed = validate_ip(ip)?;
            if !parsed.is_ipv6() {
                return Err(format!("主 IPv6 DNS 格式错误: {}", ip));
            }
        }
        if let Some(ip) = v6_secondary {
            let parsed = validate_ip(ip)?;
            if !parsed.is_ipv6() {
                return Err(format!("备用 IPv6 DNS 格式错误: {}", ip));
            }
        }

        let name_arg = format!("name={}", req.adapter_name);
        let mut logs = Vec::new();

        if let Some(primary) = v4_primary {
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
                });
            }
            if !out.is_empty() {
                logs.push(out);
            }
            if let Some(secondary) = v4_secondary {
                let sec_arg = format!("address={}", secondary);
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
                        message: format!("写入 IPv4 备用 DNS ({}) 失败", secondary),
                        detail: Some(out2),
                    });
                }
                if !out2.is_empty() {
                    logs.push(out2);
                }
            }
        }

        if let Some(primary6) = v6_primary {
            let addr_arg = format!("address={}", primary6);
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
                    message: format!("写入 IPv6 主 DNS ({}) 失败", primary6),
                    detail: Some(out),
                });
            }
            if let Some(secondary6) = v6_secondary {
                let sec_arg = format!("address={}", secondary6);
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
                        message: format!("写入 IPv6 备用 DNS ({}) 失败", secondary6),
                        detail: Some(out2),
                    });
                }
            }
        }

        // Configure Windows 11 native DoH encryption template if supported and requested
        if let Some(doh_raw) = req.doh_url.as_deref().filter(|s| !s.trim().is_empty()) {
            let env = get_system_env();
            if env.doh_supported {
                if let Ok(doh_url) = validate_doh_url(doh_raw) {
                    if let Some(primary_ip) = v4_primary.or(v6_primary) {
                        let srv_arg = format!("server={}", primary_ip);
                        let tpl_arg = format!("dohtemplate={}", doh_url);
                        let _ = run_hidden_cmd(
                            "netsh",
                            &[
                                "dns",
                                "add",
                                "encryption",
                                &srv_arg,
                                &tpl_arg,
                                "autoupgrade=yes",
                                "udpfallback=no",
                            ],
                        );
                        logs.push(format!("已注册 Windows 11 DoH 加密模板: {}", doh_url));
                    }
                }
            }
        }

        Ok(OperationOutcome {
            ok: true,
            message: format!("已将「{}」DNS 切换为 {}", req.adapter_name, req.label),
            detail: if logs.is_empty() {
                None
            } else {
                Some(logs.join("\n"))
            },
        })
    }

    pub fn reset_dns(adapter_name: &str) -> Result<OperationOutcome, String> {
        if !is_admin() {
            return Ok(OperationOutcome {
                ok: false,
                message: "需要管理员权限才能恢复 DHCP，请点击右上角「提权重启」".to_string(),
                detail: None,
            });
        }
        let name_arg = format!("name={}", adapter_name);
        let (code4, out4) = run_hidden_cmd(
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
        let (_code6, _out6) = run_hidden_cmd(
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
        if code4 != 0 {
            return Ok(OperationOutcome {
                ok: false,
                message: format!("恢复「{}」DHCP 失败", adapter_name),
                detail: Some(out4),
            });
        }
        Ok(OperationOutcome {
            ok: true,
            message: format!("已将「{}」恢复为自动获取 DNS (DHCP)", adapter_name),
            detail: if out4.is_empty() { None } else { Some(out4) },
        })
    }

    pub fn flush_dns_cache() -> Result<OperationOutcome, String> {
        // Fast native path: DnsFlushResolverCache in dnsapi.dll (zero subprocess flash)
        let native_ok = unsafe {
            let dll_name = to_wide_null("dnsapi.dll");
            let hmod = LoadLibraryW(dll_name.as_ptr());
            if !hmod.is_null() {
                let proc = GetProcAddress(hmod, b"DnsFlushResolverCache\0".as_ptr());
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
            });
        }

        // Fallback to ipconfig /flushdns
        let (code, out) = run_hidden_cmd("ipconfig", &["/flushdns"])?;
        Ok(OperationOutcome {
            ok: code == 0,
            message: if code == 0 {
                "系统 DNS 解析缓存已清空".to_string()
            } else {
                "刷新 DNS 缓存失败".to_string()
            },
            detail: if out.is_empty() { None } else { Some(out) },
        })
    }

    pub fn relaunch_as_admin() -> Result<OperationOutcome, String> {
        if is_admin() {
            return Ok(OperationOutcome {
                ok: true,
                message: "当前已处于管理员权限".to_string(),
                detail: None,
            });
        }
        let exe = std::env::current_exe()
            .map_err(|e| format!("无法获取当前程序路径: {}", e))?;
        let verb = to_wide_null("runas");
        let file = to_wide_null(&exe.to_string_lossy());
        let ret = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            ) as isize
        };
        if ret > 32 {
            Ok(OperationOutcome {
                ok: true,
                message: "已请求以管理员权限重新启动".to_string(),
                detail: None,
            })
        } else {
            Ok(OperationOutcome {
                ok: false,
                message: "提权请求被取消或失败".to_string(),
                detail: Some(format!("ShellExecuteW 返回值: {}", ret)),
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
            app_version: env!("CARGO_PKG_VERSION").to_string(),
        }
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
    pub fn relaunch_as_admin() -> Result<OperationOutcome, String> {
        Err("仅支持 Windows 平台提权".to_string())
    }
}

pub use imp::{
    apply_dns, flush_dns_cache, get_system_env, is_admin, list_adapters, relaunch_as_admin,
    reset_dns,
};

#[cfg(test)]
mod tests {
    use super::*;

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
    fn enumerates_real_windows_adapters_without_crashing() {
        let env = get_system_env();
        assert!(
            env.windows_build >= 10240,
            "expected Windows 10/11 build number, got {}",
            env.windows_build
        );
        let adapters = list_adapters().expect("list_adapters should succeed on Windows");
        assert!(
            !adapters.is_empty(),
            "expected at least one network adapter on host"
        );
    }
}
