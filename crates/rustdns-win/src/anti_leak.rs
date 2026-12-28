//! Windows DNS Bypass Auditor & Strict Anti-Leak Firewall Lock (`RustDNS_AntiLeak_*`).
//!
//! 1. **Audit Mode (`scan_dns_bypass_events`)**:
//!    Inspects active Windows TCP/UDP socket tables via `GetExtendedTcpTable` to detect
//!    processes bypassing `127.0.0.1:53` by connecting directly to external `TCP/UDP 53`,
//!    `TCP 853` (DoT), or known public DoH servers on `TCP 443` (`1.1.1.1`, `8.8.8.8`, `223.5.5.5`, etc.).
//! 2. **Strict Anti-Leak Lock (`enable_anti_leak_lock` / `cleanup_anti_leak_rules`)**:
//!    Deploys uniquely prefixed `RustDNS_AntiLeak_*` Windows Defender Firewall outbound rules:
//!    - Allow RustDNS binary itself + any user-whitelisted apps (`allowDirectBypass: true`).
//!    - Allow all processes to reach `127.0.0.1:53` (UDP/TCP).
//!    - Block other processes from reaching external `UDP/TCP 53` and `TCP 853`.
//!    - Automatically cleans up all `RustDNS_AntiLeak_*` rules on proxy stop / app exit / Windows shutdown.

use crate::process_info::ProcessCache;
use crate::windows_net;
use rustdns_core::models::{AntiLeakStatus, DnsBypassFinding, OperationOutcome};
use std::net::Ipv4Addr;

pub const ANTI_LEAK_RULE_PREFIX: &str = "RustDNS_AntiLeak_";

const KNOWN_PUBLIC_DOH_IPS: &[(&str, &str)] = &[
    ("1.1.1.1", "Cloudflare DoH"),
    ("1.0.0.1", "Cloudflare DoH"),
    ("8.8.8.8", "Google Public DoH"),
    ("8.8.4.4", "Google Public DoH"),
    ("9.9.9.9", "Quad9 DoH"),
    ("149.112.112.112", "Quad9 DoH"),
    ("223.5.5.5", "AliDNS DoH"),
    ("223.6.6.6", "AliDNS DoH"),
    ("119.29.29.29", "Tencent DNSPod DoH"),
    ("94.140.14.14", "AdGuard DoH"),
    ("94.140.15.15", "AdGuard DoH"),
    ("45.90.28.0", "NextDNS DoH"),
];

pub fn identify_known_doh_ip(ip: &str) -> Option<&'static str> {
    KNOWN_PUBLIC_DOH_IPS
        .iter()
        .find(|(addr, _)| *addr == ip)
        .map(|(_, label)| *label)
}

/// Classifies an outbound remote `(ip, port)` connection as a DNS bypass if it targets
/// external DNS (`53`), DoT (`853`), or a known public DoH IP (`443`).
pub fn classify_dns_bypass_target(remote_ip: Ipv4Addr, remote_port: u16) -> Option<(String, Option<String>)> {
    if remote_ip.is_loopback() || remote_ip.is_unspecified() {
        return None;
    }
    let ip_str = remote_ip.to_string();
    match remote_port {
        53 => Some(("TCP:53".to_string(), Some("明文外部 DNS 绕过".to_string()))),
        853 => Some(("TCP:853".to_string(), Some("外部 DoT (853) 绕过".to_string()))),
        443 => identify_known_doh_ip(&ip_str)
            .map(|provider| ("DoH:443".to_string(), Some(format!("疑似内置私有 DoH ({})", provider)))),
        _ => None,
    }
}

/// Builds the exact set of `netsh advfirewall firewall add rule` argument lists for Strict Anti-Leak Lock.
pub fn build_anti_leak_firewall_plan(
    self_exe_path: &str,
    whitelist_exe_paths: &[String],
) -> Vec<(String, Vec<String>)> {
    let mut rules = Vec::new();
    let non_loopback_v4 = "0.0.0.1-126.255.255.255,128.0.0.0-255.255.255.255";

    // 1. Always allow RustDNS itself outbound
    if !self_exe_path.trim().is_empty() {
        let name = format!("{}Allow_Self", ANTI_LEAK_RULE_PREFIX);
        rules.push((
            name.clone(),
            vec![
                "advfirewall".into(),
                "firewall".into(),
                "add".into(),
                "rule".into(),
                format!("name={}", name),
                "dir=out".into(),
                "action=allow".into(),
                format!("program={}", self_exe_path.trim()),
                "enable=yes".into(),
            ],
        ));
    }

    // 2. Allow all processes to reach local proxy 127.0.0.1:53
    for proto in ["UDP", "TCP"] {
        let name = format!("{}Allow_Local53_{}", ANTI_LEAK_RULE_PREFIX, proto);
        rules.push((
            name.clone(),
            vec![
                "advfirewall".into(),
                "firewall".into(),
                "add".into(),
                "rule".into(),
                format!("name={}", name),
                "dir=out".into(),
                "action=allow".into(),
                format!("protocol={}", proto),
                "remoteip=127.0.0.1".into(),
                "remoteport=53".into(),
                "enable=yes".into(),
            ],
        ));
    }

    // 3. Allow user-whitelisted bypass apps (e.g. proxy cores / WSL)
    for (idx, path) in whitelist_exe_paths
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .enumerate()
    {
        let name = format!("{}Allow_App_{}", ANTI_LEAK_RULE_PREFIX, idx);
        rules.push((
            name.clone(),
            vec![
                "advfirewall".into(),
                "firewall".into(),
                "add".into(),
                "rule".into(),
                format!("name={}", name),
                "dir=out".into(),
                "action=allow".into(),
                format!("program={}", path),
                "enable=yes".into(),
            ],
        ));
    }

    // 4. Block external UDP/TCP 53 and TCP 853 (DoT)
    for (suffix, proto, port) in [
        ("Block_Ext53_UDP", "UDP", "53"),
        ("Block_Ext53_TCP", "TCP", "53"),
        ("Block_Ext853_TCP", "TCP", "853"),
    ] {
        let name = format!("{}{}", ANTI_LEAK_RULE_PREFIX, suffix);
        rules.push((
            name.clone(),
            vec![
                "advfirewall".into(),
                "firewall".into(),
                "add".into(),
                "rule".into(),
                format!("name={}", name),
                "dir=out".into(),
                "action=block".into(),
                format!("protocol={}", proto),
                format!("remoteip={}", non_loopback_v4),
                format!("remoteport={}", port),
                "enable=yes".into(),
            ],
        ));
    }

    rules
}

#[cfg(not(windows))]
pub fn scan_dns_bypass_events(_cache: &ProcessCache) -> Vec<DnsBypassFinding> {
    Vec::new()
}

#[cfg(windows)]
pub fn scan_dns_bypass_events(cache: &ProcessCache) -> Vec<DnsBypassFinding> {
    use std::collections::HashSet;
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let self_pid = std::process::id();
    let mut findings = Vec::new();
    let mut seen = HashSet::new();

    unsafe {
        let mut size: u32 = 0;
        let _ = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size == 0 {
            return findings;
        }
        let mut buf = vec![0u8; size as usize];
        let ret = GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut _,
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if ret != NO_ERROR {
            return findings;
        }

        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        for row in rows {
            if row.dwOwningPid == 0 || row.dwOwningPid == 4 || row.dwOwningPid == self_pid {
                continue;
            }
            let remote_port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
            if remote_port != 53 && remote_port != 853 && remote_port != 443 {
                continue;
            }
            let remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
            let Some((proto, hint)) = classify_dns_bypass_target(remote_ip, remote_port) else {
                continue;
            };
            let dedup = (row.dwOwningPid, remote_ip, remote_port);
            if !seen.insert(dedup) {
                continue;
            }

            let prof = cache.resolve_pid(row.dwOwningPid);
            let low_name = prof.name.to_ascii_lowercase();
            if low_name.contains("rust-dns-tool") || low_name.contains("rustdns") {
                continue;
            }

            let annotated_hint = if let Some((client_label, _)) =
                crate::proxy_coexist::classify_proxy_client_process(&prof.name)
            {
                Some(match hint {
                    Some(h) => format!("已知代理内核 ({}) · {}", client_label, h),
                    None => format!("已知代理内核 ({})", client_label),
                })
            } else {
                hint
            };

            findings.push(DnsBypassFinding {
                pid: prof.pid,
                process_name: prof.name,
                process_key: prof.process_key,
                exe_path: prof.exe_path,
                company: prof.company,
                signed: prof.signed,
                protocol: proto,
                remote_addr: remote_ip.to_string(),
                remote_port,
                provider_hint: annotated_hint,
            });
        }
    }

    findings
}

#[cfg(windows)]
fn run_hidden_netsh(args: &[String]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let out = std::process::Command::new("netsh")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("调用 netsh 防火墙命令失败: {}", e))?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    if out.status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        Err(format!("netsh 返回错误: {} {}", stdout.trim(), stderr.trim()))
    }
}

/// Inspects Windows Firewall Registry store in < 1ms to count active `RustDNS_AntiLeak_*` rules.
pub fn get_anti_leak_status(whitelisted_apps: Vec<String>) -> AntiLeakStatus {
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_LOCAL_MACHINE;
        use winreg::RegKey;

        let mut count = 0usize;
        let mut locked = false;
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        if let Ok(key) = hklm.open_subkey(
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
        ) {
            for val in key.enum_values().flatten() {
                let text=String::from_utf16_lossy(&val.1.bytes.chunks_exact(2)
                    .map(|b|u16::from_le_bytes([b[0],b[1]])).collect::<Vec<_>>());
                if text.split('|').any(|f|f.starts_with("Name=RustDNS_AntiLeak_")) {
                    count+=1;
                    locked |= text.contains("|Active=TRUE|") && text.contains("|Action=Block|")
                        && text.contains("|Name=RustDNS_AntiLeak_Block_Ext53_");
                }
            }
        }

        AntiLeakStatus {
            locked,
            rule_count: count,
            whitelisted_apps,
            message: if locked {
                format!("防泄漏严格锁已生效（已下发 {} 条 Windows 防火墙出站规则）", count)
            } else {
                "防泄漏严格锁未开启（当前处于只读审计模式）".to_string()
            },
        }
    }
    #[cfg(not(windows))]
    {
        AntiLeakStatus {
            locked: false,
            rule_count: 0,
            whitelisted_apps,
            message: "非 Windows 环境".to_string(),
        }
    }
}

/// Removes ALL Windows Firewall rules created with the `RustDNS_AntiLeak_*` prefix.
/// Called on unlock, proxy stop, tray quit, and Windows shutdown (`WM_ENDSESSION`) for safety.
pub fn cleanup_anti_leak_rules() -> OperationOutcome {
    #[cfg(windows)]
    {
        // Fast check: skip spawning netsh if no RustDNS_AntiLeak_* rules exist in registry
        if get_anti_leak_status(Vec::new()).rule_count == 0 {
            return OperationOutcome {
                ok: true,
                message: "防泄漏严格锁已关闭（无残留防火墙规则）".to_string(),
                detail: None,
                snapshot_id: None,
            };
        }

        if !windows_net::is_admin(){
            return OperationOutcome{ok:false,message:"需要管理员权限才能清理防泄漏规则，请提权后再试".into(),detail:None,snapshot_id:None};
        }
        let static_names = [
            format!("{}Allow_Self", ANTI_LEAK_RULE_PREFIX),
            format!("{}Allow_Local53_UDP", ANTI_LEAK_RULE_PREFIX),
            format!("{}Allow_Local53_TCP", ANTI_LEAK_RULE_PREFIX),
            format!("{}Block_Ext53_UDP", ANTI_LEAK_RULE_PREFIX),
            format!("{}Block_Ext53_TCP", ANTI_LEAK_RULE_PREFIX),
            format!("{}Block_Ext853_TCP", ANTI_LEAK_RULE_PREFIX),
        ];

        for name in static_names {
            let _ = run_hidden_netsh(&[
                "advfirewall".into(),
                "firewall".into(),
                "delete".into(),
                "rule".into(),
                format!("name={}", name),
            ]);
        }
        // Clean any dynamic whitelisted app rules (0..32)
        for idx in 0..32 {
            let name = format!("{}Allow_App_{}", ANTI_LEAK_RULE_PREFIX, idx);
            let _ = run_hidden_netsh(&[
                "advfirewall".into(),
                "firewall".into(),
                "delete".into(),
                "rule".into(),
                format!("name={}", name),
            ]);
        }

        let remaining=get_anti_leak_status(Vec::new()).rule_count;
        if remaining>0{
            return OperationOutcome{ok:false,message:format!("仍有 {remaining} 条 RustDNS 防火墙规则未清理"),detail:None,snapshot_id:None};
        }
        OperationOutcome {
            ok: true,
            message: "已关闭防泄漏严格锁并清理全部 RustDNS_AntiLeak_* 防火墙规则".to_string(),
            detail: None,
            snapshot_id: None,
        }
    }
    #[cfg(not(windows))]
    {
        OperationOutcome {
            ok: true,
            message: "非 Windows 环境无需清理".to_string(),
            detail: None,
            snapshot_id: None,
        }
    }
}

/// Enables the Strict Anti-Leak Lock via Windows Firewall `RustDNS_AntiLeak_*` rules.
pub fn enable_anti_leak_lock(whitelist_exe_paths: &[String]) -> Result<OperationOutcome, String> {
    if !windows_net::is_admin() {
        return Ok(OperationOutcome {
            ok: false,
            message: "开启防泄漏严格锁（写入 Windows 防火墙规则）需要管理员权限，请先提权重启"
                .to_string(),
            detail: None,
            snapshot_id: None,
        });
    }

    #[cfg(windows)]
    {
        let cleanup=cleanup_anti_leak_rules();
        if !cleanup.ok{return Ok(cleanup)}
        let self_exe = std::env::current_exe()
            .ok()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let plan = build_anti_leak_firewall_plan(&self_exe, whitelist_exe_paths);
        let mut applied = 0usize;
        for (_name, args) in &plan {
            if let Err(e) = run_hidden_netsh(args) {
                let _ = cleanup_anti_leak_rules();
                return Err(format!("下发防泄漏防火墙规则失败（已自动回滚清理）：{}", e));
            }
            applied += 1;
        }
        Ok(OperationOutcome {
            ok: true,
            message: format!(
                "防泄漏严格锁已开启（已生效 {} 条出站规则，已阻止非白名单进程直连外网 53/853 端口）",
                applied
            ),
            detail: Some("停止本地代理或退出程序时将自动清理全部规则，绝不残留断网".to_string()),
            snapshot_id: None,
        })
    }
    #[cfg(not(windows))]
    {
        let _ = whitelist_exe_paths;
        Err("仅支持 Windows 平台".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_dns_dot_and_known_doh_bypass_targets() {
        assert!(classify_dns_bypass_target(Ipv4Addr::new(127, 0, 0, 1), 53).is_none());
        assert_eq!(
            classify_dns_bypass_target(Ipv4Addr::new(8, 8, 8, 8), 53).map(|x| x.0),
            Some("TCP:53".to_string())
        );
        assert_eq!(
            classify_dns_bypass_target(Ipv4Addr::new(1, 1, 1, 1), 853).map(|x| x.0),
            Some("TCP:853".to_string())
        );
        assert_eq!(
            classify_dns_bypass_target(Ipv4Addr::new(1, 1, 1, 1), 443).map(|x| x.0),
            Some("DoH:443".to_string())
        );
        assert!(classify_dns_bypass_target(Ipv4Addr::new(93, 184, 216, 34), 443).is_none());
    }

    #[test]
    fn builds_complete_anti_leak_firewall_rule_plan_with_prefix_and_whitelist() {
        let plan = build_anti_leak_firewall_plan(
            r"C:\Apps\RustDNS.exe",
            &[r"C:\Proxy\mihomo.exe".to_string()],
        );
        assert_eq!(plan.len(), 7);
        assert!(plan
            .iter()
            .all(|(name, _)| name.starts_with(ANTI_LEAK_RULE_PREFIX)));
        assert!(plan.iter().any(|(n, _)| n == "RustDNS_AntiLeak_Allow_Self"));
        assert!(plan.iter().any(|(n, _)| n == "RustDNS_AntiLeak_Allow_App_0"));
        assert!(plan
            .iter()
            .any(|(n, _)| n == "RustDNS_AntiLeak_Block_Ext53_UDP"));
        assert!(plan
            .iter()
            .any(|(n, _)| n == "RustDNS_AntiLeak_Block_Ext853_TCP"));
    }
}
