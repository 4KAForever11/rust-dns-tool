use rustdns_core::models::{PortCheckResult, PortConflictInfo, ProxyActiveLock};
use rustdns_core::presets::AppStore;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::PathBuf;

pub fn lock_file_path(store: &AppStore) -> PathBuf {
    store.base_dir.join("proxy_active.lock")
}

pub fn write_active_lock(store: &AppStore, lock: &ProxyActiveLock) -> Result<(), String> {
    fs::create_dir_all(&store.base_dir).map_err(|e| format!("无法创建锁文件目录: {}", e))?;
    let json = serde_json::to_string_pretty(lock)
        .map_err(|e| format!("序列化代理状态锁失败: {}", e))?;
    fs::write(lock_file_path(store), json).map_err(|e| format!("写入 proxy_active.lock 失败: {}", e))
}

pub fn read_active_lock(store: &AppStore) -> Option<ProxyActiveLock> {
    let text = fs::read_to_string(lock_file_path(store)).ok()?;
    serde_json::from_str::<ProxyActiveLock>(&text).ok()
}

pub fn remove_active_lock(store: &AppStore) {
    let p = lock_file_path(store);
    if p.exists() {
        let _ = fs::remove_file(p);
    }
}

pub fn process_conflict_hint(process_name: &str) -> Option<String> {
    let low = process_name.to_ascii_lowercase();
    if low.contains("clash") || low.contains("mihomo") || low.contains("verge") {
        return Some("检测到 Clash / Mihomo 正在接管 53 端口，请先关闭其 DNS 监听或 TUN 模式".to_string());
    }
    if low.contains("sing-box") || low.contains("nekobox") || low.contains("v2ray") {
        return Some("检测到代理内核 (Sing-box / v2ray) 正在占用 53 端口".to_string());
    }
    if low.contains("adguard") {
        return Some("检测到 AdGuard 正在占用 53 端口".to_string());
    }
    if low.contains("svchost") {
        return Some("常见为 Windows Internet 连接共享 (ICS / SharedAccess) 或 DNS Client 服务占用 53 端口".to_string());
    }
    if low.contains("dnscrypt") || low.contains("smartdns") || low.contains("mosdns") {
        return Some("检测到其他本地 DNS 代理软件正在运行".to_string());
    }
    None
}

#[cfg(windows)]
fn resolve_process_name_by_pid(pid: u32) -> String {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return "System Idle Process".to_string();
    }
    if pid == 4 {
        return "System (Kernel)".to_string();
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return format!("PID {} (需管理员权限查看进程名)", pid);
        }
        let mut buf = vec![0u16; 512];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if ok != 0 && size > 0 {
            let full = String::from_utf16_lossy(&buf[..size as usize]);
            if let Some(fname) = std::path::Path::new(&full).file_name().and_then(|s| s.to_str()) {
                return fname.to_string();
            }
            return full;
        }
        format!("PID {}", pid)
    }
}

#[cfg(windows)]
fn find_port_owners_windows(target_port: u16) -> Vec<PortConflictInfo> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPTABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let my_pid = std::process::id();
    let mut conflicts = Vec::new();

    // 1. Inspect UDP listeners via GetExtendedUdpTable
    unsafe {
        let mut size: u32 = 0;
        let _ = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if size > 0 {
            let mut buf = vec![0u8; size as usize + 1024];
            let mut cap = buf.len() as u32;
            let ret = GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut cap,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if ret == NO_ERROR {
                let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let first = table.table.as_ptr();
                for i in 0..count {
                    let row = &*first.add(i);
                    let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    let ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                    if port == target_port
                        && (ip.is_unspecified() || ip.is_loopback())
                        && row.dwOwningPid != my_pid
                    {
                        let pname = resolve_process_name_by_pid(row.dwOwningPid);
                        let hint = process_conflict_hint(&pname);
                        conflicts.push(PortConflictInfo {
                            protocol: "UDP".to_string(),
                            local_addr: ip.to_string(),
                            port,
                            pid: row.dwOwningPid,
                            process_name: pname,
                            hint,
                        });
                    }
                }
            }
        }

        // 2. Inspect TCP listeners via GetExtendedTcpTable
        let mut tcp_size: u32 = 0;
        let ret0 = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut tcp_size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        );
        if (ret0 == ERROR_INSUFFICIENT_BUFFER || ret0 == NO_ERROR) && tcp_size > 0 {
            let mut buf = vec![0u8; tcp_size as usize + 1024];
            let mut cap = buf.len() as u32;
            let ret = GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut cap,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            );
            if ret == NO_ERROR {
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let first = table.table.as_ptr();
                for i in 0..count {
                    let row = &*first.add(i);
                    let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    let ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                    if port == target_port
                        && (ip.is_unspecified() || ip.is_loopback())
                        && row.dwOwningPid != my_pid
                    {
                        let pname = resolve_process_name_by_pid(row.dwOwningPid);
                        let hint = process_conflict_hint(&pname);
                        conflicts.push(PortConflictInfo {
                            protocol: "TCP".to_string(),
                            local_addr: ip.to_string(),
                            port,
                            pid: row.dwOwningPid,
                            process_name: pname,
                            hint,
                        });
                    }
                }
            }
        }
    }

    conflicts
}

#[cfg(not(windows))]
fn find_port_owners_windows(_target_port: u16) -> Vec<PortConflictInfo> {
    Vec::new()
}

/// Pre-flight check on `127.0.0.1:<port>` (UDP + TCP).
/// Identifies exact occupying process names via Win32 `GetExtendedUdpTable` / `GetExtendedTcpTable`,
/// including wildcard `0.0.0.0:<port>` listeners that Windows would otherwise let `127.0.0.1` shadow silently.
pub fn check_port_availability(port: u16) -> PortCheckResult {
    let mut conflicts = find_port_owners_windows(port);
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let udp_err = UdpSocket::bind(addr).err();
    let tcp_err = TcpListener::bind(addr).err();

    if udp_err.is_none() && tcp_err.is_none() && conflicts.is_empty() {
        return PortCheckResult {
            available: true,
            conflicts: Vec::new(),
            message: format!("127.0.0.1:{} (UDP/TCP) 空闲可用，可安全启动本地 DNS 代理", port),
        };
    }

    if conflicts.is_empty() {
        if let Some(e) = udp_err {
            conflicts.push(PortConflictInfo {
                protocol: "UDP".to_string(),
                local_addr: "127.0.0.1".to_string(),
                port,
                pid: 0,
                process_name: format!("未知进程 ({})", e),
                hint: Some("请以管理员身份运行以识别占用进程或解除系统服务占用".to_string()),
            });
        }
        if let Some(e) = tcp_err {
            conflicts.push(PortConflictInfo {
                protocol: "TCP".to_string(),
                local_addr: "127.0.0.1".to_string(),
                port,
                pid: 0,
                process_name: format!("未知进程 ({})", e),
                hint: None,
            });
        }
    }

    let summary = conflicts
        .iter()
        .map(|c| format!("{} {} (PID {})", c.protocol, c.process_name, c.pid))
        .collect::<Vec<_>>()
        .join("；");

    PortCheckResult {
        available: false,
        conflicts,
        message: format!(
            "端口 {} 已被占用（{}），为防止断网已阻止切换系统 DNS",
            port, summary
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_common_port53_conflict_hints_and_lockfile_roundtrip() {
        assert!(process_conflict_hint("mihomo-win64.exe").unwrap().contains("Clash"));
        assert!(process_conflict_hint("svchost.exe").unwrap().contains("ICS"));
        assert!(process_conflict_hint("AdGuardSvc.exe").unwrap().contains("AdGuard"));

        let dir = std::env::temp_dir().join(format!("rustdns_lock_{}", rand::random::<u32>()));
        let store = AppStore::new(dir.clone());
        let lock = ProxyActiveLock {
            adapter_name: "以太网".to_string(),
            adapter_guid: "{TEST}".to_string(),
            snapshot_id: "snap-123".to_string(),
            dhcp_upstream: Some("192.168.1.1".to_string()),
            started_at: "2026-12-26T12:00:00Z".to_string(),
            pid: 99999,
        };
        write_active_lock(&store, &lock).unwrap();
        let loaded = read_active_lock(&store).unwrap();
        assert_eq!(loaded.snapshot_id, "snap-123");
        remove_active_lock(&store);
        assert!(read_active_lock(&store).is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
