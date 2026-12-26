//! Driverless Windows Process Attribution for DNS Queries (v3.4.1 Enhanced):
//!
//! 1. **ETW Real-time Consumer (`Microsoft-Windows-DNS-Client`)**:
//!    Subscribes to Event IDs `3006` (Query Initiated), `3008` (Query Completed),
//!    `3018` (Cache Lookup), and `3020` (Query Response) via `ferrisetw` to capture the
//!    *true caller PID* for EVERY Windows app (Steam, Edge, Chrome, VS Code, etc.) — even when
//!    answered by Windows `Dnscache` or when ETW ring buffers flush slightly after the UDP packet!
//! 2. **8s Sliding-Window `DashMap` Correlator + Direct ETW Callback**:
//!    Matches incoming proxy queries by `(domain.to_lowercase(), qtype)` AND streams real app
//!    events directly to `LiveRuntime` for retroactive log backfill and instant App Profiling.
//! 3. **Dual-Stack Direct Socket Fallback (`AF_INET` + `AF_INET6`)**:
//!    Attributes applications connecting directly to `127.0.0.1:53` or `[::1]:53` via
//!    `GetExtendedUdpTable` / `GetExtendedTcpTable`.
//! 4. **Active System-Proxy Client Discovery**:
//!    Discovers browsers/apps (e.g., Chrome, Edge, Electron) routing HTTPS directly through the
//!    active Windows System Proxy port (e.g., Clash Verge `127.0.0.1:7897` / v2rayN `10809`).

use crate::process_info::{is_system_dns_host_process, ProcessCache};
use dashmap::DashMap;
use rustdns_core::models::{EtwTelemetry, ProcessProfile};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SLIDING_WINDOW_MS: u64 = 8000;
const ETW_SESSION_NAME: &str = "RustDNS-ETW-DNS-Client-v3";

pub type EtwEventCallback = Arc<dyn Fn(ProcessProfile, String, u16, u16) + Send + Sync>;

#[derive(Debug, Clone)]
pub struct AttributedProcess {
    pub profile: ProcessProfile,
    pub source: &'static str, // "etw" | "socket"
}

pub struct DnsProcessCorrelator {
    /// Sliding window keyed by `(lowercase_domain_without_trailing_dot, qtype)`.
    /// Also populated under `(domain, 0)` as a wildcard fallback when apps issue A/AAAA/HTTPS together.
    window: DashMap<(String, u16), Vec<(u32, Instant)>>,
    process_cache: Arc<ProcessCache>,
    etw_active: AtomicBool,
    events_captured: AtomicU64,
    etw_matched: AtomicU64,
    socket_matched: AtomicU64,
    status_message: Mutex<String>,
    on_etw_event: Mutex<Option<EtwEventCallback>>,
    #[cfg(windows)]
    trace_handle: Mutex<Option<ferrisetw::trace::UserTrace>>,
}

impl Default for DnsProcessCorrelator {
    fn default() -> Self {
        Self::new()
    }
}

pub fn normalize_domain(domain: &str) -> String {
    domain
        .trim_matches(|c: char| c == '\0' || c == '.' || c.is_whitespace())
        .to_ascii_lowercase()
}

impl DnsProcessCorrelator {
    pub fn new() -> Self {
        Self {
            window: DashMap::new(),
            process_cache: Arc::new(ProcessCache::new()),
            etw_active: AtomicBool::new(false),
            events_captured: AtomicU64::new(0),
            etw_matched: AtomicU64::new(0),
            socket_matched: AtomicU64::new(0),
            status_message: Mutex::new("ETW 进程归因待启动".to_string()),
            on_etw_event: Mutex::new(None),
            #[cfg(windows)]
            trace_handle: Mutex::new(None),
        }
    }

    pub fn set_event_callback(&self, cb: EtwEventCallback) {
        if let Ok(mut guard) = self.on_etw_event.lock() {
            *guard = Some(cb);
        }
    }

    pub fn inc_etw_matched(&self) {
        self.etw_matched.fetch_add(1, Ordering::Relaxed);
    }

    pub fn process_cache(&self) -> Arc<ProcessCache> {
        Arc::clone(&self.process_cache)
    }

    pub fn telemetry(&self) -> EtwTelemetry {
        EtwTelemetry {
            active: self.etw_active.load(Ordering::Relaxed),
            events_captured: self.events_captured.load(Ordering::Relaxed),
            etw_matched: self.etw_matched.load(Ordering::Relaxed),
            socket_matched: self.socket_matched.load(Ordering::Relaxed),
            status_message: self
                .status_message
                .lock()
                .map(|s| s.clone())
                .unwrap_or_default(),
        }
    }

    /// Records a DNS query event from ETW into the 8s sliding window AND notifies the
    /// direct profiling callback for real (non-svchost) application processes.
    pub fn record_etw_event(&self, domain: &str, qtype: u16, pid: u32) {
        self.record_etw_event_with_id(domain, qtype, pid, 3006);
    }

    pub fn record_etw_event_with_id(&self, domain: &str, qtype: u16, pid: u32, event_id: u16) {
        let dom = normalize_domain(domain);
        if dom.is_empty() || pid == 0 {
            return;
        }
        self.events_captured.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let cutoff = now - Duration::from_millis(SLIDING_WINDOW_MS);

        if self.window.len() > 4096 {
            self.window.retain(|_, list| {
                list.retain(|(_, ts)| *ts >= cutoff);
                !list.is_empty()
            });
        }

        for key in [(dom.clone(), qtype), (dom.clone(), 0)] {
            let mut entry = self.window.entry(key).or_default();
            entry.retain(|(_, ts)| *ts >= cutoff);
            if entry.len() >= 16 {
                entry.remove(0);
            }
            entry.push((pid, now));
        }

        // Notify LiveRuntime for direct ETW app profiling & retroactive proxy log backfill!
        let cb_opt = self.on_etw_event.lock().ok().and_then(|g| g.clone());
        if let Some(cb) = cb_opt {
            let profile = self.process_cache.resolve_pid(pid);
            let low = profile.name.to_ascii_lowercase();
            if !is_system_dns_host_process(&profile.name)
                && low != "rust-dns-tool.exe"
                && !low.starts_with("rustdns-v")
            {
                cb(profile, dom, qtype, event_id);
            }
        }
    }

    fn lookup_etw_pid(&self, domain: &str, qtype: u16) -> Option<ProcessProfile> {
        let dom = normalize_domain(domain);
        if dom.is_empty() {
            return None;
        }
        let cutoff = Instant::now() - Duration::from_millis(SLIDING_WINDOW_MS);

        for key in [(dom.clone(), qtype), (dom, 0)] {
            let pids: Vec<u32> = self
                .window
                .get(&key)
                .map(|list| {
                    list.iter()
                        .rev()
                        .filter(|(_, ts)| *ts >= cutoff)
                        .map(|(pid, _)| *pid)
                        .collect()
                })
                .unwrap_or_default();

            if pids.is_empty() {
                continue;
            }

            // Prefer the most recent non-svchost caller PID (the real application!)
            let mut svchost_fallback: Option<ProcessProfile> = None;
            for pid in pids {
                let profile = self.process_cache.resolve_pid(pid);
                if !is_system_dns_host_process(&profile.name) {
                    return Some(profile);
                }
                if svchost_fallback.is_none() {
                    svchost_fallback = Some(profile);
                }
            }
            if let Some(fb) = svchost_fallback {
                return Some(fb);
            }
        }
        None
    }

    /// Dual-path attribution called by `rustdns-proxy` for every incoming DNS request on
    /// `127.0.0.1:53` or `[::1]:53`.
    pub fn attribute_query(
        &self,
        domain: &str,
        qtype: u16,
        peer: SocketAddr,
        is_tcp: bool,
    ) -> Option<AttributedProcess> {
        // Path A: Direct Socket table lookup (instant & exact for Chrome Async DNS / Go / Rust / Games)
        let socket_profile = if peer.ip().is_loopback() {
            resolve_pid_by_local_port(is_tcp, peer.port(), peer.is_ipv6())
                .map(|pid| self.process_cache.resolve_pid(pid))
        } else {
            None
        };

        if let Some(ref sp) = socket_profile {
            if !is_system_dns_host_process(&sp.name) {
                self.socket_matched.fetch_add(1, Ordering::Relaxed);
                return Some(AttributedProcess {
                    profile: sp.clone(),
                    source: "socket",
                });
            }
        }

        // Path B: ETW `Microsoft-Windows-DNS-Client` 3006/3008/3018/3020 sliding-window lookup
        // Resolves the true caller behind Windows `Dnscache` (`svchost.exe`).
        if let Some(etw_prof) = self.lookup_etw_pid(domain, qtype) {
            self.etw_matched.fetch_add(1, Ordering::Relaxed);
            return Some(AttributedProcess {
                profile: etw_prof,
                source: "etw",
            });
        }

        // Fallback: if Socket table only saw svchost.exe and ETW hasn't flushed yet
        // (will be retroactively upgraded by `record_etw_direct_event` when ETW flushes ~50-500ms later!)
        if let Some(sp) = socket_profile {
            self.socket_matched.fetch_add(1, Ordering::Relaxed);
            return Some(AttributedProcess {
                profile: sp,
                source: "socket",
            });
        }

        None
    }

    /// Starts the real-time ETW trace session for `Microsoft-Windows-DNS-Client`.
    /// Requires Administrator privileges; degrades gracefully to Socket-only attribution otherwise.
    pub fn start_etw(self: &Arc<Self>) {
        #[cfg(windows)]
        {
            if self.etw_active.load(Ordering::Relaxed) {
                return;
            }
            use ferrisetw::parser::Parser;
            use ferrisetw::provider::Provider;
            use ferrisetw::schema_locator::SchemaLocator;
            use ferrisetw::trace::{stop_trace_by_name, TraceTrait, UserTrace};
            use ferrisetw::EventRecord;

            let _ = stop_trace_by_name(ETW_SESSION_NAME);

            let correlator = Arc::clone(self);
            let dns_provider = Provider::by_guid(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4du128)
                .add_callback(move |record: &EventRecord, schema_locator: &SchemaLocator| {
                    let eid = record.event_id();
                    // 3006: Query Initiated, 3008: Query Completed, 3018: Cache Lookup, 3020: Query Response
                    if eid != 3006 && eid != 3008 && eid != 3018 && eid != 3020 {
                        return;
                    }
                    let pid = record.process_id();
                    if pid == 0 {
                        return;
                    }
                    if let Ok(schema) = schema_locator.event_schema(record) {
                        let parser = Parser::create(record, &schema);
                        if let Ok(query_name) = parser.try_parse::<String>("QueryName") {
                            let qtype = parser
                                .try_parse::<u32>("QueryType")
                                .map(|v| v as u16)
                                .unwrap_or(0);
                            correlator.record_etw_event_with_id(&query_name, qtype, pid, eid);
                        }
                    }
                })
                .build();

            match UserTrace::new()
                .named(ETW_SESSION_NAME.to_string())
                .enable(dns_provider)
                .start()
            {
                Ok((trace, handle)) => {
                    self.etw_active.store(true, Ordering::Relaxed);
                    if let Ok(mut msg) = self.status_message.lock() {
                        *msg = "ETW Microsoft-Windows-DNS-Client (3006/3008/3018) 实时归因运行中"
                            .to_string();
                    }
                    if let Ok(mut slot) = self.trace_handle.lock() {
                        *slot = Some(trace);
                    }
                    let corr_done = Arc::clone(self);
                    let _ = std::thread::Builder::new()
                        .name("rustdns-etw-dns".to_string())
                        .spawn(move || {
                            let _ = UserTrace::process_from_handle(handle);
                            corr_done.etw_active.store(false, Ordering::Relaxed);
                        });
                }
                Err(err) => {
                    self.etw_active.store(false, Ordering::Relaxed);
                    if let Ok(mut msg) = self.status_message.lock() {
                        *msg = format!(
                            "ETW 启动未生效（已自动降级为 Socket 端口归因）: {:?}",
                            err
                        );
                    }
                }
            }
        }
        #[cfg(not(windows))]
        {
            if let Ok(mut msg) = self.status_message.lock() {
                *msg = "非 Windows 环境，ETW 不可用".to_string();
            }
        }
    }

    pub fn stop_etw(&self) {
        #[cfg(windows)]
        {
            if let Ok(mut slot) = self.trace_handle.lock() {
                if let Some(trace) = slot.take() {
                    let _ = trace.stop();
                }
            }
            let _ = ferrisetw::trace::stop_trace_by_name(ETW_SESSION_NAME);
        }
        self.etw_active.store(false, Ordering::Relaxed);
    }
}

impl Drop for DnsProcessCorrelator {
    fn drop(&mut self) {
        self.stop_etw();
    }
}

/// Parses a local loopback proxy port from a normalized Windows System Proxy URL
/// such as `http://127.0.0.1:7897` or `socks5://localhost:10808`.
pub fn parse_local_proxy_port(proxy_url: &str) -> Option<u16> {
    let stripped = proxy_url
        .trim()
        .strip_prefix("http://")
        .or_else(|| proxy_url.trim().strip_prefix("https://"))
        .or_else(|| proxy_url.trim().strip_prefix("socks5://"))
        .or_else(|| proxy_url.trim().strip_prefix("socks5h://"))
        .unwrap_or(proxy_url.trim());
    let host_port = stripped.split('/').next()?;
    let (host, port_str) = host_port.rsplit_once(':')?;
    let host_low = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if host_low == "127.0.0.1" || host_low == "localhost" || host_low == "::1" {
        port_str.parse::<u16>().ok().filter(|&p| p > 0)
    } else {
        None
    }
}

/// Scans active loopback TCP connections targeting `127.0.0.1:<proxy_port>` (e.g. Chrome/Edge/Steam
/// delegating HTTPS/DNS directly to Clash Verge `127.0.0.1:7897` or v2rayN `127.0.0.1:10809`)
/// so those applications still appear instantaneously in App Networking Profiles!
#[cfg(windows)]
pub fn scan_active_proxy_client_connections(
    proxy_port: u16,
    cache: &ProcessCache,
) -> Vec<ProcessProfile> {
    use std::collections::HashSet;
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let mut out = Vec::new();
    let mut seen_keys = HashSet::new();
    let my_pid = std::process::id();

    unsafe {
        let mut size: u32 = 0;
        let _ = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            0,
        );
        if size == 0 {
            return out;
        }
        let mut buf = vec![0u8; size as usize + 2048];
        let mut cap = buf.len() as u32;
        if GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut _,
            &mut cap,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            0,
        ) != NO_ERROR
        {
            return out;
        }

        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        for row in rows {
            if row.dwOwningPid == 0 || row.dwOwningPid == my_pid {
                continue;
            }
            let rport = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
            if rport != proxy_port {
                continue;
            }
            let rip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
            if !IpAddr::V4(rip).is_loopback() {
                continue;
            }
            let prof = cache.resolve_pid(row.dwOwningPid);
            let low = prof.name.to_ascii_lowercase();
            if is_system_dns_host_process(&prof.name)
                || low.contains("rust-dns-tool")
                || low.contains("rustdns")
                || crate::proxy_coexist::classify_proxy_client_process(&prof.name).is_some()
            {
                continue;
            }
            if seen_keys.insert(prof.process_key.clone()) {
                out.push(prof);
            }
        }
    }
    out
}

#[cfg(not(windows))]
pub fn scan_active_proxy_client_connections(
    _proxy_port: u16,
    _cache: &ProcessCache,
) -> Vec<ProcessProfile> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn resolve_pid_by_local_port(_is_tcp: bool, _local_port: u16, _is_ipv6: bool) -> Option<u32> {
    None
}

#[cfg(windows)]
pub fn resolve_pid_by_local_port(is_tcp: bool, local_port: u16, is_ipv6: bool) -> Option<u32> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
        UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let af = if is_ipv6 { AF_INET6 as u32 } else { AF_INET as u32 };

    unsafe {
        if !is_tcp {
            let mut size: u32 = 0;
            let _ = GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                af,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if size == 0 {
                return None;
            }
            let mut buf = vec![0u8; size as usize + 1024];
            let mut cap = buf.len() as u32;
            let ret = GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut _,
                &mut cap,
                0,
                af,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if ret != NO_ERROR {
                return None;
            }
            if is_ipv6 {
                let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
                let rows =
                    std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {
                    let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    if port == local_port && row.dwOwningPid != 0 {
                        return Some(row.dwOwningPid);
                    }
                }
            } else {
                let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let rows =
                    std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {
                    let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    if port == local_port && row.dwOwningPid != 0 {
                        return Some(row.dwOwningPid);
                    }
                }
            }
            None
        } else {
            let mut size: u32 = 0;
            let _ = GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                af,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if size == 0 {
                return None;
            }
            let mut buf = vec![0u8; size as usize + 1024];
            let mut cap = buf.len() as u32;
            let ret = GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut _,
                &mut cap,
                0,
                af,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if ret != NO_ERROR {
                return None;
            }
            if is_ipv6 {
                let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                let rows =
                    std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {
                    let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    if port == local_port && row.dwOwningPid != 0 {
                        return Some(row.dwOwningPid);
                    }
                }
            } else {
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let rows =
                    std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {
                    let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    if port == local_port && row.dwOwningPid != 0 {
                        return Some(row.dwOwningPid);
                    }
                }
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sliding_window_correlates_etw_events_and_prefers_real_process_pid() {
        let corr = DnsProcessCorrelator::new();
        let my_pid = std::process::id();

        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let cap_c = Arc::clone(&captured);
        corr.set_event_callback(Arc::new(move |_prof, dom, _qt, _eid| {
            cap_c.lock().unwrap().push(dom);
        }));

        // Simulate ETW Event 3006 with trailing NUL and dot
        corr.record_etw_event("WWW.GITHUB.COM.\0", 1, my_pid);
        assert_eq!(captured.lock().unwrap().as_slice(), &["www.github.com"]);

        let peer: SocketAddr = "127.0.0.1:65431".parse().unwrap();
        let attr = corr
            .attribute_query("www.github.com", 1, peer, false)
            .expect("should match ETW sliding window");

        assert_eq!(attr.profile.pid, my_pid);
        assert_eq!(attr.source, "etw");
        assert_eq!(corr.telemetry().events_captured, 1);
        assert_eq!(corr.telemetry().etw_matched, 1);

        // Wildcard qtype fallback when app queries HTTPS (65) shortly after A (1)
        let attr2 = corr
            .attribute_query("www.github.com", 65, peer, false)
            .expect("should match wildcard qtype fallback");
        assert_eq!(attr2.profile.pid, my_pid);

        assert_eq!(parse_local_proxy_port("http://127.0.0.1:7897"), Some(7897));
        assert_eq!(parse_local_proxy_port("socks5://localhost:10808"), Some(10808));
        assert_eq!(parse_local_proxy_port("http://192.168.1.5:7897"), None);
    }
}
