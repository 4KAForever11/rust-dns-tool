//! Driverless Windows Process Attribution for DNS Queries:
//!
//! 1. **ETW Real-time Consumer (`Microsoft-Windows-DNS-Client`)**:
//!    Subscribes to Event ID `3006` (DNS Query Initiated) & `3008` (DNS Query Completed)
//!    via `ferrisetw` to capture the *true caller PID* before Windows `Dnscache` (`svchost.exe`)
//!    forwards the query to `127.0.0.1:53`.
//! 2. **1.5s Sliding-Window `DashMap` Correlator**:
//!    Matches incoming proxy queries by `(domain.to_lowercase(), qtype)` (with wildcard qtype
//!    fallback) in sub-millisecond time.
//! 3. **Direct Socket Fallback (`GetExtendedUdpTable` / `GetExtendedTcpTable`)**:
//!    Attributes applications that bypass `Dnscache` and open raw UDP/TCP sockets directly
//!    to `127.0.0.1:53` (Chrome Async DNS, Go/Rust binaries, game engines).

use crate::process_info::{is_system_dns_host_process, ProcessCache};
use dashmap::DashMap;
use rustdns_core::models::{EtwTelemetry, ProcessProfile};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SLIDING_WINDOW_MS: u64 = 1500;
const ETW_SESSION_NAME: &str = "RustDNS-ETW-DNS-Client-v3";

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
    #[cfg(windows)]
    trace_handle: Mutex<Option<ferrisetw::trace::UserTrace>>,
}

impl Default for DnsProcessCorrelator {
    fn default() -> Self {
        Self::new()
    }
}

fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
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
            #[cfg(windows)]
            trace_handle: Mutex::new(None),
        }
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

    /// Records a DNS query initiated/completed event from ETW into the 1.5s sliding window.
    pub fn record_etw_event(&self, domain: &str, qtype: u16, pid: u32) {
        let dom = normalize_domain(domain);
        if dom.is_empty() || pid == 0 {
            return;
        }
        self.events_captured.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let cutoff = now - Duration::from_millis(SLIDING_WINDOW_MS);

        // Opportunistic periodic pruning to keep memory strictly bounded
        if self.window.len() > 4096 {
            self.window.retain(|_, list| {
                list.retain(|(_, ts)| *ts >= cutoff);
                !list.is_empty()
            });
        }

        for key in [(dom.clone(), qtype), (dom, 0)] {
            let mut entry = self.window.entry(key).or_default();
            entry.retain(|(_, ts)| *ts >= cutoff);
            if entry.len() >= 12 {
                entry.remove(0);
            }
            entry.push((pid, now));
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

    /// Dual-path attribution called by `rustdns-proxy` for every incoming DNS request on `127.0.0.1:53`.
    pub fn attribute_query(
        &self,
        domain: &str,
        qtype: u16,
        peer: SocketAddr,
        is_tcp: bool,
    ) -> Option<AttributedProcess> {
        // Path A: Direct Socket table lookup (instant & exact for Chrome Async DNS / Go / Rust / Games)
        let socket_profile = if peer.ip().is_loopback() {
            resolve_pid_by_local_port(is_tcp, peer.port())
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

        // Path B: ETW `Microsoft-Windows-DNS-Client` 3006/3008 sliding-window lookup
        // Resolves the true caller behind Windows `Dnscache` (`svchost.exe`).
        if let Some(etw_prof) = self.lookup_etw_pid(domain, qtype) {
            self.etw_matched.fetch_add(1, Ordering::Relaxed);
            return Some(AttributedProcess {
                profile: etw_prof,
                source: "etw",
            });
        }

        // Fallback: if Socket table only saw svchost.exe and ETW had no event (e.g. non-admin)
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

            // Clean any stale ETW session left behind by a previous abnormal exit
            let _ = stop_trace_by_name(ETW_SESSION_NAME);

            let correlator = Arc::clone(self);
            let dns_provider = Provider::by_guid(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4du128)
                .add_callback(move |record: &EventRecord, schema_locator: &SchemaLocator| {
                    let eid = record.event_id();
                    if eid != 3006 && eid != 3008 {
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
                            correlator.record_etw_event(&query_name, qtype, pid);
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
                        *msg = "ETW Microsoft-Windows-DNS-Client 实时归因运行中".to_string();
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

#[cfg(not(windows))]
pub fn resolve_pid_by_local_port(_is_tcp: bool, _local_port: u16) -> Option<u32> {
    None
}

#[cfg(windows)]
pub fn resolve_pid_by_local_port(is_tcp: bool, local_port: u16) -> Option<u32> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPTABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    unsafe {
        if !is_tcp {
            let mut size: u32 = 0;
            let _ = GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if size == 0 {
                return None;
            }
            let mut buf = vec![0u8; size as usize];
            let ret = GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut _,
                &mut size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if ret != NO_ERROR {
                return None;
            }
            let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
            let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
            for row in rows {
                let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                if port == local_port && row.dwOwningPid != 0 {
                    return Some(row.dwOwningPid);
                }
            }
            None
        } else {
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
                return None;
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
                return None;
            }
            let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
            for row in rows {
                let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                if port == local_port && row.dwOwningPid != 0 {
                    return Some(row.dwOwningPid);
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

        // Simulate ETW Event 3006 for www.github.com (type A = 1)
        corr.record_etw_event("WWW.GITHUB.COM.", 1, my_pid);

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
    }
}
