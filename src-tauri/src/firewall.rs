//! On-demand, process-scoped WFP rules. Each rule owns its dynamic session.
use maxminddb::{geoip2::Asn, Reader};
use rustdns_win::process_info::ProcessCache;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr::{null, null_mut},
    sync::{Arc, Mutex},
};
use windows_sys::Win32::{
    NetworkManagement::{IpHelper::*, WindowsFilteringPlatform::*},
    Networking::WinSock::{AF_INET, AF_INET6},
};

type Database = Reader<Vec<u8>>;
pub(crate) struct Geo {
    country: Database,
    pub(crate) asn: Database,
}
#[derive(Deserialize)]
struct Country {
    country: Option<Code>,
}
#[derive(Deserialize)]
struct Code {
    iso_code: Option<String>,
}
impl Geo {
    pub(crate) fn load() -> Result<Self, String> {
        fn db(bytes: &[u8]) -> Result<Database, String> {
            let mut data = Vec::new();
            flate2::read::GzDecoder::new(bytes)
                .read_to_end(&mut data)
                .map_err(|e| e.to_string())?;
            Reader::from_source(data).map_err(|e| e.to_string())
        }
        Ok(Self {
            country: db(include_bytes!("../geo/country.mmdb.gz"))?,
            asn: db(include_bytes!("../geo/asn.mmdb.gz"))?,
        })
    }
    fn region(&self, ip: IpAddr) -> Option<String> {
        self.country.lookup::<Country>(ip).ok()?.country?.iso_code
    }
    fn ranges(&self, target: &str) -> Result<Vec<(IpAddr, u8)>, String> {
        let mut ranges = Vec::new();
        if let Ok(ip) = target.parse::<IpAddr>() {
            if ip.is_loopback() || ip.is_unspecified() {
                return Err("不支持回环或未指定地址".into());
            }
            return Ok(vec![(ip, if ip.is_ipv4() { 32 } else { 128 })]);
        }
        let asn = target
            .strip_prefix("AS")
            .and_then(|n| n.parse::<u32>().ok());
        // A v6 tree also contains IPv4 records under ::/96.
        let mut push = |ip: IpAddr, prefix: u8| -> Result<(), String> {
            let net = match ip {
                IpAddr::V6(v) if u128::from(v) <= u32::MAX as u128 && prefix >= 96 => (
                    IpAddr::V4(Ipv4Addr::from(u128::from(v) as u32)),
                    prefix - 96,
                ),
                _ => (ip, prefix),
            };
            if ranges.len() >= 4096 {
                return Err(
                    "该范围超过 4096 个网段，请改选较小的 ASN 或单个 IP。未应用任何部分规则。"
                        .into(),
                );
            }
            ranges.push(net);
            Ok(())
        };
        if let Some(number) = asn {
            for item in self
                .asn
                .within::<Asn>("::/0".parse().unwrap())
                .map_err(|e| e.to_string())?
            {
                let item = item.map_err(|e| e.to_string())?;
                if item.info.autonomous_system_number == Some(number) {
                    push(item.ip_net.network(), item.ip_net.prefix())?
                }
            }
        } else if target.len() == 2 && target.bytes().all(|c| c.is_ascii_uppercase()) {
            for item in self
                .country
                .within::<Country>("::/0".parse().unwrap())
                .map_err(|e| e.to_string())?
            {
                let item = item.map_err(|e| e.to_string())?;
                if item.info.country.and_then(|c| c.iso_code).as_deref() == Some(target) {
                    push(item.ip_net.network(), item.ip_net.prefix())?
                }
            }
        }
        if ranges.is_empty() {
            return Err("离线库中未找到对应的国家代码或 ASN".into());
        }
        Ok(ranges)
    }
}

pub(crate) struct Session(usize);
impl Drop for Session {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.0 as _);
        }
    }
}
struct AppId(*mut FWP_BYTE_BLOB);
impl Drop for AppId {
    fn drop(&mut self) {
        unsafe { FwpmFreeMemory0((&mut self.0 as *mut *mut FWP_BYTE_BLOB).cast()) }
    }
}
fn check(code: u32) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!(
            "WFP 操作失败 0x{code:08X} · {}",
            std::io::Error::from_raw_os_error(code as i32)
        ))
    }
}
impl Session {
    pub(crate) fn open(path: &str, nets: &[(IpAddr, u8)]) -> Result<Self, String> {
        let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<_>>();
        let mut name = wide("RustDNS · 出站防火墙");
        let file = wide(path);
        // All raw buffers outlive the synchronous WFP calls. On any failure closing
        // the dynamic session rolls back even an unfinished transaction.
        unsafe {
            let mut id = null_mut();
            check(FwpmGetAppIdFromFileName0(file.as_ptr(), &mut id))?;
            let id = AppId(id);
            let mut config: FWPM_SESSION0 = std::mem::zeroed();
            config.flags = FWPM_SESSION_FLAG_DYNAMIC;
            config.displayData.name = name.as_mut_ptr();
            config.txnWaitTimeoutInMSec = 5000;
            let mut handle = null_mut();
            check(FwpmEngineOpen0(null(), 10, null(), &config, &mut handle))?;
            let session = Session(handle as usize);
            check(FwpmTransactionBegin0(handle, 0))?;
            let mut conditions: [FWPM_FILTER_CONDITION0; 2] = std::mem::zeroed();
            conditions[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
            conditions[0].matchType = FWP_MATCH_EQUAL;
            conditions[0].conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
            conditions[0].conditionValue.Anonymous.byteBlob = id.0;
            conditions[1].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            conditions[1].matchType = FWP_MATCH_EQUAL;
            let mut f: FWPM_FILTER0 = std::mem::zeroed();
            f.displayData.name = name.as_mut_ptr();
            f.subLayerKey = FWPM_SUBLAYER_UNIVERSAL;
            f.action.r#type = FWP_ACTION_BLOCK;
            f.filterCondition = conditions.as_mut_ptr();
            f.numFilterConditions = if nets.is_empty() { 1 } else { 2 };
            if nets.is_empty() {
                for layer in [
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                ] {
                    f.layerKey = layer;
                    check(FwpmFilterAdd0(handle, &f, null_mut(), null_mut()))?;
                }
            } else {
                for &(ip, bits) in nets {
                    let mut v4;
                    let mut v6;
                    let value = &mut conditions[1].conditionValue;
                    match ip {
                        IpAddr::V4(ip) => {
                            f.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
                            v4 = FWP_V4_ADDR_AND_MASK {
                                addr: u32::from(ip),
                                mask: u32::MAX.checked_shl(32 - bits as u32).unwrap_or(0),
                            };
                            value.r#type = FWP_V4_ADDR_MASK;
                            value.Anonymous.v4AddrMask = &mut v4;
                        }
                        IpAddr::V6(ip) => {
                            f.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
                            v6 = FWP_V6_ADDR_AND_MASK {
                                addr: ip.octets(),
                                prefixLength: bits,
                            };
                            value.r#type = FWP_V6_ADDR_MASK;
                            value.Anonymous.v6AddrMask = &mut v6;
                        }
                    }
                    check(FwpmFilterAdd0(handle, &f, null_mut(), null_mut()))?;
                }
            }
            check(FwpmTransactionCommit0(handle))?;
            Ok(session)
        }
    }
}

#[derive(Clone, Serialize)]
pub struct Connection {
    pub(crate) pid: u32,
    pub(crate) instance: String,
    pub(crate) path: String,
    pub(crate) signed: bool,
    pub(crate) ip: IpAddr,
    pub(crate) port: u16,
    pub(crate) country: Option<String>,
    pub(crate) asn: Option<u32>,
    pub(crate) org: String,
    pub(crate) domain: Option<String>,
}
fn tcp() -> Result<Vec<(u32, IpAddr, u16)>, String> {
    let mut out = Vec::new();
    for family in [AF_INET, AF_INET6] {
        let mut size = 0;
        let mut buf = Vec::<u32>::new();
        loop {
            let code = unsafe {
                GetExtendedTcpTable(
                    if buf.is_empty() {
                        null_mut()
                    } else {
                        buf.as_mut_ptr().cast()
                    },
                    &mut size,
                    0,
                    family as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if code == 122 && size > 0 && size < 64 * 1024 * 1024 {
                buf.resize((size as usize).div_ceil(4), 0);
                continue;
            }
            if code != 0 {
                return Err(std::io::Error::from_raw_os_error(code as i32).to_string());
            }
            break;
        }
        let mut rows = Vec::new();
        for n in 0..buf[0] as usize {
            // Both owner-PID row structures are DWORD aligned, after the count.
            macro_rules! row {
                ($ty:ty) => {{
                    let offset = 1 + n * std::mem::size_of::<$ty>() / 4;
                    if offset + std::mem::size_of::<$ty>() / 4 > buf.len() {
                        return Err("TCP 表长度异常".into());
                    }
                    unsafe { &*buf.as_ptr().add(offset).cast::<$ty>() }
                }};
            }
            rows.push(if family == AF_INET {
                let r = row!(MIB_TCPROW_OWNER_PID);
                (
                    r.dwOwningPid,
                    r.dwState,
                    r.dwLocalPort,
                    IpAddr::V4(Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes())),
                    r.dwRemotePort,
                )
            } else {
                let r = row!(MIB_TCP6ROW_OWNER_PID);
                (
                    r.dwOwningPid,
                    r.dwState,
                    r.dwLocalPort,
                    IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)),
                    r.dwRemotePort,
                )
            });
        }
        let listeners: HashSet<_> = rows
            .iter()
            .filter(|r| r.1 == 2)
            .map(|r| (r.0, r.2))
            .collect();
        for (pid, state, local, ip, port) in rows {
            if (state == 3 || state == 5)
                && pid > 4
                && pid != std::process::id()
                && !listeners.contains(&(pid, local))
                && !ip.is_loopback()
                && !ip.is_unspecified()
            {
                out.push((pid, ip, u16::from_be(port as u16)))
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

#[derive(Default)]
pub struct Firewall {
    monitor: Mutex<Option<Arc<(Geo, ProcessCache)>>>,
    sessions: Mutex<HashMap<(String, String), Session>>,
}
impl Firewall {
    fn monitor(&self) -> Result<Arc<(Geo, ProcessCache)>, String> {
        let mut m = self.monitor.lock().map_err(|e| e.to_string())?;
        if m.is_none() {
            *m = Some(Arc::new((Geo::load()?, ProcessCache::new())))
        }
        Ok(m.as_ref().unwrap().clone())
    }

    pub fn memory_state(&self) -> (bool, usize) {
        let loaded = self.monitor.lock().map(|g| g.is_some()).unwrap_or(false);
        let rules = self.sessions.lock().map(|g| g.len()).unwrap_or(0);
        (loaded, rules)
    }

    pub fn release_idle_cache(&self) -> bool {
        let has_rules = self
            .sessions
            .lock()
            .map(|g| !g.is_empty())
            .unwrap_or(false);
        if has_rules {
            return false;
        }
        self.monitor
            .lock()
            .map(|mut g| g.take().is_some())
            .unwrap_or(false)
    }
}
#[tauri::command]
pub async fn fw_reset(fw: tauri::State<'_, Arc<Firewall>>) -> Result<(), String> {
    let fw = fw.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        fw.sessions.lock().map_err(|e| e.to_string())?.clear();
        fw.monitor.lock().map_err(|e| e.to_string())?.take();
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())?
}
#[tauri::command]
pub async fn fw_rule(
    fw: tauri::State<'_, Arc<Firewall>>,
    path: String,
    target: String,
    add: bool,
) -> Result<usize, String> {
    let fw = fw.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let key = (path.to_lowercase(), target.clone());
        let mut sessions = fw.sessions.lock().map_err(|e| e.to_string())?;
        if !add {
            sessions.remove(&key);
            return Ok(0);
        }
        if !crate::windows_net::is_admin() {
            return Err("应用拦截规则需要管理员权限".into());
        }
        if sessions.contains_key(&key) {
            return Ok(0);
        }
        if sessions.len() >= 128 {
            return Err("已达到 128 条活动规则上限".into());
        }
        let p = std::path::Path::new(&path);
        if path.contains('\0')
            || !p.is_absolute()
            || path.as_bytes().get(1) != Some(&b':')
            || !key.0.ends_with(".exe")
            || !p.is_file()
        {
            return Err("请选择存在的本地 EXE 完整路径".into());
        }
        if p.canonicalize().ok() == std::env::current_exe().and_then(std::fs::canonicalize).ok() {
            return Err("无法拦截 RustDNS 自身".into());
        }
        let nets = if target == "*" {
            vec![]
        } else {
            fw.monitor()?.0.ranges(&target)?
        };
        let session = Session::open(&path, &nets)?;
        sessions.insert(key, session);
        Ok(if nets.is_empty() { 2 } else { nets.len() })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn fw_scan(
    fw: tauri::State<'_, Arc<Firewall>>,
    state: tauri::State<'_, crate::AppState>,
) -> Result<Vec<Connection>, String> {
    let fw = fw.inner().clone();
    let proxy = state.local_proxy.clone();
    tauri::async_runtime::spawn_blocking(move || scan(&fw, &proxy, true))
        .await
        .map_err(|e| e.to_string())?
}

pub(crate) fn scan(
    fw: &Firewall,
    proxy: &rustdns_proxy::LocalProxyManager,
    resolve_domains: bool,
) -> Result<Vec<Connection>, String> {
    let rows = tcp()?;
    let monitor = fw.monitor()?;
    let (db, cache) = monitor.as_ref();
    let mut domains = HashMap::new();
    if resolve_domains && proxy.is_running() {
        for log in proxy.get_logs().into_iter().take(2000) {
            if !chrono::DateTime::parse_from_rfc3339(&log.timestamp).is_ok_and(|t| {
                (0..=600).contains(&(chrono::Utc::now().timestamp() - t.timestamp()))
            }) {
                continue;
            }
            for answer in log.answers {
                if let Ok(ip) = answer.parse::<IpAddr>() {
                    domains.entry(ip).or_insert_with(|| log.domain.clone());
                }
            }
        }
    }
    let mut out = Vec::new();
    let mut profiles = HashMap::new();
    for (pid, ip, port) in rows {
        let p = profiles
            .entry(pid)
            .or_insert_with(|| cache.resolve_pid(pid));
        let Some(path) = p.exe_path.as_ref() else {
            continue;
        };
        let a = db.asn.lookup::<Asn>(ip).ok();
        out.push(Connection {
            pid,
            path: path.clone(),
            instance: format!("{}-{}", pid, p.creation_time),
            signed: p.signed,
            ip,
            port,
            country: db.region(ip),
            asn: a.as_ref().and_then(|v| v.autonomous_system_number),
            org: a
                .and_then(|v| v.autonomous_system_organization)
                .unwrap_or_default()
                .to_string(),
            domain: domains.get(&ip).cloned(),
        })
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn embedded_ranges() {
        let geo = Geo::load().unwrap();
        let ip = "8.8.8.8".parse().unwrap();
        assert!(geo.region(ip).is_some());
        assert_eq!(
            geo.asn.lookup::<Asn>(ip).unwrap().autonomous_system_number,
            Some(15169)
        );
        assert_eq!(geo.ranges("1.1.1.1").unwrap()[0].1, 32);
        assert_eq!(geo.ranges("2606:4700:4700::1111").unwrap()[0].1, 128);
        assert!(geo.ranges("127.0.0.1").is_err());
        assert!(geo.ranges("AS_NOT_VALID").is_err());
        assert!(geo.ranges("LI").unwrap().iter().any(|v| v.0.is_ipv4()));
        assert!(geo
            .ranges("AS15169")
            .unwrap()
            .iter()
            .any(|(net, bits)| match net {
                IpAddr::V4(v) => (u32::from(*v) ^ 0x08080808).leading_zeros() >= *bits as u32,
                _ => false,
            }));
    }
    #[test]
    fn live_socket_table() {
        let rows = tcp().unwrap();
        eprintln!("{} TCP endpoints", rows.len());
        assert!(rows.iter().all(|r| !r.1.is_loopback() && r.2 != 0));
    }
    // Run in isolation so the dynamic rule cannot affect other tests.
    #[test]
    #[ignore = "requires elevated Windows token and an isolated test executable"]
    fn elevated_loopback() {
        use std::net::{TcpListener, TcpStream};
        use std::time::Duration;
        assert!(crate::windows_net::is_admin());
        let path = std::env::current_exe().unwrap();
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(address).unwrap();
            let addr = listener.local_addr().unwrap();
            let connect = || TcpStream::connect_timeout(&addr, Duration::from_secs(2));
            drop(connect().unwrap());
            for targets in [
                vec![],
                vec![(addr.ip(), if addr.is_ipv4() { 32 } else { 128 })],
            ] {
                let session = Session::open(path.to_str().unwrap(), &targets).unwrap();
                let err = connect().expect_err("expected WFP block");
                assert_eq!(err.raw_os_error(), Some(10013));
                drop(session);
                drop(connect().unwrap());
            }
        }
    }

    #[test]
    fn dynamic_session() {
        let path = std::env::current_exe().unwrap();
        let result = Session::open(path.to_str().unwrap(), &[]);
        if crate::windows_net::is_admin() {
            assert!(result.is_ok());
            drop(result);
            Session::open(
                path.to_str().unwrap(),
                &[
                    ("192.0.2.1".parse().unwrap(), 32),
                    ("2001:db8::1".parse().unwrap(), 128),
                ],
            )
            .unwrap();
        } else {
            assert!(result.is_err())
        }
    }
}
