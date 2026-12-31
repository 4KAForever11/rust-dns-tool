//! User-mode WFP sessions and lazy, offline GeoIP. No DNS/runtime dependencies.
use maxminddb::{geoip2::Asn, Reader};
use serde::Deserialize;
use std::{
    collections::HashSet,
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    NetworkManagement::{IpHelper::*, WindowsFilteringPlatform::*},
    Networking::WinSock::{AF_INET, AF_INET6},
};

type Database = Reader<Vec<u8>>;
pub struct Geo {
    country: Database,
    pub asn: Database,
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
    pub fn load() -> Result<Self, String> {
        fn db(bytes: &[u8]) -> Result<Database, String> {
            let mut data = Vec::new();
            flate2::read::GzDecoder::new(bytes)
                .read_to_end(&mut data)
                .map_err(|e| e.to_string())?;
            Reader::from_source(data).map_err(|e| e.to_string())
        }
        Ok(Self {
            country: db(include_bytes!("../../../src-tauri/geo/country.mmdb.gz"))?,
            asn: db(include_bytes!("../../../src-tauri/geo/asn.mmdb.gz"))?,
        })
    }
    pub fn region(&self, ip: IpAddr) -> Option<String> {
        self.country.lookup::<Country>(ip).ok()?.country?.iso_code
    }
    pub fn ranges(&self, target: &str) -> Result<Vec<(IpAddr, u8)>, String> {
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

pub struct Session(usize);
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
    pub fn open(path: &str, nets: &[(IpAddr, u8)]) -> Result<Self, String> {
        if path.contains('\0')
            || nets
                .iter()
                .any(|(ip, bits)| *bits > if ip.is_ipv4() { 32 } else { 128 })
        {
            return Err("无效的进程路径或地址前缀".into());
        }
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

pub fn tcp() -> Result<Vec<(u32, IpAddr, u16)>, String> {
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
mod complement;
pub use complement::unresolved_ranges;
