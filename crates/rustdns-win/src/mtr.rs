use serde::Serialize;
use std::{
    net::{Ipv4Addr, ToSocketAddrs},
    ptr::{null, null_mut},
    time::Instant,
};
use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE, NetworkManagement::IpHelper::*};
pub fn resolve(host: &str) -> Result<Ipv4Addr, String> {
    let ip = (host.trim(), 0)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .find_map(|a| match a.ip() {
            std::net::IpAddr::V4(v) => Some(v),
            _ => None,
        })
        .ok_or("未找到 IPv4 地址")?;
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return Err("请使用单播目标".into());
    }
    Ok(ip)
}
#[derive(Serialize, Debug)]
pub struct Echo {
    pub ttl: u8,
    pub ip: Option<Ipv4Addr>,
    pub ms: Option<f64>,
    pub status: u32,
    pub org: String,
}
pub fn echo(dst: Ipv4Addr, ttl: u8, size: u16, df: bool) -> Result<Echo, String> {
    // Synchronous mode, so request/reply storage stays live until the call returns.
    unsafe {
        let handle = IcmpCreateFile();
        if handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let options = IP_OPTION_INFORMATION {
            Ttl: ttl,
            Tos: 0,
            Flags: if df { 2 } else { 0 },
            OptionsSize: 0,
            OptionsData: null_mut(),
        };
        let data = vec![65u8; size as usize];
        let mut buf = vec![0u64; size as usize / 8 + 32];
        let now = Instant::now();
        let count = IcmpSendEcho2(
            handle,
            null_mut(),
            None,
            null(),
            u32::from_ne_bytes(dst.octets()),
            data.as_ptr().cast(),
            size,
            &options,
            buf.as_mut_ptr().cast(),
            (buf.len() * 8) as u32,
            900,
        );
        let err = windows_sys::Win32::Foundation::GetLastError();
        let elapsed = now.elapsed().as_secs_f64() * 1000.;
        IcmpCloseHandle(handle);
        let reply = &*buf.as_ptr().cast::<ICMP_ECHO_REPLY>();
        let status = if count == 0 { err } else { reply.Status };
        let valid = count > 0 && matches!(status, 0 | 11013);
        Ok(Echo {
            ttl,
            status,
            ip: valid.then(|| Ipv4Addr::from(reply.Address.to_ne_bytes())),
            ms: valid.then_some(elapsed),
            org: String::new(),
        })
    }
}
