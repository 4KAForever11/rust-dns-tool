use crate::models::{DnsRecordItem, RecordType};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

const EDNS0_UDP_PAYLOAD_SIZE: u16 = 1232;

#[derive(Debug, Error)]
pub enum DnsProtoError {
    #[error("无效域名: {0}")]
    InvalidDomain(String),
    #[error("无效 ECS 子网 (期望如 202.96.128.0/24): {0}")]
    InvalidEcs(String),
    #[error("响应报文过短或格式损坏: {0}")]
    MalformedPacket(String),
    #[error("事务 ID 不匹配: 期望 {expected:#06x}, 实际 {actual:#06x}")]
    TxidMismatch { expected: u16, actual: u16 },
    #[error("网络超时")]
    Timeout,
    #[error("TLS/QUIC 错误: {0}")]
    Tls(String),
    #[error("网络错误: {0}")]
    Network(String),
}

#[derive(Debug, Clone)]
pub struct ParsedDnsResponse {
    pub txid: u16,
    pub rcode: u8,
    pub rcode_name: String,
    pub truncated: bool,
    pub records: Vec<DnsRecordItem>,
}

pub fn rcode_to_name(rcode: u8) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        _ => "UNKNOWN",
    }
}

pub fn is_polluted_or_bogon_ip(ip_str: &str) -> bool {
    let Ok(ip) = ip_str.trim().parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // Benchmark/fake-IP range (Clash/GFW)
                || (o[0] == 100 && (o[1] & 0xC0) == 64) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_loopback(),
    }
}

pub fn ip_to_ptr_domain(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut nibbles = Vec::with_capacity(32);
            for byte in v6.octets().iter().rev() {
                nibbles.push(format!("{:x}", byte & 0x0f));
                nibbles.push(format!("{:x}", (byte >> 4) & 0x0f));
            }
            format!("{}.ip6.arpa", nibbles.join("."))
        }
    }
}

pub fn normalize_query_domain(domain: &str, qtype: RecordType) -> Result<String, DnsProtoError> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(DnsProtoError::InvalidDomain(domain.to_string()));
    }

    if qtype == RecordType::Ptr {
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(ip_to_ptr_domain(ip));
        }
    }

    let ascii = if trimmed.is_ascii() {
        trimmed.to_string()
    } else {
        idna::domain_to_ascii(trimmed)
            .map_err(|_| DnsProtoError::InvalidDomain(domain.to_string()))?
    };

    if ascii.is_empty() || ascii.len() > 253 {
        return Err(DnsProtoError::InvalidDomain(domain.to_string()));
    }
    for label in ascii.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(DnsProtoError::InvalidDomain(domain.to_string()));
        }
    }
    Ok(ascii)
}

/// Encodes an RFC 7871 EDNS Client Subnet (ECS) option payload (code=8) for OPT RDATA.
pub fn encode_ecs_option(cidr: &str) -> Result<Vec<u8>, DnsProtoError> {
    let trimmed = cidr.trim();
    let (ip_part, prefix_opt) = match trimmed.split_once('/') {
        Some((ip_s, p_s)) => (ip_s.trim(), Some(p_s.trim())),
        None => (trimmed, None),
    };
    let ip: IpAddr = ip_part
        .parse()
        .map_err(|_| DnsProtoError::InvalidEcs(cidr.to_string()))?;

    let (family, max_bits, full_bytes): (u16, u8, Vec<u8>) = match ip {
        IpAddr::V4(v4) => (1, 32, v4.octets().to_vec()),
        IpAddr::V6(v6) => (2, 128, v6.octets().to_vec()),
    };

    let prefix_len: u8 = match prefix_opt {
        Some(p_s) => p_s
            .parse::<u8>()
            .map_err(|_| DnsProtoError::InvalidEcs(cidr.to_string()))?,
        None => if family == 1 { 24 } else { 56 },
    };
    if prefix_len > max_bits {
        return Err(DnsProtoError::InvalidEcs(cidr.to_string()));
    }

    let addr_byte_len = (prefix_len as usize).div_ceil(8);
    let mut addr_bytes = full_bytes[..addr_byte_len].to_vec();
    let rem_bits = prefix_len % 8;
    if rem_bits != 0 && !addr_bytes.is_empty() {
        let mask = !((1u8 << (8 - rem_bits)) - 1);
        if let Some(last) = addr_bytes.last_mut() {
            *last &= mask;
        }
    }

    let option_len = (4 + addr_bytes.len()) as u16;
    let mut opt = Vec::with_capacity(4 + option_len as usize);
    opt.extend_from_slice(&8u16.to_be_bytes()); // OPTION-CODE = 8 (ECS)
    opt.extend_from_slice(&option_len.to_be_bytes());
    opt.extend_from_slice(&family.to_be_bytes());
    opt.push(prefix_len);
    opt.push(0); // SCOPE PREFIX-LENGTH = 0 in queries
    opt.extend_from_slice(&addr_bytes);
    Ok(opt)
}

pub fn build_dns_query(
    txid: u16,
    domain: &str,
    qtype: RecordType,
) -> Result<Vec<u8>, DnsProtoError> {
    build_dns_query_with_ecs(txid, domain, qtype, None)
}

pub fn build_dns_query_with_ecs(
    txid: u16,
    domain: &str,
    qtype: RecordType,
    ecs_cidr: Option<&str>,
) -> Result<Vec<u8>, DnsProtoError> {
    let normalized = normalize_query_domain(domain, qtype)?;
    let opt_rdata = match ecs_cidr.map(str::trim).filter(|s| !s.is_empty()) {
        Some(cidr) => encode_ecs_option(cidr)?,
        None => Vec::new(),
    };

    let mut buf = Vec::with_capacity(80 + opt_rdata.len());
    buf.extend_from_slice(&txid.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    buf.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1 (EDNS0 OPT)

    for label in normalized.split('.') {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);

    buf.extend_from_slice(&qtype.qtype_code().to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN

    // RFC 6891 EDNS0 OPT record (+ optional RFC 7871 ECS RDATA)
    buf.push(0x00);
    buf.extend_from_slice(&41u16.to_be_bytes());
    buf.extend_from_slice(&EDNS0_UDP_PAYLOAD_SIZE.to_be_bytes());
    buf.extend_from_slice(&0u32.to_be_bytes());
    buf.extend_from_slice(&(opt_rdata.len() as u16).to_be_bytes());
    buf.extend_from_slice(&opt_rdata);

    Ok(buf)
}

fn read_u16(pkt: &[u8], offset: usize) -> Result<u16, DnsProtoError> {
    if offset + 2 > pkt.len() {
        return Err(DnsProtoError::MalformedPacket("读取 u16 越界".to_string()));
    }
    Ok(u16::from_be_bytes([pkt[offset], pkt[offset + 1]]))
}

fn read_u32(pkt: &[u8], offset: usize) -> Result<u32, DnsProtoError> {
    if offset + 4 > pkt.len() {
        return Err(DnsProtoError::MalformedPacket("读取 u32 越界".to_string()));
    }
    Ok(u32::from_be_bytes([
        pkt[offset],
        pkt[offset + 1],
        pkt[offset + 2],
        pkt[offset + 3],
    ]))
}

fn read_name(pkt: &[u8], start: usize) -> Result<(String, usize), DnsProtoError> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut end_offset = start;
    let mut jumps = 0u8;

    loop {
        if pos >= pkt.len() {
            return Err(DnsProtoError::MalformedPacket("域名解析越界".to_string()));
        }
        let len = pkt[pos];
        if len == 0 {
            if !jumped {
                end_offset = pos + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return Err(DnsProtoError::MalformedPacket("压缩指针截断".to_string()));
            }
            jumps += 1;
            if jumps > 16 {
                return Err(DnsProtoError::MalformedPacket(
                    "检测到压缩指针循环引用".to_string(),
                ));
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            if ptr >= pkt.len() {
                return Err(DnsProtoError::MalformedPacket("压缩指针越界".to_string()));
            }
            if !jumped {
                end_offset = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return Err(DnsProtoError::MalformedPacket(
                "未知域名标签标志位".to_string(),
            ));
        }
        let label_len = len as usize;
        pos += 1;
        if pos + label_len > pkt.len() {
            return Err(DnsProtoError::MalformedPacket("域名标签截断".to_string()));
        }
        let label = String::from_utf8_lossy(&pkt[pos..pos + label_len]).into_owned();
        labels.push(label);
        pos += label_len;
    }

    Ok((labels.join("."), end_offset))
}

fn decode_https_svcb(pkt: &[u8], rdata_start: usize, rdlength: usize) -> String {
    let rdata_end = rdata_start + rdlength;
    if rdlength < 3 || rdata_end > pkt.len() {
        return "<invalid https>".to_string();
    }
    let priority = u16::from_be_bytes([pkt[rdata_start], pkt[rdata_start + 1]]);
    let Ok((target_raw, mut pos)) = read_name(pkt, rdata_start + 2) else {
        return format!("{} <invalid target>", priority);
    };
    let target = if target_raw.is_empty() {
        ".".to_string()
    } else {
        target_raw
    };

    let mut params = Vec::new();
    while pos + 4 <= rdata_end {
        let key = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let val_len = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]) as usize;
        pos += 4;
        if pos + val_len > rdata_end {
            break;
        }
        let val = &pkt[pos..pos + val_len];
        pos += val_len;

        match key {
            1 => {
                let mut alpns = Vec::new();
                let mut i = 0;
                while i < val.len() {
                    let n = val[i] as usize;
                    i += 1;
                    if i + n > val.len() {
                        break;
                    }
                    alpns.push(String::from_utf8_lossy(&val[i..i + n]).into_owned());
                    i += n;
                }
                if !alpns.is_empty() {
                    params.push(format!("alpn={}", alpns.join(",")));
                }
            }
            2 => params.push("no-default-alpn".to_string()),
            3 if val.len() == 2 => {
                let port = u16::from_be_bytes([val[0], val[1]]);
                params.push(format!("port={}", port));
            }
            4 if val.len().is_multiple_of(4) => {
                let ips: Vec<String> = val
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]).to_string())
                    .collect();
                params.push(format!("ipv4hint={}", ips.join(",")));
            }
            5 => params.push(format!("ech=({}B)", val.len())),
            6 if val.len().is_multiple_of(16) => {
                let ips: Vec<String> = val
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .map(|c| Ipv6Addr::from(*c).to_string())
                    .collect();
                params.push(format!("ipv6hint={}", ips.join(",")));
            }
            _ => params.push(format!("key{}={}B", key, val.len())),
        }
    }

    if params.is_empty() {
        format!("{} {}", priority, target)
    } else {
        format!("{} {} {}", priority, target, params.join(" "))
    }
}

fn decode_rdata(pkt: &[u8], rtype: u16, rdata_start: usize, rdlength: usize) -> String {
    let rdata_end = rdata_start + rdlength;
    if rdata_end > pkt.len() {
        return "<truncated>".to_string();
    }
    let slice = &pkt[rdata_start..rdata_end];
    match rtype {
        1 if rdlength == 4 => Ipv4Addr::new(slice[0], slice[1], slice[2], slice[3]).to_string(),
        28 if rdlength == 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(slice);
            Ipv6Addr::from(octets).to_string()
        }
        2 | 5 | 12 => read_name(pkt, rdata_start)
            .map(|(n, _)| n)
            .unwrap_or_else(|_| "<invalid name>".to_string()),
        6 => {
            let parsed = (|| -> Result<String, DnsProtoError> {
                let (mname, next1) = read_name(pkt, rdata_start)?;
                let (rname, next2) = read_name(pkt, next1)?;
                if next2 + 20 > rdata_end {
                    return Err(DnsProtoError::MalformedPacket("SOA 截断".to_string()));
                }
                let serial = read_u32(pkt, next2)?;
                let refresh = read_u32(pkt, next2 + 4)?;
                let retry = read_u32(pkt, next2 + 8)?;
                let expire = read_u32(pkt, next2 + 12)?;
                let minimum = read_u32(pkt, next2 + 16)?;
                Ok(format!(
                    "{} {} {} {} {} {} {}",
                    mname, rname, serial, refresh, retry, expire, minimum
                ))
            })();
            parsed.unwrap_or_else(|_| "<invalid soa>".to_string())
        }
        15 if rdlength >= 3 => {
            let pref = u16::from_be_bytes([slice[0], slice[1]]);
            let exch = read_name(pkt, rdata_start + 2)
                .map(|(n, _)| n)
                .unwrap_or_else(|_| "<invalid mx>".to_string());
            format!("{} {}", pref, exch)
        }
        16 => {
            let mut parts = Vec::new();
            let mut i = 0;
            while i < slice.len() {
                let n = slice[i] as usize;
                i += 1;
                if i + n > slice.len() {
                    break;
                }
                parts.push(String::from_utf8_lossy(&slice[i..i + n]).into_owned());
                i += n;
            }
            parts.join("")
        }
        33 if rdlength >= 7 => {
            let priority = u16::from_be_bytes([slice[0], slice[1]]);
            let weight = u16::from_be_bytes([slice[2], slice[3]]);
            let port = u16::from_be_bytes([slice[4], slice[5]]);
            let target = read_name(pkt, rdata_start + 6)
                .map(|(n, _)| n)
                .unwrap_or_else(|_| "<invalid srv>".to_string());
            format!("{} {} {} {}", priority, weight, port, target)
        }
        65 => decode_https_svcb(pkt, rdata_start, rdlength),
        257 if rdlength >= 2 => {
            let flags = slice[0];
            let tag_len = slice[1] as usize;
            if 2 + tag_len > slice.len() {
                return "<invalid caa>".to_string();
            }
            let tag = String::from_utf8_lossy(&slice[2..2 + tag_len]);
            let val = String::from_utf8_lossy(&slice[2 + tag_len..]);
            format!("{} {} \"{}\"", flags, tag, val)
        }
        _ => slice
            .iter()
            .take(32)
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

pub fn parse_dns_response(
    packet: &[u8],
    expected_txid: Option<u16>,
) -> Result<ParsedDnsResponse, DnsProtoError> {
    if packet.len() < 12 {
        return Err(DnsProtoError::MalformedPacket(
            "DNS 头部不足 12 字节".to_string(),
        ));
    }

    let txid = read_u16(packet, 0)?;
    if let Some(exp) = expected_txid {
        if txid != exp {
            return Err(DnsProtoError::TxidMismatch {
                expected: exp,
                actual: txid,
            });
        }
    }

    let flags = read_u16(packet, 2)?;
    let truncated = (flags & 0x0200) != 0;
    let rcode = (flags & 0x000F) as u8;
    let qdcount = read_u16(packet, 4)?;
    let ancount = read_u16(packet, 6)?;

    let mut offset = 12usize;
    for _ in 0..qdcount {
        let (_, next) = read_name(packet, offset)?;
        offset = next + 4;
        if offset > packet.len() {
            return Err(DnsProtoError::MalformedPacket("Question 段越界".to_string()));
        }
    }

    let mut records = Vec::with_capacity(ancount as usize);
    for _ in 0..ancount {
        let (name, next) = read_name(packet, offset)?;
        if next + 10 > packet.len() {
            return Err(DnsProtoError::MalformedPacket("Answer 记录头截断".to_string()));
        }
        let rtype = read_u16(packet, next)?;
        let _rclass = read_u16(packet, next + 2)?;
        let ttl = read_u32(packet, next + 4)?;
        let rdlength = read_u16(packet, next + 8)? as usize;
        let rdata_start = next + 10;
        if rdata_start + rdlength > packet.len() {
            return Err(DnsProtoError::MalformedPacket(
                "Answer RDATA 越界".to_string(),
            ));
        }

        let value = decode_rdata(packet, rtype, rdata_start, rdlength);
        records.push(DnsRecordItem {
            name,
            record_type: RecordType::from_code(rtype).to_string(),
            ttl,
            value,
        });
        offset = rdata_start + rdlength;
    }

    Ok(ParsedDnsResponse {
        txid,
        rcode,
        rcode_name: rcode_to_name(rcode).to_string(),
        truncated,
        records,
    })
}

#[allow(deprecated)]
pub fn build_tls_client_config(alpn: Option<&[u8]>) -> Result<ClientConfig, DnsProtoError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| DnsProtoError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    if let Some(proto) = alpn {
        cfg.alpn_protocols = vec![proto.to_vec()];
    }
    Ok(cfg)
}

fn resolve_tls_server_name(
    server_ip: IpAddr,
    sni: Option<&str>,
) -> Result<(ServerName<'static>, String), DnsProtoError> {
    if let Some(host) = sni.map(str::trim).filter(|s| !s.is_empty()) {
        let sn = ServerName::try_from(host.to_string())
            .map_err(|_| DnsProtoError::Tls(format!("无效 TLS SNI 主机名: {}", host)))?;
        return Ok((sn, host.to_string()));
    }
    let sn = ServerName::IpAddress(server_ip.into());
    Ok((sn, server_ip.to_string()))
}

pub async fn query_udp(
    server_ip: IpAddr,
    port: u16,
    domain: &str,
    qtype: RecordType,
    timeout: Duration,
) -> Result<(ParsedDnsResponse, f64), DnsProtoError> {
    query_udp_ex(server_ip, port, domain, qtype, None, timeout).await
}

pub async fn query_udp_ex(
    server_ip: IpAddr,
    port: u16,
    domain: &str,
    qtype: RecordType,
    ecs: Option<&str>,
    timeout: Duration,
) -> Result<(ParsedDnsResponse, f64), DnsProtoError> {
    let txid: u16 = rand::random();
    let packet = build_dns_query_with_ecs(txid, domain, qtype, ecs)?;
    let bind_addr: SocketAddr = match server_ip {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let target = SocketAddr::new(server_ip, port);

    let socket = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| DnsProtoError::Network(e.to_string()))?;
    socket
        .connect(target)
        .await
        .map_err(|e| DnsProtoError::Network(e.to_string()))?;

    let started = Instant::now();
    let (parsed, elapsed_ms) = tokio::time::timeout(timeout, async {
        socket
            .send(&packet)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        let mut buf = [0u8; 4096];
        let n = socket
            .recv(&mut buf)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        let parsed = parse_dns_response(&buf[..n], Some(txid))?;
        Ok::<_, DnsProtoError>((parsed, elapsed_ms))
    })
    .await
    .map_err(|_| DnsProtoError::Timeout)??;

    if parsed.truncated {
        if let Ok(tcp_res) = query_tcp_ex(server_ip, port, domain, qtype, ecs, timeout).await {
            return Ok(tcp_res);
        }
    }

    Ok((parsed, elapsed_ms))
}

pub async fn query_tcp(
    server_ip: IpAddr,
    port: u16,
    domain: &str,
    qtype: RecordType,
    timeout: Duration,
) -> Result<(ParsedDnsResponse, f64), DnsProtoError> {
    query_tcp_ex(server_ip, port, domain, qtype, None, timeout).await
}

pub async fn query_tcp_ex(
    server_ip: IpAddr,
    port: u16,
    domain: &str,
    qtype: RecordType,
    ecs: Option<&str>,
    timeout: Duration,
) -> Result<(ParsedDnsResponse, f64), DnsProtoError> {
    let txid: u16 = rand::random();
    let packet = build_dns_query_with_ecs(txid, domain, qtype, ecs)?;
    let target = SocketAddr::new(server_ip, port);

    let started = Instant::now();
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(target)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        let len_prefix = (packet.len() as u16).to_be_bytes();
        stream
            .write_all(&len_prefix)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        stream
            .write_all(&packet)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;

        let mut resp_len_buf = [0u8; 2];
        stream
            .read_exact(&mut resp_len_buf)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
        if !(12..=65535).contains(&resp_len) {
            return Err(DnsProtoError::MalformedPacket(
                "TCP DNS 响应长度非法".to_string(),
            ));
        }
        let mut resp_buf = vec![0u8; resp_len];
        stream
            .read_exact(&mut resp_buf)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        let parsed = parse_dns_response(&resp_buf, Some(txid))?;
        Ok((parsed, elapsed_ms))
    })
    .await
    .map_err(|_| DnsProtoError::Timeout)?
}

pub async fn query_doh(
    client: &reqwest::Client,
    url: &str,
    domain: &str,
    qtype: RecordType,
    timeout: Duration,
) -> Result<(ParsedDnsResponse, f64), DnsProtoError> {
    query_doh_ex(client, url, domain, qtype, None, timeout).await
}

pub async fn query_doh_ex(
    client: &reqwest::Client,
    url: &str,
    domain: &str,
    qtype: RecordType,
    ecs: Option<&str>,
    timeout: Duration,
) -> Result<(ParsedDnsResponse, f64), DnsProtoError> {
    let packet = build_dns_query_with_ecs(0, domain, qtype, ecs)?;
    let started = Instant::now();
    let resp = client
        .post(url)
        .timeout(timeout)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(packet)
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                DnsProtoError::Timeout
            } else {
                DnsProtoError::Network(e.to_string())
            }
        })?;

    if !resp.status().is_success() {
        return Err(DnsProtoError::Network(format!(
            "HTTP {}",
            resp.status().as_u16()
        )));
    }
    let body = resp
        .bytes()
        .await
        .map_err(|e| DnsProtoError::Network(e.to_string()))?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let parsed = parse_dns_response(&body, None)?;
    Ok((parsed, elapsed_ms))
}

/// RFC 7858 DNS over TLS (Port 853) — executes 1 or more rounds over a reused TLS session,
/// naturally capturing cold-start TCP+TLS latency on round 0 and warm reused latency on rounds 1..N.
pub async fn query_dot_rounds(
    server_ip: IpAddr,
    port: u16,
    sni: Option<&str>,
    domains: &[String],
    qtype: RecordType,
    ecs: Option<&str>,
    timeout: Duration,
) -> Result<Vec<(ParsedDnsResponse, f64)>, DnsProtoError> {
    if domains.is_empty() {
        return Ok(Vec::new());
    }
    let tls_cfg = Arc::new(build_tls_client_config(Some(b"dot"))?);
    let connector = TlsConnector::from(tls_cfg);
    let (server_name, _) = resolve_tls_server_name(server_ip, sni)?;
    let target = SocketAddr::new(server_ip, port);

    let connect_start = Instant::now();
    let mut tls_stream = tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect(target)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| DnsProtoError::Tls(e.to_string()))
    })
    .await
    .map_err(|_| DnsProtoError::Timeout)??;

    let mut out = Vec::with_capacity(domains.len());
    for (idx, domain) in domains.iter().enumerate() {
        let txid: u16 = rand::random();
        let packet = build_dns_query_with_ecs(txid, domain, qtype, ecs)?;
        let started = if idx == 0 {
            connect_start
        } else {
            Instant::now()
        };

        let round_res = tokio::time::timeout(timeout, async {
            tls_stream
                .write_all(&(packet.len() as u16).to_be_bytes())
                .await
                .map_err(|e| DnsProtoError::Network(e.to_string()))?;
            tls_stream
                .write_all(&packet)
                .await
                .map_err(|e| DnsProtoError::Network(e.to_string()))?;
            tls_stream
                .flush()
                .await
                .map_err(|e| DnsProtoError::Network(e.to_string()))?;

            let mut len_buf = [0u8; 2];
            tls_stream
                .read_exact(&mut len_buf)
                .await
                .map_err(|e| DnsProtoError::Network(e.to_string()))?;
            let resp_len = u16::from_be_bytes(len_buf) as usize;
            if !(12..=65535).contains(&resp_len) {
                return Err(DnsProtoError::MalformedPacket("DoT 响应长度非法".to_string()));
            }
            let mut resp_buf = vec![0u8; resp_len];
            tls_stream
                .read_exact(&mut resp_buf)
                .await
                .map_err(|e| DnsProtoError::Network(e.to_string()))?;
            let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
            let parsed = parse_dns_response(&resp_buf, Some(txid))?;
            Ok::<_, DnsProtoError>((parsed, elapsed_ms))
        })
        .await
        .map_err(|_| DnsProtoError::Timeout);

        match round_res {
            Ok(Ok(pair)) => out.push(pair),
            Ok(Err(e)) => {
                if out.is_empty() {
                    return Err(e);
                }
                break;
            }
            Err(e) => {
                if out.is_empty() {
                    return Err(e);
                }
                break;
            }
        }
    }

    Ok(out)
}

pub async fn query_dot(
    server_ip: IpAddr,
    port: u16,
    sni: Option<&str>,
    domain: &str,
    qtype: RecordType,
    ecs: Option<&str>,
    timeout: Duration,
) -> Result<(ParsedDnsResponse, f64), DnsProtoError> {
    let mut list = query_dot_rounds(
        server_ip,
        port,
        sni,
        &[domain.to_string()],
        qtype,
        ecs,
        timeout,
    )
    .await?;
    list.pop()
        .ok_or_else(|| DnsProtoError::Network("DoT 未返回数据".to_string()))
}

/// RFC 9250 DNS over QUIC (Port 853, ALPN `doq`) — executes 1 or more rounds over a reused
/// QUIC connection, capturing 1-RTT QUIC handshake latency on round 0 and warm stream reuse on rounds 1..N.
pub async fn query_doq_rounds(
    server_ip: IpAddr,
    port: u16,
    sni: Option<&str>,
    domains: &[String],
    qtype: RecordType,
    ecs: Option<&str>,
    timeout: Duration,
) -> Result<Vec<(ParsedDnsResponse, f64)>, DnsProtoError> {
    if domains.is_empty() {
        return Ok(Vec::new());
    }
    let tls_cfg = build_tls_client_config(Some(b"doq"))?;
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| DnsProtoError::Tls(e.to_string()))?;
    let client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));

    let bind_addr: SocketAddr = match server_ip {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let mut endpoint = quinn::Endpoint::client(bind_addr)
        .map_err(|e| DnsProtoError::Network(e.to_string()))?;
    endpoint.set_default_client_config(client_config);

    let (_, host_str) = resolve_tls_server_name(server_ip, sni)?;
    let target = SocketAddr::new(server_ip, port);

    let connect_start = Instant::now();
    let conn = tokio::time::timeout(timeout, async {
        let connecting = endpoint
            .connect(target, &host_str)
            .map_err(|e| DnsProtoError::Tls(e.to_string()))?;
        connecting
            .await
            .map_err(|e| DnsProtoError::Tls(e.to_string()))
    })
    .await
    .map_err(|_| DnsProtoError::Timeout)??;

    let mut out = Vec::with_capacity(domains.len());
    for (idx, domain) in domains.iter().enumerate() {
        // RFC 9250 §4.2.1 requires Message ID = 0 over DoQ
        let packet = build_dns_query_with_ecs(0, domain, qtype, ecs)?;
        let started = if idx == 0 {
            connect_start
        } else {
            Instant::now()
        };

        let round_res = tokio::time::timeout(timeout, async {
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| DnsProtoError::Network(e.to_string()))?;
            send.write_all(&(packet.len() as u16).to_be_bytes())
                .await
                .map_err(|e| DnsProtoError::Network(e.to_string()))?;
            send.write_all(&packet)
                .await
                .map_err(|e| DnsProtoError::Network(e.to_string()))?;
            send.finish()
                .map_err(|e| DnsProtoError::Network(e.to_string()))?;

            let mut len_buf = [0u8; 2];
            recv.read_exact(&mut len_buf)
                .await
                .map_err(|e| DnsProtoError::Network(e.to_string()))?;
            let resp_len = u16::from_be_bytes(len_buf) as usize;
            if !(12..=65535).contains(&resp_len) {
                return Err(DnsProtoError::MalformedPacket("DoQ 响应长度非法".to_string()));
            }
            let mut resp_buf = vec![0u8; resp_len];
            recv.read_exact(&mut resp_buf)
                .await
                .map_err(|e| DnsProtoError::Network(e.to_string()))?;
            let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
            let parsed = parse_dns_response(&resp_buf, None)?;
            Ok::<_, DnsProtoError>((parsed, elapsed_ms))
        })
        .await
        .map_err(|_| DnsProtoError::Timeout);

        match round_res {
            Ok(Ok(pair)) => out.push(pair),
            Ok(Err(e)) => {
                if out.is_empty() {
                    conn.close(0u32.into(), b"done");
                    return Err(e);
                }
                break;
            }
            Err(e) => {
                if out.is_empty() {
                    conn.close(0u32.into(), b"done");
                    return Err(e);
                }
                break;
            }
        }
    }

    conn.close(0u32.into(), b"done");
    Ok(out)
}

pub async fn query_doq(
    server_ip: IpAddr,
    port: u16,
    sni: Option<&str>,
    domain: &str,
    qtype: RecordType,
    ecs: Option<&str>,
    timeout: Duration,
) -> Result<(ParsedDnsResponse, f64), DnsProtoError> {
    let mut list = query_doq_rounds(
        server_ip,
        port,
        sni,
        &[domain.to_string()],
        qtype,
        ecs,
        timeout,
    )
    .await?;
    list.pop()
        .ok_or_else(|| DnsProtoError::Network("DoQ 未返回数据".to_string()))
}

// ── Raw RFC 1035 Wire-Packet Forwarders (for v2.2 Local DNS Proxy Protocol Bridge) ──

pub async fn forward_wire_udp(
    server_ip: IpAddr,
    port: u16,
    wire_query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, DnsProtoError> {
    let bind_addr: SocketAddr = match server_ip {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let target = SocketAddr::new(server_ip, port);
    let socket = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| DnsProtoError::Network(e.to_string()))?;
    socket
        .connect(target)
        .await
        .map_err(|e| DnsProtoError::Network(e.to_string()))?;

    let resp = tokio::time::timeout(timeout, async {
        socket
            .send(wire_query)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        let mut buf = [0u8; 4096];
        let n = socket
            .recv(&mut buf)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        if n < 12 {
            return Err(DnsProtoError::MalformedPacket("UDP 上游响应过短".to_string()));
        }
        Ok::<Vec<u8>, DnsProtoError>(buf[..n].to_vec())
    })
    .await
    .map_err(|_| DnsProtoError::Timeout)??;

    // Auto-retry over TCP if TC=1 truncated flag is set
    if (resp[2] & 0x02) != 0 {
        if let Ok(tcp_resp) = forward_wire_tcp(server_ip, port, wire_query, timeout).await {
            return Ok(tcp_resp);
        }
    }
    Ok(resp)
}

pub async fn forward_wire_tcp(
    server_ip: IpAddr,
    port: u16,
    wire_query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, DnsProtoError> {
    let target = SocketAddr::new(server_ip, port);
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(target)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        let len_prefix = (wire_query.len() as u16).to_be_bytes();
        stream
            .write_all(&len_prefix)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        stream
            .write_all(wire_query)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        let mut len_buf = [0u8; 2];
        stream
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        if !(12..=65535).contains(&resp_len) {
            return Err(DnsProtoError::MalformedPacket("TCP 上游响应长度非法".to_string()));
        }
        let mut resp = vec![0u8; resp_len];
        stream
            .read_exact(&mut resp)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        Ok(resp)
    })
    .await
    .map_err(|_| DnsProtoError::Timeout)?
}

pub async fn forward_wire_doh(
    client: &reqwest::Client,
    url: &str,
    wire_query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, DnsProtoError> {
    // RFC 8484 recommends TXID=0 for better HTTP cacheability
    let mut query_copy = wire_query.to_vec();
    if query_copy.len() >= 2 {
        query_copy[0] = 0;
        query_copy[1] = 0;
    }
    let resp = client
        .post(url)
        .timeout(timeout)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(query_copy)
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                DnsProtoError::Timeout
            } else {
                DnsProtoError::Network(e.to_string())
            }
        })?;
    if !resp.status().is_success() {
        return Err(DnsProtoError::Network(format!("DoH HTTP {}", resp.status().as_u16())));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| DnsProtoError::Network(e.to_string()))?;
    if bytes.len() < 12 {
        return Err(DnsProtoError::MalformedPacket("DoH 响应过短".to_string()));
    }
    Ok(bytes.to_vec())
}

pub async fn forward_wire_dot(
    server_ip: IpAddr,
    port: u16,
    sni: Option<&str>,
    wire_query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, DnsProtoError> {
    let tls_cfg = Arc::new(build_tls_client_config(Some(b"dot"))?);
    let connector = TlsConnector::from(tls_cfg);
    let (server_name, _) = resolve_tls_server_name(server_ip, sni)?;
    let target = SocketAddr::new(server_ip, port);

    tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect(target)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        let mut tls_stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| DnsProtoError::Tls(e.to_string()))?;
        let len_prefix = (wire_query.len() as u16).to_be_bytes();
        tls_stream
            .write_all(&len_prefix)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        tls_stream
            .write_all(wire_query)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        tls_stream
            .flush()
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;

        let mut len_buf = [0u8; 2];
        tls_stream
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        if !(12..=65535).contains(&resp_len) {
            return Err(DnsProtoError::MalformedPacket("DoT 响应长度非法".to_string()));
        }
        let mut resp = vec![0u8; resp_len];
        tls_stream
            .read_exact(&mut resp)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        Ok(resp)
    })
    .await
    .map_err(|_| DnsProtoError::Timeout)?
}

pub async fn forward_wire_doq(
    server_ip: IpAddr,
    port: u16,
    sni: Option<&str>,
    wire_query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, DnsProtoError> {
    let mut query_copy = wire_query.to_vec();
    if query_copy.len() >= 2 {
        // RFC 9250 Section 4.2.1: Message ID MUST be 0 in DoQ
        query_copy[0] = 0;
        query_copy[1] = 0;
    }
    let tls_cfg = build_tls_client_config(Some(b"doq"))?;
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| DnsProtoError::Tls(format!("QUIC TLS 配置失败: {}", e)))?;
    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

    let bind_addr: SocketAddr = match server_ip {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let mut endpoint = quinn::Endpoint::client(bind_addr)
        .map_err(|e| DnsProtoError::Network(format!("创建 QUIC 端点失败: {}", e)))?;
    endpoint.set_default_client_config(client_cfg);

    let (_, sni_str) = resolve_tls_server_name(server_ip, sni)?;
    let target = SocketAddr::new(server_ip, port);

    tokio::time::timeout(timeout, async {
        let connecting = endpoint
            .connect(target, &sni_str)
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        let conn = connecting
            .await
            .map_err(|e| DnsProtoError::Tls(format!("QUIC 握手失败: {}", e)))?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        let len_prefix = (query_copy.len() as u16).to_be_bytes();
        send.write_all(&len_prefix)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        send.write_all(&query_copy)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        send.finish()
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;

        let mut len_buf = [0u8; 2];
        recv.read_exact(&mut len_buf)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        if !(12..=65535).contains(&resp_len) {
            conn.close(0u32.into(), b"err");
            return Err(DnsProtoError::MalformedPacket("DoQ 响应长度非法".to_string()));
        }
        let mut resp = vec![0u8; resp_len];
        recv.read_exact(&mut resp)
            .await
            .map_err(|e| DnsProtoError::Network(e.to_string()))?;
        conn.close(0u32.into(), b"done");
        Ok(resp)
    })
    .await
    .map_err(|_| DnsProtoError::Timeout)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_rfc1035_a_query_with_edns0_opt() {
        let pkt = build_dns_query(0x1234, "www.example.com", RecordType::A).unwrap();
        assert_eq!(&pkt[0..2], &[0x12, 0x34]);
        assert_eq!(&pkt[2..4], &[0x01, 0x00]);
        assert_eq!(&pkt[4..6], &[0x00, 0x01]);
        assert_eq!(&pkt[10..12], &[0x00, 0x01]); // ARCOUNT=1 (EDNS0 OPT)

        let expected_qname: &[u8] = &[
            3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm',
            0,
        ];
        let qtail = 12 + expected_qname.len();
        assert_eq!(&pkt[qtail..qtail + 4], &[0x00, 0x01, 0x00, 0x01]);
        assert_eq!(
            &pkt[qtail + 4..],
            &[0x00, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn encodes_rfc7871_ecs_option_for_ipv4_and_ipv6() {
        let opt4 = encode_ecs_option("202.96.128.99/24").unwrap();
        // code=8(0x0008), len=7(0x0007), family=1(0x0001), src=24, scope=0, addr=[202,96,128]
        assert_eq!(opt4, vec![0x00, 0x08, 0x00, 0x07, 0x00, 0x01, 24, 0, 202, 96, 128]);

        let opt6 = encode_ecs_option("240e:390::1/32").unwrap();
        // code=8, len=8(4+4), family=2, src=32, scope=0, addr=[0x24,0x0e,0x03,0x90]
        assert_eq!(
            opt6,
            vec![0x00, 0x08, 0x00, 0x08, 0x00, 0x02, 32, 0, 0x24, 0x0e, 0x03, 0x90]
        );

        assert!(encode_ecs_option("not-a-cidr/24").is_err());
        assert!(encode_ecs_option("1.1.1.1/33").is_err());
    }

    #[test]
    fn detects_polluted_bogon_and_private_ips() {
        assert!(is_polluted_or_bogon_ip("127.0.0.1"));
        assert!(is_polluted_or_bogon_ip("0.0.0.0"));
        assert!(is_polluted_or_bogon_ip("198.18.0.12"));
        assert!(is_polluted_or_bogon_ip("192.168.1.1"));
        assert!(!is_polluted_or_bogon_ip("183.2.172.177"));
        assert!(!is_polluted_or_bogon_ip("1.1.1.1"));
    }

    #[test]
    fn converts_unicode_idn_to_punycode_and_auto_reverses_ptr_ips() {
        assert_eq!(
            normalize_query_domain("中国.cn", RecordType::A).unwrap(),
            "xn--fiqs8s.cn"
        );
        assert_eq!(
            normalize_query_domain("223.5.5.5", RecordType::Ptr).unwrap(),
            "5.5.5.223.in-addr.arpa"
        );
        let ptr6 = normalize_query_domain("::1", RecordType::Ptr).unwrap();
        assert!(ptr6.starts_with("1.0.0.0.0.0.0.0") && ptr6.ends_with(".ip6.arpa"));
    }

    #[test]
    fn rejects_empty_or_oversized_domain_labels() {
        assert!(build_dns_query(1, "", RecordType::A).is_err());
        assert!(build_dns_query(1, "a..b.com", RecordType::A).is_err());
        let long_label = format!("{}.com", "a".repeat(64));
        assert!(build_dns_query(1, &long_label, RecordType::A).is_err());
    }

    #[test]
    fn parses_compressed_a_and_cname_response() {
        let mut pkt = vec![
            0xab, 0xcd, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        ];
        pkt.extend_from_slice(&[
            3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm',
            0, 0x00, 0x01, 0x00, 0x01,
        ]);
        pkt.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x02, 0xc0, 0x10,
        ]);
        pkt.extend_from_slice(&[
            0xc0, 0x10, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184, 216,
            34,
        ]);

        let parsed = parse_dns_response(&pkt, Some(0xabcd)).unwrap();
        assert_eq!(parsed.rcode, 0);
        assert_eq!(parsed.records[0].value, "example.com");
        assert_eq!(parsed.records[1].value, "93.184.216.34");
    }

    #[test]
    fn guards_against_compression_pointer_loop() {
        let pkt = vec![
            0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c,
            0x00, 0x01, 0x00, 0x01,
        ];
        assert!(parse_dns_response(&pkt, Some(1)).is_err());
    }

    #[test]
    fn parses_soa_srv_caa_and_https_records() {
        let mut pkt = vec![
            0x00, 0x77, 0x81, 0x80, 0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
        ];
        pkt.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00,
            0x01,
        ]);
        let mut soa_rdata = vec![
            3, b'n', b's', b'1', 0xc0, 0x0c, 5, b'a', b'd', b'm', b'i', b'n', 0xc0, 0x0c,
        ];
        soa_rdata.extend_from_slice(&20261226u32.to_be_bytes());
        soa_rdata.extend_from_slice(&3600u32.to_be_bytes());
        soa_rdata.extend_from_slice(&600u32.to_be_bytes());
        soa_rdata.extend_from_slice(&86400u32.to_be_bytes());
        soa_rdata.extend_from_slice(&300u32.to_be_bytes());
        pkt.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x06, 0x00, 0x01, 0, 0, 1, 0x2c]);
        pkt.extend_from_slice(&(soa_rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&soa_rdata);

        let srv_rdata = vec![0, 10, 0, 5, 0x01, 0xbb, 3, b's', b'v', b'c', 0xc0, 0x0c];
        pkt.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x21, 0x00, 0x01, 0, 0, 0, 60]);
        pkt.extend_from_slice(&(srv_rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&srv_rdata);

        let mut caa_rdata = vec![0, 5];
        caa_rdata.extend_from_slice(b"issue");
        caa_rdata.extend_from_slice(b"letsencrypt.org");
        pkt.extend_from_slice(&[0xc0, 0x0c, 0x01, 0x01, 0x00, 0x01, 0, 0, 0, 60]);
        pkt.extend_from_slice(&(caa_rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&caa_rdata);

        let https_rdata = vec![
            0, 1, 0, 0, 1, 0, 6, 2, b'h', b'3', 2, b'h', b'2', 0, 4, 0, 4, 1, 1, 1, 1,
        ];
        pkt.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x41, 0x00, 0x01, 0, 0, 0, 60]);
        pkt.extend_from_slice(&(https_rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&https_rdata);

        let parsed = parse_dns_response(&pkt, Some(0x0077)).unwrap();
        assert_eq!(parsed.records.len(), 4);
        assert_eq!(parsed.records[0].record_type, "SOA");
        assert_eq!(parsed.records[1].value, "10 5 443 svc.example.com");
        assert_eq!(parsed.records[2].value, "0 issue \"letsencrypt.org\"");
        assert_eq!(parsed.records[3].value, "1 . alpn=h3,h2 ipv4hint=1.1.1.1");
    }

    #[tokio::test]
    async fn udp_client_automatically_retries_via_tcp_when_truncated() {
        use tokio::net::TcpListener;

        // On Windows (especially Hyper-V/WinNAT CI runners), TCP and UDP have distinct excluded
        // ephemeral port ranges, so retry until we obtain a port bindable on BOTH TCP and UDP.
        let mut bound = None;
        for _ in 0..32 {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            if let Ok(udp) = UdpSocket::bind(addr).await {
                bound = Some((tcp, udp, addr));
                break;
            }
        }
        let (tcp_listener, udp_server, addr) =
            bound.expect("failed to bind a shared TCP+UDP loopback port after 32 attempts");

        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = udp_server.recv_from(&mut buf).await.unwrap();
            let mut resp = vec![buf[0], buf[1], 0x83, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
            let q_end = buf[12..len].iter().position(|&b| b == 0).unwrap() + 12 + 5;
            resp.extend_from_slice(&buf[12..q_end]);
            udp_server.send_to(&resp, peer).await.unwrap();
        });

        let tcp_task = tokio::spawn(async move {
            let (mut sock, _) = tcp_listener.accept().await.unwrap();
            let mut len_buf = [0u8; 2];
            sock.read_exact(&mut len_buf).await.unwrap();
            let req_len = u16::from_be_bytes(len_buf) as usize;
            let mut buf = vec![0u8; req_len];
            sock.read_exact(&mut buf).await.unwrap();

            let q_end = buf[12..].iter().position(|&b| b == 0).unwrap() + 12 + 5;
            let mut resp = vec![buf[0], buf[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
            resp.extend_from_slice(&buf[12..q_end]);
            resp.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 8, 8, 4, 4,
            ]);
            sock.write_all(&(resp.len() as u16).to_be_bytes())
                .await
                .unwrap();
            sock.write_all(&resp).await.unwrap();
        });

        let (parsed, _ms) = query_udp(
            addr.ip(),
            addr.port(),
            "big.example.com",
            RecordType::A,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        udp_task.await.unwrap();
        tcp_task.await.unwrap();

        assert!(!parsed.truncated);
        assert_eq!(parsed.records[0].value, "8.8.4.4");
    }
}
