use crate::models::{DnsRecordItem, RecordType};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

#[derive(Debug, Error)]
pub enum DnsProtoError {
    #[error("无效域名: {0}")]
    InvalidDomain(String),
    #[error("响应报文过短或格式损坏: {0}")]
    MalformedPacket(String),
    #[error("事务 ID 不匹配: 期望 {expected:#06x}, 实际 {actual:#06x}")]
    TxidMismatch { expected: u16, actual: u16 },
    #[error("网络超时")]
    Timeout,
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

pub fn build_dns_query(
    txid: u16,
    domain: &str,
    qtype: RecordType,
) -> Result<Vec<u8>, DnsProtoError> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(DnsProtoError::InvalidDomain(domain.to_string()));
    }

    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&txid.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard recursive query (RD=1)
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(DnsProtoError::InvalidDomain(domain.to_string()));
        }
        if !label.is_ascii() {
            return Err(DnsProtoError::InvalidDomain(format!(
                "暂不支持非 ASCII 域名（请使用 Punycode）: {}",
                domain
            )));
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0); // Root terminator

    buf.extend_from_slice(&qtype.qtype_code().to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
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

/// Decodes a DNS domain name starting at `start`, resolving RFC 1035 compression pointers.
/// Returns `(decoded_name, next_offset_after_name_in_stream)`.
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
                return Err(DnsProtoError::MalformedPacket(
                    "压缩指针截断".to_string(),
                ));
            }
            jumps += 1;
            if jumps > 16 {
                return Err(DnsProtoError::MalformedPacket(
                    "检测到压缩指针循环引用".to_string(),
                ));
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            if ptr >= pkt.len() {
                return Err(DnsProtoError::MalformedPacket(
                    "压缩指针越界".to_string(),
                ));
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
        offset = next + 4; // QTYPE + QCLASS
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

pub async fn query_udp(
    server_ip: IpAddr,
    port: u16,
    domain: &str,
    qtype: RecordType,
    timeout: Duration,
) -> Result<(ParsedDnsResponse, f64), DnsProtoError> {
    let txid: u16 = rand::random();
    let packet = build_dns_query(txid, domain, qtype)?;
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
    tokio::time::timeout(timeout, async {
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
        Ok((parsed, elapsed_ms))
    })
    .await
    .map_err(|_| DnsProtoError::Timeout)?
}

pub async fn query_tcp(
    server_ip: IpAddr,
    port: u16,
    domain: &str,
    qtype: RecordType,
    timeout: Duration,
) -> Result<(ParsedDnsResponse, f64), DnsProtoError> {
    let txid: u16 = rand::random();
    let packet = build_dns_query(txid, domain, qtype)?;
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
        if resp_len < 12 || resp_len > 65535 {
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
    let packet = build_dns_query(0, domain, qtype)?; // RFC 8484 recommends TXID=0 for cacheability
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_rfc1035_a_query() {
        let pkt = build_dns_query(0x1234, "www.example.com", RecordType::A).unwrap();
        assert_eq!(&pkt[0..2], &[0x12, 0x34]);
        assert_eq!(&pkt[2..4], &[0x01, 0x00]);
        assert_eq!(&pkt[4..6], &[0x00, 0x01]);
        assert_eq!(&pkt[6..12], &[0, 0, 0, 0, 0, 0]);
        let expected_qname: &[u8] = &[
            3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm',
            0,
        ];
        assert_eq!(&pkt[12..12 + expected_qname.len()], expected_qname);
        let tail = &pkt[12 + expected_qname.len()..];
        assert_eq!(tail, &[0x00, 0x01, 0x00, 0x01]);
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
        assert_eq!(parsed.rcode_name, "NOERROR");
        assert_eq!(parsed.records.len(), 2);
        assert_eq!(parsed.records[0].record_type, "CNAME");
        assert_eq!(parsed.records[0].value, "example.com");
        assert_eq!(parsed.records[0].ttl, 300);
        assert_eq!(parsed.records[1].record_type, "A");
        assert_eq!(parsed.records[1].value, "93.184.216.34");
        assert_eq!(parsed.records[1].ttl, 60);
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
    fn parses_aaaa_mx_and_txt_records() {
        let mut pkt = vec![
            0x00, 0x42, 0x81, 0x80, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00,
        ];
        pkt.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x1c, 0x00,
            0x01,
        ]);
        pkt.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x10, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]);
        pkt.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x0f, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x09, 0x00, 0x0a, 4,
            b'm', b'a', b'i', b'l', 0xc0, 0x0c,
        ]);
        pkt.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x07, 6, b'v', b'=',
            b's', b'p', b'f', b'1',
        ]);

        let parsed = parse_dns_response(&pkt, Some(0x0042)).unwrap();
        assert_eq!(parsed.records.len(), 3);
        assert_eq!(parsed.records[0].value, "::1");
        assert_eq!(parsed.records[1].value, "10 mail.example.com");
        assert_eq!(parsed.records[2].value, "v=spf1");
    }

    #[test]
    fn rejects_mismatched_txid() {
        let pkt = vec![0x00, 0x99, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0];
        let err = parse_dns_response(&pkt, Some(0x0001)).unwrap_err();
        assert!(matches!(err, DnsProtoError::TxidMismatch { .. }));
    }

    #[tokio::test]
    async fn udp_client_handles_local_mock_dns_server() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = server.recv_from(&mut buf).await.unwrap();
            assert!(len >= 12);
            let mut resp = vec![
                buf[0], buf[1], 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            ];
            resp.extend_from_slice(&buf[12..len]);
            resp.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 1, 2, 3, 4,
            ]);
            server.send_to(&resp, peer).await.unwrap();
        });

        let (parsed, ms) = query_udp(
            addr.ip(),
            addr.port(),
            "test.local",
            RecordType::A,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        srv_task.await.unwrap();
        assert!(ms >= 0.0 && ms < 2000.0);
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(parsed.records[0].value, "1.2.3.4");
    }

    #[tokio::test]
    async fn tcp_client_handles_local_mock_dns_server() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut len_buf = [0u8; 2];
            sock.read_exact(&mut len_buf).await.unwrap();
            let req_len = u16::from_be_bytes(len_buf) as usize;
            let mut buf = vec![0u8; req_len];
            sock.read_exact(&mut buf).await.unwrap();

            let mut resp = vec![
                buf[0], buf[1], 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            ];
            resp.extend_from_slice(&buf[12..]);
            resp.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 9, 9, 9, 9,
            ]);
            sock.write_all(&(resp.len() as u16).to_be_bytes())
                .await
                .unwrap();
            sock.write_all(&resp).await.unwrap();
        });

        let (parsed, ms) = query_tcp(
            addr.ip(),
            addr.port(),
            "tcp.local",
            RecordType::A,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        srv_task.await.unwrap();
        assert!(ms >= 0.0 && ms < 2000.0);
        assert_eq!(parsed.records[0].value, "9.9.9.9");
    }
}
