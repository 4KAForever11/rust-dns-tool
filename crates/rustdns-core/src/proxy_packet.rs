use crate::dns_protocol::{parse_dns_response, rcode_to_name};
use crate::models::{ProxyBlockMode, RecordType};
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct IncomingQuery {
    pub txid: u16,
    pub rd: bool,
    pub qname: String,
    pub qtype: u16,
    pub qtype_name: String,
    pub qclass: u16,
    pub question_bytes: Vec<u8>,
}

fn skip_or_read_qname(pkt: &[u8], start: usize) -> Result<(String, usize), String> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut end = start;
    let mut jumps = 0u8;

    loop {
        if pos >= pkt.len() {
            return Err("查询报文域名越界".to_string());
        }
        let len = pkt[pos];
        if len == 0 {
            if !jumped {
                end = pos + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return Err("压缩指针截断".to_string());
            }
            jumps += 1;
            if jumps > 16 {
                return Err("压缩指针循环".to_string());
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            if ptr >= pkt.len() {
                return Err("压缩指针越界".to_string());
            }
            if !jumped {
                end = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }
        let l = len as usize;
        pos += 1;
        if pos + l > pkt.len() {
            return Err("域名标签截断".to_string());
        }
        labels.push(String::from_utf8_lossy(&pkt[pos..pos + l]).to_ascii_lowercase());
        pos += l;
    }

    Ok((labels.join("."), end))
}

pub fn parse_incoming_query(pkt: &[u8]) -> Result<IncomingQuery, String> {
    if pkt.len() < 12 {
        return Err("DNS 请求报文长度小于 12 字节".to_string());
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return Err("DNS 请求不含 Question 段".to_string());
    }
    let rd = (flags & 0x0100) != 0;
    let (qname, q_end) = skip_or_read_qname(pkt, 12)?;
    if q_end + 4 > pkt.len() {
        return Err("Question QTYPE/QCLASS 截断".to_string());
    }
    let qtype = u16::from_be_bytes([pkt[q_end], pkt[q_end + 1]]);
    let qclass = u16::from_be_bytes([pkt[q_end + 2], pkt[q_end + 3]]);
    let question_bytes = pkt[12..q_end + 4].to_vec();

    Ok(IncomingQuery {
        txid,
        rd,
        qname,
        qtype,
        qtype_name: RecordType::from_code(qtype).to_string(),
        qclass,
        question_bytes,
    })
}

fn build_header(txid: u16, rd: bool, rcode: u8, ancount: u16) -> [u8; 12] {
    let mut flags: u16 = 0x8080; // QR=1, RA=1
    if rd {
        flags |= 0x0100;
    }
    flags |= (rcode as u16) & 0x000F;

    let mut hdr = [0u8; 12];
    hdr[0..2].copy_from_slice(&txid.to_be_bytes());
    hdr[2..4].copy_from_slice(&flags.to_be_bytes());
    hdr[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    hdr[6..8].copy_from_slice(&ancount.to_be_bytes());
    hdr
}

pub fn build_servfail_response(query: &IncomingQuery) -> Vec<u8> {
    let hdr = build_header(query.txid, query.rd, 2, 0);
    let mut out = Vec::with_capacity(12 + query.question_bytes.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&query.question_bytes);
    out
}

pub fn build_blocked_response(query: &IncomingQuery, mode: ProxyBlockMode) -> (Vec<u8>, &'static str, Vec<String>) {
    match mode {
        ProxyBlockMode::NxDomain => {
            let hdr = build_header(query.txid, query.rd, 3, 0);
            let mut out = Vec::with_capacity(12 + query.question_bytes.len());
            out.extend_from_slice(&hdr);
            out.extend_from_slice(&query.question_bytes);
            (out, "NXDOMAIN", Vec::new())
        }
        ProxyBlockMode::ZeroIp => match query.qtype {
            1 => {
                let pkt = build_static_answer_response(
                    query,
                    IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                    60,
                );
                (pkt, "NOERROR", vec!["0.0.0.0".to_string()])
            }
            28 => {
                let pkt = build_static_answer_response(
                    query,
                    IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                    60,
                );
                (pkt, "NOERROR", vec!["::".to_string()])
            }
            _ => {
                // For HTTPS/SVCB/etc., return empty NOERROR so browser drops immediately
                let hdr = build_header(query.txid, query.rd, 0, 0);
                let mut out = Vec::with_capacity(12 + query.question_bytes.len());
                out.extend_from_slice(&hdr);
                out.extend_from_slice(&query.question_bytes);
                (out, "NOERROR", Vec::new())
            }
        },
    }
}

pub fn build_static_answer_response(query: &IncomingQuery, ip: IpAddr, ttl: u32) -> Vec<u8> {
    let (rtype, rdata): (u16, Vec<u8>) = match ip {
        IpAddr::V4(v4) => (1, v4.octets().to_vec()),
        IpAddr::V6(v6) => (28, v6.octets().to_vec()),
    };

    // If query type doesn't match the static IP family (e.g. AAAA queried when only IPv4 Hosts exists),
    // return NOERROR with 0 answers so OS cleanly uses the IPv4 Hosts answer instead of leaking to upstream.
    if query.qtype != rtype && query.qtype != 255 {
        let hdr = build_header(query.txid, query.rd, 0, 0);
        let mut out = Vec::with_capacity(12 + query.question_bytes.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&query.question_bytes);
        return out;
    }

    let hdr = build_header(query.txid, query.rd, 0, 1);
    let mut out = Vec::with_capacity(12 + query.question_bytes.len() + 12 + rdata.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&query.question_bytes);
    // Compression pointer 0xC00C points to offset 12 (QNAME)
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rdata);
    out
}

/// Rewrites TXID in a cached/forwarded DNS wire response AND dynamically deducts `deduct_secs`
/// from every Answer/Authority/Additional RR TTL (excluding EDNS0 OPT RR type 41).
pub fn rewrite_response_txid_and_ttl(
    raw_resp: &[u8],
    new_txid: u16,
    deduct_secs: u32,
    override_ttl: Option<u32>,
) -> Vec<u8> {
    let mut out = raw_resp.to_vec();
    if out.len() < 12 {
        return out;
    }
    out[0..2].copy_from_slice(&new_txid.to_be_bytes());

    if deduct_secs == 0 && override_ttl.is_none() {
        return out;
    }

    let qdcount = u16::from_be_bytes([out[4], out[5]]) as usize;
    let ancount = u16::from_be_bytes([out[6], out[7]]) as usize;
    let nscount = u16::from_be_bytes([out[8], out[9]]) as usize;
    let arcount = u16::from_be_bytes([out[10], out[11]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Ok((_, next)) = skip_or_read_qname(&out, pos) else {
            return out;
        };
        if next + 4 > out.len() {
            return out;
        }
        pos = next + 4;
    }

    let total_rrs = ancount + nscount + arcount;
    for _ in 0..total_rrs {
        let Ok((_, next)) = skip_or_read_qname(&out, pos) else {
            break;
        };
        if next + 10 > out.len() {
            break;
        }
        let rtype = u16::from_be_bytes([out[next], out[next + 1]]);
        let rdlen = u16::from_be_bytes([out[next + 8], out[next + 9]]) as usize;

        // Do NOT touch TTL field on EDNS0 OPT pseudo-RR (type 41) because it stores extended RCODE/flags!
        if rtype != 41 {
            let cur_ttl = u32::from_be_bytes([
                out[next + 4],
                out[next + 5],
                out[next + 6],
                out[next + 7],
            ]);
            let updated_ttl = match override_ttl {
                Some(forced) => forced,
                None => cur_ttl.saturating_sub(deduct_secs).max(1),
            };
            out[next + 4..next + 8].copy_from_slice(&updated_ttl.to_be_bytes());
        }

        pos = next + 10 + rdlen;
        if pos > out.len() {
            break;
        }
    }

    out
}

/// Extracts `(rcode_name, min_ttl_secs, answers)` from a raw DNS wire response.
pub fn extract_response_summary(raw_resp: &[u8]) -> (String, u32, Vec<String>) {
    if raw_resp.len() < 12 {
        return ("ERROR".to_string(), 0, Vec::new());
    }
    let rcode = raw_resp[3] & 0x0F;
    let fallback_rcode = rcode_to_name(rcode).to_string();

    match parse_dns_response(raw_resp, None) {
        Ok(parsed) => {
            let min_ttl = parsed
                .records
                .iter()
                .map(|r| r.ttl)
                .min()
                .unwrap_or(if parsed.rcode == 0 { 60 } else { 30 });
            let answers: Vec<String> = parsed
                .records
                .into_iter()
                .take(4)
                .map(|r| r.value)
                .collect();
            (parsed.rcode_name, min_ttl, answers)
        }
        Err(_) => (fallback_rcode, 30, Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_protocol::build_dns_query;

    #[test]
    fn parses_query_synthesizes_answers_and_decrements_ttl_without_corrupting_edns() {
        let raw_q = build_dns_query(0x4321, "api.local.test", RecordType::A).unwrap();
        let parsed_q = parse_incoming_query(&raw_q).unwrap();
        assert_eq!(parsed_q.txid, 0x4321);
        assert_eq!(parsed_q.qname, "api.local.test");
        assert_eq!(parsed_q.qtype, 1);

        let resp = build_static_answer_response(
            &parsed_q,
            IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            300,
        );
        let rewritten = rewrite_response_txid_and_ttl(&resp, 0x9999, 120, None);
        let check = parse_dns_response(&rewritten, Some(0x9999)).unwrap();
        assert_eq!(check.records.len(), 1);
        assert_eq!(check.records[0].value, "127.0.0.1");
        assert_eq!(check.records[0].ttl, 180);

        let (blk_pkt, rcode, ans) = build_blocked_response(&parsed_q, ProxyBlockMode::ZeroIp);
        assert_eq!(rcode, "NOERROR");
        assert_eq!(ans, vec!["0.0.0.0"]);
        let blk_parsed = parse_dns_response(&blk_pkt, Some(0x4321)).unwrap();
        assert_eq!(blk_parsed.records[0].value, "0.0.0.0");
    }
}
