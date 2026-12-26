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

pub fn build_refused_response(query: &IncomingQuery) -> Vec<u8> {
    let hdr = build_header(query.txid, query.rd, 5, 0);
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

/// Builds a clean NOERROR empty (NODATA) response for suppressed AAAA queries
/// so dual-stack clients immediately fall back to IPv4 with zero timeouts.
pub fn build_nodata_response(query: &IncomingQuery) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(12 + query.question_bytes.len());
    pkt.extend_from_slice(&query.txid.to_be_bytes());
    let flags_hi: u8 = 0x80 | if query.rd { 0x01 } else { 0x00 };
    let flags_lo: u8 = 0x80; // RA=1, RCODE=0 (NOERROR)
    pkt.push(flags_hi);
    pkt.push(flags_lo);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0 (NODATA)
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    pkt.extend_from_slice(&query.question_bytes);
    pkt
}

/// Extracts all IPv4 (A) and IPv6 (AAAA) addresses from the Answer section of a raw DNS response.
pub fn extract_answer_ips(raw_resp: &[u8]) -> Vec<IpAddr> {
    if raw_resp.len() < 12 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([raw_resp[4], raw_resp[5]]) as usize;
    let ancount = u16::from_be_bytes([raw_resp[6], raw_resp[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Ok((_, next)) = skip_or_read_qname(raw_resp, pos) else {
            return Vec::new();
        };
        if next + 4 > raw_resp.len() {
            return Vec::new();
        }
        pos = next + 4;
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        let Ok((_, next)) = skip_or_read_qname(raw_resp, pos) else {
            break;
        };
        if next + 10 > raw_resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([raw_resp[next], raw_resp[next + 1]]);
        let rdlen = u16::from_be_bytes([raw_resp[next + 8], raw_resp[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > raw_resp.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            let b = &raw_resp[rdata_start..rdata_end];
            ips.push(IpAddr::V4(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3])));
        } else if rtype == 28 && rdlen == 16 {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&raw_resp[rdata_start..rdata_end]);
            ips.push(IpAddr::V6(std::net::Ipv6Addr::from(arr)));
        }
        pos = rdata_end;
    }
    ips
}

/// Rewrites A (type 1) or AAAA (type 28) RDATA in-place (or trims to `max_keep` fastest IPs)
/// so the fastest probed IP(s) are returned first to the OS / application.
///
/// To guarantee DNS compression pointers remain 100% valid across the packet, when `max_keep`
/// is `None` (FastFirst reordering) we swap the 4-byte / 16-byte RDATA payloads strictly in-place
/// (zero byte shifts!). When `max_keep` trims the answer count (StrictRace), we rebuild a clean
/// uncompressed answer packet containing the top fastest IPs.
pub fn rewrite_answer_ips_order(
    raw_resp: &[u8],
    query: &IncomingQuery,
    ordered_ips: &[IpAddr],
    max_keep: Option<usize>,
) -> Option<Vec<u8>> {
    if raw_resp.len() < 12 || ordered_ips.is_empty() {
        return None;
    }
    let want_rtype: u16 = match ordered_ips[0] {
        IpAddr::V4(_) => 1,
        IpAddr::V6(_) => 28,
    };
    let expected_rdlen: usize = if want_rtype == 1 { 4 } else { 16 };

    let qdcount = u16::from_be_bytes([raw_resp[4], raw_resp[5]]) as usize;
    let ancount = u16::from_be_bytes([raw_resp[6], raw_resp[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, next) = skip_or_read_qname(raw_resp, pos).ok()?;
        if next + 4 > raw_resp.len() {
            return None;
        }
        pos = next + 4;
    }

    let mut slots: Vec<(usize, u32)> = Vec::new();
    for _ in 0..ancount {
        let (_, next) = skip_or_read_qname(raw_resp, pos).ok()?;
        if next + 10 > raw_resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([raw_resp[next], raw_resp[next + 1]]);
        let ttl = u32::from_be_bytes([
            raw_resp[next + 4],
            raw_resp[next + 5],
            raw_resp[next + 6],
            raw_resp[next + 7],
        ]);
        let rdlen = u16::from_be_bytes([raw_resp[next + 8], raw_resp[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > raw_resp.len() {
            break;
        }
        if rtype == want_rtype && rdlen == expected_rdlen {
            slots.push((rdata_start, ttl));
        }
        pos = rdata_end;
    }

    if slots.is_empty() {
        return None;
    }

    let matching_ips: Vec<IpAddr> = ordered_ips
        .iter()
        .copied()
        .filter(|ip| matches!((ip, want_rtype), (IpAddr::V4(_), 1) | (IpAddr::V6(_), 28)))
        .collect();
    if matching_ips.is_empty() {
        return None;
    }

    // StrictRace trim mode: emit a clean packet containing ONLY the Top N fastest IPs
    if let Some(limit) = max_keep {
        let keep_n = limit.max(1).min(matching_ips.len());
        let ttl = slots[0].1.max(30);
        let mut pkt = Vec::with_capacity(12 + query.question_bytes.len() + keep_n * (12 + expected_rdlen));
        pkt.extend_from_slice(&query.txid.to_be_bytes());
        let flags_hi: u8 = 0x80 | if query.rd { 0x01 } else { 0x00 };
        let flags_lo: u8 = 0x80; // RA=1, NOERROR
        pkt.push(flags_hi);
        pkt.push(flags_lo);
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&(keep_n as u16).to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&query.question_bytes);

        for ip in matching_ips.iter().take(keep_n) {
            pkt.extend_from_slice(&[0xC0, 0x0C]); // pointer to QNAME at offset 12
            pkt.extend_from_slice(&want_rtype.to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes());
            pkt.extend_from_slice(&ttl.to_be_bytes());
            match ip {
                IpAddr::V4(v4) => {
                    pkt.extend_from_slice(&4u16.to_be_bytes());
                    pkt.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    pkt.extend_from_slice(&16u16.to_be_bytes());
                    pkt.extend_from_slice(&v6.octets());
                }
            }
        }
        return Some(pkt);
    }

    // FastFirst in-place reorder: keep every existing CNAME/additional RR untouched and overwrite
    // the A/AAAA RDATA slots in fastest-first order!
    let mut out = raw_resp.to_vec();
    for (idx, (offset, _)) in slots.iter().enumerate() {
        let chosen = matching_ips[idx % matching_ips.len()];
        match chosen {
            IpAddr::V4(v4) => out[*offset..*offset + 4].copy_from_slice(&v4.octets()),
            IpAddr::V6(v6) => out[*offset..*offset + 16].copy_from_slice(&v6.octets()),
        }
    }
    Some(out)
}

/// Rewrites RFC 9460 `HTTPS` (Type 65) / `SVCB` (Type 64) answer records to strip
/// `ipv6hint` (SvcParamKey 6) and/or `ech` (SvcParamKey 5).
///
/// Returns `Some(rewritten_packet)` if at least one parameter was stripped, or `None` if unchanged.
pub fn rewrite_https_svcb_params(
    raw_resp: &[u8],
    strip_ipv6hint: bool,
    strip_ech: bool,
) -> Option<Vec<u8>> {
    if (!strip_ipv6hint && !strip_ech) || raw_resp.len() < 12 {
        return None;
    }

    let qdcount = u16::from_be_bytes([raw_resp[4], raw_resp[5]]) as usize;
    let ancount = u16::from_be_bytes([raw_resp[6], raw_resp[7]]) as usize;
    let nscount = u16::from_be_bytes([raw_resp[8], raw_resp[9]]) as usize;
    let arcount = u16::from_be_bytes([raw_resp[10], raw_resp[11]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, next) = skip_or_read_qname(raw_resp, pos).ok()?;
        if next + 4 > raw_resp.len() {
            return None;
        }
        pos = next + 4;
    }

    // Only rewrite if there are no authority/additional compression pointers that would break,
    // or rebuild clean header + question + answer section (standard for HTTPS Type 65 responses).
    let header_and_q = &raw_resp[..pos];
    let mut out = Vec::with_capacity(raw_resp.len());
    out.extend_from_slice(header_and_q);

    let mut modified = false;
    let mut rr_pos = pos;
    let total_rrs = ancount + nscount + arcount;

    for idx in 0..total_rrs {
        let (_, next) = skip_or_read_qname(raw_resp, rr_pos).ok()?;
        if next + 10 > raw_resp.len() {
            return None;
        }
        let name_bytes = &raw_resp[rr_pos..next];
        let rtype = u16::from_be_bytes([raw_resp[next], raw_resp[next + 1]]);
        let rdlen = u16::from_be_bytes([raw_resp[next + 8], raw_resp[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > raw_resp.len() {
            return None;
        }

        // Only rewrite Type 65 (HTTPS) / Type 64 (SVCB) in the Answer section
        if idx < ancount && (rtype == 65 || rtype == 64) {
            if let Some(new_rdata) =
                strip_svcb_rdata_params(&raw_resp[rdata_start..rdata_end], strip_ipv6hint, strip_ech)
            {
                modified = true;
                out.extend_from_slice(name_bytes);
                out.extend_from_slice(&raw_resp[next..next + 8]); // type, class, ttl
                out.extend_from_slice(&(new_rdata.len() as u16).to_be_bytes());
                out.extend_from_slice(&new_rdata);
                rr_pos = rdata_end;
                continue;
            }
        }

        // If already modified earlier, drop NS/AR sections safely if they could carry stale offsets
        if modified && idx >= ancount && rtype != 41 {
            // Adjust NS/AR counts at the end by skipping non-OPT trailing sections
            rr_pos = rdata_end;
            continue;
        }

        out.extend_from_slice(&raw_resp[rr_pos..rdata_end]);
        rr_pos = rdata_end;
    }

    if !modified {
        return None;
    }

    // If trailing NS/AR non-OPT sections were skipped to guarantee valid pointers, zero NSCOUNT
    if nscount > 0 {
        out[8] = 0;
        out[9] = 0;
    }
    Some(out)
}

fn strip_svcb_rdata_params(
    rdata: &[u8],
    strip_ipv6hint: bool,
    strip_ech: bool,
) -> Option<Vec<u8>> {
    // RFC 9460: SvcPriority (2 bytes) + TargetName (wire labels, uncompressed per RFC 9460) + SvcParams
    if rdata.len() < 3 {
        return None;
    }
    let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
    if priority == 0 {
        // AliasMode has no SvcParams
        return None;
    }
    let mut pos = 2usize;
    loop {
        if pos >= rdata.len() {
            return None;
        }
        let len = rdata[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || pos + len > rdata.len() {
            return None;
        }
        pos += len;
    }

    let mut out = Vec::with_capacity(rdata.len());
    out.extend_from_slice(&rdata[..pos]);

    let mut stripped = false;
    while pos + 4 <= rdata.len() {
        let key = u16::from_be_bytes([rdata[pos], rdata[pos + 1]]);
        let val_len = u16::from_be_bytes([rdata[pos + 2], rdata[pos + 3]]) as usize;
        let next_pos = pos + 4 + val_len;
        if next_pos > rdata.len() {
            return None;
        }
        let should_drop = (strip_ipv6hint && key == 6) || (strip_ech && key == 5);
        if should_drop {
            stripped = true;
        } else {
            out.extend_from_slice(&rdata[pos..next_pos]);
        }
        pos = next_pos;
    }

    if stripped {
        Some(out)
    } else {
        None
    }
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

    #[test]
    fn strips_ipv6hint_and_ech_from_type65_https_records_preserving_alpn_and_ipv4hint() {
        let raw_q = build_dns_query(0x1122, "cdn.example.com", RecordType::Https).unwrap();
        let q = parse_incoming_query(&raw_q).unwrap();

        // Build Type 65 HTTPS RDATA: priority=1, target=".", params=[alpn(1)="h2", ipv4hint(4)=1.2.3.4, ech(5)=0xAA, ipv6hint(6)=::1]
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&1u16.to_be_bytes()); // priority 1
        rdata.push(0); // target "."
        // key 1 (alpn): "\x02h2"
        rdata.extend_from_slice(&1u16.to_be_bytes());
        rdata.extend_from_slice(&3u16.to_be_bytes());
        rdata.extend_from_slice(&[2, b'h', b'2']);
        // key 4 (ipv4hint): 1.2.3.4
        rdata.extend_from_slice(&4u16.to_be_bytes());
        rdata.extend_from_slice(&4u16.to_be_bytes());
        rdata.extend_from_slice(&[1, 2, 3, 4]);
        // key 5 (ech): 0xAA, 0xBB
        rdata.extend_from_slice(&5u16.to_be_bytes());
        rdata.extend_from_slice(&2u16.to_be_bytes());
        rdata.extend_from_slice(&[0xAA, 0xBB]);
        // key 6 (ipv6hint): 2001:db8::1
        rdata.extend_from_slice(&6u16.to_be_bytes());
        rdata.extend_from_slice(&16u16.to_be_bytes());
        rdata.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

        let mut pkt = Vec::new();
        pkt.extend_from_slice(&q.txid.to_be_bytes());
        pkt.extend_from_slice(&[0x81, 0x80]);
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&q.question_bytes);
        pkt.extend_from_slice(&[0xC0, 0x0C]);
        pkt.extend_from_slice(&65u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&300u32.to_be_bytes());
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);

        // Strip ipv6hint only
        let stripped = rewrite_https_svcb_params(&pkt, true, false).expect("should strip ipv6hint");
        let parsed = parse_dns_response(&stripped, Some(0x1122)).unwrap();
        assert_eq!(parsed.records.len(), 1);
        assert!(parsed.records[0].value.contains("1.2.3.4"));
        assert!(!parsed.records[0].value.contains("2001:db8"));

        // Strip both ipv6hint and ech -> smaller packet
        let stripped_both = rewrite_https_svcb_params(&pkt, true, true).expect("should strip both");
        assert!(stripped_both.len() < stripped.len());
    }

    #[test]
    fn reorders_and_trims_answer_ips_for_speed_pick() {
        let raw_q = build_dns_query(0x7777, "fast.example.com", RecordType::A).unwrap();
        let q = parse_incoming_query(&raw_q).unwrap();

        let mut pkt = Vec::new();
        pkt.extend_from_slice(&q.txid.to_be_bytes());
        pkt.extend_from_slice(&[0x81, 0x80]);
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&2u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&q.question_bytes);
        for octets in [[10u8, 0, 0, 1], [10, 0, 0, 2]] {
            pkt.extend_from_slice(&[0xC0, 0x0C]);
            pkt.extend_from_slice(&1u16.to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes());
            pkt.extend_from_slice(&120u32.to_be_bytes());
            pkt.extend_from_slice(&4u16.to_be_bytes());
            pkt.extend_from_slice(&octets);
        }

        let ips = extract_answer_ips(&pkt);
        assert_eq!(ips.len(), 2);

        let reordered = rewrite_answer_ips_order(&pkt, &q, &[ips[1], ips[0]], None).unwrap();
        let after = extract_answer_ips(&reordered);
        assert_eq!(after, vec![ips[1], ips[0]]);

        let trimmed = rewrite_answer_ips_order(&pkt, &q, &[ips[1], ips[0]], Some(1)).unwrap();
        let after_trim = extract_answer_ips(&trimmed);
        assert_eq!(after_trim, vec![ips[1]]);
    }

    #[test]
    fn fuzz_resilience_100k_malformed_wire_packets_zero_panics() {
        // Deterministic PRNG (xorshift64) hammering all DNS parsers & rewriters with 100,000
        // random/mutated/truncated/compression-loop wire samples to guarantee zero panics.
        let mut seed: u64 = 0x5EED_CAFE_BABE_1337;
        let mut next_u64 = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let mut buf = [0u8; 256];
        for iter in 0..100_000usize {
            let len = (next_u64() as usize) % 256;
            for chunk in buf[..len].chunks_mut(8) {
                let r = next_u64().to_le_bytes();
                chunk.copy_from_slice(&r[..chunk.len()]);
            }
            // Inject compression pointer traps and Type 65 HTTPS edge cases periodically
            if len >= 20 && iter % 7 == 0 {
                buf[4] = 0;
                buf[5] = 1;
                buf[6] = 0;
                buf[7] = 2;
                buf[12] = 0xC0;
                buf[13] = 0x0C; // self-referential pointer loop
            }
            let slice = &buf[..len];
            let _ = parse_dns_response(slice, None);
            let _ = parse_incoming_query(slice);
            let _ = rewrite_response_txid_and_ttl(slice, 0xABCD, 15, None);
            let _ = rewrite_https_svcb_params(slice, true, true);
            let _ = extract_answer_ips(slice);
            let _ = extract_response_summary(slice);
        }
    }
}
