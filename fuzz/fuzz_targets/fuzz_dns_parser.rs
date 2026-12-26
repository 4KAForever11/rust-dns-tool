#![no_main]

use libfuzzer_sys::fuzz_target;
use rustdns_core::dns_protocol::parse_dns_response;
use rustdns_core::proxy_packet::{
    extract_answer_ips, extract_response_summary, parse_incoming_query, rewrite_https_svcb_params,
    rewrite_response_txid_and_ttl,
};

fuzz_target!(|data: &[u8]| {
    let _ = parse_dns_response(data, None);
    let _ = parse_incoming_query(data);
    let _ = rewrite_response_txid_and_ttl(data, 0x1234, 30, None);
    let _ = rewrite_https_svcb_params(data, true, true);
    let _ = extract_answer_ips(data);
    let _ = extract_response_summary(data);
});
