use crate::benchmark::build_doh_http_client;
use crate::dns_protocol::{query_doh, query_tcp, query_udp};
use crate::models::{DnsProtocol, LookupResult, RecordType};
use std::net::IpAddr;
use std::time::Duration;

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

pub async fn lookup_domain(
    domain: &str,
    record_type: RecordType,
    server: &str,
    server_label: &str,
    protocol: DnsProtocol,
    timeout_ms: u64,
) -> LookupResult {
    let trimmed_domain = domain.trim();
    let trimmed_server = server.trim();
    let timeout = Duration::from_millis(timeout_ms.clamp(500, 10_000));

    let res = match protocol {
        DnsProtocol::Doh => {
            let client = build_doh_http_client(timeout_ms);
            query_doh(&client, trimmed_server, trimmed_domain, record_type, timeout).await
        }
        DnsProtocol::Tcp => match trimmed_server.parse::<IpAddr>() {
            Ok(ip) => query_tcp(ip, 53, trimmed_domain, record_type, timeout).await,
            Err(_) => Err(crate::dns_protocol::DnsProtoError::Network(format!(
                "无效 DNS IP 地址: {}",
                trimmed_server
            ))),
        },
        DnsProtocol::Udp => match trimmed_server.parse::<IpAddr>() {
            Ok(ip) => {
                let udp_res = query_udp(ip, 53, trimmed_domain, record_type, timeout).await;
                match udp_res {
                    Ok((parsed, ms)) if !parsed.truncated => Ok((parsed, ms)),
                    _ => query_tcp(ip, 53, trimmed_domain, record_type, timeout).await,
                }
            }
            Err(_) => Err(crate::dns_protocol::DnsProtoError::Network(format!(
                "无效 DNS IP 地址: {}",
                trimmed_server
            ))),
        },
    };

    match res {
        Ok((parsed, ms)) => LookupResult {
            domain: trimmed_domain.to_string(),
            server: trimmed_server.to_string(),
            server_label: server_label.to_string(),
            protocol,
            query_type: record_type,
            rcode: parsed.rcode_name,
            latency_ms: Some(round1(ms)),
            records: parsed.records,
            error: None,
        },
        Err(e) => LookupResult {
            domain: trimmed_domain.to_string(),
            server: trimmed_server.to_string(),
            server_label: server_label.to_string(),
            protocol,
            query_type: record_type,
            rcode: "ERROR".to_string(),
            latency_ms: None,
            records: Vec::new(),
            error: Some(e.to_string()),
        },
    }
}

pub async fn compare_resolvers(
    domain: &str,
    record_type: RecordType,
    system_dns_ip: Option<String>,
    timeout_ms: u64,
) -> Vec<LookupResult> {
    let mut targets: Vec<(String, String, DnsProtocol)> = Vec::new();
    if let Some(sys_ip) = system_dns_ip.filter(|s| !s.trim().is_empty()) {
        targets.push((
            sys_ip.clone(),
            format!("当前网卡 DNS ({})", sys_ip),
            DnsProtocol::Udp,
        ));
    }
    targets.push((
        "223.5.5.5".to_string(),
        "阿里 AliDNS".to_string(),
        DnsProtocol::Udp,
    ));
    targets.push((
        "https://dns.alidns.com/dns-query".to_string(),
        "阿里 DoH (加密对照)".to_string(),
        DnsProtocol::Doh,
    ));
    targets.push((
        "119.29.29.29".to_string(),
        "腾讯 DNSPod".to_string(),
        DnsProtocol::Udp,
    ));
    targets.push((
        "https://cloudflare-dns.com/dns-query".to_string(),
        "Cloudflare DoH (海外加密对照)".to_string(),
        DnsProtocol::Doh,
    ));

    let domain_owned = domain.trim().to_string();
    let mut handles = Vec::with_capacity(targets.len());
    for (srv, label, proto) in targets {
        let dom = domain_owned.clone();
        handles.push(tokio::spawn(async move {
            lookup_domain(&dom, record_type, &srv, &label, proto, timeout_ms).await
        }));
    }

    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(r) = h.await {
            out.push(r);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lookup_reports_clear_error_for_invalid_server_address() {
        let res = lookup_domain(
            "example.com",
            RecordType::A,
            "not-an-ip",
            "Bad Server",
            DnsProtocol::Udp,
            1000,
        )
        .await;
        assert!(res.error.is_some());
        assert!(res.records.is_empty());
        assert_eq!(res.rcode, "ERROR");
    }
}
