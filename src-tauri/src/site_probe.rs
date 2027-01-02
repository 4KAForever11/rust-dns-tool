use super::*;
use rustdns_core::dns_protocol::query_doh;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
const LIMIT: Duration = Duration::from_millis(2400);
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Copy)]
pub enum Source {
    Windows,
    Adapter,
    Proxy,
    Public,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Row {
    pub source: Source,
    pub server: String,
    pub protocol: String,
    pub family: String,
    pub ips: Vec<IpAddr>,
    pub error: Option<String>,
    pub ms: Option<f64>,
}
impl Row {
    fn new(source: Source, server: &str, protocol: &str, v6: bool) -> Self {
        Self {
            source,
            server: server.into(),
            protocol: protocol.into(),
            family: if v6 { "AAAA" } else { "A" }.into(),
            ips: vec![],
            error: None,
            ms: None,
        }
    }
    async fn query(&mut self, name: &str, port: u16) -> Result<Vec<IpAddr>, String> {
        let v6 = self.family == "AAAA";
        if self.source == Source::Windows {
            return Ok(tokio::net::lookup_host((name, 443))
                .await
                .map_err(|e| e.to_string())?
                .map(|s| s.ip())
                .collect());
        }
        let ty = if v6 { RecordType::Aaaa } else { RecordType::A };
        let (reply, _) = if self.protocol == "DoH" {
            query_doh(
                &build_doh_http_client_direct(2400),
                &self.server,
                name,
                ty,
                LIMIT,
            )
            .await
        } else {
            query_udp(
                self.server.parse().map_err(|_| "地址无效")?,
                port,
                name,
                ty,
                LIMIT,
            )
            .await
        }
        .map_err(|e| e.to_string())?;
        if reply.rcode_name != "NOERROR" {
            return Err(reply.rcode_name);
        }
        Ok(reply
            .records
            .into_iter()
            .filter(|r| r.record_type == self.family)
            .filter_map(|r| r.value.parse().ok())
            .collect())
    }
}
pub async fn resolve(name: &str, adapter: Option<String>, proxy: Option<u16>) -> (Vec<Row>, bool) {
    let card = tokio::task::spawn_blocking(windows_net::list_adapters)
        .await
        .ok()
        .and_then(Result::ok)
        .and_then(|list| list.into_iter().find(|a| Some(&a.name) == adapter.as_ref()));
    let local = rustdns_core::proxy_router::is_intranet_domain(name)
        || card
            .as_ref()
            .and_then(|c| c.dns_suffix.as_deref())
            .is_some_and(|s| {
                let suffix = s.trim_matches('.').to_ascii_lowercase();
                !suffix.is_empty() && (name == suffix || name.ends_with(&format!(".{suffix}")))
            });
    let mut jobs = Vec::new();
    for v6 in [false, true] {
        let mut add = |src, server: &str, protocol: &str, port: Option<u16>| {
            let mut row = Row::new(src, server, protocol, v6);
            let job = port.map(|p| {
                let mut target = row.clone();
                let domain = name.to_owned();
                tokio::spawn(async move {
                    let t = Instant::now();
                    let reply = timeout(LIMIT, target.query(&domain, p))
                        .await
                        .map_err(|_| "超时".to_string())
                        .and_then(|r| r);
                    (reply, round1(t.elapsed().as_secs_f64() * 1000.))
                })
            });
            if job.is_none() {
                row.error = Some(
                    if src == Source::Proxy {
                        "未启用"
                    } else {
                        "未检测"
                    }
                    .into(),
                )
            }
            jobs.push((row, job));
        };
        add(Source::Windows, "Windows", "系统", Some(0));
        let servers = card
            .iter()
            .flat_map(|a| a.ipv4_dns.iter().chain(&a.ipv6_dns))
            .take(8)
            .collect::<Vec<_>>();
        if servers.is_empty() {
            add(
                Source::Adapter,
                adapter.as_deref().unwrap_or("未选择网卡"),
                "UDP",
                None,
            )
        }
        for ip in servers {
            add(Source::Adapter, ip, "UDP", Some(53))
        }
        add(Source::Proxy, "127.0.0.1", "UDP", proxy);
        if !local {
            add(Source::Public, "223.5.5.5", "UDP", Some(53));
            add(Source::Public, "119.29.29.29", "UDP", Some(53));
            add(
                Source::Public,
                "https://dns.alidns.com/dns-query",
                "DoH",
                Some(443),
            );
            add(
                Source::Public,
                "https://cloudflare-dns.com/dns-query",
                "DoH",
                Some(443),
            );
        }
    }
    let mut rows = vec![];
    for (mut r, job) in jobs {
        if let Some(job) = job {
            match job.await {
                Ok((res, ms)) => {
                    r.ms = Some(ms);
                    match res {
                        Ok(mut ips) => {
                            ips.retain(|ip| ip.is_ipv6() == (r.family == "AAAA"));
                            ips.sort();
                            ips.dedup();
                            r.ips = ips;
                            if r.ips.is_empty() {
                                r.error = Some("无记录".into())
                            }
                        }
                        Err(e) => r.error = Some(e),
                    }
                }
                Err(_) => r.error = Some("检测任务失败".into()),
            }
        }
        rows.push(r);
    }
    (rows, local)
}
pub fn summary(rows: &[Row], local: bool) -> (String, bool) {
    let status = |src| {
        if rows.iter().any(|r| r.source == src && !r.ips.is_empty()) {
            "正常"
        } else if rows.iter().any(|r| {
            r.source == src && (r.ms.is_some() || r.error.as_deref() == Some("检测任务失败"))
        }) {
            "未解析"
        } else {
            "未检测"
        }
    };
    let card = status(Source::Adapter);
    let win = status(Source::Windows);
    let public = if local {
        "内网已跳过"
    } else {
        status(Source::Public)
    };
    (
        format!(
            "Windows {win} · 网卡 DNS {card} · 本地代理 {} · 公共对照 {public}",
            status(Source::Proxy)
        ),
        win == "未解析" || card == "未解析",
    )
}
pub fn step(
    id: &str,
    title: &str,
    status: &str,
    summary: String,
    detail: Option<String>,
    time: Option<f64>,
) -> SiteDoctorStep {
    SiteDoctorStep {
        id: id.into(),
        title: title.into(),
        status: status.into(),
        summary,
        detail,
        latency_ms: time,
    }
}
fn elapsed(t: Instant) -> f64 {
    round1(t.elapsed().as_secs_f64() * 1000.)
}
fn connect_error(kind: std::io::ErrorKind) -> &'static str {
    match kind {
        std::io::ErrorKind::TimedOut => "超时",
        std::io::ErrorKind::ConnectionRefused => "拒绝连接",
        _ => "连接失败",
    }
}
pub struct TransportOutcome {
    pub ipv4_reachable: bool,
    pub ipv6_reachable: bool,
    pub tls_ok: bool,
    pub http_status: Option<u16>,
    pub ttfb_ms: Option<f64>,
    pub redirects: Vec<String>,
    pub ip_probes: Vec<IpProbeDetail>,
    pub tls_info: Option<TlsCertInfo>,
}

/// Extracts the last CommonName (OID 2.5.4.3) from a DER-encoded X.509 certificate.
/// In X.509 TBSCertificate order, Issuer appears before Subject, so the last CN match is the Subject CN.
pub(crate) fn extract_der_subject_cn(der: &[u8]) -> Option<String> {
    const OID_CN: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];
    let mut last_cn: Option<String> = None;
    let mut i = 0usize;
    while i + OID_CN.len() + 2 <= der.len() {
        if der[i..i + OID_CN.len()] == OID_CN {
            let tag_pos = i + OID_CN.len();
            let tag = der[tag_pos];
            // UTF8String (0x0C), PrintableString (0x13), TeletexString (0x14), IA5String (0x16)
            if matches!(tag, 0x0C | 0x13 | 0x14 | 0x16) {
                let len_byte = der[tag_pos + 1];
                if len_byte < 0x80 {
                    let len = len_byte as usize;
                    let val_start = tag_pos + 2;
                    if val_start + len <= der.len() {
                        if let Ok(s) = std::str::from_utf8(&der[val_start..val_start + len]) {
                            let clean = s.trim();
                            if !clean.is_empty() {
                                last_cn = Some(clean.to_string());
                            }
                        }
                    }
                }
            }
            i += OID_CN.len();
        } else {
            i += 1;
        }
    }
    last_cn
}

async fn request_head(
    stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    name: &str,
) -> Result<(u16, Option<String>, f64), String> {
    let t = Instant::now();
    stream
        .write_all(
            format!(
                "HEAD / HTTP/1.1\r\nHost: {name}\r\nUser-Agent: RustDNS-SiteDoctor/4.6\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;
    let mut buf = [0u8; 4096];
    let mut n = 0;
    let mut ttfb: Option<f64> = None;
    while n < buf.len() {
        let size = stream
            .read(&mut buf[n..])
            .await
            .map_err(|e| e.to_string())?;
        if size == 0 {
            break;
        }
        if ttfb.is_none() {
            ttfb = Some(elapsed(t));
        }
        n += size;
        if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    let first_line = text.lines().next().unwrap_or("");
    if !first_line.starts_with("HTTP/1.") {
        return Err("无有效 HTTP 状态行".into());
    }
    let status = first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|v| (100..600).contains(v))
        .ok_or_else(|| "HTTP 状态码无效".to_string())?;

    let location = text.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case("location") {
            let loc = v.trim();
            if !loc.is_empty() {
                return Some(loc.to_string());
            }
        }
        None
    });
    Ok((status, location, ttfb.unwrap_or_else(|| elapsed(t))))
}

async fn trace_redirect_chain(domain: &str, first_location: &str) -> (Vec<String>, Option<u16>) {
    let mut chain = vec![first_location.to_string()];
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(2200))
        .build()
    else {
        return (chain, None);
    };

    let mut current = if first_location.starts_with("http://") || first_location.starts_with("https://") {
        first_location.to_string()
    } else if first_location.starts_with('/') {
        format!("https://{domain}{first_location}")
    } else {
        format!("https://{domain}/{first_location}")
    };

    let mut final_code = None;
    for _ in 0..4 {
        let Ok(Ok(resp)) = timeout(Duration::from_millis(2200), client.head(&current).send()).await else {
            break;
        };
        let code = resp.status().as_u16();
        final_code = Some(code);
        if matches!(code, 301 | 302 | 303 | 307 | 308) {
            if let Some(next_loc) = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                chain.push(next_loc.to_string());
                current = if next_loc.starts_with("http://") || next_loc.starts_with("https://") {
                    next_loc.to_string()
                } else if next_loc.starts_with('/') {
                    format!("https://{domain}{next_loc}")
                } else {
                    format!("https://{domain}/{next_loc}")
                };
                continue;
            }
        }
        break;
    }
    (chain, final_code)
}

pub async fn compare_paths(
    domain: &str,
    system_proxy_server: Option<&str>,
    tun_active: bool,
) -> Vec<PathCompareResult> {
    let mut results = Vec::new();
    let url = format!("https://{domain}/");

    // 1. Direct path (explicitly bypassing Windows system HTTP proxy)
    let direct_res = async {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_millis(4000))
            .build()
            .map_err(|e| e.to_string())?;
        let t = Instant::now();
        let resp = timeout(Duration::from_millis(4000), client.head(&url).send())
            .await
            .map_err(|_| "直连请求超时".to_string())?
            .map_err(|e| format!("直连失败: {e}"))?;
        let code = resp.status().as_u16();
        let ok = (200..400).contains(&code) || matches!(code, 403 | 405);
        Ok::<PathCompareResult, String>(PathCompareResult {
            path: "direct".into(),
            label: if tun_active {
                "直连客户端（系统存在 TUN 虚拟网卡，仍可能经 TUN 路由）".into()
            } else {
                "直连路径（跳过系统 HTTP 代理）".into()
            },
            ok,
            http_status: Some(code),
            ttfb_ms: Some(elapsed(t)),
            final_url: Some(resp.url().to_string()),
            error: if ok { None } else { Some(format!("HTTP {code}")) },
        })
    }
    .await
    .unwrap_or_else(|e| PathCompareResult {
        path: "direct".into(),
        label: "直连路径（跳过系统 HTTP 代理）".into(),
        ok: false,
        http_status: None,
        ttfb_ms: None,
        final_url: None,
        error: Some(e),
    });
    results.push(direct_res);

    // 2. System proxy path (if Windows System Proxy is configured)
    let proxy_raw = system_proxy_server
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(raw) = proxy_raw {
        // Handle Windows "http=127.0.0.1:7890;https=127.0.0.1:7890" syntax cleanly
        let chosen = raw
            .split(';')
            .find_map(|part| part.strip_prefix("https="))
            .or_else(|| raw.split(';').find_map(|part| part.strip_prefix("http=")))
            .unwrap_or(raw)
            .trim();
        let proxy_url = if chosen.contains("://") {
            chosen.to_string()
        } else {
            format!("http://{chosen}")
        };
        let label = format!("系统代理路径 ({proxy_url})");
        let proxy_res = async {
            let proxy = reqwest::Proxy::all(&proxy_url).map_err(|e| format!("代理地址无效: {e}"))?;
            let client = reqwest::Client::builder()
                .proxy(proxy)
                .timeout(Duration::from_millis(4500))
                .build()
                .map_err(|e| e.to_string())?;
            let t = Instant::now();
            let resp = timeout(Duration::from_millis(4500), client.head(&url).send())
                .await
                .map_err(|_| "经代理请求超时".to_string())?
                .map_err(|e| format!("经代理连接失败: {e}"))?;
            let code = resp.status().as_u16();
            let ok = (200..400).contains(&code) || matches!(code, 403 | 405);
            Ok::<PathCompareResult, String>(PathCompareResult {
                path: "system_proxy".into(),
                label: label.clone(),
                ok,
                http_status: Some(code),
                ttfb_ms: Some(elapsed(t)),
                final_url: Some(resp.url().to_string()),
                error: if ok { None } else { Some(format!("HTTP {code}")) },
            })
        }
        .await
        .unwrap_or_else(|e| PathCompareResult {
            path: "system_proxy".into(),
            label,
            ok: false,
            http_status: None,
            ttfb_ms: None,
            final_url: None,
            error: Some(e),
        });
        results.push(proxy_res);
    } else {
        results.push(PathCompareResult {
            path: "system_proxy".into(),
            label: "系统 HTTP 代理路径".into(),
            ok: false,
            http_status: None,
            ttfb_ms: None,
            final_url: None,
            error: Some(
                if tun_active {
                    "未配置 Windows 系统 HTTP 代理（当前由 TUN 模式透明接管）"
                } else {
                    "未开启 Windows 系统代理，跳过代理路径对照"
                }
                .into(),
            ),
        });
    }
    results
}

pub async fn transport(
    domain: &str,
    ips: &[IpAddr],
    steps: &mut Vec<SiteDoctorStep>,
) -> TransportOutcome {
    let start = Instant::now();
    let mut jobs = tokio::task::JoinSet::new();
    for v6 in [false, true] {
        for ip in ips
            .iter()
            .copied()
            .filter(|ip| ip.is_ipv6() == v6 && !ip.is_unspecified())
            .take(4)
        {
            jobs.spawn(async move {
                let t = Instant::now();
                let result = timeout(LIMIT, TcpStream::connect(SocketAddr::new(ip, 443)))
                    .await
                    .map_err(|_| "超时".to_string())
                    .and_then(|v| v.map_err(|e| format!("{} · {e}", connect_error(e.kind()))));
                (ip, result, elapsed(t))
            });
        }
    }
    let mut ok = [false; 2];
    let mut details = vec![];
    let mut ip_probes = vec![];
    let mut first: Option<(IpAddr, TcpStream)> = None;
    while let Some(row) = jobs.join_next().await {
        if let Ok((ip, result, ms)) = row {
            let (is_ok, err_msg, msg) = match result {
                Ok(stream) => {
                    ok[ip.is_ipv6() as usize] = true;
                    first.get_or_insert((ip, stream));
                    (true, None, "已连接".to_string())
                }
                Err(e) => (false, Some(e.clone()), e),
            };
            ip_probes.push(IpProbeDetail {
                ip: ip.to_string(),
                family: if ip.is_ipv6() { "IPv6" } else { "IPv4" }.into(),
                ok: is_ok,
                ms,
                error: err_msg,
            });
            details.push(format!("{ip} {msg} ({ms} ms)"))
        }
    }
    ip_probes.sort_by(|a, b| {
        a.family
            .cmp(&b.family)
            .then_with(|| b.ok.cmp(&a.ok))
            .then_with(|| a.ms.total_cmp(&b.ms))
    });

    let has_v4 = ips.iter().any(|ip| ip.is_ipv4() && !ip.is_unspecified());
    let has_v6 = ips.iter().any(|ip| ip.is_ipv6() && !ip.is_unspecified());
    let v4_label = if ok[0] {
        "可达"
    } else if has_v4 {
        "未连通"
    } else {
        "无 A 记录"
    };
    let v6_label = if ok[1] {
        "可达"
    } else if has_v6 {
        "未连通"
    } else {
        "无 AAAA 记录"
    };
    steps.push(step(
        "v4_v6_connect",
        "3. 多地址 TCP 443 直连",
        if first.is_some() {
            "ok"
        } else if details.is_empty() {
            "info"
        } else {
            "error"
        },
        format!(
            "IPv4 {v4_label} · IPv6 {v6_label}（共测 {} 个 IP）",
            ip_probes.len()
        ),
        Some(details.join(" / ")),
        Some(elapsed(start)),
    ));

    let mut tls_ok = false;
    let mut tls_info: Option<TlsCertInfo> = None;
    let mut status = None;
    let mut ttfb_ms = None;
    let mut redirects = Vec::new();

    if let Some((target_ip, stream)) = first {
        let config = rustdns_core::dns_protocol::build_tls_client_config(None);
        let t = Instant::now();
        let result = async {
            let name = rustls::pki_types::ServerName::try_from(domain.to_owned())
                .map_err(|e| e.to_string())?;
            let connector =
                tokio_rustls::TlsConnector::from(Arc::new(config.map_err(|e| e.to_string())?));
            timeout(Duration::from_secs(4), connector.connect(name, stream))
                .await
                .map_err(|_| "TLS 超时".to_string())?
                .map_err(|e| e.to_string())
        }
        .await;
        let tls_ms = elapsed(t);
        match result {
            Err(e) => {
                tls_info = Some(TlsCertInfo {
                    verified: false,
                    protocol_version: "未完成".into(),
                    cipher_suite: String::new(),
                    cert_chain_len: 0,
                    leaf_subject: None,
                    target_ip: target_ip.to_string(),
                    handshake_ms: tls_ms,
                    error: Some(e.clone()),
                });
                steps.push(step(
                    "tcp_tls",
                    "4. TLS 握手与证书",
                    "error",
                    "TLS 握手未完成".into(),
                    Some(e),
                    Some(tls_ms),
                ));
            }
            Ok(mut stream) => {
                tls_ok = true;
                let (_, conn) = stream.get_ref();
                let proto = conn
                    .protocol_version()
                    .map(|v| format!("{v:?}"))
                    .unwrap_or_else(|| "TLS".into());
                let cipher = conn
                    .negotiated_cipher_suite()
                    .map(|c| format!("{:?}", c.suite()))
                    .unwrap_or_default();
                let certs = conn.peer_certificates().unwrap_or(&[]);
                let chain_len = certs.len();
                let leaf_cn = certs
                    .first()
                    .and_then(|c| extract_der_subject_cn(c.as_ref()));

                let cert_detail = format!(
                    "{proto}{} · 证书链 {chain_len} 级{} · 节点 {target_ip}",
                    if cipher.is_empty() {
                        String::new()
                    } else {
                        format!(" · {cipher}")
                    },
                    leaf_cn
                        .as_deref()
                        .map(|cn| format!(" · CN={cn}"))
                        .unwrap_or_default()
                );
                tls_info = Some(TlsCertInfo {
                    verified: true,
                    protocol_version: proto.clone(),
                    cipher_suite: cipher,
                    cert_chain_len: chain_len,
                    leaf_subject: leaf_cn,
                    target_ip: target_ip.to_string(),
                    handshake_ms: tls_ms,
                    error: None,
                });

                steps.push(step(
                    "tcp_tls",
                    "4. TLS 握手与证书",
                    "ok",
                    format!("{proto} 握手与证书验证通过"),
                    Some(cert_detail),
                    Some(tls_ms),
                ));

                let http = timeout(Duration::from_secs(4), request_head(&mut stream, domain))
                    .await
                    .map_err(|_| "HTTP 首字节响应超时".to_string())
                    .and_then(|r| r);
                match http {
                    Ok((code, loc, first_byte_ms)) => {
                        status = Some(code);
                        ttfb_ms = Some(first_byte_ms);
                        let mut detail_parts = vec![format!("首字节 TTFB {first_byte_ms} ms")];
                        if let Some(first_loc) = loc {
                            let (chain, final_code) = trace_redirect_chain(domain, &first_loc).await;
                            let hops = chain.len();
                            detail_parts.push(format!(
                                "重定向 {hops} 次 → {}{}",
                                chain.last().cloned().unwrap_or(first_loc),
                                final_code
                                    .map(|fc| format!(" (最终 HTTP {fc})"))
                                    .unwrap_or_default()
                            ));
                            redirects = chain;
                        }
                        steps.push(step(
                            "http_resp",
                            "5. HTTP 首字节与重定向",
                            match code {
                                200..=399 => "ok",
                                _ => "warn",
                            },
                            format!("HTTP {code} · TTFB {first_byte_ms} ms"),
                            Some(detail_parts.join(" · ")),
                            Some(first_byte_ms),
                        ));
                    }
                    Err(e) => {
                        steps.push(step(
                            "http_resp",
                            "5. HTTP 首字节与重定向",
                            "error",
                            e,
                            None,
                            None,
                        ));
                    }
                }
            }
        }
    } else {
        steps.push(step(
            "tcp_tls",
            "4. TLS 握手与证书",
            "info",
            "未执行 · 无 TCP 连接".into(),
            None,
            None,
        ))
    }
    if !tls_ok {
        steps.push(step(
            "http_resp",
            "5. HTTP 首字节与重定向",
            "info",
            "未执行 · TLS 未建立".into(),
            None,
            None,
        ))
    }
    TransportOutcome {
        ipv4_reachable: ok[0],
        ipv6_reachable: ok[1],
        tls_ok,
        http_status: status,
        ttfb_ms,
        redirects,
        ip_probes,
        tls_info,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn source_not_position() {
        let mut card = Row::new(Source::Adapter, "a", "UDP", false);
        card.ms = Some(2000.);
        card.error = Some("超时".into());
        let mut public = Row::new(Source::Public, "b", "DoH", false);
        public.ips.push("1.1.1.1".parse().unwrap());
        public.ms = Some(5.);
        let mut rows = vec![public, card];
        assert!(summary(&rows, false).1);
        rows.reverse();
        assert!(summary(&rows, false).0.contains("网卡 DNS 未解析"));
        rows.swap(0, 1);
        rows[0].source = Source::Adapter;
        rows[1].source = Source::Public;
        assert!(!summary(&rows, false).1);
        assert!(summary(&rows[1..], false).0.contains("网卡 DNS 未检测"));
        assert!(summary(&[], true).0.contains("内网已跳过"));
    }
    #[tokio::test]
    async fn missing_ips_skip_tls_and_http() {
        let mut steps = vec![];
        let out = transport("example.com", &[], &mut steps).await;
        assert!(!out.ipv4_reachable && !out.ipv6_reachable && !out.tls_ok);
        assert!(out.http_status.is_none() && out.ttfb_ms.is_none());
        assert!(steps[0].summary.contains("无 A 记录"));
        assert!(steps[0].summary.contains("无 AAAA 记录"));
        assert!(steps[1].latency_ms.is_none() && steps[2].latency_ms.is_none());
        assert_eq!(
            connect_error(std::io::ErrorKind::ConnectionRefused),
            "拒绝连接"
        );
    }
    #[tokio::test]
    async fn http_read_captures_status_location_and_ttfb() {
        let (mut a, mut b) = tokio::io::duplex(512);
        b.write_all(b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://www.example.com/\r\n\r\n")
            .await
            .unwrap();
        let (code, loc, ttfb) = request_head(&mut a, "example.com").await.unwrap();
        assert_eq!(code, 301);
        assert_eq!(loc.as_deref(), Some("https://www.example.com/"));
        assert!(ttfb >= 0.0);
        assert!(
            timeout(Duration::from_millis(20), request_head(&mut a, "example.com"))
                .await
                .is_err()
        );
    }
    #[test]
    fn der_cn_parser_picks_subject_over_issuer() {
        // Synthetic DER bytes containing Issuer CN="Test Root CA" followed by Subject CN="*.github.com"
        let mut der = Vec::new();
        der.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 12]);
        der.extend_from_slice(b"Test Root CA");
        der.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 12]);
        der.extend_from_slice(b"*.github.com");
        assert_eq!(extract_der_subject_cn(&der).as_deref(), Some("*.github.com"));
    }
}
