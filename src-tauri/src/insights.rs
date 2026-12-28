use super::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{fs, net::Ipv4Addr, time::Duration};
#[tauri::command]
pub async fn trace_path(
    state: State<'_, AppState>,
    domain: String,
    v6: bool,
    process: String,
    draft: String,
    live: bool,
) -> Result<Value, String> {
    let lp = state.local_proxy.clone();
    let qt = if v6 { RecordType::Aaaa } else { RecordType::A };
    let d = dns_protocol::normalize_query_domain(&domain, qt)
        .map_err(|e| e.to_string())?
        .to_ascii_lowercase();
    if draft.len() > 16384 {
        return Err("模拟规则过长".into());
    }
    let copy = lp.clone();
    let name = d.clone();
    let steps = tokio::task::spawn_blocking(move || {
        copy.explain(&name, v6, &process, if live { "" } else { &draft })
    })
    .await
    .map_err(|e| e.to_string())?;
    let route = NetworkRoute::detect();
    let mut result = json!({"steps":steps,"actual":null});
    if live {
        if lp.is_running() {
            let mut local = lp.live_trace(&d, qt).await?;
            local["steps"] = result["steps"].take();
            result = local;
        } else {
            let adapters = windows_net::list_adapters()?;
            let selected = state.selected_adapter.lock().ok().and_then(|x| x.clone());
            let a = adapters
                .iter()
                .find(|a| a.connected && Some(&a.name) == selected.as_ref())
                .or_else(|| {
                    adapters
                        .iter()
                        .find(|a| a.connected && a.gateway_ip.is_some())
                });
            let private = rustdns_core::proxy_router::is_intranet_domain(&d);
            let actual = if !private && (route.active() || a.is_some_and(|a| a.doh_enabled)) {
                encrypted(&route, &d, qt).await
            } else {
                let a = a.ok_or("未找到活动网卡")?;
                if a.doh_enabled {
                    return Err("已启用加密 DNS，内网域名请使用本地代理".into());
                }
                let ip = a.ipv4_dns.first().ok_or("网卡未配置 IPv4 DNS")?;
                match direct(ip, &d, qt).await {
                    Ok((r, ms, kind)) => Ok(format_answer(&format!("{ip} · {kind}"), r, ms)),
                    Err(err) if !private => encrypted(&route, &d, qt)
                        .await
                        .map(|x| format!("{ip} · {err}。改用 {x}"))
                        .map_err(|e| format!("{err} · {e}")),
                    Err(err) => Err(err),
                }
            };
            result["actual"] = json!(actual.unwrap_or_else(|e| e));
        }
    }
    result["route"] = json!(route.label());
    Ok(result)
}

struct NetworkRoute {
    proxy: Option<String>,
    tun: Vec<String>,
    locked: bool,
}
impl NetworkRoute {
    fn detect() -> Self {
        Self {
            locked: rustdns_win::anti_leak::get_anti_leak_status(vec![]).locked,
            proxy: windows_net::read_system_proxy(),
            tun: windows_net::detect_active_vpn_or_tun_adapters(),
        }
    }
    fn active(&self) -> bool {
        self.locked || self.proxy.is_some() || !self.tun.is_empty()
    }
    fn label(&self) -> String {
        let mut parts = Vec::new();
        if let Some(proxy) = &self.proxy {
            let addr = reqwest::Url::parse(proxy)
                .ok()
                .map(|u| {
                    format!(
                        "{}:{}",
                        u.host_str().unwrap_or(""),
                        u.port_or_known_default().unwrap_or(0)
                    )
                })
                .unwrap_or_default();
            parts.push(format!("系统代理 {addr}"));
        }
        if !self.tun.is_empty() {
            parts.push(format!("TUN / VPN 活跃 · {}", self.tun.join("、")))
        }
        if self.locked {
            parts.push("防泄漏严格锁已启用 · 外部 53 端口受限".into())
        }
        if parts.is_empty() {
            "未检测到系统代理或 TUN".into()
        } else {
            parts.join(" · ")
        }
    }
}
type Answer = dns_protocol::ParsedDnsResponse;
fn format_answer(label: &str, r: Answer, ms: f64) -> String {
    format!(
        "{label} · {ms:.1} ms · {} · {}",
        r.rcode_name,
        r.records
            .into_iter()
            .map(|x| x.value)
            .collect::<Vec<_>>()
            .join(" / ")
    )
}
async fn doh(
    route: &NetworkRoute,
    host: &str,
    address: &str,
    d: &str,
    qt: RecordType,
) -> Result<(Answer, f64), String> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(4));
    if let Some(proxy) = &route.proxy {
        builder = builder.proxy(reqwest::Proxy::all(proxy).map_err(|_| "代理地址无效")?);
    } else {
        builder = builder.resolve(host, address.parse().map_err(|_| "DoH 地址无效")?);
    }
    let client = builder.build().map_err(|e| e.to_string())?;
    dns_protocol::query_doh(
        &client,
        &format!("https://{host}/dns-query"),
        d,
        qt,
        Duration::from_secs(4),
    )
    .await
    .map_err(|e| e.to_string())
}
async fn encrypted(route: &NetworkRoute, d: &str, qt: RecordType) -> Result<String, String> {
    let mut errors = vec![];
    for (host, address) in [
        ("dns.alidns.com", "223.5.5.5:443"),
        ("dns.google", "8.8.8.8:443"),
    ] {
        match doh(route, host, address, d, qt).await {
            Ok((r, ms)) => {
                return Ok(format_answer(
                    &format!(
                        "{} · {host} DoH",
                        if route.proxy.is_some() {
                            "经系统代理"
                        } else {
                            "系统路由"
                        }
                    ),
                    r,
                    ms,
                ))
            }
            Err(e) => errors.push(format!("{host} · {e}")),
        }
    }
    Err(errors.join(" / "))
}
async fn direct(ip: &str, d: &str, qt: RecordType) -> Result<(Answer, f64, &'static str), String> {
    let addr = ip.parse().map_err(|_| "DNS 地址无效")?;
    let timeout = Duration::from_millis(1800);
    match dns_protocol::query_udp(addr, 53, d, qt, timeout).await {
        Ok((r, t)) if !r.truncated => Ok((r, t, "UDP")),
        udp => dns_protocol::query_tcp(addr, 53, d, qt, timeout)
            .await
            .map(|(r, t)| (r, t, "TCP"))
            .map_err(|e| {
                format!(
                    "UDP {} · TCP {e}",
                    udp.err().map(|e| e.to_string()).unwrap_or("截断".into())
                )
            }),
    }
}
#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct Plan {
    mode: String,
    primary: String,
    backup: String,
    minutes: i64,
    count: usize,
    cooldown: i64,
    gain: u32,
}
impl Default for Plan {
    fn default() -> Self {
        Self {
            mode: "manual".into(),
            primary: "223.5.5.5".into(),
            backup: "119.29.29.29".into(),
            minutes: 15,
            count: 3,
            cooldown: 60,
            gain: 30,
        }
    }
}
impl Plan {
    fn validate(&self) -> Result<(), String> {
        if !matches!(self.mode.as_str(), "manual" | "recommend" | "auto")
            || self.primary == self.backup
            || !(1..=1440).contains(&self.minutes)
            || !(2..=10).contains(&self.count)
            || !(1..=1440).contains(&self.cooldown)
            || !(1..=1000).contains(&self.gain)
        {
            return Err("请检查主备地址和阈值范围".into());
        }
        for ip in [&self.primary, &self.backup] {
            let x = ip.parse::<Ipv4Addr>().map_err(|_| "请输入 IPv4 地址")?;
            if x.is_loopback() || x.is_multicast() || x.is_unspecified() || x.is_broadcast() {
                return Err("请选择有效的外部 DNS".into());
            }
        }
        Ok(())
    }
}
#[derive(Serialize, Deserialize)]
struct Sample {
    #[serde(default)]
    details: String,
    #[serde(default)]
    skipped: bool,
    #[serde(default)]
    eligible: bool,
    time: i64,
    primary: Option<u32>,
    backup: Option<u32>,
}
#[derive(Default, Serialize, Deserialize)]
struct Profile {
    plan: Plan,
    rows: Vec<Sample>,
    last: i64,
    message: String,
    notified: String,
}
fn pick(p: &Profile, now: i64, current_primary: bool) -> Option<String> {
    let c = &p.plan;
    if p.rows.len() < c.count || now - p.last < c.cooldown * 60 {
        return None;
    }
    let recent = &p.rows[..c.count];
    if now - recent.last()?.time > c.minutes * 60 * (c.count as i64 + 1) {
        return None;
    }
    if recent.iter().all(|s| {
        if !s.eligible {
            return false;
        }
        let (a, b) = if current_primary {
            (s.primary, s.backup)
        } else {
            (s.backup, s.primary)
        };
        b.is_some_and(|ms| a.is_none_or(|old| old >= ms + c.gain))
    }) {
        Some(if current_primary {
            c.backup.clone()
        } else {
            c.primary.clone()
        })
    } else {
        None
    }
}
async fn measure(ip: &str) -> (Option<u32>, String) {
    let mut errors = vec![];
    for domain in ["example.com", "www.baidu.com"] {
        match direct(ip, domain, RecordType::A).await {
            Ok((r, ms, proto))
                if r.rcode == 0
                    && r.records
                        .iter()
                        .any(|x| x.record_type.eq_ignore_ascii_case("A")) =>
            {
                return (Some(ms.round() as u32), format!("{proto} · {domain}"))
            }
            Ok((r, _, _)) => errors.push(format!("{domain} · {} / 无 A 记录", r.rcode_name)),
            Err(e) => errors.push(format!("{domain} · {e}")),
        }
    }
    (None, errors.join(" / "))
}
async fn reference(route: &NetworkRoute) -> String {
    let test = |host, address| async move {
        match doh(route, host, address, "example.com", RecordType::A).await {
            Ok((r, t)) if r.rcode == 0 && !r.records.is_empty() => format!("{host} {t:.0} ms"),
            Ok((r, _)) => format!("{host} {}", r.rcode_name),
            Err(e) => format!("{host} {e}"),
        }
    };
    let (a, b) = tokio::join!(
        test("dns.alidns.com", "223.5.5.5:443"),
        test("dns.google", "8.8.8.8:443")
    );
    format!("独立 DoH 对照（不参与切换） · {a} / {b}")
}
fn identity(a: &AdapterInfo) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(format!(
        "{:?}",
        (
            &a.guid,
            &a.wifi_ssid,
            &a.gateway_ip,
            &a.gateway_mac,
            &a.dns_suffix
        )
    ))
    .iter()
    .map(|x| format!("{x:02x}"))
    .collect()
}
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
#[tauri::command]
pub async fn quality(
    app: AppHandle,
    adapter: String,
    key: String,
    plan: Option<Plan>,
    probe: bool,
) -> Result<Value, String> {
    run(&app, &adapter, &key, plan, probe, false).await
}
async fn run(
    app: &AppHandle,
    adapter: &str,
    key: &str,
    plan: Option<Plan>,
    probe: bool,
    bg: bool,
) -> Result<Value, String> {
    let _guard = SERIAL.lock().await;
    let state = app.state::<AppState>();
    let store = &state.store;
    let a = windows_net::list_adapters()?
        .into_iter()
        .find(|a| a.connected && a.name == adapter)
        .ok_or("请先在首页选择已连接网卡")?;
    let id = identity(&a);
    if (plan.is_some() || probe) && id != key {
        return Err("网络已变化，请刷新后重试".into());
    }
    let path = store.base_dir.join(format!("quality-{id}.json"));
    if bg && !path.exists() {
        return Ok(Value::Null);
    }
    let mut p: Profile = if path.exists() {
        serde_json::from_slice(&fs::read(&path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?
    } else {
        let mut profile = Profile::default();
        if let Some(ip) = a.ipv4_dns.first() {
            profile.plan.primary = ip.clone();
            if profile.plan.primary == profile.plan.backup {
                profile.plan.backup = "223.5.5.5".into()
            }
            if let Some(second) = a.ipv4_dns.get(1) {
                profile.plan.backup = second.clone()
            }
            if profile.plan.validate().is_err() {
                profile.plan = Plan::default()
            }
        }
        profile
    };
    let save = plan.is_some();
    if let Some(next) = plan {
        next.validate()?;
        if p.plan.primary != next.primary || p.plan.backup != next.backup {
            p.rows.clear()
        }
        p.plan = next;
        p.message = "设置已保存".into();
        p.notified.clear()
    }
    let now = Utc::now().timestamp();
    let c = &p.plan;
    c.validate()?;
    if bg
        && (c.mode == "manual"
            || p.rows
                .first()
                .is_some_and(|r| now - r.time < c.minutes * 60))
    {
        return Ok(Value::Null);
    }
    let current = a.ipv4_dns.first().cloned().unwrap_or_default();
    let route = NetworkRoute::detect();
    if bg || probe {
        let ((primary, pa), (backup, pb)) = if route.locked || a.doh_enabled {
            ((None, "跳过明文探测".into()), (None, "跳过明文探测".into()))
        } else {
            tokio::join!(measure(&c.primary), measure(&c.backup))
        };
        let both = primary.is_none() && backup.is_none();
        let after = NetworkRoute::detect();
        let eligible = !both
            && !route.active()
            && !after.active()
            && !state.local_proxy.is_running()
            && !a.doh_enabled;
        let extra = if both || route.active() {
            reference(&route).await
        } else {
            String::new()
        };
        let details = format!("{} · 主 {pa} · 备 {pb}  {extra}", route.label());
        let fresh = windows_net::list_adapters()?
            .into_iter()
            .find(|x| x.connected && identity(x) == id && x.ipv4_dns == a.ipv4_dns)
            .ok_or("网络或 DNS 已变化，已丢弃本次结果")?;
        p.rows.insert(
            0,
            Sample {
                skipped: route.locked || a.doh_enabled,
                details,
                eligible,
                time: now,
                primary,
                backup,
            },
        );
        p.rows.truncate(336);
        p.message = if now - p.last < c.cooldown * 60 {
            "切换冷却中"
        } else {
            "已采样，继续观察"
        }
        .into();
        let mut notify = false;
        if route.locked || a.doh_enabled {
            p.message=if route.locked{"防泄漏严格锁限制了主备 DNS 直查，已改测独立 DoH。需要直查时，可在安全页以管理员权限关闭严格锁。"}else{"网卡已启用 DoH，跳过明文测速。"}.into();
        } else if both {
            p.message =
                "主备 DNS 的 53 端口均未取得有效应答，已暂停判断。请查看下方 DoH 对照。".into();
        } else if !route.tun.is_empty() {
            p.message = "TUN 可能接管端口 53，显示的是隧道应答时间，不参与自动切换。".into()
        } else if !eligible {
            p.message = "代理、隧道或加密 DNS 活跃，仅展示本次测量，不参与切换".into()
        } else if current != c.primary && current != c.backup {
            p.message = "当前 DNS 不在主备组合内，仅记录测速".into()
        } else if let Some(target) = pick(&p, now, current == c.primary) {
            p.message = format!("建议切换到 {target}");
            if bg && c.mode == "auto" {
                let ctx = net_watcher::inspect_network_context(store, false);
                if !windows_net::is_admin()
                    || ctx.vpn_active
                    || ctx.system_proxy.is_some()
                    || fresh.doh_enabled
                    || state.local_proxy.is_running()
                    || state.safe_apply.current_state().is_some()
                    || ctx.matched_rule_id.is_some() && store.load_settings().automation_enabled
                    || !ctx.interfaces.iter().any(|i| i.adapter_guid == a.guid)
                    || fresh
                        .ipv4_dns
                        .iter()
                        .any(|ip| ip != &c.primary && ip != &c.backup)
                    || fresh.ipv4_dns_mode != DnsMode::Static
                {
                    p.message
                        .push_str(" · 未自动切换，请检查权限、静态 DNS、代理或场景规则");
                } else {
                    let req = ApplyDnsRequest {
                        adapter_name: a.name.clone(),
                        ipv4_primary: Some(target.clone()),
                        ipv4_secondary: Some(current.clone()),
                        ipv6_primary: None,
                        ipv6_secondary: None,
                        ipv4_reset_dhcp: false,
                        ipv6_reset_dhcp: false,
                        doh_url: None,
                        doh_allow_fallback: None,
                        clear_doh_ips: vec![],
                        label: "智能优选".into(),
                    };
                    let out = dns_switch::execute_dns_switch(store, &req, true, true, true)
                        .unwrap_or_else(|err| OperationOutcome {
                            ok: false,
                            message: err,
                            detail: None,
                            snapshot_id: None,
                        });
                    p.message = out.message;
                    if out.ok {
                        p.last = now;
                        let _ = app.emit("adapter-updated", outcome_json(&p.message));
                        refresh_tray_menu_async(app.clone());
                    }
                }
            }
            notify = bg && p.notified != p.message;
            if bg {
                p.notified = p.message.clone()
            }
        } else {
            p.notified.clear()
        }
        if notify {
            #[cfg(windows)]
            if let Some(w) = app.get_webview_window("main") {
                if let Ok(h) = w.hwnd() {
                    windows_net::notify_automation(h.0 as usize, &p.message)
                }
            }
            let _ = app.emit("quality-notice", &p.message);
        }
    }
    if save || probe || bg {
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, serde_json::to_vec(&p).map_err(|e| e.to_string())?)
            .and_then(|_| fs::rename(tmp, &path))
            .map_err(|e| e.to_string())?;
    }
    Ok(
        json!({"route":route.label(),"key":id,"network":a.wifi_ssid.unwrap_or(a.name),"current":current,"profile":p}),
    )
}
fn outcome_json(msg: &str) -> Value {
    json!({"ok":true,"message":msg})
}
pub fn start(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            if let Ok(list) = windows_net::list_adapters() {
                for a in list.into_iter().filter(|a| a.connected) {
                    let _ = run(&app, &a.name, "", None, false, true).await;
                }
            }
        }
    });
}
#[test]
fn failover_and_recovery() {
    let mut p = Profile::default();
    for t in 1..=3 {
        p.rows.insert(
            0,
            Sample {
                skipped: false,
                details: String::new(),
                eligible: true,
                time: 10000 + t,
                primary: None,
                backup: Some(20),
            },
        );
    }
    assert_eq!(pick(&p, 10004, true), Some(p.plan.backup.clone()));
    p.last = 10000;
    assert!(pick(&p, 10004, true).is_none());
    p.last = 0;
    p.rows[0].primary = Some(10);
    assert!(pick(&p, 10004, true).is_none());
    for r in &mut p.rows {
        r.primary = Some(10);
        r.backup = Some(90)
    }
    assert_eq!(pick(&p, 10004, false), Some(p.plan.primary.clone()));
    assert!(pick(&p, 20000, false).is_none());
}

#[test]
fn mixed_routes_are_visible() {
    let route = NetworkRoute {
        proxy: Some("http://user:pass@127.0.0.1:7897".into()),
        locked: false,
        tun: vec!["Mihomo".into()],
    };
    assert!(
        route.label().contains("7897")
            && route.label().contains("Mihomo")
            && !route.label().contains("pass")
    );
}
#[tokio::test]
#[ignore = "network"]
async fn live_probe() {
    let r = NetworkRoute::detect();
    println!(
        "{} {:?}",
        r.label(),
        encrypted(&r, "github.com", RecordType::A).await
    );
    println!("{}", reference(&r).await);
    if !r.tun.is_empty() {
        let only = NetworkRoute {
            proxy: None,
            tun: r.tun.clone(),
            locked: r.locked,
        };
        let reply = encrypted(&only, "github.com", RecordType::A).await.unwrap();
        println!("TUN only: {reply}");
        assert!(reply.contains("NOERROR"));
    }
    if r.locked {
        return;
    }
    let (a, b) = tokio::join!(measure("202.96.134.133"), measure("202.96.128.68"));
    println!("{a:?} {b:?}");
    println!(
        "{}",
        reference(&NetworkRoute {
            proxy: None,
            locked: false,
            tun: vec![]
        })
        .await
    );
}
