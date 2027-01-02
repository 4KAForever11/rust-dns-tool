use crate::{
    firewall::{self, Firewall, Session},
    windows_net, AppState,
};
use rustdns_core::presets::AppStore;
use rustdns_proxy::{
    load_proxy_config,
    risk::{self, Profile, Sample},
    telemetry_db_path, LocalProxyManager,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::IpAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tauri::{Emitter, Manager};

const SOURCES:[(&str,&str);3]=[
("HaGeZi TIF Mini","https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt"),
("IPsum 5","https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt"),
("Spamhaus ASN-DROP","https://www.spamhaus.org/drop/asndrop.json")];
fn now() -> i64 {
    chrono::Utc::now().timestamp()
}
#[derive(Default)]
struct Feeds {
    domains: Arc<HashSet<String>>,
    ips: HashSet<IpAddr>,
    asns: HashSet<u32>,
    updated: [i64; 3],
    errors: [String; 3],
}
impl Feeds {
    fn replace(&mut self, i: usize, data: &str, t: i64) -> Result<(), String> {
        let lines = data
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#') && !l.is_empty());
        let bad = "数据格式不符或条目过少";
        match i {
            0 => {
                let names: HashSet<_> = lines
                    .filter(|s| {
                        s.contains('.')
                            && s.len() <= 253
                            && s.split('.').all(|l| {
                                !l.is_empty()
                                    && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                            })
                            && s.parse::<IpAddr>().is_err()
                    })
                    .map(str::to_ascii_lowercase)
                    .collect();
                if names.len() < 1000 {
                    return Err(bad.into());
                }
                self.domains = Arc::new(names)
            }
            1 => {
                let ips: HashSet<_> = lines.filter_map(|s| s.parse::<IpAddr>().ok()).collect();
                if ips.len() < 100 {
                    return Err(bad.into());
                }
                self.ips = ips;
            }
            _ => {
                let asns: HashSet<_> = lines
                    .filter_map(|s| {
                        serde_json::from_str::<Value>(s)
                            .ok()?
                            .get("asn")?
                            .as_u64()?
                            .try_into()
                            .ok()
                    })
                    .filter(|n: &u32| *n > 0)
                    .collect();
                if asns.len() < 10 {
                    return Err(bad.into());
                }
                self.asns = asns;
            }
        }
        self.updated[i] = t;
        self.errors[i].clear();
        Ok(())
    }
}
async fn fetch(url: &str) -> Result<String, String> {
    let mut client = reqwest::Client::builder()
        .user_agent("RustDNS/3.6")
        .https_only(true)
        .timeout(Duration::from_secs(30));
    if let Some(p) = windows_net::read_system_proxy() {
        client = client.proxy(reqwest::Proxy::all(p).map_err(|_| "系统代理格式错误")?)
    }
    let mut r = client
        .build()
        .map_err(|e| e.to_string())?
        .get(url)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .error_for_status()
        .map_err(|e| e.to_string())?;
    let mut bytes = vec![];
    while let Some(chunk) = r.chunk().await.map_err(|e| e.to_string())? {
        if bytes.len() + chunk.len() > 16 * 1024 * 1024 {
            return Err("超过 16 MiB 上限".into());
        }
        bytes.extend_from_slice(&chunk)
    }
    String::from_utf8(bytes).map_err(|_| "无效编码".into())
}

#[derive(Default, Serialize, Clone)]
struct Alert {
    time: i64,
    app: String,
    reason: String,
    action: String,
    high: bool,
}
#[derive(Default)]
struct Monitor {
    enabled: bool,
    armed: bool,
    days: u32,
    generation: u64,
    feeds: Feeds,
    syncing: bool,
    profiles: HashMap<String, Profile>,
    refresh: i64,
    privacy: String,
    problem: String,
    previous: HashSet<(String, IpAddr, u16)>,
    burst: HashMap<String, VecDeque<i64>>,
    rules: HashMap<(String, IpAddr), Session>,
    tags: HashMap<String, String>,
    alerts: VecDeque<Alert>,
    cooldown: HashMap<String, i64>,
    since: i64,
}
#[derive(Default)]
pub struct Guard(Mutex<Monitor>);

impl Guard {
    pub fn runtime_state(&self) -> (bool, bool, usize) {
        let Ok(m) = self.0.lock() else {
            return (false, false, 0);
        };
        let ioc_count = m.feeds.domains.len() + m.feeds.ips.len() + m.feeds.asns.len();
        (m.enabled, m.armed, ioc_count)
    }

    pub fn release_if_disabled(&self) -> bool {
        let Ok(mut m) = self.0.lock() else {
            return false;
        };
        if m.enabled {
            return false;
        }
        let had = !m.feeds.domains.is_empty() || !m.feeds.ips.is_empty() || !m.feeds.asns.is_empty();
        m.feeds = Feeds::default();
        m.profiles.shrink_to_fit();
        m.tags.shrink_to_fit();
        m.previous.shrink_to_fit();
        had
    }
}
impl Monitor {
    fn apply(&self) {
        risk::arm((self.enabled && self.armed).then(|| self.feeds.domains.clone()))
    }
    fn warn(&mut self, key: String, alert: Alert) {
        if self.cooldown.contains_key(&key) {
            return;
        }
        self.cooldown.insert(key, now() + 900);
        self.alerts.push_front(alert);
        self.alerts.truncate(100);
    }
    fn block(&mut self, path: &str, ip: IpAddr) -> String {
        if !self.armed {
            return "仅告警".into();
        }
        let key = (path.to_ascii_lowercase(), ip);
        if self.rules.contains_key(&key) {
            return "已限制新连接".into();
        }
        if self.rules.len() >= 128 {
            return "未拦截 · 已达规则上限".into();
        }
        if !Path::new(path).is_file()
            || !key.0.ends_with(".exe")
            || ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
        {
            return "未拦截 · 目标无效".into();
        }
        match Session::open(path, &[(ip, if ip.is_ipv4() { 32 } else { 128 })]) {
            Ok(s) => {
                self.rules.insert(key, s);
                "已限制新连接".into()
            }
            Err(e) => format!("拦截失败 · {e}"),
        }
    }
}
fn cache(dir: &Path, i: usize) -> std::path::PathBuf {
    dir.join(format!("risk-{i}.txt"))
}
async fn sync(g: Arc<Guard>, dir: &Path, manual: bool) -> Result<(), String> {
    {
        let mut m = g.0.lock().unwrap();
        if m.syncing || !m.enabled {
            return Err("请先开启监测或等待当前同步完成".into());
        }
        m.syncing = true;
    }
    let _ = std::fs::create_dir_all(dir);
    for (i, (_, url)) in SOURCES.iter().enumerate() {
        let path = cache(dir, i);
        if !manual {
            let mut m = g.0.lock().unwrap();
            if m.feeds.updated[i] == 0 {
                if let Ok(meta) = path.metadata() {
                    let age = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(i64::MAX);
                    if age < 7 * 86400 && meta.len() < 16 * 1024 * 1024 {
                        if let Ok(s) = std::fs::read_to_string(&path) {
                            let _ = m.feeds.replace(i, &s, now() - age);
                            m.apply()
                        }
                    }
                }
            }
            if now() - m.feeds.updated[i] < 28800 {
                continue;
            }
        }
        if !g.0.lock().unwrap().enabled {
            break;
        }
        let result = fetch(url).await;
        let mut m = g.0.lock().unwrap();
        let result = result.and_then(|s| {
            m.feeds.replace(i, &s, now())?;
            m.apply();
            let tmp = path.with_extension("part");
            std::fs::write(&tmp, s)
                .and_then(|_| std::fs::rename(tmp, &path))
                .map_err(|e| format!("缓存失败 {e}"))
        });
        if let Err(e) = result {
            m.feeds.errors[i] = e
        }
    }
    g.0.lock().unwrap().syncing = false;
    Ok(())
}
#[tauri::command]
pub async fn risk_sync(
    g: tauri::State<'_, Arc<Guard>>,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    sync(g.inner().clone(), &state.store.base_dir, true).await
}
#[tauri::command]
pub fn risk_view(g: tauri::State<'_, Arc<Guard>>) -> Value {
    let m = g.0.lock().unwrap();
    let counts = [m.feeds.domains.len(), m.feeds.ips.len(), m.feeds.asns.len()];
    let feeds:Vec<_>=SOURCES.iter().enumerate().map(|(i,(name,_))|json!({"name":name,"updated":m.feeds.updated[i],"count":counts[i],"error":m.feeds.errors[i]})).collect();
    let mut profiles: Vec<_> = m.profiles.values().collect();
    profiles.sort_by_key(|p| std::cmp::Reverse(p.queries + p.connections + p.recent));
    json!({"enabled":m.enabled,"armed":m.armed,"days":m.days.max(7),"feeds":feeds,"syncing":m.syncing,"rules":m.rules.len(),"profiles":profiles,"tags":m.tags,"alerts":m.alerts,"problem":m.problem,"privacy":m.privacy})
}

fn inspect(
    m: &mut Monitor,
    rows: Vec<firewall::Connection>,
    logs: Vec<rustdns_core::models::ProxyQueryLogEntry>,
    t: i64,
    cfg: &rustdns_core::models::TelemetryPrivacyConfig,
) -> Vec<Sample> {
    m.cooldown.retain(|_, until| *until > t);
    m.burst.retain(|_, q| {
        q.retain(|ts| *ts > t - 300);
        !q.is_empty()
    });
    let mut next = HashSet::new();
    let mut samples = vec![];
    let mut tags = HashMap::new();
    for log in logs {
        let app = log.process_path.as_deref().unwrap_or_default();
        if risk::excluded(app, cfg)
            || risk::excluded(log.process_name.as_deref().unwrap_or_default(), cfg)
        {
            continue;
        }
        let domain = log.upstream == "威胁情报" || risk::matches(&m.feeds.domains, &log.domain);
        let ip = log.answers.iter().find(|a| {
            a.parse::<IpAddr>()
                .is_ok_and(|ip| m.feeds.ips.contains(&ip))
        });
        if !domain && ip.is_none() {
            continue;
        }
        let reason = match (domain, ip) {
            (true, Some(ip)) => format!("域名 + IP {ip}"),
            (_, Some(ip)) => format!("IP {ip}"),
            _ => "风险域名".into(),
        };
        tags.insert(log.id.to_string(), reason.clone());
        if log.process_signed != Some(false)
            || app.is_empty()
            || !chrono::DateTime::parse_from_rfc3339(&log.timestamp)
                .is_ok_and(|d| d.timestamp() >= m.since.max(t - 60))
        {
            continue;
        }
        let blocked = log.upstream == "威胁情报";
        m.warn(
            format!("dns/{app}/{}/{blocked}", log.domain),
            Alert {
                time: t,
                app: app.into(),
                high: true,
                reason: format!("{reason} · {}", log.domain),
                action: if blocked {
                    "已拦截 DNS"
                } else {
                    "仅告警"
                }
                .into(),
            },
        );
    }
    m.tags = tags;
    let rows: Vec<_> = rows
        .into_iter()
        .filter(|r| !risk::excluded(&r.path, cfg))
        .collect();
    for r in &rows {
        let key = (r.instance.clone(), r.ip, r.port);
        if next.insert(key.clone()) && !m.previous.contains(&key) {
            let app = r.path.to_ascii_lowercase();
            let q = m.burst.entry(app.clone()).or_default();
            q.push_back(t);
            samples.push(Sample {
                app,
                asn: r.asn,
                country: r.country.clone(),
                port: r.port,
            });
        }
    }
    for r in rows {
        let app = r.path.to_ascii_lowercase();
        let profile = m.profiles.get(&app);
        let burst = m.burst.get(&app).map_or(0, VecDeque::len);
        if !m.previous.contains(&(r.instance.clone(), r.ip, r.port)) {
            if let Some(change) =
                profile.and_then(|p| p.drift(burst, r.asn, r.country.as_deref(), r.port))
            {
                m.warn(
                    format!("drift/{app}"),
                    Alert {
                        time: t,
                        app: r.path.clone(),
                        high: false,
                        reason: change,
                        action: "行为漂移".into(),
                    },
                )
            }
        }
        if r.signed {
            continue;
        }
        let reason = if m.feeds.ips.contains(&r.ip) {
            "IPsum 命中".to_string()
        } else if let Some(n) = r.asn.filter(|n| {
            m.feeds.asns.contains(n) && !m.profiles.get(&app).is_some_and(|p| p.asns.contains(n))
        }) {
            format!("首次观测高风险 AS{n}")
        } else {
            continue;
        };
        let key = format!("tcp/{app}/{}", r.ip);
        if m.cooldown.contains_key(&key) || m.rules.contains_key(&(app.clone(), r.ip)) {
            continue;
        }
        let action = m.block(&r.path, r.ip);
        m.warn(
            key,
            Alert {
                time: t,
                app: r.path,
                high: true,
                reason: format!("{reason} · {} 端口 {}", r.ip, r.port),
                action,
            },
        );
    }
    m.previous = next;
    samples
}

fn tick(
    app: &tauri::AppHandle,
    g: &Guard,
    fw: &Firewall,
    proxy: &LocalProxyManager,
    store: &AppStore,
    generation: u64,
) -> Result<(), String> {
    let t = now();
    let cfg = load_proxy_config(store).telemetry_privacy;
    let db = telemetry_db_path(store);
    let (days, reload) = {
        let m = g.0.lock().unwrap();
        (m.days, t >= m.refresh || m.privacy != cfg.mode)
    };
    let profiles = if reload {
        Some(risk::profiles(&db, t, days, &cfg).map_err(|e| e.to_string()))
    } else {
        None
    };
    let rows = firewall::scan(fw, proxy, false);
    let logs = proxy.get_logs();
    let mut m = g.0.lock().unwrap();
    if m.generation != generation {
        return Ok(());
    }
    m.privacy = cfg.mode.clone();
    let mut issues = vec![];
    if let Some(p) = profiles {
        m.profiles = p.unwrap_or_else(|e| {
            issues.push(e);
            HashMap::new()
        });
        m.refresh = t + 60;
    }
    m.profiles.retain(|k, _| !risk::excluded(k, &cfg));
    let before = m.alerts.front().map(|a| a.time);
    let samples = inspect(
        &mut m,
        rows.unwrap_or_else(|e| {
            issues.push(e);
            Vec::new()
        }),
        logs,
        t,
        &cfg,
    );
    let notice = m.alerts.front().filter(|a| Some(a.time) != before).cloned();
    drop(m);
    if let Some(a) = notice {
        let name = Path::new(&a.app)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy();
        let message = format!("{} · {name} · {}", a.action, a.reason);
        if let Some(h) = app.get_webview_window("main").and_then(|w| w.hwnd().ok()) {
            windows_net::notify_automation(h.0 as usize, &message);
        }
        let _ = app.emit("risk-notice", message);
    }
    if let Err(e) = risk::record(&db, t, &cfg, &samples) {
        issues.push(e.to_string())
    }
    let mut m = g.0.lock().unwrap();
    if m.generation == generation {
        m.problem = issues.join(" · ")
    }
    Ok(())
}
#[tauri::command]
pub fn risk_set(
    app: tauri::AppHandle,
    g: tauri::State<'_, Arc<Guard>>,
    fw: tauri::State<'_, Arc<Firewall>>,
    state: tauri::State<'_, AppState>,
    enabled: bool,
    armed: bool,
    days: u32,
) -> Result<(), String> {
    if !(7..=30).contains(&days) {
        return Err("基线范围为 7 到 30 天".into());
    }
    if armed && (!enabled || !windows_net::is_admin()) {
        return Err("开启自动拦截需要管理员权限".into());
    }
    let guard = g.inner().clone();
    let gen = {
        let mut m = g.0.lock().unwrap();
        m.days = days;
        m.refresh = 0;
        if m.armed != armed {
            m.cooldown.clear()
        }
        m.armed = armed;
        if !armed {
            m.rules.clear()
        }
        let start = enabled && !m.enabled;
        m.enabled = enabled;
        m.apply();
        if !enabled {
            m.generation += 1;
            m.feeds = Feeds::default();
            m.profiles.clear();
            m.profiles.shrink_to_fit();
            m.tags.clear();
            m.tags.shrink_to_fit();
            m.previous.clear();
            m.previous.shrink_to_fit();
            m.burst.clear();
            m.cooldown.clear();
            m.alerts.clear();
            m.problem.clear();
        }
        if !start {
            return Ok(());
        }
        m.generation += 1;
        m.since = now();
        m.generation
    };
    let (proxy, store, fw) = (
        state.local_proxy.clone(),
        state.store.clone(),
        fw.inner().clone(),
    );
    let sg = guard.clone();
    let dir = store.base_dir.clone();
    tauri::async_runtime::spawn(async move {
        while sg.0.lock().unwrap().generation == gen {
            let _ = sync(sg.clone(), &dir, false).await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    std::thread::spawn(move || {
        while guard.0.lock().unwrap().generation == gen {
            if let Err(e) = tick(&app, &guard, &fw, &proxy, &store, gen) {
                guard.0.lock().unwrap().problem = e;
            }
            std::thread::sleep(Duration::from_secs(4));
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inspect_unsigned_and_deduplicate() {
        let mut m = Monitor::default();
        m.feeds.asns.insert(1234);
        let connection = |signed| firewall::Connection {
            pid: 42,
            instance: "42-1".into(),
            path: "test.exe".into(),
            signed,
            ip: "192.0.2.1".parse().unwrap(),
            port: 443,
            country: None,
            asn: Some(1234),
            org: String::new(),
            domain: None,
            evidence_status: "dns_evidence_missing".into(),
            evidence_label: String::new(),
            matched_rules: vec![],
        };
        let cfg = Default::default();
        let t = now();
        assert_eq!(
            inspect(&mut m, vec![connection(true)], vec![], t, &cfg).len(),
            1
        );
        assert!(m.alerts.is_empty());
        assert!(inspect(&mut m, vec![connection(false)], vec![], t, &cfg).is_empty());
        inspect(&mut m, vec![connection(false)], vec![], t, &cfg);
        assert_eq!(m.alerts.len(), 1);
        assert!(m.alerts[0].high && m.alerts[0].action == "仅告警" && m.rules.is_empty());
        m.cooldown.clear();
        m.profiles
            .entry("test.exe".into())
            .or_default()
            .asns
            .insert(1234);
        inspect(&mut m, vec![connection(false)], vec![], t, &cfg);
        assert_eq!(m.alerts.len(), 1);
        m.feeds.ips.insert("192.0.2.1".parse().unwrap());
        inspect(&mut m, vec![connection(false)], vec![], t, &cfg);
        assert_eq!(m.alerts.len(), 2);
    }
    #[test]
    fn bad_sync_keeps_last_good() {
        let mut f = Feeds::default();
        f.asns.insert(42);
        assert!(f.replace(2, "<html>error", now()).is_err());
        assert!(f.asns.contains(&42))
    }
    #[tokio::test]
    #[ignore = "downloads public feeds, no local telemetry"]
    async fn live_sources() {
        let mut f = Feeds::default();
        for (i, (name, url)) in SOURCES.iter().enumerate() {
            let data = fetch(url).await.unwrap();
            f.replace(i, &data, now()).unwrap();
            eprintln!("validated {name}");
        }
        eprintln!(
            "domains {} ips {} asns {}",
            f.domains.len(),
            f.ips.len(),
            f.asns.len()
        );
    }
}
