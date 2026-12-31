use maxminddb::geoip2::Asn;
pub(crate) use rustdns_wfp::{tcp, Geo, Session};
use rustdns_win::process_info::ProcessCache;
use serde::Serialize;
use std::{
    collections::{BTreeSet, HashMap},
    net::IpAddr,
    sync::{Arc, Mutex},
};

#[derive(Clone, Serialize)]
pub struct Connection {
    pub(crate) pid: u32,
    pub(crate) instance: String,
    pub(crate) path: String,
    pub(crate) signed: bool,
    pub(crate) ip: IpAddr,
    pub(crate) port: u16,
    pub(crate) country: Option<String>,
    pub(crate) asn: Option<u32>,
    pub(crate) org: String,
    pub(crate) domain: Option<String>,
}
#[derive(Default)]
pub struct Firewall {
    strict: Mutex<Strict>,
    monitor: Mutex<Option<Arc<(Geo, ProcessCache)>>>,
    sessions: Mutex<HashMap<(String, String), Session>>,
}
impl Firewall {
    fn monitor(&self) -> Result<Arc<(Geo, ProcessCache)>, String> {
        let mut m = self.monitor.lock().map_err(|e| e.to_string())?;
        if m.is_none() {
            *m = Some(Arc::new((Geo::load()?, ProcessCache::new())))
        }
        Ok(m.as_ref().unwrap().clone())
    }

    pub fn memory_state(&self) -> (bool, usize) {
        let loaded = self.monitor.lock().map(|g| g.is_some()).unwrap_or(false);
        let rules = self.sessions.lock().map(|g| g.len()).unwrap_or(0);
        (
            loaded,
            rules + self.strict.lock().map(|s| s.apps.len()).unwrap_or_default(),
        )
    }

    pub fn release_idle_cache(&self) -> bool {
        let has_rules = self.sessions.lock().map(|g| !g.is_empty()).unwrap_or(false);
        if has_rules || self.strict.lock().is_ok_and(|s| !s.apps.is_empty()) {
            return false;
        }
        self.monitor
            .lock()
            .map(|mut g| g.take().is_some())
            .unwrap_or(false)
    }

    /// Lazily resolves ASN & country metadata using the single shared GeoIP/ASN database
    /// so `rustdns-netdiag` MTR never allocates a second permanent copy of MMDB in RAM.
    pub fn lookup_asn_info(&self, ip: std::net::Ipv4Addr) -> Option<rustdns_netdiag::mtr::AsnInfo> {
        let monitor = self.monitor().ok()?;
        let db = &monitor.0;
        let ip_addr = IpAddr::V4(ip);
        let asn_rec = db.asn.lookup::<Asn>(ip_addr).ok();
        let country = db.region(ip_addr);
        let asn = asn_rec.as_ref().and_then(|a| a.autonomous_system_number);
        let org = asn_rec
            .and_then(|a| a.autonomous_system_organization)
            .unwrap_or_default()
            .to_string();
        if asn.is_none() && org.is_empty() && country.is_none() {
            return None;
        }
        Some(rustdns_netdiag::mtr::AsnInfo { asn, org, country })
    }
}
#[tauri::command]
pub async fn fw_reset(fw: tauri::State<'_, Arc<Firewall>>) -> Result<(), String> {
    let fw = fw.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        fw.sessions.lock().map_err(|e| e.to_string())?.clear();
        let mut strict = fw.strict.lock().map_err(|e| e.to_string())?;
        strict.apps.clear();
        strict.warning.clear();
        drop(strict);
        fw.monitor.lock().map_err(|e| e.to_string())?.take();
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())?
}
#[tauri::command]
pub async fn fw_rule(
    fw: tauri::State<'_, Arc<Firewall>>,
    path: String,
    target: String,
    add: bool,
) -> Result<usize, String> {
    let fw = fw.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let key = (path.to_lowercase(), target.clone());
        let mut sessions = fw.sessions.lock().map_err(|e| e.to_string())?;
        if !add {
            sessions.remove(&key);
            return Ok(0);
        }
        if !crate::windows_net::is_admin() {
            return Err("应用拦截规则需要管理员权限".into());
        }
        if sessions.contains_key(&key) {
            return Ok(0);
        }
        if sessions.len() >= 128 {
            return Err("已达到 128 条活动规则上限".into());
        }
        validate_exe(&path)?;
        let nets = if target == "*" {
            vec![]
        } else {
            fw.monitor()?.0.ranges(&target)?
        };
        let session = Session::open(&path, &nets)?;
        sessions.insert(key, session);
        Ok(if nets.is_empty() { 2 } else { nets.len() })
    })
    .await
    .map_err(|e| e.to_string())?
}

fn validate_exe(path: &str) -> Result<(), String> {
    let p = std::path::Path::new(path);
    if path.contains('\0')
        || !p.is_absolute()
        || path.as_bytes().get(1) != Some(&b':')
        || !path.to_lowercase().ends_with(".exe")
        || !p.is_file()
    {
        return Err("请选择存在的本地 EXE 完整路径".into());
    }
    if p.canonicalize().ok() == std::env::current_exe().and_then(std::fs::canonicalize).ok() {
        return Err("无法拦截 RustDNS 自身".into());
    }

    Ok(())
}

type Domains = HashMap<String, HashMap<IpAddr, String>>;
fn recent_domains(logs: Vec<crate::models::ProxyQueryLogEntry>, now: i64) -> Domains {
    let mut domains = Domains::new();
    for log in logs.into_iter().take(2000) {
        let Some(path) = log.process_path.filter(|p| !p.is_empty()) else {
            continue;
        };
        if matches!(log.action.as_str(), "block" | "error")
            || !chrono::DateTime::parse_from_rfc3339(&log.timestamp)
                .is_ok_and(|t| (0..=600).contains(&(now - t.timestamp())))
        {
            continue;
        }
        let app = domains.entry(path.to_lowercase()).or_default();
        for answer in log.answers {
            if let Ok(ip) = answer.parse::<IpAddr>() {
                if !ip.is_unspecified() {
                    app.entry(ip).or_insert_with(|| log.domain.clone());
                }
            }
        }
    }
    domains
}
fn domains(proxy: &rustdns_proxy::LocalProxyManager) -> Domains {
    recent_domains(proxy.get_logs(), chrono::Utc::now().timestamp())
}
struct Applied {
    path: String,
    allowed: BTreeSet<IpAddr>,
    _session: Session,
}
impl Applied {
    fn new(path: String, allowed: BTreeSet<IpAddr>) -> Result<Self, String> {
        let nets = rustdns_wfp::unresolved_ranges(&allowed)?;
        Ok(Self {
            _session: Session::open(&path, &nets)?,
            path,
            allowed,
        })
    }
}
#[derive(Default)]
struct Strict {
    apps: HashMap<String, Applied>,
    worker: bool,
    warning: String,
}
impl Strict {
    fn paths(&self) -> Vec<String> {
        self.apps.values().map(|app| app.path.clone()).collect()
    }
    fn refresh(&mut self, proxy: &rustdns_proxy::LocalProxyManager) {
        if !proxy.is_running() {
            self.apps.clear();
            self.warning = "本地代理已停止，已释放裸 IP 拦截".into();
            return;
        }
        let recent = domains(proxy);
        self.apps.retain(|key, app| {
            let allowed = destinations(&recent, key);
            if allowed == app.allowed {
                return true;
            }
            // Replace only after the new session transaction has committed.
            match Applied::new(app.path.clone(), allowed) {
                Ok(next) => {
                    *app = next;
                    true
                }
                Err(e) => {
                    self.warning = format!("{} 已释放裸 IP 拦截 · {e}", app.path);
                    false
                }
            }
        });
    }
}
fn destinations(recent: &Domains, key: &str) -> BTreeSet<IpAddr> {
    recent
        .get(key)
        .into_iter()
        .flat_map(|ips| ips.keys().copied())
        .collect()
}

#[tauri::command]
pub async fn fw_strict(
    fw: tauri::State<'_, Arc<Firewall>>,
    state: tauri::State<'_, crate::AppState>,
    path: String,
    add: bool,
) -> Result<Vec<String>, String> {
    let fw = fw.inner().clone();
    let proxy = state.local_proxy.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let key = path.to_lowercase();
        let mut strict = fw.strict.lock().map_err(|e| e.to_string())?;
        if !add {
            strict.apps.remove(&key);
            return Ok(strict.paths());
        }
        if !crate::windows_net::is_admin() || !proxy.is_running() {
            return Err("需管理员权限并启动本地 DNS 代理".into());
        }
        validate_exe(&path)?;
        if strict.apps.len() >= 4 {
            return Err("本次最多为 4 个程序拦截裸 IP".into());
        }
        let allowed = destinations(&domains(&proxy), &key);
        let applied = Applied::new(path, allowed)?;
        if !strict.worker {
            // WebView timers can be throttled in the tray. Keep expiry independent of UI.
            let weak = Arc::downgrade(&fw);
            std::thread::Builder::new()
                .name("wfp-dns".into())
                .spawn(move || loop {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    let Some(fw) = weak.upgrade() else { break };
                    let Ok(mut strict) = fw.strict.lock() else {
                        break;
                    };
                    if strict.apps.is_empty() {
                        strict.worker = false;
                        break;
                    }
                    strict.refresh(&proxy);
                })
                .map_err(|e| e.to_string())?;
            strict.worker = true;
        }
        strict.warning.clear();
        strict.apps.insert(key, applied);
        Ok(strict.paths())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    rows: Vec<Connection>,
    strict: Vec<String>,
    proxy_running: bool,
    warning: String,
}
#[tauri::command]
pub async fn fw_scan(
    fw: tauri::State<'_, Arc<Firewall>>,
    state: tauri::State<'_, crate::AppState>,
) -> Result<Snapshot, String> {
    let fw = fw.inner().clone();
    let proxy = state.local_proxy.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let rows = scan(&fw, &proxy, true)?;
        let strict = fw.strict.lock().map_err(|e| e.to_string())?;
        Ok(Snapshot {
            rows,
            strict: strict.paths(),
            proxy_running: proxy.is_running(),
            warning: strict.warning.clone(),
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

pub(crate) fn scan(
    fw: &Firewall,
    proxy: &rustdns_proxy::LocalProxyManager,
    resolve_domains: bool,
) -> Result<Vec<Connection>, String> {
    let rows = tcp()?;
    let monitor = fw.monitor()?;
    let (db, cache) = monitor.as_ref();
    let domains = if resolve_domains && proxy.is_running() {
        domains(proxy)
    } else {
        Domains::new()
    };
    let mut out = Vec::new();
    let mut profiles = HashMap::new();
    for (pid, ip, port) in rows {
        let p = profiles
            .entry(pid)
            .or_insert_with(|| cache.resolve_pid(pid));
        let Some(path) = p.exe_path.as_ref() else {
            continue;
        };
        let a = db.asn.lookup::<Asn>(ip).ok();
        out.push(Connection {
            pid,
            path: path.clone(),
            instance: format!("{}-{}", pid, p.creation_time),
            signed: p.signed,
            ip,
            port,
            country: db.region(ip),
            asn: a.as_ref().and_then(|v| v.autonomous_system_number),
            org: a
                .and_then(|v| v.autonomous_system_organization)
                .unwrap_or_default()
                .to_string(),
            domain: domains
                .get(&path.to_lowercase())
                .and_then(|ips| ips.get(&ip))
                .cloned(),
        })
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_evidence_is_scoped_and_expires() {
        let log = |path: &str, action: &str, ip: &str, seconds: i64| {
            serde_json::from_value(serde_json::json!({
            "id":1,"timestamp":chrono::DateTime::from_timestamp(1000-seconds,0).unwrap().to_rfc3339(),
            "domain":"test.example","qtype":"A","upstream":"","action":action,"rcode":"NOERROR",
            "latency_ms":1,"answers":[ip],"process_path":path,"latencyMs":1,"processPath":path
        })).unwrap()
        };
        let logs = vec![
            log("A.exe", "proxy", "1.1.1.1", 600),
            log("b.exe", "proxy", "2.2.2.2", 0),
            log("a.exe", "block", "3.3.3.3", 5),
            log("a.exe", "cache", "4.4.4.4", 601),
        ];
        let table = recent_domains(logs, 1000);
        assert_eq!(
            destinations(&table, "a.exe"),
            BTreeSet::from(["1.1.1.1".parse().unwrap()])
        );
        assert!(destinations(&table, "unknown.exe").is_empty());
    }
    #[test]
    fn embedded_ranges() {
        let geo = Geo::load().unwrap();
        let ip = "8.8.8.8".parse().unwrap();
        assert!(geo.region(ip).is_some());
        assert_eq!(
            geo.asn.lookup::<Asn>(ip).unwrap().autonomous_system_number,
            Some(15169)
        );
        assert_eq!(geo.ranges("1.1.1.1").unwrap()[0].1, 32);
        assert_eq!(geo.ranges("2606:4700:4700::1111").unwrap()[0].1, 128);
        assert!(geo.ranges("127.0.0.1").is_err());
        assert!(geo.ranges("AS_NOT_VALID").is_err());
        assert!(geo.ranges("LI").unwrap().iter().any(|v| v.0.is_ipv4()));
        assert!(geo
            .ranges("AS15169")
            .unwrap()
            .iter()
            .any(|(net, bits)| match net {
                IpAddr::V4(v) => (u32::from(*v) ^ 0x08080808).leading_zeros() >= *bits as u32,
                _ => false,
            }));
    }
    #[test]
    fn live_socket_table() {
        let rows = tcp().unwrap();
        eprintln!("{} TCP endpoints", rows.len());
        assert!(rows.iter().all(|r| !r.1.is_loopback() && r.2 != 0));
    }
    // Run in isolation so the dynamic rule cannot affect other tests.
    #[test]
    #[ignore = "requires elevated Windows token and an isolated test executable"]
    fn elevated_loopback() {
        use std::net::{TcpListener, TcpStream};
        use std::time::Duration;
        assert!(crate::windows_net::is_admin());
        let path = std::env::current_exe().unwrap();
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(address).unwrap();
            let addr = listener.local_addr().unwrap();
            let connect = || TcpStream::connect_timeout(&addr, Duration::from_secs(2));
            drop(connect().unwrap());
            for targets in [
                vec![],
                vec![(addr.ip(), if addr.is_ipv4() { 32 } else { 128 })],
            ] {
                let session = Session::open(path.to_str().unwrap(), &targets).unwrap();
                let err = connect().expect_err("expected WFP block");
                assert_eq!(err.raw_os_error(), Some(10013));
                drop(session);
                drop(connect().unwrap());
            }
        }
    }

    #[test]
    fn dynamic_session() {
        let path = std::env::current_exe().unwrap();
        let result = Session::open(path.to_str().unwrap(), &[]);
        if crate::windows_net::is_admin() {
            assert!(result.is_ok());
            drop(result);
            Session::open(
                path.to_str().unwrap(),
                &[
                    ("192.0.2.1".parse().unwrap(), 32),
                    ("2001:db8::1".parse().unwrap(), 128),
                ],
            )
            .unwrap();
        } else {
            assert!(result.is_err())
        }
    }
}
