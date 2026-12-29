use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
    System::Diagnostics::ToolHelp::*,
};

fn names() -> Result<Vec<String>, String> {
    unsafe {
        let handle = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if handle == INVALID_HANDLE_VALUE {
            return Err("读取进程列表失败".into());
        }
        let mut p: PROCESSENTRY32W = std::mem::zeroed();
        p.dwSize = std::mem::size_of_val(&p) as u32;
        let mut out = Vec::new();
        let mut ok = Process32FirstW(handle, &mut p);
        while ok != 0 {
            let end = p
                .szExeFile
                .iter()
                .position(|v| *v == 0)
                .unwrap_or(p.szExeFile.len());
            out.push(String::from_utf16_lossy(&p.szExeFile[..end]).to_lowercase());
            ok = Process32NextW(handle, &mut p);
        }
        CloseHandle(handle);
        Ok(out)
    }
}
#[derive(Deserialize, Clone)]
pub struct Scene {
    apps: Vec<String>,
    domains: Vec<String>,
    background: Vec<String>,
    upstream: String,
}
static SCENE: Mutex<(u64, Option<Scene>, String)> = Mutex::new((0, None, String::new()));
#[tauri::command]
pub async fn boost(
    state: tauri::State<'_, crate::AppState>,
    action: String,
    scene: Option<Scene>,
) -> Result<String, String> {
    let mut slot = SCENE.lock().map_err(|e| e.to_string())?;
    if action == "status" {
        return Ok(slot.2.clone());
    }
    slot.0 += 1;
    rustdns_proxy::set_boost(None);
    slot.1 = None;
    slot.2.clear();
    if action == "stop" {
        return Ok(String::new());
    }
    let cfg = scene.ok_or("缺少场景配置")?;
    if cfg.apps.is_empty()
        || cfg.domains.is_empty()
        || cfg
            .domains
            .iter()
            .any(|s| !s.contains('.') || s.contains('/') || s == "*.*")
        || cfg.background.iter().any(|a| cfg.apps.contains(a))
    {
        return Err("请检查进程、白名单或重叠配置".into());
    }
    let generation = slot.0;
    slot.1 = Some(cfg.clone());
    slot.2 = "等待进程启动".into();
    let proxy = state.local_proxy.clone();
    let store = state.store.clone();
    tauri::async_runtime::spawn(async move {
        let mut previous = None;
        loop {
            let running = proxy.is_running();
            let found = names()
                .ok()
                .and_then(|list| cfg.apps.iter().find(|s| list.contains(s)).cloned());
            let current = (running, found.clone());
            if previous.as_ref() != Some(&current) {
                let mut status = "等待进程启动".to_string();
                let mut overlay = None;
                if let Some(app) = found {
                    status = format!("{app} 已运行，等待本地代理");
                    if running {
                        let presets = store.list_all_presets();
                        let cache = store.load_cache();
                        let chosen = if cfg.upstream == "auto" {
                            presets
                                .iter()
                                .filter_map(|p| {
                                    let b = cache.get(&p.id)?;
                                    if b.success_count < 2
                                        || b.loss_percent > 0.0
                                        || b.suspected_pollution
                                    {
                                        return None;
                                    }
                                    Some((p, b.jitter_ms? * 2.0 + b.avg_ms?))
                                })
                                .min_by(|a, b| a.1.total_cmp(&b.1))
                                .map(|v| v.0)
                        } else {
                            presets.iter().find(|p| p.id == cfg.upstream)
                        };
                        status = format!(
                            "{} · StrictRace · {}",
                            app,
                            chosen.map(|p| p.name.as_str()).unwrap_or("沿用原上游")
                        );
                        overlay = Some(rustdns_proxy::Boost {
                            domains: cfg.domains.clone(),
                            deferred: cfg.background.clone(),
                            upstream: chosen.map(|p| p.id.clone()),
                        })
                    }
                }
                let Ok(mut guard) = SCENE.lock() else { break };
                if guard.0 != generation {
                    break;
                }
                rustdns_proxy::set_boost(overlay);
                guard.2 = status;
                previous = Some(current);
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            if !SCENE.lock().is_ok_and(|s| s.0 == generation) {
                break;
            }
        }
    });
    Ok(slot.2.clone())
}

use rustdns_win::mtr::{echo, resolve, Echo};
#[tauri::command]
pub async fn hop_batch(host: String, start: u8) -> Result<(Ipv4Addr, Vec<Echo>), String> {
    if !(1..=30).contains(&start) {
        return Err("TTL 范围错误".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        static GEO: OnceLock<Result<crate::firewall::Geo, String>> = OnceLock::new();
        let dst = resolve(&host)?;
        let db = GEO
            .get_or_init(crate::firewall::Geo::load)
            .as_ref()
            .map_err(Clone::clone)?;
        let mut out = Vec::new();
        std::thread::scope(|scope| -> Result<(), String> {
            let tasks: Vec<_> = (start..=(start + 3).min(30))
                .map(|n| scope.spawn(move || echo(dst, n, 32, false)))
                .collect();
            for job in tasks {
                let mut r = job.join().map_err(|_| "ICMP 探测异常")??;
                if let Some(ip) = r.ip {
                    if let Ok(a) = db.asn.lookup::<maxminddb::geoip2::Asn>(ip.into()) {
                        r.org = format!(
                            "AS{} {}",
                            a.autonomous_system_number.unwrap_or(0),
                            a.autonomous_system_organization.unwrap_or("")
                        );
                    }
                }
                let done = r.status == 0;
                out.push(r);
                if done {
                    break;
                }
            }
            Ok(())
        })?;
        Ok((dst, out))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn link_check(host: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let dst = resolve(&host)?;
        let probe = |size| -> Result<u32, String> {
            let a = echo(dst, 128, size, true)?;
            if a.status == 11010 {
                Ok(echo(dst, 128, size, true)?.status)
            } else {
                Ok(a.status)
            }
        };
        let small = probe(32)?;
        let mut large = None;
        let mut safe = None;
        let verdict = if small != 0 {
            "小包无回显，无法判定"
        } else {
            let code = probe(1472)?;
            large = Some(code);
            match code {
                0 => "1500 字节 DF 回显正常",
                11009 => "路径要求分片，MTU 低于 1500",
                11010 => {
                    let mid = probe(1252)?;
                    safe = Some(mid);
                    if mid == 0 {
                        "疑似 PMTU 黑洞，1280 字节可达，大包持续超时"
                    } else {
                        "大包无回显，可能被过滤，无法确认黑洞"
                    }
                }
                _ => "目标返回 ICMP 错误，无法判定",
            }
        };
        Ok(json!({"ip":dst,"verdict":verdict,"small":small,"large":large,"safe":safe}))
    })
    .await
    .map_err(|e| e.to_string())?
}
#[tauri::command]
pub async fn gateway(index: u32) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let a = crate::windows_net::list_adapters()?
            .into_iter()
            .find(|a| a.if_index == index)
            .ok_or("网卡不可用")?;
        Ok(json!({"guid":a.guid,"ssid":a.wifi_ssid,"ip":a.gateway_ip,"mac":a.gateway_mac}))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn stack(action: String, index: u32, guid: String) -> Result<Value, String> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = LOCK.lock().await;
    if action != "inspect"
        && (!matches!(action.as_str(), "tune" | "restore") || !crate::windows_net::is_admin())
    {
        return Err("调优或恢复需管理员权限".into());
    }
    let path = std::path::PathBuf::from(std::env::var_os("SystemRoot").ok_or("找不到 Windows")?)
        .join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let out = tokio::process::Command::new(path)
        .creation_flags(0x08000000)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            include_str!("stack.ps1"),
        ])
        .env("LINK_ACTION", action)
        .env("LINK_INDEX", index.to_string())
        .env("LINK_GUID", guid)
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())
}
fn grade(delta: f64) -> &'static str {
    if delta <= 5. {
        "A+"
    } else if delta <= 30. {
        "A"
    } else if delta <= 60. {
        "B"
    } else if delta <= 100. {
        "C"
    } else if delta <= 200. {
        "D"
    } else {
        "F"
    }
}
async fn latency(addr: std::net::SocketAddr, bytes: Option<&AtomicU64>) -> Result<f64, String> {
    let mut samples = vec![];
    for _ in 0..8 {
        let t = Instant::now();
        let before = bytes.map(|b| b.load(Ordering::Relaxed));
        let ok = matches!(
            tokio::time::timeout(
                Duration::from_millis(1500),
                tokio::net::TcpStream::connect(addr)
            )
            .await,
            Ok(Ok(_))
        );
        let ms = t.elapsed().as_secs_f64() * 1000.;
        tokio::time::sleep(Duration::from_millis(90)).await;
        if ok && bytes.is_none_or(|b| Some(b.load(Ordering::Relaxed)) != before) {
            samples.push(ms)
        }
    }
    if samples.len() < 3 {
        return Err("有效延迟样本不足，目标不可达或下载负载过短，无法评级".into());
    }
    samples.sort_by(f64::total_cmp);
    Ok(samples[samples.len() / 2])
}
#[tauri::command]
pub async fn load_test(domestic: bool) -> Result<Value, String> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _g = LOCK.try_lock().map_err(|_| "正在测速")?;
    let node = if domestic {
        "mirrors.aliyun.com"
    } else {
        "speed.cloudflare.com"
    };
    let addr = tokio::net::lookup_host((node, 443))
        .await
        .map_err(|e| e.to_string())?
        .find(|a| a.is_ipv4())
        .ok_or("无 IPv4 目标")?;
    let idle = latency(addr, None).await?;
    let client = reqwest::Client::builder()
        .user_agent("RustDNS/3.6 (network diagnostics)")
        .no_proxy()
        .resolve(node, addr)
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|e| e.to_string())?;
    let bytes = Arc::new(AtomicU64::new(0));
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..4 {
        let c = client.clone();
        let count = bytes.clone();
        tasks.spawn(async move {
            let req = if domestic {
                c.get("https://mirrors.aliyun.com/ubuntu/ls-lR.gz")
                    .header("Range", "bytes=0-16777215")
            } else {
                c.get(format!(
                    "https://speed.cloudflare.com/__down?bytes=16777216&stream={i}"
                ))
            };
            let res = req.send().await;

            if let Ok(mut response) = res {
                if response.status().is_success() {
                    let mut total = 0;
                    while let Ok(Some(chunk)) = response.chunk().await {
                        total += chunk.len();
                        count.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                        if total >= 16777216 {
                            break;
                        }
                    }
                }
            }
        });
    }
    for _ in 0..80 {
        if bytes.load(Ordering::Relaxed) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await
    }
    if bytes.load(Ordering::Relaxed) == 0 {
        return Err("未收到下载数据，无法评级".into());
    }
    let loaded = latency(addr, Some(&bytes)).await?;
    Ok(
        json!({"idle":idle,"loaded":loaded,"grade":grade(loaded-idle),"bytes":bytes.load(Ordering::Relaxed)}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore]
    async fn live_adapter() {
        let a = crate::windows_net::list_adapters()
            .unwrap()
            .into_iter()
            .find(|a| a.connected && a.gateway_ip.is_some())
            .unwrap();
        let data = stack("inspect".into(), a.if_index, a.guid).await.unwrap();
        assert!(data["items"].is_array());
        println!(
            "mtu {} routes {}",
            data["mtu"],
            data["routes"].as_array().unwrap().len()
        );
        let g = gateway(a.if_index).await.unwrap();
        println!("MAC available {}", g["mac"].is_string());
    }
    #[test]
    fn grade_boundaries() {
        assert_eq!(grade(5.), "A+");
        assert_eq!(grade(31.), "B");
        assert_eq!(grade(201.), "F")
    }
    #[test]
    fn process_watch() {
        assert!(names().unwrap().contains(
            &std::env::current_exe()
                .unwrap()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .to_lowercase()
        ))
    }
    #[tokio::test]
    async fn local_icmp() {
        let (_, r) = hop_batch("127.0.0.1".into(), 1).await.unwrap();
        assert_eq!(r[0].status, 0);
        assert!(r[0].ms.is_some());
        let p = link_check("127.0.0.1".into()).await.unwrap();
        assert_eq!(p["large"], 0);
    }
    #[tokio::test]
    #[ignore]
    async fn live_link() {
        let (_, r) = hop_batch("1.1.1.1".into(), 1).await.unwrap();
        println!("{r:?}");
        println!("{:?}", link_check("1.1.1.1".into()).await);
        println!("{:?}", load_test(true).await.unwrap());
    }
}
