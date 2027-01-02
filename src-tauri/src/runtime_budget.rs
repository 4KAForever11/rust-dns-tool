use crate::{firewall::Firewall, risk::Guard, AppState};
use rustdns_proxy::hooks;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;
use tauri::State;

pub const MEMORY_BUDGET_MB: f64 = 30.0;
pub const CPU_BUDGET_PCT: f64 = 1.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OptionalModuleState {
    pub id: String,
    pub name: String,
    pub active: bool,
    pub loaded_in_memory: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeBudgetSnapshot {
    pub working_set_mb: f64,
    pub private_bytes_mb: f64,
    pub cpu_percent: f64,
    pub memory_budget_mb: f64,
    pub cpu_budget_pct: f64,
    pub within_memory_budget: bool,
    pub within_cpu_budget: bool,
    pub modules: Vec<OptionalModuleState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdleReleaseOutcome {
    pub before_working_set_mb: f64,
    pub after_working_set_mb: f64,
    pub released_items: Vec<String>,
    pub trimmed_working_set: bool,
}

struct CpuSample {
    wall: Instant,
    proc_time_100ns: u64,
}

static LAST_CPU_SAMPLE: OnceLock<Mutex<Option<CpuSample>>> = OnceLock::new();

#[cfg(windows)]
fn sample_process_memory_mb() -> (f64, f64) {
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let mut counters: PROCESS_MEMORY_COUNTERS_EX = unsafe { std::mem::zeroed() };
    counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
    let ok = unsafe {
        GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut counters as *mut PROCESS_MEMORY_COUNTERS_EX as *mut PROCESS_MEMORY_COUNTERS,
            counters.cb,
        )
    };
    if ok == 0 {
        return (0.0, 0.0);
    }
    let mb = 1024.0 * 1024.0;
    let ws = (counters.WorkingSetSize as f64) / mb;
    let priv_b = (counters.PrivateUsage as f64) / mb;
    ((ws * 10.0).round() / 10.0, (priv_b * 10.0).round() / 10.0)
}

#[cfg(not(windows))]
fn sample_process_memory_mb() -> (f64, f64) {
    (0.0, 0.0)
}

#[cfg(windows)]
fn sample_process_cpu_pct() -> f64 {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

    let mut creation = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exit = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut kernel = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut user = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };

    let ok = unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    if ok == 0 {
        return 0.0;
    }

    let to_u64 = |ft: FILETIME| -> u64 { ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64) };
    let total_100ns = to_u64(kernel).saturating_add(to_u64(user));
    let now = Instant::now();
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get() as f64)
        .unwrap_or(1.0);

    let lock = LAST_CPU_SAMPLE.get_or_init(|| Mutex::new(None));
    let Ok(mut guard) = lock.lock() else {
        return 0.0;
    };
    let pct = if let Some(prev) = guard.as_ref() {
        let elapsed_secs = now.duration_since(prev.wall).as_secs_f64();
        if elapsed_secs >= 0.15 {
            let delta_secs = (total_100ns.saturating_sub(prev.proc_time_100ns) as f64) / 10_000_000.0;
            let raw = (delta_secs / (elapsed_secs * cpus)) * 100.0;
            (raw.clamp(0.0, 100.0) * 100.0).round() / 100.0
        } else {
            0.0
        }
    } else {
        0.0
    };
    *guard = Some(CpuSample {
        wall: now,
        proc_time_100ns: total_100ns,
    });
    pct
}

#[cfg(not(windows))]
fn sample_process_cpu_pct() -> f64 {
    0.0
}

#[cfg(windows)]
fn trim_process_working_set() -> bool {
    use windows_sys::Win32::System::ProcessStatus::K32EmptyWorkingSet;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    unsafe { K32EmptyWorkingSet(GetCurrentProcess()) != 0 }
}

#[cfg(not(windows))]
fn trim_process_working_set() -> bool {
    false
}

pub fn collect_runtime_budget(
    state: &AppState,
    fw: &Firewall,
    risk_guard: &Guard,
) -> RuntimeBudgetSnapshot {
    let (ws_mb, priv_mb) = sample_process_memory_mb();
    let cpu_pct = sample_process_cpu_pct();

    let (fw_mmdb_loaded, fw_rules) = fw.memory_state();
    let (netdiag_active, netdiag_loaded, netdiag_detail) = crate::links::netdiag_runtime_state();
    let (fault_active, fault_loaded, fault_detail) =
        crate::fault_center::fault_center_runtime_state(&state.store);
    let (risk_enabled, risk_armed, risk_iocs) = risk_guard.runtime_state();
    let hooks_status = hooks::get_hooks_status(&state.store);
    let proxy_status = state.local_proxy.get_status();
    let telemetry_mode = proxy_status.config.telemetry_privacy.mode.clone();

    let modules = vec![
        OptionalModuleState {
            id: "wfp-firewall".to_string(),
            name: "WFP 进程防火墙 & GeoIP MMDB".to_string(),
            active: fw_rules > 0,
            loaded_in_memory: fw_mmdb_loaded,
            detail: if fw_rules > 0 {
                format!("{} 条动态 WFP 会话规则生效中", fw_rules)
            } else if fw_mmdb_loaded {
                "GeoIP/ASN 索引在内存中（无活动规则，可一键释放）".to_string()
            } else {
                "按需未加载 · 0 内存占用 · 未挂 WFP 钩子".to_string()
            },
        },
        OptionalModuleState {
            id: "netdiag".to_string(),
            name: "无驱动 MTR · 游戏专注 · ARP 守护".to_string(),
            active: netdiag_active,
            loaded_in_memory: netdiag_loaded,
            detail: netdiag_detail,
        },
        OptionalModuleState {
            id: "fault-center".to_string(),
            name: "网络故障时间轴 & 网站监测库".to_string(),
            active: fault_active,
            loaded_in_memory: fault_loaded,
            detail: fault_detail,
        },
        OptionalModuleState {
            id: "local-proxy".to_string(),
            name: "本地 DNS 代理与规则引擎".to_string(),
            active: proxy_status.running,
            loaded_in_memory: proxy_status.running,
            detail: if proxy_status.running {
                format!(
                    "监听 {} · 缓存 {} 条 · 累计查询 {} 次",
                    proxy_status.listen_addr,
                    proxy_status.stats.cache_entries,
                    proxy_status.stats.total_queries
                )
            } else {
                "未启动 · 未绑定 53 端口 · 零后台开销".to_string()
            },
        },
        OptionalModuleState {
            id: "telemetry-db".to_string(),
            name: "SQLite 长期观测库".to_string(),
            active: telemetry_mode != "disabled",
            loaded_in_memory: proxy_status.running && telemetry_mode != "disabled",
            detail: match telemetry_mode.as_str() {
                "disabled" => "已关闭历史记录落盘 · 0 I/O 占用".to_string(),
                "stats_only" => "仅聚合小时统计（不记录明细日志）".to_string(),
                _ => "完整历史观测模式（每 2 秒批量 WAL 落盘）".to_string(),
            },
        },
        OptionalModuleState {
            id: "risk-baseline".to_string(),
            name: "威胁情报与进程行为基线".to_string(),
            active: risk_enabled,
            loaded_in_memory: risk_enabled || risk_iocs > 0,
            detail: if risk_enabled {
                format!(
                    "监测运行中 · 情报 {} 条 · {}",
                    risk_iocs,
                    if risk_armed { "自动拦截已开启" } else { "仅告警模式" }
                )
            } else {
                "未启用 · 0 IOC 内存 · 无后台轮询线程".to_string()
            },
        },
        OptionalModuleState {
            id: "rhai-hooks".to_string(),
            name: "Rhai 沙盒脚本钩子".to_string(),
            active: hooks_status.enabled && hooks_status.active_scripts > 0,
            loaded_in_memory: hooks_status.active_scripts > 0,
            detail: if hooks_status.enabled && hooks_status.active_scripts > 0 {
                format!("已启用 {} 个沙盒脚本（单次上限 5,000 步）", hooks_status.active_scripts)
            } else {
                "未启用 · ArcSwapOption 空指针（<1ns 热路径开销）".to_string()
            },
        },
    ];

    RuntimeBudgetSnapshot {
        working_set_mb: ws_mb,
        private_bytes_mb: priv_mb,
        cpu_percent: cpu_pct,
        memory_budget_mb: MEMORY_BUDGET_MB,
        cpu_budget_pct: CPU_BUDGET_PCT,
        within_memory_budget: priv_mb <= MEMORY_BUDGET_MB || ws_mb <= MEMORY_BUDGET_MB,
        within_cpu_budget: cpu_pct <= CPU_BUDGET_PCT,
        modules,
    }
}

#[tauri::command]
pub fn get_runtime_budget(
    state: State<'_, AppState>,
    fw: State<'_, Arc<Firewall>>,
    risk_guard: State<'_, Arc<Guard>>,
) -> RuntimeBudgetSnapshot {
    collect_runtime_budget(&state, &fw, &risk_guard)
}

#[tauri::command]
pub fn release_idle_memory(
    fw: State<'_, Arc<Firewall>>,
    risk_guard: State<'_, Arc<Guard>>,
) -> IdleReleaseOutcome {
    let (before_ws, _) = sample_process_memory_mb();
    let mut released = Vec::new();
    if fw.release_idle_cache() {
        released.push("释放空闲 GeoIP/ASN MMDB 内存缓存".to_string());
    }
    if risk_guard.release_if_disabled() {
        released.push("回收已停用威胁情报集合内存".to_string());
    }
    let trimmed = trim_process_working_set();
    if trimmed {
        released.push("触发 Windows 工作集软裁剪 (EmptyWorkingSet)".to_string());
    }
    let (after_ws, _) = sample_process_memory_mb();
    IdleReleaseOutcome {
        before_working_set_mb: before_ws,
        after_working_set_mb: after_ws,
        released_items: released,
        trimmed_working_set: trimmed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cold_startup_optional_modules_are_unloaded() {
        let store_dir = std::env::temp_dir().join(format!(
            "rustdns-budget-test-{}",
            rand::random::<u64>()
        ));
        let _ = std::fs::create_dir_all(&store_dir);
        let state = AppState::new();
        let fw = Firewall::default();
        let guard = Guard::default();

        let snap = collect_runtime_budget(&state, &fw, &guard);
        let fw_mod = snap.modules.iter().find(|m| m.id == "wfp-firewall").unwrap();
        let risk_mod = snap.modules.iter().find(|m| m.id == "risk-baseline").unwrap();
        assert!(!fw_mod.active && !fw_mod.loaded_in_memory);
        assert!(!risk_mod.active && !risk_mod.loaded_in_memory);
        let _ = std::fs::remove_dir_all(&store_dir);
    }
}
