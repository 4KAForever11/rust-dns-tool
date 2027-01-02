//! v4.6.0 Network Fault Analysis Center (`fault_center.rs`):
//! - Lazy SQLite WAL store (`fault_timeline.db`) with zero cold-start overhead and zero background threads.
//! - Correlates adapter changes, DNS timeouts, proxy switches, gateway ARP events, fixes, and recoveries.
//! - Clusters fault episodes with honest, evidence-based attribution (explicitly stating unknown cause when evidence is sparse).
//! - On-demand Common Site Quality Monitor, 24h Daily Quality Report, and WinMTR route history snapshots.
//! - Pre-export sensitive-field preview (domains, IPs, SSIDs, process paths) + redacted CSV / JSON / offline HTML reports.

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};
use rustdns_core::benchmark::build_doh_http_client_direct;
use rustdns_core::presets::AppStore;
use rustdns_netdiag::mtr::{MtrAnalysis, MtrHopSnapshot};
use rustdns_proxy::LocalProxyManager;
use rustdns_win::windows_net;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_EVENT_ROWS: i64 = 10_000;
const MAX_SAMPLE_ROWS: i64 = 5_000;
const MAX_MTR_ROWS: i64 = 200;
const RETENTION_DAYS: i64 = 90;

static FAULT_DB_TOUCHED: AtomicBool = AtomicBool::new(false);

pub fn fault_center_runtime_state(store: &AppStore) -> (bool, bool, String) {
    let db_path = db_path_for(store);
    let touched = FAULT_DB_TOUCHED.load(Ordering::Relaxed);
    let exists = db_path.exists();
    if !touched {
        return (
            false,
            false,
            if exists {
                "按需未打开 · 0 后台线程 · 历史 SQLite 待命".to_string()
            } else {
                "按需未初始化 · 0 后台线程 · 0 额外内存".to_string()
            },
        );
    }
    let size_kb = std::fs::metadata(&db_path)
        .map(|m| (m.len() as f64) / 1024.0)
        .unwrap_or(0.0);
    // Connections are short-lived and dropped after each call: 0 persistent threads, 0 permanent RAM pool.
    (
        false,
        false,
        format!("短连接 WAL 模式 · 0 常驻线程 · 库体积 {:.1} KB", size_kb),
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FaultEvent {
    pub id: i64,
    pub ts: i64,
    pub timestamp: String,
    /// `"dns" | "adapter" | "proxy" | "gateway" | "fix" | "recovery" | "monitor" | "doctor"`
    pub category: String,
    /// `"ok" | "info" | "warn" | "error"`
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub adapter_name: Option<String>,
    pub domain: Option<String>,
    pub ip: Option<String>,
    pub ssid: Option<String>,
    pub process_path: Option<String>,
    pub latency_ms: Option<f64>,
}

#[derive(Debug, Clone, Default)]
pub struct NewFaultEvent {
    pub category: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub adapter_name: Option<String>,
    pub domain: Option<String>,
    pub ip: Option<String>,
    pub ssid: Option<String>,
    pub process_path: Option<String>,
    pub latency_ms: Option<f64>,
    pub ts_override: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FaultEpisodeSummary {
    pub id: String,
    pub started_at: String,
    pub ended_at: String,
    pub duration_secs: i64,
    pub recovered: bool,
    /// `"high" | "medium" | "low"`
    pub confidence: String,
    pub confidence_label: String,
    pub probable_cause: String,
    pub narrative: String,
    pub event_count: usize,
    pub categories: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FaultTimelineResponse {
    pub hours: u32,
    pub events: Vec<FaultEvent>,
    pub episodes: Vec<FaultEpisodeSummary>,
    pub total_outage_secs: i64,
    pub error_count: usize,
    pub warn_count: usize,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteMonitorTarget {
    pub id: String,
    pub name: String,
    pub domain: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteMonitorSample {
    pub id: i64,
    pub ts: i64,
    pub timestamp: String,
    pub target_id: String,
    pub name: String,
    pub domain: String,
    pub dns_ms: Option<f64>,
    pub ttfb_ms: Option<f64>,
    pub http_status: Option<u16>,
    pub ok: bool,
    pub resolved_ip: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteAvailabilitySummary {
    pub target_id: String,
    pub name: String,
    pub domain: String,
    pub total_checks: usize,
    pub ok_checks: usize,
    pub availability_pct: f64,
    pub avg_dns_ms: Option<f64>,
    pub avg_ttfb_ms: Option<f64>,
    pub last_status: Option<u16>,
    pub last_ok: Option<bool>,
    pub last_checked_at: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MtrHistorySnapshot {
    pub id: String,
    pub ts: i64,
    pub timestamp: String,
    pub host: String,
    pub resolved_ip: String,
    /// `"ipv4"` | `"ipv6"`
    pub family: String,
    pub rounds: u32,
    pub verdict: String,
    pub summary: String,
    pub hops: Vec<MtrHopSnapshot>,
    #[serde(default)]
    pub analysis: Option<MtrAnalysis>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DailyQualityReport {
    pub generated_at: String,
    pub hours: u32,
    pub grade: String,
    pub headline: String,
    pub adapter_summary: String,
    pub proxy_running: bool,
    pub total_queries: u64,
    pub cache_hit_rate_pct: f64,
    pub block_rate_pct: f64,
    pub avg_dns_latency_ms: f64,
    pub episode_count: usize,
    pub recovered_episodes: usize,
    pub total_outage_secs: i64,
    pub error_events: usize,
    pub warn_events: usize,
    pub site_availability_pct: Option<f64>,
    pub site_summaries: Vec<SiteAvailabilitySummary>,
    pub recent_episodes: Vec<FaultEpisodeSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactionOptions {
    #[serde(default = "default_true")]
    pub mask_domains: bool,
    #[serde(default = "default_true")]
    pub mask_ips: bool,
    #[serde(default = "default_true")]
    pub mask_ssids: bool,
    #[serde(default = "default_true")]
    pub mask_paths: bool,
    #[serde(default = "default_24")]
    pub hours: u32,
    #[serde(default = "default_true")]
    pub include_timeline: bool,
    #[serde(default = "default_true")]
    pub include_site_monitor: bool,
    #[serde(default = "default_true")]
    pub include_mtr_history: bool,
}

impl Default for RedactionOptions {
    fn default() -> Self {
        Self {
            mask_domains: true,
            mask_ips: true,
            mask_ssids: true,
            mask_paths: true,
            hours: 24,
            include_timeline: true,
            include_site_monitor: true,
            include_mtr_history: true,
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_24() -> u32 {
    24
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SensitiveFieldPreview {
    pub domains: Vec<String>,
    pub ips: Vec<String>,
    pub ssids: Vec<String>,
    pub paths: Vec<String>,
    pub event_count: usize,
    pub monitor_sample_count: usize,
    pub mtr_snapshot_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedDiagnosticReport {
    pub format: String,
    pub filename: String,
    pub content: String,
    pub saved_path: String,
    pub redacted_domains: usize,
    pub redacted_ips: usize,
    pub redacted_ssids: usize,
    pub redacted_paths: usize,
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

pub fn db_path_for(store: &AppStore) -> PathBuf {
    store.base_dir.join("fault_timeline.db")
}

fn open_db(path: &Path) -> Result<Connection, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建故障库目录失败: {e}"))?;
    }
    let conn = Connection::open(path).map_err(|e| format!("打开故障时间轴 SQLite 失败: {e}"))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA busy_timeout = 3000;
         CREATE TABLE IF NOT EXISTS fault_events (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             ts INTEGER NOT NULL,
             timestamp TEXT NOT NULL,
             category TEXT NOT NULL,
             severity TEXT NOT NULL,
             title TEXT NOT NULL,
             detail TEXT NOT NULL,
             adapter_name TEXT,
             domain TEXT,
             ip TEXT,
             ssid TEXT,
             process_path TEXT,
             latency_ms REAL
         );
         CREATE INDEX IF NOT EXISTS idx_fault_events_ts ON fault_events(ts DESC);
         CREATE TABLE IF NOT EXISTS site_monitor_targets (
             id TEXT PRIMARY KEY,
             name TEXT NOT NULL,
             domain TEXT NOT NULL,
             enabled INTEGER NOT NULL DEFAULT 1
         );
         CREATE TABLE IF NOT EXISTS site_monitor_samples (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             ts INTEGER NOT NULL,
             timestamp TEXT NOT NULL,
             target_id TEXT NOT NULL,
             name TEXT NOT NULL,
             domain TEXT NOT NULL,
             dns_ms REAL,
             ttfb_ms REAL,
             http_status INTEGER,
             ok INTEGER NOT NULL,
             resolved_ip TEXT,
             error TEXT
         );
         CREATE INDEX IF NOT EXISTS idx_site_samples_ts ON site_monitor_samples(ts DESC);
         CREATE TABLE IF NOT EXISTS mtr_history (
             id TEXT PRIMARY KEY,
             ts INTEGER NOT NULL,
             timestamp TEXT NOT NULL,
             host TEXT NOT NULL,
             resolved_ip TEXT NOT NULL,
             family TEXT NOT NULL,
             rounds INTEGER NOT NULL,
             verdict TEXT NOT NULL,
             summary TEXT NOT NULL,
             hops_json TEXT NOT NULL,
             analysis_json TEXT
         );
         CREATE INDEX IF NOT EXISTS idx_mtr_history_host_ts ON mtr_history(host, ts DESC);",
    )
    .map_err(|e| format!("初始化故障时间轴表结构失败: {e}"))?;
    FAULT_DB_TOUCHED.store(true, Ordering::Relaxed);
    Ok(conn)
}

fn ensure_default_monitor_targets(conn: &Connection) -> Result<(), String> {
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM site_monitor_targets", [], |r| r.get(0))
        .unwrap_or(0);
    if count > 0 {
        return Ok(());
    }
    let defaults = [
        ("baidu", "百度", "www.baidu.com"),
        ("bilibili", "哔哩哔哩", "www.bilibili.com"),
        ("github", "GitHub", "github.com"),
        ("cloudflare", "Cloudflare", "www.cloudflare.com"),
        ("steam", "Steam 商店", "store.steampowered.com"),
        ("microsoft", "Microsoft", "www.microsoft.com"),
    ];
    for (id, name, domain) in defaults {
        let _ = conn.execute(
            "INSERT OR IGNORE INTO site_monitor_targets (id, name, domain, enabled) VALUES (?1, ?2, ?3, 1)",
            params![id, name, domain],
        );
    }
    Ok(())
}

fn prune_tables(conn: &Connection, now_ts: i64) {
    let cutoff = now_ts - RETENTION_DAYS * 86_400;
    let _ = conn.execute("DELETE FROM fault_events WHERE ts < ?1", params![cutoff]);
    let _ = conn.execute(
        "DELETE FROM fault_events WHERE id NOT IN (SELECT id FROM fault_events ORDER BY ts DESC, id DESC LIMIT ?1)",
        params![MAX_EVENT_ROWS],
    );
    let _ = conn.execute(
        "DELETE FROM site_monitor_samples WHERE ts < ?1",
        params![cutoff],
    );
    let _ = conn.execute(
        "DELETE FROM site_monitor_samples WHERE id NOT IN (SELECT id FROM site_monitor_samples ORDER BY ts DESC, id DESC LIMIT ?1)",
        params![MAX_SAMPLE_ROWS],
    );
    let _ = conn.execute(
        "DELETE FROM mtr_history WHERE id NOT IN (SELECT id FROM mtr_history ORDER BY ts DESC LIMIT ?1)",
        params![MAX_MTR_ROWS],
    );
}

/// Inserts a fault/network event into the lazy SQLite WAL database.
pub fn record_event(store: &AppStore, event: NewFaultEvent) -> Result<i64, String> {
    let now = Utc::now();
    let ts = event.ts_override.unwrap_or_else(|| now.timestamp());
    let timestamp = DateTime::<Utc>::from_timestamp(ts, 0)
        .unwrap_or(now)
        .to_rfc3339();
    let conn = open_db(&db_path_for(store))?;
    conn.execute(
        "INSERT INTO fault_events (ts, timestamp, category, severity, title, detail, adapter_name, domain, ip, ssid, process_path, latency_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            ts,
            timestamp,
            event.category,
            event.severity,
            event.title,
            event.detail,
            event.adapter_name,
            event.domain,
            event.ip,
            event.ssid,
            event.process_path,
            event.latency_ms,
        ],
    )
    .map_err(|e| format!("写入故障时间轴事件失败: {e}"))?;
    let id = conn.last_insert_rowid();
    if id % 50 == 0 {
        prune_tables(&conn, ts);
    }
    Ok(id)
}

/// Best-effort non-blocking fire-and-forget hook for background/command events.
pub fn record_event_async(store: AppStore, event: NewFaultEvent) {
    let _ = std::thread::Builder::new()
        .name("fault-event-log".into())
        .spawn(move || {
            let _ = record_event(&store, event);
        });
}

fn load_events_since(
    conn: &Connection,
    since_ts: i64,
    category: Option<&str>,
    limit: i64,
) -> Result<Vec<FaultEvent>, String> {
    let mut events = Vec::new();
    let cat_filter = category
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all");

    let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<FaultEvent> {
        Ok(FaultEvent {
            id: row.get(0)?,
            ts: row.get(1)?,
            timestamp: row.get(2)?,
            category: row.get(3)?,
            severity: row.get(4)?,
            title: row.get(5)?,
            detail: row.get(6)?,
            adapter_name: row.get(7)?,
            domain: row.get(8)?,
            ip: row.get(9)?,
            ssid: row.get(10)?,
            process_path: row.get(11)?,
            latency_ms: row.get(12)?,
        })
    };

    if let Some(cat) = cat_filter {
        let mut stmt = conn
            .prepare(
                "SELECT id, ts, timestamp, category, severity, title, detail, adapter_name, domain, ip, ssid, process_path, latency_ms
                 FROM fault_events WHERE ts >= ?1 AND category = ?2 ORDER BY ts DESC, id DESC LIMIT ?3",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![since_ts, cat, limit], map_row)
            .map_err(|e| e.to_string())?;
        for r in rows.flatten() {
            events.push(r);
        }
    } else {
        let mut stmt = conn
            .prepare(
                "SELECT id, ts, timestamp, category, severity, title, detail, adapter_name, domain, ip, ssid, process_path, latency_ms
                 FROM fault_events WHERE ts >= ?1 ORDER BY ts DESC, id DESC LIMIT ?2",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![since_ts, limit], map_row)
            .map_err(|e| e.to_string())?;
        for r in rows.flatten() {
            events.push(r);
        }
    }
    Ok(events)
}

/// Clusters chronological events into discrete fault episodes with honest evidence-based attribution.
pub fn summarize_fault_episodes(events_desc: &[FaultEvent]) -> Vec<FaultEpisodeSummary> {
    if events_desc.is_empty() {
        return Vec::new();
    }
    let mut asc: Vec<&FaultEvent> = events_desc.iter().collect();
    asc.sort_by_key(|e| (e.ts, e.id));

    let mut episodes: Vec<FaultEpisodeSummary> = Vec::new();
    let mut current: Vec<&FaultEvent> = Vec::new();

    let flush_episode = |buf: &mut Vec<&FaultEvent>,
                         recovered: bool,
                         out: &mut Vec<FaultEpisodeSummary>| {
        if buf.is_empty() {
            return;
        }
        let first = buf.first().unwrap();
        let last = buf.last().unwrap();
        let duration_secs = (last.ts - first.ts).max(0);
        let categories: Vec<String> = buf
            .iter()
            .map(|e| e.category.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let text_blob = buf
            .iter()
            .map(|e| format!("{} {}", e.title, e.detail))
            .collect::<Vec<_>>()
            .join(" | ");
        let lower = text_blob.to_lowercase();

        let has_dns_fail = buf.iter().any(|e| {
            (e.category == "dns" || lower.contains("dns"))
                && matches!(e.severity.as_str(), "error" | "warn")
                && (e.title.contains("超时")
                    || e.detail.contains("超时")
                    || e.title.contains("失败")
                    || e.detail.contains("未解析")
                    || e.title.contains("异常"))
        });
        let has_gateway_bad = buf.iter().any(|e| {
            e.category == "gateway" && matches!(e.severity.as_str(), "error" | "warn")
        });
        let has_gateway_ok = buf.iter().any(|e| {
            (e.category == "gateway" && e.severity == "ok")
                || e.detail.contains("网关可达")
                || e.detail.contains("网关正常")
                || e.title.contains("网关可达")
        });
        let has_backup_ok = buf.iter().any(|e| {
            e.severity == "ok"
                && (e.title.contains("备用")
                    || e.detail.contains("备用 DNS")
                    || e.title.contains("切换"))
        });
        let has_fix = buf.iter().any(|e| e.category == "fix");
        let has_proxy = buf.iter().any(|e| e.category == "proxy");
        let has_adapter = buf.iter().any(|e| e.category == "adapter");

        let (confidence, confidence_label, probable_cause, narrative) = if has_gateway_bad {
            (
                "high",
                "较高",
                "本地网关异常或局域网链路中断",
                format!(
                    "本次异常持续 {} 秒。期间观测到网关/ARP 异常事件，优先排查路由器、网线、Wi-Fi 信号或局域网 ARP 冲突。",
                    duration_secs
                ),
            )
        } else if has_dns_fail && has_gateway_ok && has_backup_ok {
            (
                "high",
                "较高",
                "主 DNS 或通往主 DNS 的网络路径异常（现有证据无法进一步区分）",
                format!(
                    "从首次记录异常到复测恢复共 {} 秒。主 DNS 查询超时，网关和备用 DNS 可达。{}可能原因是主 DNS 服务临时不可用或通往它的网络路径异常，现有证据无法进一步区分。",
                    duration_secs,
                    if has_fix {
                        "已执行切换/修复操作后解析恢复。"
                    } else {
                        ""
                    }
                ),
            )
        } else if has_proxy && (has_dns_fail || buf.iter().any(|e| e.category == "monitor" || e.category == "doctor")) {
            (
                "medium",
                "中等",
                "系统代理或 TUN 状态变化伴随访问异常（现有证据无法确认唯一根因）",
                format!(
                    "异常窗口持续 {} 秒，期间同时观测到代理/TUN 变更与解析或访问异常。请核对代理内核分流规则与本地 DNS 共存策略。",
                    duration_secs
                ),
            )
        } else if has_adapter {
            (
                "high",
                "较高",
                "网卡连接状态或网络环境切换引起短暂波动",
                format!(
                    "异常窗口持续 {} 秒，伴随网卡切换或重连事件{}。",
                    duration_secs,
                    if recovered { "，随后自动恢复正常" } else { "，尚未记录到明确恢复事件" }
                ),
            )
        } else if has_fix && recovered {
            (
                "medium",
                "中等",
                "执行修复/配置切换后恢复正常（原始根因证据有限）",
                format!(
                    "从首次异常到恢复共 {} 秒。执行修复或 DNS 切换后恢复，但异常发生前缺少完整的网关与多路径对照数据。",
                    duration_secs
                ),
            )
        } else {
            (
                "low",
                "低（证据不足）",
                "原因未知 / 现有证据无法进一步区分",
                format!(
                    "观测到 {} 条异常记录（跨度 {} 秒），但缺少同步的网关连通性、备用解析器或链路追踪对照，现有证据无法进一步区分本地网络、DNS 上游还是目标站点自身问题。",
                    buf.len(),
                    duration_secs
                ),
            )
        };

        out.push(FaultEpisodeSummary {
            id: format!("ep-{}-{}", first.ts, first.id),
            started_at: first.timestamp.clone(),
            ended_at: last.timestamp.clone(),
            duration_secs,
            recovered,
            confidence: confidence.into(),
            confidence_label: confidence_label.into(),
            probable_cause: probable_cause.into(),
            narrative,
            event_count: buf.len(),
            categories,
        });
        buf.clear();
    };

    for ev in asc {
        let is_problem = matches!(ev.severity.as_str(), "error" | "warn");
        let is_recovery = ev.category == "recovery"
            || (ev.severity == "ok"
                && (ev.title.contains("恢复")
                    || ev.title.contains("复测成功")
                    || ev.detail.contains("恢复正常")));

        if current.is_empty() {
            if is_problem {
                current.push(ev);
            }
            continue;
        }

        let last_ts = current.last().map(|e| e.ts).unwrap_or(ev.ts);
        if ev.ts - last_ts > 180 {
            flush_episode(&mut current, false, &mut episodes);
            if is_problem {
                current.push(ev);
            }
            continue;
        }

        current.push(ev);
        if is_recovery {
            flush_episode(&mut current, true, &mut episodes);
        }
    }
    if !current.is_empty() {
        flush_episode(&mut current, false, &mut episodes);
    }

    episodes.reverse(); // Most recent first
    episodes
}

pub fn query_timeline(
    store: &AppStore,
    hours: u32,
    category: Option<String>,
) -> Result<FaultTimelineResponse, String> {
    let clamped_hours = hours.clamp(1, 24 * 90);
    let db_path = db_path_for(store);
    if !db_path.exists() {
        return Ok(FaultTimelineResponse {
            hours: clamped_hours,
            events: vec![],
            episodes: vec![],
            total_outage_secs: 0,
            error_count: 0,
            warn_count: 0,
            summary: format!("最近 {clamped_hours} 小时内尚未记录到网络异常事件。"),
        });
    }

    let conn = open_db(&db_path)?;
    let since_ts = Utc::now().timestamp() - (clamped_hours as i64) * 3600;
    let events = load_events_since(&conn, since_ts, category.as_deref(), 500)?;
    let episodes = summarize_fault_episodes(&events);
    let total_outage_secs: i64 = episodes.iter().map(|ep| ep.duration_secs).sum();
    let error_count = events.iter().filter(|e| e.severity == "error").count();
    let warn_count = events.iter().filter(|e| e.severity == "warn").count();

    let summary = if episodes.is_empty() {
        format!(
            "最近 {clamped_hours} 小时共记录 {} 条网络事件，未检测到连续故障片段。",
            events.len()
        )
    } else {
        format!(
            "最近 {clamped_hours} 小时归并出 {} 次异常片段（累计跨度 {} 秒，{} 条错误 / {} 条告警）。",
            episodes.len(),
            total_outage_secs,
            error_count,
            warn_count
        )
    };

    Ok(FaultTimelineResponse {
        hours: clamped_hours,
        events,
        episodes,
        total_outage_secs,
        error_count,
        warn_count,
        summary,
    })
}

pub fn clear_timeline(store: &AppStore) -> Result<(), String> {
    let db_path = db_path_for(store);
    if !db_path.exists() {
        return Ok(());
    }
    let conn = open_db(&db_path)?;
    conn.execute("DELETE FROM fault_events", [])
        .map_err(|e| e.to_string())?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Common Site Quality Monitor
// ---------------------------------------------------------------------------

pub fn list_monitor_sites(store: &AppStore) -> Result<Vec<SiteMonitorTarget>, String> {
    let conn = open_db(&db_path_for(store))?;
    ensure_default_monitor_targets(&conn)?;
    let mut stmt = conn
        .prepare("SELECT id, name, domain, enabled FROM site_monitor_targets ORDER BY rowid ASC")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| {
            Ok(SiteMonitorTarget {
                id: r.get(0)?,
                name: r.get(1)?,
                domain: r.get(2)?,
                enabled: r.get::<_, i64>(3)? != 0,
            })
        })
        .map_err(|e| e.to_string())?;
    Ok(rows.flatten().collect())
}

pub fn save_monitor_sites(
    store: &AppStore,
    targets: Vec<SiteMonitorTarget>,
) -> Result<Vec<SiteMonitorTarget>, String> {
    if targets.len() > 24 {
        return Err("常用网站监测上限为 24 个站点".into());
    }
    let mut conn = open_db(&db_path_for(store))?;
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM site_monitor_targets", [])
        .map_err(|e| e.to_string())?;
    for (idx, item) in targets.into_iter().enumerate() {
        let domain = crate::health_doctor::normalize_domain_input(&item.domain);
        if domain.is_empty() || domain.len() > 253 {
            continue;
        }
        let id = if item.id.trim().is_empty() {
            format!("site-{}", idx + 1)
        } else {
            item.id.trim().to_string()
        };
        let name = if item.name.trim().is_empty() {
            domain.clone()
        } else {
            item.name.trim().to_string()
        };
        tx.execute(
            "INSERT OR REPLACE INTO site_monitor_targets (id, name, domain, enabled) VALUES (?1, ?2, ?3, ?4)",
            params![id, name, domain, if item.enabled { 1 } else { 0 }],
        )
        .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())?;
    list_monitor_sites(store)
}

pub async fn run_site_monitor_once(store: &AppStore) -> Result<Vec<SiteMonitorSample>, String> {
    let targets: Vec<SiteMonitorTarget> = list_monitor_sites(store)?
        .into_iter()
        .filter(|t| t.enabled)
        .collect();
    if targets.is_empty() {
        return Ok(vec![]);
    }

    let client = build_doh_http_client_direct(4500);
    let mut join_set = tokio::task::JoinSet::new();

    for target in targets {
        let c = client.clone();
        join_set.spawn(async move {
            let now = Utc::now();
            let t_dns = Instant::now();
            let resolved_ip = match tokio::time::timeout(
                Duration::from_millis(2600),
                tokio::net::lookup_host((target.domain.as_str(), 443)),
            )
            .await
            {
                Ok(Ok(mut addrs)) => addrs.next().map(|s| s.ip().to_string()),
                _ => None,
            };
            let dns_ms = round1(t_dns.elapsed().as_secs_f64() * 1000.0);

            let (ttfb_ms, http_status, ok, error) = if resolved_ip.is_none() {
                (None, None, false, Some("DNS 解析超时或无记录".to_string()))
            } else {
                let url = format!("https://{}/", target.domain);
                let t_http = Instant::now();
                match tokio::time::timeout(Duration::from_millis(4500), c.head(&url).send()).await {
                    Ok(Ok(resp)) => {
                        let code = resp.status().as_u16();
                        let ttfb = round1(t_http.elapsed().as_secs_f64() * 1000.0);
                        // 2xx, 3xx, or 403/405 (HEAD rejected by WAF/CDN while site is reachable)
                        let healthy = (200..400).contains(&code) || matches!(code, 403 | 405);
                        (
                            Some(ttfb),
                            Some(code),
                            healthy,
                            if healthy {
                                None
                            } else {
                                Some(format!("HTTP {code}"))
                            },
                        )
                    }
                    Ok(Err(e)) => (None, None, false, Some(format!("连接失败: {e}"))),
                    Err(_) => (None, None, false, Some("HTTPS 请求超时".to_string())),
                }
            };

            SiteMonitorSample {
                id: 0,
                ts: now.timestamp(),
                timestamp: now.to_rfc3339(),
                target_id: target.id,
                name: target.name,
                domain: target.domain,
                dns_ms: Some(dns_ms),
                ttfb_ms,
                http_status,
                ok,
                resolved_ip,
                error,
            }
        });
    }

    let mut samples = Vec::new();
    while let Some(res) = join_set.join_next().await {
        if let Ok(sample) = res {
            samples.push(sample);
        }
    }
    samples.sort_by(|a, b| a.target_id.cmp(&b.target_id));

    let conn = open_db(&db_path_for(store))?;
    for s in &mut samples {
        conn.execute(
            "INSERT INTO site_monitor_samples (ts, timestamp, target_id, name, domain, dns_ms, ttfb_ms, http_status, ok, resolved_ip, error)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                s.ts,
                s.timestamp,
                s.target_id,
                s.name,
                s.domain,
                s.dns_ms,
                s.ttfb_ms,
                s.http_status.map(|v| v as i64),
                if s.ok { 1 } else { 0 },
                s.resolved_ip,
                s.error,
            ],
        )
        .map_err(|e| e.to_string())?;
        s.id = conn.last_insert_rowid();

        if !s.ok {
            let _ = record_event(
                store,
                NewFaultEvent {
                    category: "monitor".into(),
                    severity: "warn".into(),
                    title: format!("常用网站监测异常：{}", s.name),
                    detail: s
                        .error
                        .clone()
                        .unwrap_or_else(|| "访问异常".to_string()),
                    domain: Some(s.domain.clone()),
                    ip: s.resolved_ip.clone(),
                    latency_ms: s.dns_ms,
                    ..Default::default()
                },
            );
        }
    }
    Ok(samples)
}

pub fn list_monitor_samples(
    store: &AppStore,
    hours: u32,
) -> Result<Vec<SiteMonitorSample>, String> {
    let db_path = db_path_for(store);
    if !db_path.exists() {
        return Ok(vec![]);
    }
    let conn = open_db(&db_path)?;
    let since_ts = Utc::now().timestamp() - (hours.clamp(1, 24 * 30) as i64) * 3600;
    let mut stmt = conn
        .prepare(
            "SELECT id, ts, timestamp, target_id, name, domain, dns_ms, ttfb_ms, http_status, ok, resolved_ip, error
             FROM site_monitor_samples WHERE ts >= ?1 ORDER BY ts DESC, id DESC LIMIT 400",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![since_ts], |r| {
            Ok(SiteMonitorSample {
                id: r.get(0)?,
                ts: r.get(1)?,
                timestamp: r.get(2)?,
                target_id: r.get(3)?,
                name: r.get(4)?,
                domain: r.get(5)?,
                dns_ms: r.get(6)?,
                ttfb_ms: r.get(7)?,
                http_status: r.get::<_, Option<i64>>(8)?.map(|v| v as u16),
                ok: r.get::<_, i64>(9)? != 0,
                resolved_ip: r.get(10)?,
                error: r.get(11)?,
            })
        })
        .map_err(|e| e.to_string())?;
    Ok(rows.flatten().collect())
}

fn summarize_site_samples(
    targets: &[SiteMonitorTarget],
    samples: &[SiteMonitorSample],
) -> Vec<SiteAvailabilitySummary> {
    let mut grouped: HashMap<&str, Vec<&SiteMonitorSample>> = HashMap::new();
    for s in samples {
        grouped.entry(s.target_id.as_str()).or_default().push(s);
    }

    targets
        .iter()
        .map(|t| {
            let list = grouped.get(t.id.as_str()).cloned().unwrap_or_default();
            let total = list.len();
            let ok_cnt = list.iter().filter(|s| s.ok).count();
            let availability_pct = if total == 0 {
                0.0
            } else {
                round1((ok_cnt as f64 / total as f64) * 100.0)
            };
            let dns_vals: Vec<f64> = list.iter().filter_map(|s| s.dns_ms).collect();
            let ttfb_vals: Vec<f64> = list.iter().filter_map(|s| s.ttfb_ms).collect();
            let avg_dns = (!dns_vals.is_empty())
                .then(|| round1(dns_vals.iter().sum::<f64>() / dns_vals.len() as f64));
            let avg_ttfb = (!ttfb_vals.is_empty())
                .then(|| round1(ttfb_vals.iter().sum::<f64>() / ttfb_vals.len() as f64));
            let latest = list.first().copied();
            SiteAvailabilitySummary {
                target_id: t.id.clone(),
                name: t.name.clone(),
                domain: t.domain.clone(),
                total_checks: total,
                ok_checks: ok_cnt,
                availability_pct,
                avg_dns_ms: avg_dns,
                avg_ttfb_ms: avg_ttfb,
                last_status: latest.and_then(|l| l.http_status),
                last_ok: latest.map(|l| l.ok),
                last_checked_at: latest.map(|l| l.timestamp.clone()),
                last_error: latest.and_then(|l| l.error.clone()),
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// WinMTR Route History Snapshots
// ---------------------------------------------------------------------------

pub fn save_mtr_snapshot(
    store: &AppStore,
    host: String,
    resolved_ip: String,
    family: String,
    rounds: u32,
    hops: Vec<MtrHopSnapshot>,
) -> Result<MtrHistorySnapshot, String> {
    let now = Utc::now();
    let ts = now.timestamp();
    let analysis = rustdns_netdiag::mtr::analyze_mtr_hops(&hops);
    let id = format!("mtr-{}-{}", ts, rand::random::<u16>());
    let snap = MtrHistorySnapshot {
        id: id.clone(),
        ts,
        timestamp: now.to_rfc3339(),
        host: host.trim().to_string(),
        resolved_ip: resolved_ip.trim().to_string(),
        family: if family == "ipv6" {
            "ipv6".into()
        } else {
            "ipv4".into()
        },
        rounds,
        verdict: analysis.verdict.clone(),
        summary: analysis.summary.clone(),
        hops,
        analysis: Some(analysis),
    };
    let hops_json = serde_json::to_string(&snap.hops).map_err(|e| e.to_string())?;
    let analysis_json = serde_json::to_string(&snap.analysis).map_err(|e| e.to_string())?;
    let conn = open_db(&db_path_for(store))?;
    conn.execute(
        "INSERT INTO mtr_history (id, ts, timestamp, host, resolved_ip, family, rounds, verdict, summary, hops_json, analysis_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            snap.id,
            snap.ts,
            snap.timestamp,
            snap.host,
            snap.resolved_ip,
            snap.family,
            snap.rounds as i64,
            snap.verdict,
            snap.summary,
            hops_json,
            analysis_json,
        ],
    )
    .map_err(|e| format!("保存路由快照失败: {e}"))?;
    prune_tables(&conn, ts);
    Ok(snap)
}

pub fn list_mtr_history(
    store: &AppStore,
    host: Option<String>,
    limit: usize,
) -> Result<Vec<MtrHistorySnapshot>, String> {
    let db_path = db_path_for(store);
    if !db_path.exists() {
        return Ok(vec![]);
    }
    let conn = open_db(&db_path)?;
    let lim = limit.clamp(1, 100) as i64;
    let host_filter = host.as_deref().map(str::trim).filter(|s| !s.is_empty());

    let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<MtrHistorySnapshot> {
        let hops_json: String = r.get(9)?;
        let analysis_json: Option<String> = r.get(10)?;
        let hops: Vec<MtrHopSnapshot> = serde_json::from_str(&hops_json).unwrap_or_default();
        let analysis = analysis_json
            .as_deref()
            .and_then(|j| serde_json::from_str::<Option<MtrAnalysis>>(j).ok())
            .flatten()
            .or_else(|| Some(rustdns_netdiag::mtr::analyze_mtr_hops(&hops)));
        Ok(MtrHistorySnapshot {
            id: r.get(0)?,
            ts: r.get(1)?,
            timestamp: r.get(2)?,
            host: r.get(3)?,
            resolved_ip: r.get(4)?,
            family: r.get(5)?,
            rounds: r.get::<_, i64>(6)? as u32,
            verdict: r.get(7)?,
            summary: r.get(8)?,
            hops,
            analysis,
        })
    };

    let mut out = Vec::new();
    if let Some(h) = host_filter {
        let mut stmt = conn
            .prepare(
                "SELECT id, ts, timestamp, host, resolved_ip, family, rounds, verdict, summary, hops_json, analysis_json
                 FROM mtr_history WHERE lower(host) = lower(?1) ORDER BY ts DESC LIMIT ?2",
            )
            .map_err(|e| e.to_string())?;
        for row in stmt
            .query_map(params![h, lim], map_row)
            .map_err(|e| e.to_string())?
            .flatten()
        {
            out.push(row);
        }
    } else {
        let mut stmt = conn
            .prepare(
                "SELECT id, ts, timestamp, host, resolved_ip, family, rounds, verdict, summary, hops_json, analysis_json
                 FROM mtr_history ORDER BY ts DESC LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;
        for row in stmt
            .query_map(params![lim], map_row)
            .map_err(|e| e.to_string())?
            .flatten()
        {
            out.push(row);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Daily Quality Report
// ---------------------------------------------------------------------------

pub fn build_daily_quality_report(
    store: &AppStore,
    local_proxy: &Arc<LocalProxyManager>,
    hours: u32,
) -> Result<DailyQualityReport, String> {
    let clamped_hours = hours.clamp(1, 24 * 30);
    let timeline = query_timeline(store, clamped_hours, None)?;
    let targets = list_monitor_sites(store).unwrap_or_default();
    let samples = list_monitor_samples(store, clamped_hours).unwrap_or_default();
    let site_summaries = summarize_site_samples(&targets, &samples);

    let checked_sites: Vec<&SiteAvailabilitySummary> = site_summaries
        .iter()
        .filter(|s| s.total_checks > 0)
        .collect();
    let site_availability_pct = (!checked_sites.is_empty()).then(|| {
        let ok: usize = checked_sites.iter().map(|s| s.ok_checks).sum();
        let tot: usize = checked_sites.iter().map(|s| s.total_checks).sum();
        round1((ok as f64 / tot.max(1) as f64) * 100.0)
    });

    let proxy_st = local_proxy.get_status();
    let total_q = proxy_st.stats.total_queries;
    let cache_rate = if total_q > 0 {
        round1((proxy_st.stats.cache_hits as f64 / total_q as f64) * 100.0)
    } else {
        0.0
    };
    let block_rate = if total_q > 0 {
        round1((proxy_st.stats.blocked_queries as f64 / total_q as f64) * 100.0)
    } else {
        0.0
    };

    let adapters = windows_net::list_adapters().unwrap_or_default();
    let active_adapter = adapters.iter().find(|a| a.connected).or_else(|| adapters.first());
    let adapter_summary = active_adapter
        .map(|a| {
            let dns = a
                .ipv4_dns
                .first()
                .or_else(|| a.ipv6_dns.first())
                .cloned()
                .unwrap_or_else(|| "DHCP".into());
            format!(
                "{} · DNS {} {}",
                a.name,
                dns,
                if a.doh_enabled { "(DoH)" } else { "" }
            )
            .trim()
            .to_string()
        })
        .unwrap_or_else(|| "未检测到活动网卡".into());

    let recovered_episodes = timeline.episodes.iter().filter(|e| e.recovered).count();

    let (grade, headline) = if timeline.error_count == 0
        && timeline.episodes.is_empty()
        && site_availability_pct.is_none_or(|p| p >= 98.0)
    {
        ("A+", "网络质量优秀 · 零故障中断".to_string())
    } else if timeline.total_outage_secs <= 30
        && timeline.error_count <= 2
        && site_availability_pct.is_none_or(|p| p >= 92.0)
    {
        ("A", "网络整体稳定 · 偶发轻微波动".to_string())
    } else if timeline.total_outage_secs <= 180
        && site_availability_pct.is_none_or(|p| p >= 80.0)
    {
        ("B", "网络基本可用 · 存在间歇异常".to_string())
    } else if timeline.total_outage_secs <= 600 {
        ("C", "网络稳定性偏弱 · 建议核查故障时间轴与 DNS 上游".to_string())
    } else {
        ("D", "网络频繁异常 · 建议运行一键体检与 WinMTR 链路排查".to_string())
    };

    Ok(DailyQualityReport {
        generated_at: Utc::now().to_rfc3339(),
        hours: clamped_hours,
        grade: grade.into(),
        headline,
        adapter_summary,
        proxy_running: proxy_st.running,
        total_queries: total_q,
        cache_hit_rate_pct: cache_rate,
        block_rate_pct: block_rate,
        avg_dns_latency_ms: round1(proxy_st.stats.avg_latency_ms),
        episode_count: timeline.episodes.len(),
        recovered_episodes,
        total_outage_secs: timeline.total_outage_secs,
        error_events: timeline.error_count,
        warn_events: timeline.warn_count,
        site_availability_pct,
        site_summaries,
        recent_episodes: timeline.episodes.into_iter().take(6).collect(),
    })
}

// ---------------------------------------------------------------------------
// Sensitive Field Detection & Redacted Report Export (CSV / JSON / HTML)
// ---------------------------------------------------------------------------

pub fn redact_ip_str(raw: &str) -> String {
    if let Ok(ip) = raw.trim().parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                format!("{}.{}.*.*", o[0], o[1])
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                format!("{:x}:{:x}::****", s[0], s[1])
            }
        };
    }
    raw.to_string()
}

pub fn redact_domain_str(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.');
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() >= 3 {
        format!("***.{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
    } else if parts.len() == 2 {
        let head = parts[0];
        let keep = head.chars().next().unwrap_or('*');
        format!("{keep}***.{}", parts[1])
    } else {
        "***".to_string()
    }
}

pub fn redact_ssid_str(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let prefix: String = trimmed.chars().take(2).collect();
    format!("SSID-{prefix}****")
}

pub fn redact_path_str(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let file = Path::new(trimmed)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("app.exe");
    format!("<REDACTED_PATH>\\{file}")
}

fn scan_embedded_ipv4s(text: &str, out: &mut BTreeSet<String>) {
    for token in text.split(|c: char| !c.is_ascii_digit() && c != '.') {
        if token.matches('.').count() == 3 {
            if let Ok(ip) = token.parse::<std::net::Ipv4Addr>() {
                out.insert(ip.to_string());
            }
        }
    }
}

fn redact_free_text(
    text: &str,
    opts: &RedactionOptions,
    domains: &[String],
    ips: &[String],
    ssids: &[String],
    paths: &[String],
) -> String {
    let mut out = text.to_string();
    if opts.mask_paths {
        for p in paths {
            if !p.is_empty() && out.contains(p) {
                out = out.replace(p, &redact_path_str(p));
            }
        }
    }
    if opts.mask_ssids {
        for s in ssids {
            if !s.is_empty() && out.contains(s) {
                out = out.replace(s, &redact_ssid_str(s));
            }
        }
    }
    if opts.mask_ips {
        for ip in ips {
            if !ip.is_empty() && out.contains(ip) {
                out = out.replace(ip, &redact_ip_str(ip));
            }
        }
    }
    if opts.mask_domains {
        for d in domains {
            if !d.is_empty() && out.contains(d) {
                out = out.replace(d, &redact_domain_str(d));
            }
        }
    }
    out
}

pub fn preview_diagnostic_export(
    store: &AppStore,
    local_proxy: &Arc<LocalProxyManager>,
    opts: &RedactionOptions,
) -> Result<SensitiveFieldPreview, String> {
    let hours = opts.hours.clamp(1, 24 * 90);
    let timeline = if opts.include_timeline {
        query_timeline(store, hours, None)?
    } else {
        FaultTimelineResponse {
            hours,
            events: vec![],
            episodes: vec![],
            total_outage_secs: 0,
            error_count: 0,
            warn_count: 0,
            summary: String::new(),
        }
    };
    let samples = if opts.include_site_monitor {
        list_monitor_samples(store, hours).unwrap_or_default()
    } else {
        vec![]
    };
    let mtr_list = if opts.include_mtr_history {
        list_mtr_history(store, None, 20).unwrap_or_default()
    } else {
        vec![]
    };

    let mut domains = BTreeSet::new();
    let mut ips = BTreeSet::new();
    let mut ssids = BTreeSet::new();
    let mut paths = BTreeSet::new();

    for ev in &timeline.events {
        if let Some(d) = ev.domain.as_deref().filter(|s| !s.is_empty()) {
            domains.insert(d.to_string());
        }
        if let Some(ip) = ev.ip.as_deref().filter(|s| !s.is_empty()) {
            ips.insert(ip.to_string());
        }
        if let Some(ssid) = ev.ssid.as_deref().filter(|s| !s.is_empty()) {
            ssids.insert(ssid.to_string());
        }
        if let Some(p) = ev.process_path.as_deref().filter(|s| !s.is_empty()) {
            paths.insert(p.to_string());
        }
        scan_embedded_ipv4s(&ev.title, &mut ips);
        scan_embedded_ipv4s(&ev.detail, &mut ips);
    }

    for s in &samples {
        domains.insert(s.domain.clone());
        if let Some(ip) = s.resolved_ip.as_deref().filter(|v| !v.is_empty()) {
            ips.insert(ip.to_string());
        }
    }

    for m in &mtr_list {
        if m.host.parse::<IpAddr>().is_ok() {
            ips.insert(m.host.clone());
        } else if !m.host.is_empty() {
            domains.insert(m.host.clone());
        }
        if !m.resolved_ip.is_empty() {
            ips.insert(m.resolved_ip.clone());
        }
        for h in &m.hops {
            if let Some(ip) = h.ip.as_deref().filter(|v| !v.is_empty()) {
                ips.insert(ip.to_string());
            }
        }
    }

    // Also include active adapter SSID / local IPs and recent proxy process paths
    if let Ok(adapters) = windows_net::list_adapters() {
        for a in adapters.into_iter().filter(|a| a.connected) {
            if let Some(ssid) = a.wifi_ssid.filter(|s| !s.is_empty()) {
                ssids.insert(ssid);
            }
            for ip in a.ipv4_addresses.into_iter().chain(a.ipv6_addresses) {
                ips.insert(ip);
            }
        }
    }
    for log in local_proxy.get_logs().into_iter().take(60) {
        if let Some(p) = log.process_path.filter(|s| !s.is_empty()) {
            paths.insert(p);
        }
    }

    Ok(SensitiveFieldPreview {
        domains: domains.into_iter().collect(),
        ips: ips.into_iter().collect(),
        ssids: ssids.into_iter().collect(),
        paths: paths.into_iter().collect(),
        event_count: timeline.events.len(),
        monitor_sample_count: samples.len(),
        mtr_snapshot_count: mtr_list.len(),
    })
}

fn csv_escape(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn export_diagnostic_report(
    store: &AppStore,
    local_proxy: &Arc<LocalProxyManager>,
    format: &str,
    opts: RedactionOptions,
) -> Result<ExportedDiagnosticReport, String> {
    let fmt = format.trim().to_ascii_lowercase();
    if !matches!(fmt.as_str(), "csv" | "json" | "html") {
        return Err("导出格式仅支持 csv、json 或 html".into());
    }

    let preview = preview_diagnostic_export(store, local_proxy, &opts)?;
    let hours = opts.hours.clamp(1, 24 * 90);
    let mut daily = build_daily_quality_report(store, local_proxy, hours)?;
    let mut timeline = if opts.include_timeline {
        query_timeline(store, hours, None)?
    } else {
        FaultTimelineResponse {
            hours,
            events: vec![],
            episodes: vec![],
            total_outage_secs: 0,
            error_count: 0,
            warn_count: 0,
            summary: String::new(),
        }
    };
    let mut samples = if opts.include_site_monitor {
        list_monitor_samples(store, hours).unwrap_or_default()
    } else {
        vec![]
    };
    let mut mtr_list = if opts.include_mtr_history {
        list_mtr_history(store, None, 20).unwrap_or_default()
    } else {
        vec![]
    };

    // Sort longest strings first to prevent partial substring collisions
    let mut domains = preview.domains.clone();
    domains.sort_by_key(|s| std::cmp::Reverse(s.len()));
    let mut ips = preview.ips.clone();
    ips.sort_by_key(|s| std::cmp::Reverse(s.len()));
    let mut ssids = preview.ssids.clone();
    ssids.sort_by_key(|s| std::cmp::Reverse(s.len()));
    let mut paths = preview.paths.clone();
    paths.sort_by_key(|s| std::cmp::Reverse(s.len()));

    let scrub = |s: &str| redact_free_text(s, &opts, &domains, &ips, &ssids, &paths);

    // Apply redactions across all structured payloads
    daily.adapter_summary = scrub(&daily.adapter_summary);
    for ep in &mut daily.recent_episodes {
        ep.narrative = scrub(&ep.narrative);
    }
    for s in &mut daily.site_summaries {
        if opts.mask_domains {
            s.domain = redact_domain_str(&s.domain);
        }
        if let Some(err) = s.last_error.as_mut() {
            *err = scrub(err);
        }
    }

    for ev in &mut timeline.events {
        ev.title = scrub(&ev.title);
        ev.detail = scrub(&ev.detail);
        if opts.mask_domains {
            ev.domain = ev.domain.as_deref().map(redact_domain_str);
        }
        if opts.mask_ips {
            ev.ip = ev.ip.as_deref().map(redact_ip_str);
        }
        if opts.mask_ssids {
            ev.ssid = ev.ssid.as_deref().map(redact_ssid_str);
        }
        if opts.mask_paths {
            ev.process_path = ev.process_path.as_deref().map(redact_path_str);
        }
    }
    for ep in &mut timeline.episodes {
        ep.narrative = scrub(&ep.narrative);
    }

    for s in &mut samples {
        if opts.mask_domains {
            s.domain = redact_domain_str(&s.domain);
        }
        if opts.mask_ips {
            s.resolved_ip = s.resolved_ip.as_deref().map(redact_ip_str);
        }
        if let Some(err) = s.error.as_mut() {
            *err = scrub(err);
        }
    }

    for m in &mut mtr_list {
        if m.host.parse::<IpAddr>().is_ok() {
            if opts.mask_ips {
                m.host = redact_ip_str(&m.host);
            }
        } else if opts.mask_domains {
            m.host = redact_domain_str(&m.host);
        }
        if opts.mask_ips {
            m.resolved_ip = redact_ip_str(&m.resolved_ip);
        }
        m.summary = scrub(&m.summary);
        for h in &mut m.hops {
            if opts.mask_ips {
                h.ip = h.ip.as_deref().map(redact_ip_str);
            }
        }
    }

    let ts_tag = Utc::now().format("%Y%m%d-%H%M%S");
    let filename = format!("RustDNS-diagnostic-report-{ts_tag}.{fmt}");

    let content = match fmt.as_str() {
        "csv" => {
            let mut out = String::from("section,timestamp,category,severity,target,ip,latency_ms,title,detail\n");
            for ev in &timeline.events {
                out.push_str(&format!(
                    "timeline,{},{},{},{},{},{},{},{}\n",
                    csv_escape(&ev.timestamp),
                    csv_escape(&ev.category),
                    csv_escape(&ev.severity),
                    csv_escape(ev.domain.as_deref().unwrap_or("")),
                    csv_escape(ev.ip.as_deref().unwrap_or("")),
                    ev.latency_ms.map(|v| format!("{v:.1}")).unwrap_or_default(),
                    csv_escape(&ev.title),
                    csv_escape(&ev.detail),
                ));
            }
            for s in &samples {
                out.push_str(&format!(
                    "site_monitor,{},monitor,{},{},{},{},{},{}\n",
                    csv_escape(&s.timestamp),
                    if s.ok { "ok" } else { "warn" },
                    csv_escape(&s.domain),
                    csv_escape(s.resolved_ip.as_deref().unwrap_or("")),
                    s.ttfb_ms
                        .or(s.dns_ms)
                        .map(|v| format!("{v:.1}"))
                        .unwrap_or_default(),
                    csv_escape(&s.name),
                    csv_escape(s.error.as_deref().unwrap_or("OK")),
                ));
            }
            for m in &mtr_list {
                out.push_str(&format!(
                    "mtr,{},mtr,{},{},{},{},{},{}\n",
                    csv_escape(&m.timestamp),
                    csv_escape(&m.verdict),
                    csv_escape(&m.host),
                    csv_escape(&m.resolved_ip),
                    m.hops.len(),
                    csv_escape(&format!("{} ({}轮)", m.family.to_uppercase(), m.rounds)),
                    csv_escape(&m.summary),
                ));
            }
            out
        }
        "json" => serde_json::to_string_pretty(&serde_json::json!({
            "generatedAt": Utc::now().to_rfc3339(),
            "appVersion": env!("CARGO_PKG_VERSION"),
            "redaction": opts,
            "dailyReport": daily,
            "timeline": timeline,
            "siteMonitorSamples": samples,
            "mtrHistory": mtr_list,
        }))
        .map_err(|e| e.to_string())?,
        _ => render_offline_html_report(&daily, &timeline, &samples, &mtr_list, &opts),
    };

    let export_dir = store.base_dir.join("exports");
    let _ = std::fs::create_dir_all(&export_dir);
    let saved_path = export_dir.join(&filename);
    std::fs::write(&saved_path, content.as_bytes())
        .map_err(|e| format!("保存导出报告失败: {e}"))?;

    Ok(ExportedDiagnosticReport {
        format: fmt,
        filename,
        content,
        saved_path: saved_path.to_string_lossy().to_string(),
        redacted_domains: if opts.mask_domains { preview.domains.len() } else { 0 },
        redacted_ips: if opts.mask_ips { preview.ips.len() } else { 0 },
        redacted_ssids: if opts.mask_ssids { preview.ssids.len() } else { 0 },
        redacted_paths: if opts.mask_paths { preview.paths.len() } else { 0 },
    })
}

fn render_offline_html_report(
    daily: &DailyQualityReport,
    timeline: &FaultTimelineResponse,
    samples: &[SiteMonitorSample],
    mtr_list: &[MtrHistorySnapshot],
    opts: &RedactionOptions,
) -> String {
    let mut episodes_html = String::new();
    for ep in &timeline.episodes {
        episodes_html.push_str(&format!(
            "<div class=\"card\"><strong>{}</strong> · 持续 {} 秒 · 可信度：{}<p class=\"muted\">{}</p><p>{}</p></div>",
            html_escape(&ep.probable_cause),
            ep.duration_secs,
            html_escape(&ep.confidence_label),
            html_escape(&format!("{} → {}", ep.started_at, ep.ended_at)),
            html_escape(&ep.narrative),
        ));
    }
    if episodes_html.is_empty() {
        episodes_html.push_str("<p class=\"muted\">选定时间窗口内无连续故障片段。</p>");
    }

    let mut events_rows = String::new();
    for ev in timeline.events.iter().take(120) {
        events_rows.push_str(&format!(
            "<tr><td class=\"mono\">{}</td><td>{}</td><td><span class=\"badge {}\">{}</span></td><td>{}</td><td>{}</td></tr>",
            html_escape(&ev.timestamp),
            html_escape(&ev.category),
            html_escape(&ev.severity),
            html_escape(&ev.severity),
            html_escape(&ev.title),
            html_escape(&ev.detail),
        ));
    }

    let mut site_rows = String::new();
    for s in &daily.site_summaries {
        site_rows.push_str(&format!(
            "<tr><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{:.1}% ({}/{})</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
            html_escape(&s.name),
            html_escape(&s.domain),
            s.availability_pct,
            s.ok_checks,
            s.total_checks,
            s.avg_dns_ms.map(|v| format!("{v:.1} ms")).unwrap_or_else(|| "—".into()),
            s.avg_ttfb_ms.map(|v| format!("{v:.1} ms")).unwrap_or_else(|| "—".into()),
        ));
    }

    let mut mtr_rows = String::new();
    for m in mtr_list.iter().take(12) {
        mtr_rows.push_str(&format!(
            "<tr><td class=\"mono\">{}</td><td class=\"mono\">{} ({})</td><td>{}</td><td>{} 跳 / {} 轮</td><td>{}</td></tr>",
            html_escape(&m.timestamp),
            html_escape(&m.host),
            html_escape(&m.family.to_uppercase()),
            html_escape(&m.verdict),
            m.hops.len(),
            m.rounds,
            html_escape(&m.summary),
        ));
    }

    format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>RustDNS 网络故障与质量诊断报告</title>
<style>
  body {{ font-family: -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 28px; line-height: 1.55; }}
  .wrap {{ max-width: 1020px; margin: 0 auto; }}
  h1 {{ margin: 0 0 6px; font-size: 22px; }}
  h2 {{ margin: 26px 0 10px; font-size: 16px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }}
  .meta {{ font-size: 12px; color: #475569; margin-bottom: 18px; }}
  .grid {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 18px; }}
  .stat, .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 12px 14px; margin-bottom: 10px; }}
  .stat .label {{ font-size: 11px; color: #64748b; }}
  .stat .val {{ font-size: 20px; font-weight: 700; margin-top: 4px; font-variant-numeric: tabular-nums; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; overflow: hidden; font-size: 12px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #f1f5f9; }}
  th {{ background: #f8fafc; color: #475569; font-weight: 600; }}
  .mono {{ font-family: ui-monospace, Consolas, monospace; font-variant-numeric: tabular-nums; }}
  .muted {{ color: #64748b; font-size: 12px; }}
  .badge {{ display: inline-block; padding: 1px 7px; border-radius: 999px; font-size: 11px; font-weight: 600; }}
  .badge.ok {{ background: #dcfce7; color: #166534; }}
  .badge.warn {{ background: #fef3c7; color: #92400e; }}
  .badge.error {{ background: #fee2e2; color: #991b1b; }}
  .badge.info {{ background: #e0f2fe; color: #075985; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>RustDNS 网络故障分析与质量诊断报告</h1>
  <div class="meta">生成时间：{} · 版本：v{} · 窗口：最近 {} 小时 · 脱敏策略：域名({}) / IP({}) / SSID({}) / 进程路径({})</div>
  <div class="grid">
    <div class="stat"><div class="label">质量评级</div><div class="val">{}</div><div class="muted">{}</div></div>
    <div class="stat"><div class="label">故障片段 / 累计跨度</div><div class="val">{} 次 / {}s</div><div class="muted">错误 {} · 告警 {}</div></div>
    <div class="stat"><div class="label">常用网站可用率</div><div class="val">{}</div><div class="muted">样本 {} 条</div></div>
    <div class="stat"><div class="label">当前网络摘要</div><div class="val" style="font-size:13px">{}</div><div class="muted">代理延迟 {:.1} ms</div></div>
  </div>
  <h2>故障片段摘要</h2>
  {}
  <h2>时间轴明细（最近 {} 条）</h2>
  <table><thead><tr><th>时间</th><th>分类</th><th>级别</th><th>事件</th><th>详情</th></tr></thead><tbody>{}</tbody></table>
  <h2>常用网站监测汇总</h2>
  <table><thead><tr><th>站点</th><th>域名</th><th>可用率</th><th>平均 DNS</th><th>平均 TTFB</th></tr></thead><tbody>{}</tbody></table>
  <h2>WinMTR 历史路由快照</h2>
  <table><thead><tr><th>时间</th><th>目标</th><th>结论</th><th>规模</th><th>摘要</th></tr></thead><tbody>{}</tbody></table>
</div>
</body>
</html>"#,
        html_escape(&daily.generated_at),
        env!("CARGO_PKG_VERSION"),
        daily.hours,
        if opts.mask_domains { "已脱敏" } else { "原文" },
        if opts.mask_ips { "已脱敏" } else { "原文" },
        if opts.mask_ssids { "已脱敏" } else { "原文" },
        if opts.mask_paths { "已脱敏" } else { "原文" },
        html_escape(&daily.grade),
        html_escape(&daily.headline),
        daily.episode_count,
        daily.total_outage_secs,
        daily.error_events,
        daily.warn_events,
        daily
            .site_availability_pct
            .map(|v| format!("{v:.1}%"))
            .unwrap_or_else(|| "未监测".into()),
        samples.len(),
        html_escape(&daily.adapter_summary),
        daily.avg_dns_latency_ms,
        episodes_html,
        timeline.events.len().min(120),
        events_rows,
        site_rows,
        mtr_rows,
    )
}

// ---------------------------------------------------------------------------
// Tauri Commands
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn get_fault_timeline(
    state: tauri::State<'_, crate::AppState>,
    hours: Option<u32>,
    category: Option<String>,
) -> Result<FaultTimelineResponse, String> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || query_timeline(&store, hours.unwrap_or(24), category))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn clear_fault_timeline(
    state: tauri::State<'_, crate::AppState>,
) -> Result<(), String> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || clear_timeline(&store))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn get_monitor_sites(
    state: tauri::State<'_, crate::AppState>,
) -> Result<Vec<SiteMonitorTarget>, String> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || list_monitor_sites(&store))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn save_monitor_sites_cmd(
    state: tauri::State<'_, crate::AppState>,
    targets: Vec<SiteMonitorTarget>,
) -> Result<Vec<SiteMonitorTarget>, String> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || save_monitor_sites(&store, targets))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn run_site_monitor_cmd(
    state: tauri::State<'_, crate::AppState>,
) -> Result<Vec<SiteMonitorSample>, String> {
    run_site_monitor_once(&state.store).await
}

#[tauri::command]
pub async fn get_monitor_samples_cmd(
    state: tauri::State<'_, crate::AppState>,
    hours: Option<u32>,
) -> Result<Vec<SiteMonitorSample>, String> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || list_monitor_samples(&store, hours.unwrap_or(24)))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn get_daily_quality_report(
    state: tauri::State<'_, crate::AppState>,
    hours: Option<u32>,
) -> Result<DailyQualityReport, String> {
    let store = state.store.clone();
    let proxy = state.local_proxy.clone();
    tokio::task::spawn_blocking(move || build_daily_quality_report(&store, &proxy, hours.unwrap_or(24)))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn preview_diagnostic_export_cmd(
    state: tauri::State<'_, crate::AppState>,
    options: Option<RedactionOptions>,
) -> Result<SensitiveFieldPreview, String> {
    let store = state.store.clone();
    let proxy = state.local_proxy.clone();
    let opts = options.unwrap_or_default();
    tokio::task::spawn_blocking(move || preview_diagnostic_export(&store, &proxy, &opts))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn export_diagnostic_report_cmd(
    state: tauri::State<'_, crate::AppState>,
    format: String,
    options: Option<RedactionOptions>,
) -> Result<ExportedDiagnosticReport, String> {
    let store = state.store.clone();
    let proxy = state.local_proxy.clone();
    let opts = options.unwrap_or_default();
    tokio::task::spawn_blocking(move || export_diagnostic_report(&store, &proxy, &format, opts))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn save_mtr_snapshot_cmd(
    state: tauri::State<'_, crate::AppState>,
    host: String,
    resolved_ip: String,
    family: String,
    rounds: u32,
    hops: Vec<MtrHopSnapshot>,
) -> Result<MtrHistorySnapshot, String> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || {
        save_mtr_snapshot(&store, host, resolved_ip, family, rounds, hops)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn list_mtr_history_cmd(
    state: tauri::State<'_, crate::AppState>,
    host: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<MtrHistorySnapshot>, String> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || list_mtr_history(&store, host, limit.unwrap_or(20)))
        .await
        .map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store(tag: &str) -> AppStore {
        let dir = std::env::temp_dir().join(format!(
            "rustdns-fault-center-{}-{}",
            tag,
            rand::random::<u64>()
        ));
        let _ = std::fs::create_dir_all(&dir);
        AppStore::new(dir)
    }

    #[test]
    fn clusters_7s_dns_failover_episode_and_honest_unknown_cause() {
        let store = temp_store("episodes");
        let base_ts = Utc::now().timestamp() - 600;

        // Episode 1: 7-second main DNS timeout -> backup ok -> switch -> recovery
        record_event(
            &store,
            NewFaultEvent {
                category: "dns".into(),
                severity: "error".into(),
                title: "主 DNS 连续三次超时".into(),
                detail: "223.5.5.5 连续超时，网关可达".into(),
                ip: Some("223.5.5.5".into()),
                ts_override: Some(base_ts),
                ..Default::default()
            },
        )
        .unwrap();
        record_event(
            &store,
            NewFaultEvent {
                category: "dns".into(),
                severity: "ok".into(),
                title: "备用 DNS 解析正常".into(),
                detail: "119.29.29.29 解析正常".into(),
                ip: Some("119.29.29.29".into()),
                ts_override: Some(base_ts + 2),
                ..Default::default()
            },
        )
        .unwrap();
        record_event(
            &store,
            NewFaultEvent {
                category: "fix".into(),
                severity: "info".into(),
                title: "自动切换到备用 DNS".into(),
                detail: "执行主备切换".into(),
                ts_override: Some(base_ts + 4),
                ..Default::default()
            },
        )
        .unwrap();
        record_event(
            &store,
            NewFaultEvent {
                category: "recovery".into(),
                severity: "ok".into(),
                title: "系统解析复测成功".into(),
                detail: "解析恢复正常".into(),
                ts_override: Some(base_ts + 7),
                ..Default::default()
            },
        )
        .unwrap();

        // Episode 2 (300s later): isolated single error with insufficient evidence
        record_event(
            &store,
            NewFaultEvent {
                category: "doctor".into(),
                severity: "error".into(),
                title: "单次连接异常".into(),
                detail: "无其他对照信息".into(),
                ts_override: Some(base_ts + 300),
                ..Default::default()
            },
        )
        .unwrap();

        let resp = query_timeline(&store, 24, None).unwrap();
        assert_eq!(resp.episodes.len(), 2);

        // Most recent first: isolated sparse episode must honestly report unknown cause!
        let sparse = &resp.episodes[0];
        assert_eq!(sparse.confidence, "low");
        assert!(sparse.probable_cause.contains("原因未知"));

        // Earlier 7s failover episode
        let ep7 = &resp.episodes[1];
        assert_eq!(ep7.duration_secs, 7);
        assert!(ep7.recovered);
        assert_eq!(ep7.confidence, "high");
        assert!(ep7.probable_cause.contains("无法进一步区分"));
        assert!(ep7.narrative.contains("7 秒"));

        let _ = std::fs::remove_dir_all(&store.base_dir);
    }

    #[test]
    fn sensitive_preview_and_redacted_exports_mask_all_fields() {
        let store = temp_store("export");
        let proxy = Arc::new(LocalProxyManager::new(store.clone()));

        record_event(
            &store,
            NewFaultEvent {
                category: "doctor".into(),
                severity: "warn".into(),
                title: "内部系统访问异常".into(),
                detail: "请求 internal.corp.example.com (10.20.30.40) 位于 Office-5G 进程 C:\\Users\\Alice\\app.exe".into(),
                domain: Some("internal.corp.example.com".into()),
                ip: Some("10.20.30.40".into()),
                ssid: Some("Office-5G".into()),
                process_path: Some("C:\\Users\\Alice\\app.exe".into()),
                ..Default::default()
            },
        )
        .unwrap();

        let opts = RedactionOptions::default();
        let preview = preview_diagnostic_export(&store, &proxy, &opts).unwrap();
        assert!(preview.domains.iter().any(|d| d == "internal.corp.example.com"));
        assert!(preview.ips.iter().any(|i| i == "10.20.30.40"));
        assert!(preview.ssids.iter().any(|s| s == "Office-5G"));
        assert!(preview.paths.iter().any(|p| p == "C:\\Users\\Alice\\app.exe"));

        for fmt in ["csv", "json", "html"] {
            let exported = export_diagnostic_report(&store, &proxy, fmt, opts.clone()).unwrap();
            assert!(!exported.content.contains("internal.corp.example.com"));
            assert!(!exported.content.contains("10.20.30.40"));
            assert!(!exported.content.contains("Office-5G"));
            assert!(!exported.content.contains("C:\\Users\\Alice\\app.exe"));
            assert!(Path::new(&exported.saved_path).exists());
        }

        let _ = std::fs::remove_dir_all(&store.base_dir);
    }
}
