//! Lightweight Local SQLite Time-Series Store (`rusqlite` WAL mode).
//!
//! Architecture:
//! - Proxy hot path only pushes to a bounded lock-free `tokio::sync::mpsc` channel (`try_send`).
//! - Background writer flushes every **2 seconds** OR every **200 entries** inside a single SQLite
//!   transaction (`PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;`).
//! - Two-tier storage:
//!   1. `query_events` (7-day rolling retention): indexed detail log for fast search by domain/process/latency.
//!   2. `hourly_metrics` (90-day retention): hourly aggregates with P50 / P95 / P99 latency percentiles.

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{params, Connection};
use rustdns_core::models::{
    HistoryQueryFilter, HourlyMetricPoint, ProxyQueryLogEntry, TelemetryDbStats,
};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::mpsc;

pub const EVENT_RETENTION_DAYS: u32 = 7;
pub const HOURLY_RETENTION_DAYS: u32 = 90;
const BATCH_FLUSH_SIZE: usize = 200;
const BATCH_FLUSH_SECS: u64 = 2;

pub struct TelemetryDb {
    db_path: PathBuf,
}

pub fn percentile_sorted(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * pct.clamp(0.0, 1.0)).round() as usize;
    let val = sorted[idx.min(sorted.len() - 1)];
    (val * 10.0).round() / 10.0
}

fn hour_bucket_from_rfc3339(ts: &str) -> (i64, String) {
    if let Ok(dt) = DateTime::parse_from_rfc3339(ts) {
        let utc = dt.with_timezone(&Utc);
        (utc.timestamp(), utc.format("%Y-%m-%dT%H:00").to_string())
    } else {
        let now = Utc::now();
        (now.timestamp(), now.format("%Y-%m-%dT%H:00").to_string())
    }
}

impl TelemetryDb {
    pub fn new(db_path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建 SQLite 目录失败: {}", e))?;
        }
        let me = Self { db_path };
        let conn = me.open_connection()?;
        init_schema(&conn)?;
        let _ = prune_expired(&conn);
        Ok(me)
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn open_connection(&self) -> Result<Connection, String> {
        let conn = Connection::open(&self.db_path)
            .map_err(|e| format!("打开 telemetry.db 失败: {}", e))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| format!("设置 WAL 模式失败: {}", e))?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(|e| format!("设置 synchronous 失败: {}", e))?;
        conn.pragma_update(None, "temp_store", "MEMORY")
            .map_err(|e| format!("设置 temp_store 失败: {}", e))?;
        let _ = conn.busy_timeout(Duration::from_millis(2500));
        Ok(conn)
    }

    /// Writes a batch of query events + updates hourly P50/P95/P99 rollups in a single transaction.
    pub fn write_batch(
        &self,
        batch: &[ProxyQueryLogEntry],
        speed_pick_avg_saved_ms: f64,
    ) -> Result<(), String> {
        if batch.is_empty() {
            return Ok(());
        }
        let mut conn = self.open_connection()?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("开启 SQLite 事务失败: {}", e))?;

        let mut bucket_events: HashMap<String, Vec<&ProxyQueryLogEntry>> = HashMap::new();
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO query_events
                     (ts_epoch, timestamp, domain, qtype, upstream, action, rcode, latency_ms, process_name, process_key, answers)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                )
                .map_err(|e| format!("准备插入语句失败: {}", e))?;

            for entry in batch {
                let (epoch, bucket) = hour_bucket_from_rfc3339(&entry.timestamp);
                let answers_str = entry.answers.join(", ");
                stmt.execute(params![
                    epoch,
                    entry.timestamp,
                    entry.domain,
                    entry.qtype,
                    entry.upstream,
                    entry.action,
                    entry.rcode,
                    entry.latency_ms,
                    entry.process_name,
                    entry.process_key,
                    answers_str
                ])
                .map_err(|e| format!("写入 query_events 失败: {}", e))?;
                bucket_events.entry(bucket).or_default().push(entry);
            }
        }

        // Update hourly aggregates with exact percentiles recomputed over the hour's latency window
        for (bucket, items) in bucket_events {
            let add_total = items.len() as i64;
            let add_cache = items
                .iter()
                .filter(|e| e.action == "cache" || e.action == "stale_cache")
                .count() as i64;
            let add_block = items.iter().filter(|e| e.action == "block").count() as i64;
            let add_threat = items
                .iter()
                .filter(|e| e.rcode == "REFUSED")
                .count() as i64;

            // Compute P50/P95/P99 across up to 4000 recent samples in this hour bucket
            let mut lats: Vec<f64> = Vec::new();
            {
                let mut qstmt = tx
                    .prepare_cached(
                        "SELECT latency_ms FROM query_events
                         WHERE timestamp LIKE ?1
                         ORDER BY id DESC LIMIT 4000",
                    )
                    .map_err(|e| e.to_string())?;
                let pattern = format!("{}%", &bucket[..13]);
                if let Ok(rows) = qstmt.query_map(params![pattern], |r| r.get::<_, f64>(0)) {
                    for v in rows.flatten() {
                        lats.push(v);
                    }
                };
            }
            if lats.is_empty() {
                lats.extend(items.iter().map(|e| e.latency_ms));
            }
            lats.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let p50 = percentile_sorted(&lats, 0.50);
            let p95 = percentile_sorted(&lats, 0.95);
            let p99 = percentile_sorted(&lats, 0.99);

            tx.execute(
                "INSERT INTO hourly_metrics
                 (hour_bucket, total_queries, cache_hits, blocked_queries, threat_events, speed_pick_saved_ms, p50_ms, p95_ms, p99_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(hour_bucket) DO UPDATE SET
                   total_queries = total_queries + excluded.total_queries,
                   cache_hits = cache_hits + excluded.cache_hits,
                   blocked_queries = blocked_queries + excluded.blocked_queries,
                   threat_events = threat_events + excluded.threat_events,
                   speed_pick_saved_ms = CASE WHEN excluded.speed_pick_saved_ms > 0 THEN excluded.speed_pick_saved_ms ELSE speed_pick_saved_ms END,
                   p50_ms = excluded.p50_ms,
                   p95_ms = excluded.p95_ms,
                   p99_ms = excluded.p99_ms",
                params![
                    bucket,
                    add_total,
                    add_cache,
                    add_block,
                    add_threat,
                    speed_pick_avg_saved_ms,
                    p50,
                    p95,
                    p99
                ],
            )
            .map_err(|e| format!("更新 hourly_metrics 失败: {}", e))?;
        }

        tx.commit().map_err(|e| format!("提交 SQLite 事务失败: {}", e))?;
        Ok(())
    }

    pub fn query_hourly_metrics(&self, hours: u32) -> Result<Vec<HourlyMetricPoint>, String> {
        let conn = self.open_connection()?;
        let limit = hours.clamp(1, 24 * HOURLY_RETENTION_DAYS) as i64;
        let mut stmt = conn
            .prepare(
                "SELECT hour_bucket, total_queries, cache_hits, blocked_queries, threat_events,
                        speed_pick_saved_ms, p50_ms, p95_ms, p99_ms
                 FROM hourly_metrics
                 ORDER BY hour_bucket DESC
                 LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;

        let rows = stmt
            .query_map(params![limit], |r| {
                Ok(HourlyMetricPoint {
                    hour_bucket: r.get(0)?,
                    total_queries: r.get::<_, i64>(1)?.max(0) as u64,
                    cache_hits: r.get::<_, i64>(2)?.max(0) as u64,
                    blocked_queries: r.get::<_, i64>(3)?.max(0) as u64,
                    threat_events: r.get::<_, i64>(4)?.max(0) as u64,
                    speed_pick_saved_ms: r.get(5)?,
                    p50_ms: r.get(6)?,
                    p95_ms: r.get(7)?,
                    p99_ms: r.get(8)?,
                })
            })
            .map_err(|e| e.to_string())?;

        let mut list: Vec<HourlyMetricPoint> = rows.flatten().collect();
        list.reverse(); // Chronological ascending for trend chart rendering
        Ok(list)
    }

    pub fn search_history(&self, filter: &HistoryQueryFilter) -> Result<Vec<ProxyQueryLogEntry>, String> {
        let conn = self.open_connection()?;
        let domain_like = filter
            .domain
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", s.to_ascii_lowercase()))
            .unwrap_or_else(|| "%".to_string());
        let proc_like = filter
            .process_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", s.to_ascii_lowercase()))
            .unwrap_or_else(|| "%".to_string());
        let action_eq = filter
            .action
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "all")
            .unwrap_or("")
            .to_string();
        let min_lat = filter.min_latency_ms.unwrap_or(0.0).max(0.0);
        let limit = filter.limit.unwrap_or(150).clamp(1, 500) as i64;

        let mut stmt = conn
            .prepare(
                "SELECT id, timestamp, domain, qtype, upstream, action, rcode, latency_ms,
                        process_name, process_key, answers
                 FROM query_events
                 WHERE LOWER(domain) LIKE ?1
                   AND LOWER(COALESCE(process_name, '')) LIKE ?2
                   AND (?3 = '' OR action = ?3)
                   AND latency_ms >= ?4
                 ORDER BY id DESC
                 LIMIT ?5",
            )
            .map_err(|e| e.to_string())?;

        let rows = stmt
            .query_map(params![domain_like, proc_like, action_eq, min_lat, limit], |r| {
                let ans_str: String = r.get::<_, Option<String>>(10)?.unwrap_or_default();
                let answers: Vec<String> = ans_str
                    .split(", ")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect();
                Ok(ProxyQueryLogEntry {
                    id: r.get::<_, i64>(0)?.max(0) as u64,
                    timestamp: r.get(1)?,
                    domain: r.get(2)?,
                    qtype: r.get(3)?,
                    upstream: r.get(4)?,
                    action: r.get(5)?,
                    rcode: r.get(6)?,
                    latency_ms: r.get(7)?,
                    answers,
                    process_pid: None,
                    process_name: r.get(8)?,
                    process_key: r.get(9)?,
                    process_path: None,
                    process_company: None,
                    process_signed: None,
                    process_signer: None,
                    attribution_source: None,
                })
            })
            .map_err(|e| e.to_string())?;

        Ok(rows.flatten().collect())
    }

    pub fn stats(&self) -> Result<TelemetryDbStats, String> {
        let conn = self.open_connection()?;
        let total_events: i64 = conn
            .query_row("SELECT COUNT(*) FROM query_events", [], |r| r.get(0))
            .unwrap_or(0);
        let total_hours: i64 = conn
            .query_row("SELECT COUNT(*) FROM hourly_metrics", [], |r| r.get(0))
            .unwrap_or(0);
        let db_size_bytes = fs::metadata(&self.db_path).map(|m| m.len()).unwrap_or(0);

        Ok(TelemetryDbStats {
            db_path: self.db_path.to_string_lossy().to_string(),
            db_size_bytes,
            total_events: total_events.max(0) as u64,
            total_hours: total_hours.max(0) as u64,
            event_retention_days: EVENT_RETENTION_DAYS,
            hourly_retention_days: HOURLY_RETENTION_DAYS,
        })
    }

    pub fn prune(&self) -> Result<(), String> {
        let conn = self.open_connection()?;
        prune_expired(&conn)
    }

    /// Spawns a non-blocking async batch writer task returning an `mpsc::Sender` for the hot path.
    pub fn spawn_batch_writer(
        db_path: PathBuf,
        speed_saved_fn: std::sync::Arc<dyn Fn() -> f64 + Send + Sync>,
    ) -> mpsc::Sender<ProxyQueryLogEntry> {
        let (tx, mut rx) = mpsc::channel::<ProxyQueryLogEntry>(4096);
        tokio::spawn(async move {
            let Ok(db) = TelemetryDb::new(db_path) else {
                return;
            };
            let mut buf: Vec<ProxyQueryLogEntry> = Vec::with_capacity(BATCH_FLUSH_SIZE);
            let mut ticker = tokio::time::interval(Duration::from_secs(BATCH_FLUSH_SECS));
            let mut prune_ticks = 0u32;

            loop {
                tokio::select! {
                    maybe_item = rx.recv() => {
                        match maybe_item {
                            Some(item) => {
                                buf.push(item);
                                if buf.len() >= BATCH_FLUSH_SIZE {
                                    let to_write = std::mem::take(&mut buf);
                                    let saved = speed_saved_fn();
                                    let path_c = db.db_path.clone();
                                    let _ = tokio::task::spawn_blocking(move || {
                                        if let Ok(w) = TelemetryDb::new(path_c) {
                                            let _ = w.write_batch(&to_write, saved);
                                        }
                                    }).await;
                                }
                            }
                            None => {
                                if !buf.is_empty() {
                                    let to_write = std::mem::take(&mut buf);
                                    let saved = speed_saved_fn();
                                    let _ = db.write_batch(&to_write, saved);
                                }
                                break;
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        if !buf.is_empty() {
                            let to_write = std::mem::take(&mut buf);
                            let saved = speed_saved_fn();
                            let path_c = db.db_path.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                if let Ok(w) = TelemetryDb::new(path_c) {
                                    let _ = w.write_batch(&to_write, saved);
                                }
                            }).await;
                        }
                        prune_ticks += 1;
                        if prune_ticks >= 1800 {
                            prune_ticks = 0;
                            let path_c = db.db_path.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                if let Ok(w) = TelemetryDb::new(path_c) {
                                    let _ = w.prune();
                                }
                            }).await;
                        }
                    }
                }
            }
        });
        tx
    }
}

fn init_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS query_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_epoch INTEGER NOT NULL,
            timestamp TEXT NOT NULL,
            domain TEXT NOT NULL,
            qtype TEXT NOT NULL,
            upstream TEXT NOT NULL,
            action TEXT NOT NULL,
            rcode TEXT NOT NULL,
            latency_ms REAL NOT NULL,
            process_name TEXT,
            process_key TEXT,
            answers TEXT
         );
         CREATE INDEX IF NOT EXISTS idx_qe_ts ON query_events (ts_epoch DESC);
         CREATE INDEX IF NOT EXISTS idx_qe_domain ON query_events (domain);
         CREATE INDEX IF NOT EXISTS idx_qe_proc ON query_events (process_name);

         CREATE TABLE IF NOT EXISTS hourly_metrics (
            hour_bucket TEXT PRIMARY KEY,
            total_queries INTEGER NOT NULL,
            cache_hits INTEGER NOT NULL,
            blocked_queries INTEGER NOT NULL,
            threat_events INTEGER NOT NULL,
            speed_pick_saved_ms REAL NOT NULL,
            p50_ms REAL NOT NULL,
            p95_ms REAL NOT NULL,
            p99_ms REAL NOT NULL
         );",
    )
    .map_err(|e| format!("初始化 SQLite 表结构失败: {}", e))
}

fn prune_expired(conn: &Connection) -> Result<(), String> {
    let event_cutoff = (Utc::now() - ChronoDuration::days(EVENT_RETENTION_DAYS as i64)).timestamp();
    let hour_cutoff = (Utc::now() - ChronoDuration::days(HOURLY_RETENTION_DAYS as i64))
        .format("%Y-%m-%dT%H:00")
        .to_string();
    conn.execute(
        "DELETE FROM query_events WHERE ts_epoch < ?1",
        params![event_cutoff],
    )
    .map_err(|e| e.to_string())?;
    conn.execute(
        "DELETE FROM hourly_metrics WHERE hour_bucket < ?1",
        params![hour_cutoff],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_wal_batches_computes_p50_p95_p99_and_filters_history() {
        let dir = std::env::temp_dir().join(format!("rustdns_sql_{}", rand::random::<u32>()));
        let db = TelemetryDb::new(dir.join("telemetry.db")).unwrap();

        let now_str = Utc::now().to_rfc3339();
        let mut batch = Vec::new();
        for i in 1..=200u64 {
            batch.push(ProxyQueryLogEntry {
                id: i,
                timestamp: now_str.clone(),
                domain: if i % 10 == 0 {
                    "ad.doubleclick.net".to_string()
                } else {
                    "api.github.com".to_string()
                },
                qtype: "A".to_string(),
                upstream: "AliDNS DoQ".to_string(),
                action: if i % 10 == 0 {
                    "block".to_string()
                } else if i % 2 == 0 {
                    "cache".to_string()
                } else {
                    "proxy".to_string()
                },
                rcode: "NOERROR".to_string(),
                latency_ms: i as f64, // 1.0 .. 200.0 ms
                answers: vec!["20.205.243.168".to_string()],
                process_pid: Some(1234),
                process_name: Some(if i % 10 == 0 {
                    "chrome.exe".to_string()
                } else {
                    "Code.exe".to_string()
                }),
                process_key: Some("code.exe".to_string()),
                process_path: None,
                process_company: None,
                process_signed: Some(true),
                process_signer: None,
                attribution_source: Some("etw".to_string()),
            });
        }

        db.write_batch(&batch, 36.5).unwrap();

        let hours = db.query_hourly_metrics(24).unwrap();
        assert_eq!(hours.len(), 1);
        assert_eq!(hours[0].total_queries, 200);
        assert_eq!(hours[0].blocked_queries, 20);
        assert_eq!(hours[0].speed_pick_saved_ms, 36.5);
        assert!((hours[0].p50_ms - 100.5).abs() <= 2.0);
        assert!((hours[0].p95_ms - 190.0).abs() <= 2.0);
        assert!((hours[0].p99_ms - 198.0).abs() <= 2.0);

        let blocked_only = db
            .search_history(&HistoryQueryFilter {
                domain: Some("doubleclick".to_string()),
                process_name: Some("chrome".to_string()),
                action: Some("block".to_string()),
                min_latency_ms: Some(50.0),
                limit: Some(50),
            })
            .unwrap();
        assert_eq!(blocked_only.len(), 16); // 50, 60, ..., 200

        let st = db.stats().unwrap();
        assert_eq!(st.total_events, 200);
        assert!(st.db_size_bytes > 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
