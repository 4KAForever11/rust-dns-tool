//! Lightweight Local SQLite Time-Series Store (`rusqlite` WAL mode) with:
//! - Incremental logarithmic latency histogram (`LatencyHistogram`, 25 fixed buckets) for O(1)
//!   full-hour P50 / P95 / P99 computation without rescanning or sorting `query_events`.
//! - Privacy & governance controls (`TelemetryPrivacyConfig`):
//!   - Modes: `full` / `stats_only` / `disabled`
//!   - Custom event & hourly retention windows
//!   - Domain masking (`mask_domains`)
//!   - Per-process exclusion (`excluded_processes`)
//!   - Database size cap (`max_db_size_mb`)
//!   - Range purge (`purge_range`) and CSV / JSON export (`export_history`)

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{params, Connection};
use rustdns_core::models::{
    HistoryQueryFilter, HourlyMetricPoint, ProxyQueryLogEntry, TelemetryDbStats,
    TelemetryPrivacyConfig,
};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

pub const EVENT_RETENTION_DAYS: u32 = 7;
pub const HOURLY_RETENTION_DAYS: u32 = 90;
const BATCH_FLUSH_SIZE: usize = 200;
const BATCH_FLUSH_SECS: u64 = 2;

/// 24 upper-bound millisecond edges + 1 overflow bucket (`+Inf`) = 25 buckets.
const HIST_EDGES_MS: [f64; 24] = [
    0.5, 1.0, 2.0, 3.0, 5.0, 8.0, 12.0, 16.0, 20.0, 25.0, 35.0, 50.0, 70.0, 100.0, 140.0, 200.0,
    280.0, 400.0, 600.0, 800.0, 1200.0, 2000.0, 3000.0, 5000.0,
];
const HIST_BUCKETS: usize = HIST_EDGES_MS.len() + 1;

#[derive(Debug, Clone)]
pub struct LatencyHistogram {
    counts: [u64; HIST_BUCKETS],
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    pub fn new() -> Self {
        Self {
            counts: [0; HIST_BUCKETS],
        }
    }

    pub fn record(&mut self, ms: f64) {
        let v = ms.max(0.0);
        let idx = HIST_EDGES_MS
            .iter()
            .position(|&edge| v <= edge)
            .unwrap_or(HIST_BUCKETS - 1);
        self.counts[idx] = self.counts[idx].saturating_add(1);
    }

    pub fn merge(&mut self, other: &LatencyHistogram) {
        for (a, b) in self.counts.iter_mut().zip(other.counts.iter()) {
            *a = a.saturating_add(*b);
        }
    }

    pub fn from_json(s: &str) -> Self {
        let mut h = Self::new();
        if let Ok(vec) = serde_json::from_str::<Vec<u64>>(s) {
            for (slot, val) in h.counts.iter_mut().zip(vec) {
                *slot = val;
            }
        }
        h
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(&self.counts.as_slice()).unwrap_or_else(|_| "[]".to_string())
    }

    pub fn quantile(&self, q: f64) -> f64 {
        let total: u64 = self.counts.iter().sum();
        if total == 0 {
            return 0.0;
        }
        let target = ((total as f64) * q.clamp(0.0, 1.0)).ceil().max(1.0) as u64;
        let mut acc = 0u64;
        for (i, &c) in self.counts.iter().enumerate() {
            acc = acc.saturating_add(c);
            if acc >= target {
                let val = if i == 0 {
                    HIST_EDGES_MS[0]
                } else if i < HIST_EDGES_MS.len() {
                    // Linear midpoint of bucket
                    (HIST_EDGES_MS[i - 1] + HIST_EDGES_MS[i]) * 0.5
                } else {
                    HIST_EDGES_MS[HIST_EDGES_MS.len() - 1]
                };
                return (val * 10.0).round() / 10.0;
            }
        }
        HIST_EDGES_MS[HIST_EDGES_MS.len() - 1]
    }
}

/// Masks subdomains for privacy while preserving the registrable root domain (e.g.
/// `api.secret.github.com` -> `***.github.com`, `example.com` -> `e***.com`).
pub fn mask_domain_for_privacy(domain: &str) -> String {
    let trimmed = domain.trim().trim_end_matches('.');
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() >= 3 {
        let tail = &parts[parts.len() - 2..];
        format!("***.{}", tail.join("."))
    } else if parts.len() == 2 {
        let first = parts[0];
        let prefix = first.chars().next().unwrap_or('*');
        format!("{}***.{}", prefix, parts[1])
    } else {
        "***".to_string()
    }
}

fn is_process_excluded(entry: &ProxyQueryLogEntry, excluded: &[String]) -> bool {
    if excluded.is_empty() {
        return false;
    }
    let pname = entry
        .process_name
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let pkey = entry
        .process_key
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    excluded.iter().any(|ex| {
        let e = ex.trim().to_ascii_lowercase();
        !e.is_empty() && (pname == e || pkey == e || pname.contains(&e))
    })
}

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

    /// Backwards-compatible default batch write (full mode).
    pub fn write_batch(
        &self,
        batch: &[ProxyQueryLogEntry],
        speed_pick_avg_saved_ms: f64,
    ) -> Result<(), String> {
        self.write_batch_with_privacy(
            batch,
            speed_pick_avg_saved_ms,
            &TelemetryPrivacyConfig::default(),
        )
    }

    /// Writes a batch respecting `TelemetryPrivacyConfig` and updating full-hour P50/P95/P99
    /// via O(25) incremental `LatencyHistogram` merging (zero `query_events` rescans!).
    pub fn write_batch_with_privacy(
        &self,
        batch: &[ProxyQueryLogEntry],
        speed_pick_avg_saved_ms: f64,
        privacy: &TelemetryPrivacyConfig,
    ) -> Result<(), String> {
        if batch.is_empty() || privacy.mode == "disabled" {
            return Ok(());
        }
        let filtered: Vec<&ProxyQueryLogEntry> = batch
            .iter()
            .filter(|e| !is_process_excluded(e, &privacy.excluded_processes))
            .collect();
        if filtered.is_empty() {
            return Ok(());
        }

        let write_details = privacy.mode != "stats_only";
        let mut conn = self.open_connection()?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("开启 SQLite 事务失败: {}", e))?;

        let mut bucket_events: HashMap<String, Vec<&ProxyQueryLogEntry>> = HashMap::new();
        {
            let mut stmt = if write_details {
                Some(
                    tx.prepare_cached(
                        "INSERT INTO query_events
                         (ts_epoch, timestamp, domain, qtype, upstream, action, rcode, latency_ms, process_name, process_key, answers)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    )
                    .map_err(|e| format!("准备插入语句失败: {}", e))?,
                )
            } else {
                None
            };

            for entry in filtered {
                let (epoch, bucket) = hour_bucket_from_rfc3339(&entry.timestamp);
                if let Some(ref mut s) = stmt {
                    let stored_domain = if privacy.mask_domains {
                        mask_domain_for_privacy(&entry.domain)
                    } else {
                        entry.domain.clone()
                    };
                    let answers_str = entry.answers.join(", ");
                    s.execute(params![
                        epoch,
                        entry.timestamp,
                        stored_domain,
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
                }
                bucket_events.entry(bucket).or_default().push(entry);
            }
        }

        // Incremental O(25) histogram merge for full-hour P50 / P95 / P99
        for (bucket, items) in bucket_events {
            let add_total = items.len() as i64;
            let add_cache = items
                .iter()
                .filter(|e| e.action == "cache" || e.action == "stale_cache")
                .count() as i64;
            let add_block = items.iter().filter(|e| e.action == "block").count() as i64;
            let filter_blocks = items.iter()
                .filter(|e| e.action == "block" && e.upstream == crate::FILTER_BLOCK_LABEL)
                .count() as i64;
            let add_threat = items.iter().filter(|e| e.rcode == "REFUSED").count() as i64;

            let mut hist = tx
                .query_row(
                    "SELECT COALESCE(latency_hist, '') FROM hourly_metrics WHERE hour_bucket = ?1",
                    params![&bucket],
                    |r| r.get::<_, String>(0),
                )
                .ok()
                .filter(|s| !s.is_empty())
                .map(|s| LatencyHistogram::from_json(&s))
                .unwrap_or_default();

            for item in &items {
                hist.record(item.latency_ms);
            }

            let p50 = hist.quantile(0.50);
            let p95 = hist.quantile(0.95);
            let p99 = hist.quantile(0.99);
            let hist_json = hist.to_json();

            tx.execute(
                "INSERT INTO hourly_metrics
                 (hour_bucket, total_queries, cache_hits, blocked_queries, threat_events, speed_pick_saved_ms, p50_ms, p95_ms, p99_ms, latency_hist, filter_blocks)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(hour_bucket) DO UPDATE SET
                   total_queries = total_queries + excluded.total_queries,
                   cache_hits = cache_hits + excluded.cache_hits,
                   blocked_queries = blocked_queries + excluded.blocked_queries,
                   filter_blocks = COALESCE(filter_blocks, 0) + excluded.filter_blocks,
                   threat_events = threat_events + excluded.threat_events,
                   speed_pick_saved_ms = CASE WHEN excluded.speed_pick_saved_ms > 0 THEN excluded.speed_pick_saved_ms ELSE speed_pick_saved_ms END,
                   p50_ms = excluded.p50_ms,
                   p95_ms = excluded.p95_ms,
                   p99_ms = excluded.p99_ms,
                   latency_hist = excluded.latency_hist",
                params![
                    bucket,
                    add_total,
                    add_cache,
                    add_block,
                    add_threat,
                    speed_pick_avg_saved_ms,
                    p50,
                    p95,
                    p99,
                    hist_json,
                    filter_blocks
                ],
            )
            .map_err(|e| format!("更新 hourly_metrics 失败: {}", e))?;
        }

        tx.commit().map_err(|e| format!("提交 SQLite 事务失败: {}", e))?;
        Ok(())
    }

    pub fn query_hourly_metrics(&self, hours: u32) -> Result<Vec<HourlyMetricPoint>, String> {
        let conn = self.open_connection()?;
        let limit = hours.clamp(1, 24 * 365) as i64;
        let mut stmt = conn
            .prepare(
                "SELECT hour_bucket, total_queries, cache_hits, blocked_queries, threat_events,
                        speed_pick_saved_ms, p50_ms, p95_ms, p99_ms, filter_blocks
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
                    filter_blocks: r.get(9)?,
                })
            })
            .map_err(|e| e.to_string())?;

        let mut list: Vec<HourlyMetricPoint> = rows.flatten().collect();
        list.reverse();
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
        let limit = filter.limit.unwrap_or(150).clamp(1, 5000) as i64;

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

    /// Exports filtered query history as CSV or pretty-printed JSON.
    pub fn export_history(&self, filter: &HistoryQueryFilter, format: &str) -> Result<String, String> {
        let mut f = filter.clone();
        f.limit = Some(f.limit.unwrap_or(2000).clamp(1, 5000));
        let rows = self.search_history(&f)?;

        if format.eq_ignore_ascii_case("json") {
            return serde_json::to_string_pretty(&rows)
                .map_err(|e| format!("序列化 JSON 失败: {}", e));
        }

        let mut csv = String::from("timestamp,domain,qtype,action,rcode,latency_ms,process,upstream,answers\n");
        let esc = |s: &str| {
            if s.contains(',') || s.contains('"') || s.contains('\n') {
                format!("\"{}\"", s.replace('"', "\"\""))
            } else {
                s.to_string()
            }
        };
        for r in rows {
            csv.push_str(&format!(
                "{},{},{},{},{},{:.2},{},{},{}\n",
                esc(&r.timestamp),
                esc(&r.domain),
                esc(&r.qtype),
                esc(&r.action),
                esc(&r.rcode),
                r.latency_ms,
                esc(r.process_name.as_deref().unwrap_or("")),
                esc(&r.upstream),
                esc(&r.answers.join(" | "))
            ));
        }
        Ok(csv)
    }

    /// Purges telemetry records within the last `hours_ago` hours, or ALL records if `None`.
    pub fn purge_range(&self, hours_ago: Option<u32>) -> Result<u64, String> {
        let conn = self.open_connection()?;
        let deleted = if let Some(hours) = hours_ago {
            let cutoff = (Utc::now() - ChronoDuration::hours(hours as i64)).timestamp();
            let d1 = conn
                .execute("DELETE FROM query_events WHERE ts_epoch >= ?1", params![cutoff])
                .map_err(|e| e.to_string())?;
            conn.execute("DELETE FROM risk_connections WHERE bucket >= ?1", [cutoff / 3600 * 3600]).map_err(|e|e.to_string())?;
            let bucket_cut = (Utc::now() - ChronoDuration::hours(hours as i64))
                .format("%Y-%m-%dT%H:00")
                .to_string();
            let _ = conn.execute(
                "DELETE FROM hourly_metrics WHERE hour_bucket >= ?1",
                params![bucket_cut],
            );
            d1 as u64
        } else {
            let d1 = conn
                .execute("DELETE FROM query_events", [])
                .map_err(|e| e.to_string())?;
            conn.execute("DELETE FROM risk_connections", []).map_err(|e|e.to_string())?;
            let _ = conn.execute("DELETE FROM hourly_metrics", []);
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;");
            d1 as u64
        };
        Ok(deleted)
    }

    pub fn stats_with_privacy(&self, privacy: &TelemetryPrivacyConfig) -> Result<TelemetryDbStats, String> {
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
            event_retention_days: privacy.event_retention_days,
            hourly_retention_days: privacy.hourly_retention_days,
            privacy: privacy.clone(),
        })
    }

    pub fn stats(&self) -> Result<TelemetryDbStats, String> {
        self.stats_with_privacy(&TelemetryPrivacyConfig::default())
    }

    pub fn prune_with_privacy(&self, privacy: &TelemetryPrivacyConfig) -> Result<(), String> {
        let conn = self.open_connection()?;
        prune_with_config(&conn, &self.db_path, privacy)
    }

    pub fn prune(&self) -> Result<(), String> {
        self.prune_with_privacy(&TelemetryPrivacyConfig::default())
    }

    /// Spawns a non-blocking async batch writer task returning an `mpsc::Sender` for the hot path.
    pub fn spawn_batch_writer(
        db_path: PathBuf,
        speed_saved_fn: Arc<dyn Fn() -> f64 + Send + Sync>,
        privacy_fn: Arc<dyn Fn() -> TelemetryPrivacyConfig + Send + Sync>,
    ) -> mpsc::Sender<ProxyQueryLogEntry> {
        let (tx, mut rx) = mpsc::channel::<ProxyQueryLogEntry>(4096);
        tokio::spawn(async move {
            let Ok(db) = TelemetryDb::new(db_path) else {
                return;
            };
            let _ = db.prune_with_privacy(&privacy_fn());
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
                                    let priv_cfg = privacy_fn();
                                    let path_c = db.db_path.clone();
                                    let _ = tokio::task::spawn_blocking(move || {
                                        if let Ok(w) = TelemetryDb::new(path_c) {
                                            let _ = w.write_batch_with_privacy(&to_write, saved, &priv_cfg);
                                        }
                                    }).await;
                                }
                            }
                            None => {
                                if !buf.is_empty() {
                                    let to_write = std::mem::take(&mut buf);
                                    let saved = speed_saved_fn();
                                    let priv_cfg = privacy_fn();
                                    let _ = db.write_batch_with_privacy(&to_write, saved, &priv_cfg);
                                }
                                break;
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        if !buf.is_empty() {
                            let to_write = std::mem::take(&mut buf);
                            let saved = speed_saved_fn();
                            let priv_cfg = privacy_fn();
                            let path_c = db.db_path.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                if let Ok(w) = TelemetryDb::new(path_c) {
                                    let _ = w.write_batch_with_privacy(&to_write, saved, &priv_cfg);
                                }
                            }).await;
                        }
                        prune_ticks += 1;
                        if prune_ticks >= 900 {
                            prune_ticks = 0;
                            let path_c = db.db_path.clone();
                            let priv_cfg = privacy_fn();
                            let _ = tokio::task::spawn_blocking(move || {
                                if let Ok(w) = TelemetryDb::new(path_c) {
                                    let _ = w.prune_with_privacy(&priv_cfg);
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

pub(crate) fn init_schema(conn: &Connection) -> Result<(), String> {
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

         CREATE TABLE IF NOT EXISTS risk_connections (
            bucket INTEGER NOT NULL, app TEXT NOT NULL, asn INTEGER NOT NULL,
            country TEXT NOT NULL, port INTEGER NOT NULL, hits INTEGER NOT NULL,
            PRIMARY KEY(bucket,app,asn,country,port)
         ) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS hourly_metrics (
            hour_bucket TEXT PRIMARY KEY,
            total_queries INTEGER NOT NULL,
            cache_hits INTEGER NOT NULL,
            blocked_queries INTEGER NOT NULL,
            threat_events INTEGER NOT NULL,
            speed_pick_saved_ms REAL NOT NULL DEFAULT 0.0,
            p50_ms REAL NOT NULL DEFAULT 0.0,
            p95_ms REAL NOT NULL DEFAULT 0.0,
            p99_ms REAL NOT NULL DEFAULT 0.0,
            latency_hist TEXT NOT NULL DEFAULT ''
         );",
    )
    .map_err(|e| format!("初始化 SQLite Schema 失败: {}", e))?;

    // Existing hours have no breakdown of filtering versus other blocks.
    let has_filter_blocks: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('hourly_metrics') WHERE name='filter_blocks')",
        [], |r| r.get(0),
    ).map_err(|e| e.to_string())?;
    if !has_filter_blocks {
        conn.execute("ALTER TABLE hourly_metrics ADD COLUMN filter_blocks INTEGER", [])
            .map_err(|e| e.to_string())?;
    }
    // Smooth schema migration for pre-v3.5 telemetry.db files lacking `latency_hist`
    let _ = conn.execute(
        "ALTER TABLE hourly_metrics ADD COLUMN latency_hist TEXT NOT NULL DEFAULT ''",
        [],
    );
    Ok(())
}

fn prune_with_config(
    conn: &Connection,
    db_path: &Path,
    privacy: &TelemetryPrivacyConfig,
) -> Result<(), String> {
    let ev_days = privacy.event_retention_days.clamp(1, 365) as i64;
    let hr_days = privacy.hourly_retention_days.clamp(7, 730) as i64;
    conn.execute("DELETE FROM risk_connections WHERE bucket < ?1", [Utc::now().timestamp() - ev_days.min(30)*86400]).map_err(|e|e.to_string())?;
    let event_cutoff = (Utc::now() - ChronoDuration::days(ev_days)).timestamp();
    let _ = conn.execute(
        "DELETE FROM query_events WHERE ts_epoch < ?1",
        params![event_cutoff],
    );
    let hour_cutoff = (Utc::now() - ChronoDuration::days(hr_days))
        .format("%Y-%m-%dT%H:00")
        .to_string();
    let _ = conn.execute(
        "DELETE FROM hourly_metrics WHERE hour_bucket < ?1",
        params![hour_cutoff],
    );

    // Enforce max_db_size_mb cap by trimming oldest 20% of query_events when exceeded
    let max_bytes = (privacy.max_db_size_mb.clamp(5, 2048) as u64) * 1024 * 1024;
    if let Ok(meta) = fs::metadata(db_path) {
        if meta.len() > max_bytes {
            let _ = conn.execute(
                "DELETE FROM query_events WHERE id IN (
                    SELECT id FROM query_events ORDER BY id ASC LIMIT (
                        SELECT MAX(1000, COUNT(*) / 5) FROM query_events
                    )
                )",
                [],
            );
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_entry(id: u64, domain: &str, proc_name: &str, latency_ms: f64) -> ProxyQueryLogEntry {
        ProxyQueryLogEntry {
            id,
            timestamp: Utc::now().to_rfc3339(),
            domain: domain.to_string(),
            qtype: "A".to_string(),
            upstream: "AliDNS".to_string(),
            action: "proxy".to_string(),
            rcode: "NOERROR".to_string(),
            latency_ms,
            answers: vec!["1.2.3.4".to_string()],
            process_pid: Some(1234),
            process_name: Some(proc_name.to_string()),
            process_key: Some(proc_name.to_ascii_lowercase()),
            process_path: None,
            process_company: None,
            process_signed: Some(true),
            process_signer: None,
            attribution_source: Some("socket".to_string()),
        }
    }

    #[test]
    fn counts_filter_blocks_separately_from_rate_limits() {
        let dir = std::env::temp_dir().join(format!("rustdns_filter_{}", rand::random::<u32>()));
        let db = TelemetryDb::new(dir.join("telemetry.db")).unwrap();
        let mut entry = mk_entry(1, "ads.example", "test.exe", 1.0);
        entry.action = "block".into();
        entry.upstream = "规则引擎拦截".into();
        db.write_batch(&[entry.clone()], 0.0).unwrap();
        entry.upstream = "QPS 限流保护".into();
        db.write_batch(&[entry], 0.0).unwrap();
        let hourly = db.query_hourly_metrics(24).unwrap();
        assert_eq!(hourly[0].blocked_queries, 2);
        assert_eq!(hourly[0].filter_blocks, Some(1));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn writes_wal_batches_computes_p50_p95_p99_and_filters_history() {
        let dir = std::env::temp_dir().join(format!("rustdns_tel_{}", rand::random::<u32>()));
        let db = TelemetryDb::new(dir.join("telemetry.db")).unwrap();

        let batch = vec![
            mk_entry(1, "api.github.com", "chrome.exe", 10.0),
            mk_entry(2, "cdn.bilibili.com", "edge.exe", 22.0),
            mk_entry(3, "ads.tracker.net", "chrome.exe", 180.0),
        ];
        db.write_batch(&batch, 14.5).unwrap();

        let hourly = db.query_hourly_metrics(24).unwrap();
        assert_eq!(hourly.len(), 1);
        assert_eq!(hourly[0].total_queries, 3);
        assert!(hourly[0].p50_ms >= 12.0 && hourly[0].p50_ms <= 30.0);
        assert!(hourly[0].p99_ms >= 140.0);

        let filtered = db
            .search_history(&HistoryQueryFilter {
                domain: Some("github".to_string()),
                process_name: Some("chrome".to_string()),
                action: None,
                min_latency_ms: None,
                limit: Some(50),
            })
            .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].domain, "api.github.com");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforces_privacy_masking_stats_only_exclusion_purge_and_csv_json_export() {
        let dir = std::env::temp_dir().join(format!("rustdns_priv_{}", rand::random::<u32>()));
        let db = TelemetryDb::new(dir.join("telemetry.db")).unwrap();

        assert_eq!(mask_domain_for_privacy("api.secret.github.com"), "***.github.com");
        assert_eq!(mask_domain_for_privacy("example.com"), "e***.com");

        // 1. Masking + process exclusion
        let priv_cfg = TelemetryPrivacyConfig {
            mode: "full".to_string(),
            mask_domains: true,
            excluded_processes: vec!["wechat.exe".to_string()],
            ..TelemetryPrivacyConfig::default()
        };
        let batch = vec![
            mk_entry(1, "api.secret.github.com", "chrome.exe", 15.0),
            mk_entry(2, "private.chat.qq.com", "wechat.exe", 12.0),
        ];
        db.write_batch_with_privacy(&batch, 0.0, &priv_cfg).unwrap();

        let rows = db.search_history(&HistoryQueryFilter::default()).unwrap();
        assert_eq!(rows.len(), 1, "excluded process must not be stored");
        assert_eq!(rows[0].domain, "***.github.com");

        // 2. CSV & JSON export
        let csv = db.export_history(&HistoryQueryFilter::default(), "csv").unwrap();
        assert!(csv.contains("***.github.com"));
        let json = db.export_history(&HistoryQueryFilter::default(), "json").unwrap();
        assert!(json.contains("***.github.com"));

        // 3. Stats-only mode updates hourly_metrics without inserting query_events
        let stats_only = TelemetryPrivacyConfig {
            mode: "stats_only".to_string(),
            ..TelemetryPrivacyConfig::default()
        };
        db.write_batch_with_privacy(&[mk_entry(3, "video.example.com", "edge.exe", 45.0)], 0.0, &stats_only).unwrap();
        assert_eq!(db.search_history(&HistoryQueryFilter::default()).unwrap().len(), 1);
        assert_eq!(db.query_hourly_metrics(24).unwrap()[0].total_queries, 2);

        // 4. Purge all
        let purged = db.purge_range(None).unwrap();
        assert_eq!(purged, 1);
        assert!(db.search_history(&HistoryQueryFilter::default()).unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
