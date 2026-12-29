//! Process-level local history. Raw TCP addresses never enter this table.
use rusqlite::{params, Connection, OpenFlags};
use rustdns_core::{models::TelemetryPrivacyConfig, presets::AppStore};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeSet, HashMap},
    path::Path,
    time::Duration,
};

pub fn excluded(app: &str, cfg: &TelemetryPrivacyConfig) -> bool {
    let app = app.to_ascii_lowercase();
    let name = app.rsplit(['/', '\\']).next().unwrap_or("");
    cfg.excluded_processes.iter().any(|s| {
        let s = s.trim().to_ascii_lowercase();
        !s.is_empty() && (app == s || name.contains(&s))
    })
}
#[derive(Default, Debug, Serialize, Clone)]
pub struct Profile {
    pub app: String,
    pub domains: u64,
    pub hourly: f64,
    pub recent: u64,
    pub queries: u64,
    pub connections: u64,
    pub asns: BTreeSet<u32>,
    pub countries: BTreeSet<String>,
    pub ports: BTreeSet<u16>,
}
impl Profile {
    pub fn drift(
        &self,
        burst: usize,
        asn: Option<u32>,
        country: Option<&str>,
        port: u16,
    ) -> Option<String> {
        if self.connections < 10
            || (burst < 8
                && !(self.queries >= 10
                    && self.recent >= 12
                    && self.recent as f64 > self.hourly / 12. * 4.))
        {
            return None;
        }
        let mut changes = Vec::new();
        if let Some(n) = asn.filter(|n| !self.asns.is_empty() && !self.asns.contains(n)) {
            changes.push(format!("AS{n}"))
        }
        if let Some(c) =
            country.filter(|c| !self.countries.is_empty() && !self.countries.contains(*c))
        {
            changes.push(c.to_owned())
        }
        if !self.ports.contains(&port) {
            changes.push(format!("端口 {port}"))
        }
        (!changes.is_empty()).then(|| {
            format!(
                "5 分钟内 {} 次查询、{} 个新连接目标，首次出现 {}",
                self.recent,
                burst,
                changes.join(" / ")
            )
        })
    }
}
pub struct Sample {
    pub app: String,
    pub asn: Option<u32>,
    pub country: Option<String>,
    pub port: u16,
}
type DbResult<T> = Result<T, rusqlite::Error>;
pub fn record(
    path: &Path,
    now: i64,
    cfg: &TelemetryPrivacyConfig,
    rows: &[Sample],
) -> DbResult<()> {
    if cfg.mode != "full" || rows.is_empty() {
        return Ok(());
    }
    let mut c = Connection::open(path)?;
    c.busy_timeout(Duration::from_secs(2))?;
    if !c.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='risk_connections')",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        c.pragma_update(None, "journal_mode", "WAL")?;
        super::telemetry_db::init_schema(&c)
            .map_err(|e| rusqlite::Error::InvalidParameterName(e))?;
    }
    let tx = c.transaction()?;
    tx.execute(
        "DELETE FROM risk_connections WHERE bucket < ?1",
        [now - 86400 * i64::from(cfg.event_retention_days.clamp(1, 30))],
    )?;
    {
        let mut stmt=tx.prepare("INSERT INTO risk_connections VALUES(?1,?2,?3,?4,?5,1) ON CONFLICT DO UPDATE SET hits=hits+1")?;
        for r in rows.iter().filter(|r| !excluded(&r.app, cfg)) {
            stmt.execute(params![
                now / 3600 * 3600,
                r.app,
                r.asn.unwrap_or_default(),
                r.country.as_deref().unwrap_or(""),
                r.port
            ])?;
        }
    }
    tx.commit()
}
fn reader(path: &Path) -> DbResult<Connection> {
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    c.busy_timeout(Duration::from_secs(2))?;
    Ok(c)
}
pub fn profiles(
    path: &Path,
    now: i64,
    days: u32,
    cfg: &TelemetryPrivacyConfig,
) -> DbResult<HashMap<String, Profile>> {
    let mut apps = HashMap::<String, Profile>::new();
    if cfg.mode != "full" || !path.is_file() {
        return Ok(apps);
    }
    let c = reader(path)?;
    let end = now / 3600 * 3600;
    let start = now - 86400 * i64::from(days.clamp(7, 30).min(cfg.event_retention_days.max(1)));
    let mut stmt=c.prepare("SELECT lower(coalesce(nullif(process_key,''),process_name)),count(*) FILTER(WHERE ts_epoch<?2),
        count(DISTINCT domain) FILTER(WHERE ts_epoch<?2),min(ts_epoch),count(*) FILTER(WHERE ts_epoch>=?3)
        FROM query_events WHERE ts_epoch BETWEEN ?1 AND ?4 AND process_name IS NOT NULL GROUP BY 1")?;
    let mut rows = stmt.query(params![start, end, now - 300, now])?;
    while let Some(r) = rows.next()? {
        let app: String = r.get(0)?;
        if excluded(&app, cfg) {
            continue;
        }
        let count: u64 = r.get(1)?;
        let hours = ((end - r.get::<_, i64>(3)?) as f64 / 3600.).max(1.);
        apps.insert(
            app.clone(),
            Profile {
                app,
                queries: count,
                domains: r.get(2)?,
                hourly: (count as f64 / hours * 100.).round() / 100.,
                recent: r.get(4)?,
                ..Default::default()
            },
        );
    }
    if c.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='risk_connections')",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        let mut stmt=c.prepare("SELECT app,asn,country,port,sum(hits) FROM risk_connections WHERE bucket>=?1 AND bucket<?2 GROUP BY app,asn,country,port")?;
        let mut rows = stmt.query(params![start, end])?;
        while let Some(r) = rows.next()? {
            let app: String = r.get(0)?;
            if excluded(&app, cfg) {
                continue;
            }
            let p = apps.entry(app.clone()).or_insert_with(|| Profile {
                app,
                ..Default::default()
            });
            let n: u32 = r.get(1)?;
            let country: String = r.get(2)?;
            if n != 0 {
                p.asns.insert(n);
            }
            if !country.is_empty() {
                p.countries.insert(country);
            }
            p.ports.insert(r.get(3)?);
            p.connections += r.get::<_, u64>(4)?;
        }
    }
    Ok(apps)
}
pub fn latest(store: &AppStore, filter: &str, limit: usize) -> Result<Vec<Value>, String> {
    let cfg = super::load_proxy_config(store).telemetry_privacy;
    if cfg.mode != "full" {
        return Err("当前隐私设置不允许读取明细".into());
    }
    let path = super::telemetry_db_path(store);
    if !path.is_file() {
        return Ok(vec![]);
    }
    let read = || -> DbResult<Vec<Value>> {
        let c = reader(&path)?;
        let mut stmt=c.prepare("SELECT timestamp,domain,qtype,action,rcode,process_name,process_key,answers,latency_ms FROM query_events WHERE ts_epoch>=?1 ORDER BY id DESC LIMIT 5000")?;
        let mut rows = stmt.query([
            chrono::Utc::now().timestamp() - 86400 * i64::from(cfg.event_retention_days.max(1))
        ])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let name = r.get::<_, Option<String>>(5)?.unwrap_or_default();
            let key = r.get::<_, Option<String>>(6)?.unwrap_or_default();
            if excluded(&name, &cfg) || excluded(&key, &cfg) {
                continue;
            }
            let mut d: String = r.get(1)?;
            if cfg.mask_domains && !d.contains('*') {
                d = super::telemetry_db::mask_domain_for_privacy(&d)
            }
            if !d
                .to_ascii_lowercase()
                .contains(&filter.to_ascii_lowercase())
            {
                continue;
            }
            out.push(json!({"time":r.get::<_,String>(0)?,"domain":d,"type":r.get::<_,String>(2)?,"action":r.get::<_,String>(3)?,"rcode":r.get::<_,String>(4)?,"process":name,"answers":if cfg.mask_domains{String::new()}else{r.get::<_,Option<String>>(7)?.unwrap_or_default()},"ms":r.get::<_,f64>(8)?}));
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    };
    read().map_err(|e| e.to_string())
}

use std::{collections::HashSet, sync::Arc};
static BLOCK: arc_swap::ArcSwapOption<HashSet<String>> = arc_swap::ArcSwapOption::const_empty();
pub fn arm(domains: Option<Arc<HashSet<String>>>) {
    BLOCK.store(domains)
}
pub fn matches(domains: &HashSet<String>, host: &str) -> bool {
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    let mut d = name.as_str();
    while let Some((_, tail)) = d.split_once('.') {
        if domains.contains(d) {
            return true;
        }
        d = tail;
    }
    false
}
pub(crate) fn deny(host: &str) -> bool {
    BLOCK.load().as_ref().is_some_and(|d| matches(d, host))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn baseline_privacy_retention_and_drift() {
        let now = chrono::Utc::now().timestamp();
        let db =
            std::env::temp_dir().join(format!("rustdns-risk-{}-{}.db", std::process::id(), now));
        let mut cfg = TelemetryPrivacyConfig {
            event_retention_days: 30,
            excluded_processes: vec!["skip".into()],
            ..Default::default()
        };
        let sample = |app: &str| Sample {
            app: app.into(),
            asn: Some(100),
            country: Some("CN".into()),
            port: 443,
        };
        for _ in 0..10 {
            record(
                &db,
                now - 10 * 86400,
                &cfg,
                &[sample("ok.exe"), sample("skip.exe")],
            )
            .unwrap()
        }
        let c = Connection::open(&db).unwrap();
        for offset in [864000, 7200, 0] {
            c.execute("INSERT INTO query_events(ts_epoch,timestamp,domain,qtype,upstream,action,rcode,latency_ms,process_name) VALUES(?1,'','example.com','A','','proxy','OK',1,'ok.exe')",[now-offset]).unwrap();
        }
        drop(c);
        let history = super::super::telemetry_db::TelemetryDb::new(db.clone()).unwrap();
        let long = profiles(&db, now, 30, &cfg).unwrap();
        assert_eq!(long.len(), 1);
        let app = &long["ok.exe"];
        assert_eq!((app.queries, app.domains, app.connections), (2, 1, 10));
        assert!(app.drift(8, Some(100), Some("CN"), 443).is_none());
        assert!(app.drift(7, Some(101), Some("US"), 444).is_none());
        assert!(app
            .drift(8, Some(101), Some("US"), 444)
            .unwrap()
            .contains("AS101"));
        assert_eq!(
            profiles(&db, now, 7, &cfg).unwrap()["ok.exe"].connections,
            0
        );
        for mode in ["stats_only", "disabled"] {
            cfg.mode = mode.into();
            record(&db, now - 7200, &cfg, &[sample("hide.exe")]).unwrap();
            assert!(profiles(&db, now, 30, &cfg).unwrap().is_empty());
        }
        cfg.mode = "full".into();
        assert_eq!(profiles(&db, now, 30, &cfg).unwrap().len(), 1);
        history.purge_range(None).unwrap();
        assert!(profiles(&db, now, 30, &cfg).unwrap().is_empty());
        std::fs::remove_file(db).unwrap();
    }
    #[test]
    fn domain_labels_and_release() {
        let names = Arc::new(HashSet::from(["bad.invalid".into()]));
        arm(Some(names));
        assert!(deny("shop.BAD.invalid."));
        assert!(!deny("notbad.invalid"));
        arm(None);
        assert!(!deny("bad.invalid"));
    }
}
