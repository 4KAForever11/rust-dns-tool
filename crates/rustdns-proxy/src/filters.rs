use super::*;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::atomic::AtomicI64;
static UNTIL: AtomicI64 = AtomicI64::new(0);

pub(super) fn paused() -> bool {
    UNTIL.load(Ordering::Relaxed) > Utc::now().timestamp()
}
fn lines(s: &str) -> BTreeSet<&str> {
    s.lines()
        .map(str::trim)
        .filter(|x| !x.is_empty() && !x.starts_with(['!', '#', '[']))
        .collect()
}
fn validate(s: &str, previous: usize) -> Result<usize, String> {
    if s.contains(['<', '>', '\0'])
        && (s.trim_start().starts_with('<')
            || s.contains('\0')
            || s.to_ascii_lowercase().contains("<html"))
    {
        return Err("收到网页或二进制内容".into());
    }
    let list = lines(s);
    if list.len() > 400000
        || list.iter().any(|x| x.len() > 4096)
        || !list.iter().any(|x| x.contains('.'))
    {
        return Err("订阅为空或格式异常".into());
    }
    let engine = CompiledRuleEngine::compile(&list);
    if engine.total_rules == 0
        || engine.total_rules * 2 < previous
        || engine.total_rules * 4 < list.len()
    {
        return Err("试编译异常或规则数骤降，已保留旧版".into());
    }
    Ok(engine.total_rules)
}
fn delta(old: &str, new: &str) -> Value {
    let a = lines(old);
    let b = lines(new);
    json!({"added":b.difference(&a).count(),"removed":a.difference(&b).count(),"plus":b.difference(&a).take(8).collect::<Vec<_>>(),"minus":a.difference(&b).take(8).collect::<Vec<_>>()})
}
fn atomic(path: &std::path::Path, data: &str) -> Result<(), String> {
    let tmp = path.with_extension(format!("{}.tmp", rand::random::<u64>()));
    fs::write(&tmp, data)
        .and_then(|_| fs::rename(&tmp, path))
        .map_err(|e| e.to_string())
}
fn ranking(m: HashMap<String, usize>) -> Vec<(String, usize)> {
    let mut rows: Vec<_> = m.into_iter().collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.1));
    rows.truncate(15);
    rows
}
impl LocalProxyManager {
    fn schedule(&self) -> i64 {
        fs::read_to_string(self.store.base_dir.join("filter-hours"))
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|n| matches!(n, 6 | 12 | 24 | 48))
            .unwrap_or(0)
    }
    pub async fn refresh_due_filters(&self) -> bool {
        let hours = self.schedule();
        if hours == 0 {
            return false;
        }
        let mut changed = false;
        for sub in load_proxy_config(&self.store)
            .rule_subscriptions
            .into_iter()
            .filter(|s| s.enabled)
        {
            let path = rule_sub_cache_path(&self.store, &sub.id).with_extension("attempt");
            let now = Utc::now().timestamp();
            let attempt = fs::read_to_string(&path)
                .ok()
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            let last = sub
                .last_synced_at
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok())
                .map(|d| d.timestamp())
                .unwrap_or(0);
            if now - last >= hours * 3600 && now - attempt >= 1800 {
                let _ = fs::create_dir_all(path.parent().unwrap());
                let _ = atomic(&path, &now.to_string());
                if let Err(e) = self.sync_rule_subscription(&sub.id).await {
                    let _ = atomic(&path.with_extension("error"), &e);
                }
                changed = true;
            }
        }
        changed
    }
    pub async fn sync_rule_subscription(&self, id: &str) -> Result<LocalProxyStatus, String> {
        let _lock = self.filter_sync.lock().await;
        let cfg = load_proxy_config(&self.store);
        let sub = cfg
            .rule_subscriptions
            .iter()
            .find(|s| s.id == id)
            .ok_or("订阅不存在")?;
        if !sub.url.starts_with("https://") && !sub.url.starts_with("http://") {
            return Err("仅支持 HTTP 或 HTTPS 订阅".into());
        }
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(35))
            .user_agent("RustDNS/3.5");
        if let Some(p) = windows_net::read_system_proxy() {
            builder = builder.proxy(reqwest::Proxy::all(p).map_err(|_| "代理无效")?)
        }
        let client = builder.build().map_err(|e| e.to_string())?;
        let mut urls = vec![sub.url.clone()];
        if sub.url.starts_with("https://raw.githubusercontent.com/")
            || sub.url.starts_with("https://github.com/")
        {
            urls.push(rustdns_core::mirror::format_mirror_download_url(
                &self.store.load_settings().update_mirror_url,
                &sub.url,
            ));
        }
        let mut error = "订阅下载失败".to_string();
        for url in urls {
            let mut resp = match client
                .get(url)
                .send()
                .await
                .and_then(|r| r.error_for_status())
            {
                Ok(r) => r,
                Err(e) => {
                    error = e.without_url().to_string();
                    continue;
                }
            };
            let mut buf = vec![];
            while let Some(chunk) = resp.chunk().await.map_err(|_| "下载中断")? {
                if buf.len() + chunk.len() > 24 * 1024 * 1024 {
                    return Err("订阅超过 24 MB".into());
                }
                buf.extend_from_slice(&chunk)
            }
            let body = String::from_utf8(buf).map_err(|_| "订阅必须为 UTF-8")?;
            if validate(&body, sub.rule_count).is_err() {
                error = "订阅验证未通过，已保留旧版".into();
                continue;
            }
            return self.install_filter(id, &sub.url, &body, false);
        }
        Err(error)
    }
    fn install_filter(
        &self,
        id: &str,
        url: &str,
        body: &str,
        restore: bool,
    ) -> Result<LocalProxyStatus, String> {
        let mut cfg = load_proxy_config(&self.store);
        let sub = cfg
            .rule_subscriptions
            .iter_mut()
            .find(|s| s.id == id && s.url == url)
            .ok_or("订阅已变化")?;
        let path = rule_sub_cache_path(&self.store, id);
        fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
        let old = if path.exists() {
            fs::read_to_string(&path).map_err(|e| e.to_string())?
        } else {
            String::new()
        };
        let count = validate(body, if restore { 0 } else { sub.rule_count })?;
        if old != body && !old.is_empty() {
            atomic(&path.with_extension("bak"), &old)?;
        }
        sub.rule_count = count;
        sub.last_synced_at = Some(Utc::now().to_rfc3339());
        sub.last_error = None;
        atomic(&path, body)?;
        match self.update_config(cfg) {
            Ok(status) => {
                let _ = atomic(&path.with_extension("diff"), &delta(&old, body).to_string());
                let _ = fs::remove_file(path.with_extension("error"));
                Ok(status)
            }
            Err(e) => {
                atomic(&path, &old)?;
                Err(format!("更新失败，已恢复旧规则：{e}"))
            }
        }
    }
    pub fn filter_tools(&self, action: &str, value: &str) -> Result<Value, String> {
        let mut cfg = load_proxy_config(&self.store);
        match action {
            "pause" => {
                let n = value.parse::<i64>().map_err(|_| "时长错误")?;
                if !matches!(n, 0 | 5 | 30 | 60) {
                    return Err("时长错误".into());
                }
                UNTIL.store(Utc::now().timestamp() + 60 * n, Ordering::Relaxed);
                self.clear_cache();
            }
            "hours" => {
                if !matches!(value, "0" | "6" | "12" | "24" | "48") {
                    return Err("间隔错误".into());
                }
                atomic(&self.store.base_dir.join("filter-hours"), value)?;
            }
            "restore" => {
                let _lock = self.filter_sync.try_lock().map_err(|_| "正在同步")?;
                let sub = cfg
                    .rule_subscriptions
                    .iter()
                    .find(|s| s.id == value)
                    .ok_or("订阅不存在")?;
                let old = fs::read_to_string(
                    rule_sub_cache_path(&self.store, value).with_extension("bak"),
                )
                .map_err(|_| "没有上一版")?;
                self.install_filter(value, &sub.url, &old, true)?;
            }
            "source" => {
                let steps = self.explain(value, false, "", "");
                return Ok(json!({"source":steps.get(1)}));
            }
            "allow" => {
                if !value.contains('.')
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
                {
                    return Err("域名无效".into());
                }
                let line = format!("@@||{value}^$important");
                if !cfg.block_rules.contains(&line) {
                    cfg.block_rules.push(line);
                    self.update_config(cfg.clone())?;
                }
            }
            "simulate" | "read" => {}
            _ => return Err("未知操作".into()),
        }
        let mut rows = self
            .search_query_history(&HistoryQueryFilter {
                limit: Some(2000),
                ..Default::default()
            })
            .unwrap_or_default();
        if rows.is_empty() {
            rows = self.get_logs()
        }
        if action == "simulate" {
            if value.trim().is_empty() || value.len() > 65536 {
                return Err("请输入不超过 64 KB 的规则".into());
            }
            let before = compile_combined_rule_engine(&self.store, &cfg);
            cfg.block_rules.extend(value.lines().map(String::from));
            let after = compile_combined_rule_engine(&self.store, &cfg);
            let policies = load_app_policies(&self.store);
            let mut added = vec![];
            let mut removed = vec![];
            for r in &rows {
                if r.process_key
                    .as_ref()
                    .and_then(|k| policies.get(k))
                    .is_some_and(|p| !p.block_trackers)
                {
                    continue;
                }
                match (before.is_blocked(&r.domain), after.is_blocked(&r.domain)) {
                    (false, true) => added.push(&r.domain),
                    (true, false) => removed.push(&r.domain),
                    _ => {}
                }
            }
            return Ok(
                json!({"count":rows.len(),"added":added.len(),"removed":removed.len(),"examples":added.iter().chain(&removed).take(12).collect::<Vec<_>>() }),
            );
        }
        let mut domains = HashMap::new();
        let mut apps = HashMap::new();
        for r in rows.iter().filter(|r| r.action == "block") {
            *domains.entry(r.domain.clone()).or_default() += 1;
            *apps
                .entry(r.process_name.clone().unwrap_or_else(|| "未归属".into()))
                .or_default() += 1;
        }
        let mut diffs = json!({});
        for s in cfg.rule_subscriptions {
            let p = rule_sub_cache_path(&self.store, &s.id);
            diffs[&s.id] = json!({"backup":p.with_extension("bak").exists(),"error":fs::read_to_string(p.with_extension("error")).ok(),"delta":fs::read_to_string(p.with_extension("diff")).ok().and_then(|s|serde_json::from_str::<Value>(&s).ok())});
        }
        Ok(
            json!({"hours":self.schedule(),"until":UNTIL.load(Ordering::Relaxed),"domains":ranking(domains),"apps":ranking(apps),"total":rows.len(),"diffs":diffs}),
        )
    }
}
#[test]
fn reject_bad_updates() {
    assert!(validate("<html>oops</html>", 0).is_err());
    assert!(validate("||example.org^", 100).is_err());
    assert_eq!(validate("||ads.example.com^", 0).unwrap(), 1);
    assert_eq!(delta("a\nb", "b\nc")["added"], 1);
    assert!(!CompiledRuleEngine::compile([
        "||example.org^$important",
        "@@||ok.example.org^$important"
    ])
    .is_blocked("ok.example.org"));
}

#[test]
fn replace_and_restore() {
    let dir = std::env::temp_dir().join(format!("rustdns-filter-test-{}", rand::random::<u64>()));
    let store = AppStore::new(dir.clone());
    let mgr = LocalProxyManager::new(store.clone());
    let mut cfg = LocalProxyConfig::default();
    cfg.rule_subscriptions[0].enabled = true;
    let sub = cfg.rule_subscriptions[0].clone();
    save_proxy_config(&store, &cfg).unwrap();
    let install = |s: &str| mgr.install_filter(&sub.id, &sub.url, s, false);
    install("||old.example.org^").unwrap();
    install("||new.example.org^").unwrap();
    assert!(install("<html>Error</html>").is_err());
    let active = || compile_combined_rule_engine(&store, &load_proxy_config(&store));
    assert!(active().is_blocked("new.example.org"));
    mgr.filter_tools("restore", &sub.id).unwrap();
    assert!(active().is_blocked("old.example.org"));
    mgr.filter_tools("allow", "old.example.org").unwrap();
    assert!(!active().is_blocked("old.example.org"));
    drop(mgr);
    fs::remove_dir_all(dir).unwrap();
}
#[tokio::test]
#[ignore = "downloads public filter lists into a temporary store"]
async fn live_lists() {
    let dir = std::env::temp_dir().join(format!("rustdns-filter-live-{}", rand::random::<u64>()));
    let mgr = LocalProxyManager::new(AppStore::new(dir.clone()));
    for s in LocalProxyConfig::default().rule_subscriptions {
        let status = mgr.sync_rule_subscription(&s.id).await.unwrap();
        let count = status
            .config
            .rule_subscriptions
            .iter()
            .find(|x| x.id == s.id)
            .unwrap()
            .rule_count;
        println!("{} {count}", s.name);
        assert!(count > 1000);
    }
    drop(mgr);
    fs::remove_dir_all(dir).unwrap();
}
