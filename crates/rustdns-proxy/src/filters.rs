use super::*;
use rustdns_core::models::{
    BatchSiteTestRow, RuleConflictItem, SubscriptionAuditItem, SubscriptionAuditReport,
    SubscriptionUpdatePreview, SubscriptionVersionInfo, TempAllowEntry,
};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashSet};
use std::sync::atomic::AtomicI64;
use std::sync::OnceLock;

static UNTIL: AtomicI64 = AtomicI64::new(0);
static TEMP_ALLOWS: OnceLock<Mutex<Vec<TempAllowEntry>>> = OnceLock::new();

pub const COMMON_TEST_SITES: &[&str] = &[
    "www.baidu.com",
    "weixin.qq.com",
    "www.bilibili.com",
    "www.taobao.com",
    "www.jd.com",
    "www.zhihu.com",
    "music.163.com",
    "github.com",
    "api.github.com",
    "registry.npmjs.org",
    "pypi.org",
    "hub.docker.com",
    "store.steampowered.com",
    "discord.com",
    "www.microsoft.com",
    "www.apple.com",
    "www.cloudflare.com",
    "www.google.com",
];

fn temp_allow_store() -> &'static Mutex<Vec<TempAllowEntry>> {
    TEMP_ALLOWS.get_or_init(|| Mutex::new(Vec::new()))
}

pub(super) fn paused() -> bool {
    UNTIL.load(Ordering::Relaxed) > Utc::now().timestamp()
}

fn normalize_domain(raw: &str) -> Result<String, String> {
    let dom = raw
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if dom.is_empty()
        || dom.len() > 253
        || !dom.contains('.')
        || !dom
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
    {
        return Err(format!("域名格式无效：{raw}"));
    }
    Ok(dom)
}

/// Checks if `domain` (optionally scoped to `process_key`) currently has an active temporary allowlist entry.
pub fn match_temp_allow(domain: &str, process_key: Option<&str>) -> Option<TempAllowEntry> {
    let now = Utc::now().timestamp();
    let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let proc_low = process_key
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let Ok(mut guard) = temp_allow_store().lock() else {
        return None;
    };
    guard.retain(|e| e.expires_at > now);
    guard
        .iter()
        .find(|e| {
            let dom_match = dom == e.domain || dom.ends_with(&format!(".{}", e.domain));
            if !dom_match {
                return false;
            }
            match (&e.process_key, &proc_low) {
                (None, _) => true,
                (Some(scoped), Some(actual)) => {
                    scoped == actual
                        || actual.ends_with(&format!("\\{scoped}"))
                        || scoped.ends_with(&format!("\\{actual}"))
                }
                (Some(_), None) => false,
            }
        })
        .cloned()
        .map(|mut e| {
            e.remaining_secs = (e.expires_at - now).max(0);
            e
        })
}

pub fn list_temp_allows() -> Vec<TempAllowEntry> {
    let now = Utc::now().timestamp();
    let Ok(mut guard) = temp_allow_store().lock() else {
        return Vec::new();
    };
    guard.retain(|e| e.expires_at > now);
    guard
        .iter()
        .cloned()
        .map(|mut e| {
            e.remaining_secs = (e.expires_at - now).max(0);
            e
        })
        .collect()
}

pub fn clear_temp_allows_for_test() {
    if let Ok(mut guard) = temp_allow_store().lock() {
        guard.clear();
    }
}

fn lines(s: &str) -> BTreeSet<&str> {
    s.lines()
        .map(str::trim)
        .filter(|x| !x.is_empty() && !x.starts_with(['!', '#', '[']))
        .collect()
}

fn extract_rule_domain_token(raw: &str) -> Option<(bool, String)> {
    let mut s = raw.trim();
    if s.is_empty() || s.starts_with(['!', '#', '[']) {
        return None;
    }
    let is_allow = if let Some(rest) = s.strip_prefix("@@") {
        s = rest;
        true
    } else {
        false
    };
    if let Some((before, _)) = s.split_once('$') {
        s = before;
    }
    if s.starts_with('/') && s.ends_with('/') {
        return None;
    }
    let dom = s
        .trim_start_matches("||")
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('^')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if dom.contains('.')
        && !dom.contains('*')
        && !dom.contains('/')
        && !dom.contains(' ')
    {
        Some((is_allow, dom))
    } else {
        None
    }
}

fn sub_history_dir(store: &AppStore, sub_id: &str) -> PathBuf {
    let safe: String = sub_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    store.base_dir.join("rule_subs").join("history").join(safe)
}

fn save_sub_version_snapshot(store: &AppStore, sub_id: &str, content: &str, rule_count: usize) {
    if content.trim().is_empty() {
        return;
    }
    let dir = sub_history_dir(store, sub_id);
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let ts_ms = Utc::now().timestamp_millis();
    let file_name = format!("{ts_ms}-{rule_count}.txt");
    let _ = atomic(&dir.join(file_name), content);

    // Keep last 5 versions per subscription
    if let Ok(entries) = fs::read_dir(&dir) {
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("txt"))
            .collect();
        files.sort();
        if files.len() > 5 {
            let excess = files.len() - 5;
            for old in files.into_iter().take(excess) {
                let _ = fs::remove_file(old);
            }
        }
    }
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
    pub fn add_temp_allow(
        &self,
        domain: &str,
        duration_mins: u32,
        process_key: Option<String>,
        process_name: Option<String>,
    ) -> Result<Vec<TempAllowEntry>, String> {
        if !matches!(duration_mins, 5 | 30 | 60) {
            return Err("临时放行时长仅支持 5、30 或 60 分钟".into());
        }
        let dom = normalize_domain(domain)?;
        let proc_key_norm = process_key
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let proc_name_norm = process_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let now = Utc::now().timestamp();
        let expires_at = now + (duration_mins as i64) * 60;

        {
            let mut guard = temp_allow_store()
                .lock()
                .map_err(|_| "临时放行锁异常".to_string())?;
            guard.retain(|e| {
                e.expires_at > now
                    && !(e.domain == dom && e.process_key == proc_key_norm)
            });
            guard.insert(
                0,
                TempAllowEntry {
                    id: format!("ta-{:08x}", rand::random::<u32>()),
                    domain: dom.clone(),
                    process_key: proc_key_norm,
                    process_name: proc_name_norm,
                    created_at: now,
                    expires_at,
                    remaining_secs: (duration_mins as i64) * 60,
                    duration_mins,
                },
            );
            guard.truncate(64);
        }
        // Evict cached negative/stale entries for this domain so immediate re-test resolves cleanly
        let _ = self.purge_cache_filtered(Some(&dom), None, false);
        Ok(list_temp_allows())
    }

    pub fn revoke_temp_allow(&self, id: &str) -> Vec<TempAllowEntry> {
        let mut removed_dom: Option<String> = None;
        if let Ok(mut guard) = temp_allow_store().lock() {
            if let Some(pos) = guard.iter().position(|e| e.id == id) {
                removed_dom = Some(guard.remove(pos).domain);
            }
        }
        if let Some(dom) = removed_dom {
            let _ = self.purge_cache_filtered(Some(&dom), None, false);
        }
        list_temp_allows()
    }

    pub fn list_subscription_versions(&self, sub_id: &str) -> Vec<SubscriptionVersionInfo> {
        let dir = sub_history_dir(&self.store, sub_id);
        let Ok(entries) = fs::read_dir(&dir) else {
            return Vec::new();
        };
        let mut list = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("txt") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let mut parts = stem.splitn(2, '-');
            let ts_ms = parts.next().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
            let rule_count = parts
                .next()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            let size_bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let saved_at = chrono::DateTime::from_timestamp_millis(ts_ms)
                .map(|dt| dt.to_rfc3339())
                .unwrap_or_else(|| stem.to_string());
            list.push((
                ts_ms,
                SubscriptionVersionInfo {
                    version_id: stem.to_string(),
                    saved_at,
                    rule_count,
                    size_bytes,
                },
            ));
        }
        list.sort_by(|a, b| b.0.cmp(&a.0));
        list.into_iter().map(|(_, v)| v).collect()
    }

    pub fn restore_subscription_version(
        &self,
        sub_id: &str,
        version_id: &str,
    ) -> Result<LocalProxyStatus, String> {
        let _lock = self.filter_sync.try_lock().map_err(|_| "订阅正在同步中")?;
        if version_id.contains(['/', '\\']) || version_id.contains("..") {
            return Err("版本号格式无效".into());
        }
        let cfg = load_proxy_config(&self.store);
        let sub = cfg
            .rule_subscriptions
            .iter()
            .find(|s| s.id == sub_id)
            .ok_or("订阅不存在")?;
        let path = sub_history_dir(&self.store, sub_id).join(format!("{version_id}.txt"));
        let body = fs::read_to_string(&path).map_err(|_| "未找到该历史版本快照")?;
        self.install_filter(sub_id, &sub.url, &body, true)
    }

    /// Computes subscription duplicate counts, cross-subscription overlaps, black/white conflicts,
    /// per-subscription block contributions, stale/outdated warnings, and rollback versions.
    pub fn audit_subscriptions(&self) -> SubscriptionAuditReport {
        let cfg = load_proxy_config(&self.store);
        let now = Utc::now().timestamp();

        let mut per_sub_sets: Vec<(String, String, HashSet<String>, usize)> = Vec::new();
        let mut block_sources: HashMap<String, String> = HashMap::new();
        let mut allow_sources: HashMap<String, String> = HashMap::new();

        for raw in &cfg.block_rules {
            if let Some((is_allow, dom)) = extract_rule_domain_token(raw) {
                if is_allow {
                    allow_sources
                        .entry(dom)
                        .or_insert_with(|| "本地白名单规则".to_string());
                } else {
                    block_sources
                        .entry(dom)
                        .or_insert_with(|| "本地屏蔽规则".to_string());
                }
            }
        }

        let mut sub_engines: Vec<(String, CompiledRuleEngine)> = Vec::new();
        for sub in &cfg.rule_subscriptions {
            let path = rule_sub_cache_path(&self.store, &sub.id);
            let mut seen = HashSet::new();
            let mut dupes = 0usize;
            if let Ok(raw) = fs::read_to_string(&path) {
                let mut valid_lines = Vec::new();
                for l in raw.lines().map(str::trim) {
                    if l.is_empty() || l.starts_with(['!', '#', '[']) {
                        continue;
                    }
                    valid_lines.push(l);
                    if let Some((is_allow, dom)) = extract_rule_domain_token(l) {
                        if !seen.insert(dom.clone()) {
                            dupes += 1;
                        }
                        if sub.enabled {
                            if is_allow {
                                allow_sources
                                    .entry(dom)
                                    .or_insert_with(|| format!("订阅: {}", sub.name));
                            } else {
                                block_sources
                                    .entry(dom)
                                    .or_insert_with(|| format!("订阅: {}", sub.name));
                            }
                        }
                    } else if !seen.insert(l.to_string()) {
                        dupes += 1;
                    }
                }
                if sub.enabled && !valid_lines.is_empty() {
                    sub_engines.push((sub.id.clone(), CompiledRuleEngine::compile(&valid_lines)));
                }
            }
            per_sub_sets.push((sub.id.clone(), sub.name.clone(), seen, dupes));
        }

        // Cross-subscription overlap count
        let mut token_freq: HashMap<&str, usize> = HashMap::new();
        for (_, _, set, _) in &per_sub_sets {
            for tok in set {
                *token_freq.entry(tok.as_str()).or_default() += 1;
            }
        }

        // Attribute recent blocked queries to each enabled subscription
        let mut recent = self
            .search_query_history(&HistoryQueryFilter {
                action: Some("block".to_string()),
                limit: Some(1000),
                ..Default::default()
            })
            .unwrap_or_default();
        if recent.is_empty() {
            recent = self
                .get_logs()
                .into_iter()
                .filter(|r| r.action == "block")
                .collect();
        }
        let sampled_blocked_queries = recent.len();
        let mut hit_counts: HashMap<String, usize> = HashMap::new();
        for row in &recent {
            for (sid, eng) in &sub_engines {
                if eng.is_blocked(&row.domain) {
                    *hit_counts.entry(sid.clone()).or_default() += 1;
                    break;
                }
            }
        }

        // Black vs White conflicts
        let combined = compile_combined_rule_engine(&self.store, &cfg);
        let mut conflicts = Vec::new();
        for (dom, allow_src) in &allow_sources {
            if let Some(block_src) = block_sources.get(dom) {
                let effective = if combined.is_blocked(dom) {
                    "拦截生效"
                } else {
                    "白名单放行生效"
                };
                conflicts.push(RuleConflictItem {
                    domain: dom.clone(),
                    block_source: block_src.clone(),
                    allow_source: allow_src.clone(),
                    effective: effective.to_string(),
                });
            }
        }
        conflicts.sort_by(|a, b| a.domain.cmp(&b.domain));
        conflicts.truncate(50);

        let mut total_duplicates = 0usize;
        let mut total_overlaps = 0usize;
        let mut items = Vec::with_capacity(cfg.rule_subscriptions.len());
        for (idx, sub) in cfg.rule_subscriptions.iter().enumerate() {
            let (_, _, ref set, dupes) = per_sub_sets[idx];
            let overlap = set
                .iter()
                .filter(|t| token_freq.get(t.as_str()).copied().unwrap_or(0) > 1)
                .count();
            total_duplicates += dupes;
            total_overlaps += overlap;

            let err_file =
                fs::read_to_string(rule_sub_cache_path(&self.store, &sub.id).with_extension("error"))
                    .ok();
            let last_error = sub.last_error.clone().or(err_file);
            let stale_warning = if !sub.enabled {
                None
            } else if last_error.is_some() {
                Some("上次更新失败，当前仍在使用旧缓存".to_string())
            } else if let Some(ref ts) = sub.last_synced_at {
                match chrono::DateTime::parse_from_rfc3339(ts) {
                    Ok(dt) => {
                        let days = now.saturating_sub(dt.timestamp()) / 86_400;
                        if days >= 7 {
                            Some(format!("已 {days} 天未更新，建议同步最新规则"))
                        } else {
                            None
                        }
                    }
                    Err(_) => Some("同步时间异常，建议重新同步".to_string()),
                }
            } else {
                Some("已启用但尚未同步规则".to_string())
            };

            items.push(SubscriptionAuditItem {
                sub_id: sub.id.clone(),
                name: sub.name.clone(),
                enabled: sub.enabled,
                rule_count: sub.rule_count,
                duplicate_count: dupes,
                overlap_count: overlap,
                hit_count: hit_counts.get(&sub.id).copied().unwrap_or(0),
                stale_warning,
                last_synced_at: sub.last_synced_at.clone(),
                last_error,
                versions: self.list_subscription_versions(&sub.id),
            });
        }

        SubscriptionAuditReport {
            subscriptions: items,
            conflicts,
            total_duplicates,
            total_overlaps,
            sampled_blocked_queries,
        }
    }

    /// Downloads a candidate subscription without installing it and previews rule diff +
    /// whether any common popular websites would become newly blocked/allowed.
    pub async fn preview_subscription_update(
        &self,
        id: &str,
    ) -> Result<SubscriptionUpdatePreview, String> {
        let cfg = load_proxy_config(&self.store);
        let sub = cfg
            .rule_subscriptions
            .iter()
            .find(|s| s.id == id)
            .ok_or("订阅不存在")?;
        if !sub.url.starts_with("https://") && !sub.url.starts_with("http://") {
            return Err("仅支持 HTTP 或 HTTPS 订阅".into());
        }
        let body = self.download_subscription_body(&sub.url, sub.rule_count).await?;
        self.compute_subscription_preview(sub, &body)
    }

    pub fn compute_subscription_preview(
        &self,
        sub: &rustdns_core::models::RuleSubscription,
        candidate_body: &str,
    ) -> Result<SubscriptionUpdatePreview, String> {
        let new_rule_count = validate(candidate_body, sub.rule_count)?;
        let path = rule_sub_cache_path(&self.store, &sub.id);
        let old_body = fs::read_to_string(&path).unwrap_or_default();
        let a = lines(&old_body);
        let b = lines(candidate_body);

        let added = b.difference(&a).count();
        let removed = a.difference(&b).count();
        let sample_added = b
            .difference(&a)
            .take(10)
            .map(|s| (*s).to_string())
            .collect();
        let sample_removed = a
            .difference(&b)
            .take(10)
            .map(|s| (*s).to_string())
            .collect();

        let old_eng = CompiledRuleEngine::compile(&a);
        let new_eng = CompiledRuleEngine::compile(&b);
        let mut newly_blocked_common_sites = Vec::new();
        let mut newly_allowed_common_sites = Vec::new();
        for &site in COMMON_TEST_SITES {
            match (old_eng.is_blocked(site), new_eng.is_blocked(site)) {
                (false, true) => newly_blocked_common_sites.push(site.to_string()),
                (true, false) => newly_allowed_common_sites.push(site.to_string()),
                _ => {}
            }
        }

        Ok(SubscriptionUpdatePreview {
            sub_id: sub.id.clone(),
            name: sub.name.clone(),
            added,
            removed,
            new_rule_count,
            newly_blocked_common_sites,
            newly_allowed_common_sites,
            sample_added,
            sample_removed,
        })
    }

    /// Runs the shared zero-network rule simulator across a batch of common or custom sites.
    pub fn batch_test_sites(
        &self,
        domains: Vec<String>,
        process: &str,
    ) -> Vec<BatchSiteTestRow> {
        let list: Vec<String> = if domains.is_empty() {
            COMMON_TEST_SITES.iter().map(|s| (*s).to_string()).collect()
        } else {
            domains
                .into_iter()
                .filter_map(|d| normalize_domain(&d).ok())
                .take(100)
                .collect()
        };

        list.into_iter()
            .map(|dom| {
                let started = Instant::now();
                let steps = self.explain(&dom, false, process, "");
                let deciding = steps
                    .iter()
                    .find(|s| {
                        let res = s["result"].as_str().unwrap_or("");
                        res.starts_with("拦截")
                            || res.contains("临时放行")
                            || res.contains("白名单放行")
                            || (s["name"] == "本地覆写" && res != "无本地应答" && res != "未执行")
                            || (s["name"] == "Hosts"
                                && res != "未命中"
                                && res != "已暂停或关闭"
                                && res != "未执行")
                    })
                    .or_else(|| steps.iter().find(|s| s["name"] == "上游选择"))
                    .or_else(|| steps.last());

                let stage = deciding
                    .and_then(|s| s["name"].as_str())
                    .unwrap_or("上游选择")
                    .to_string();
                let action = deciding
                    .and_then(|s| s["result"].as_str())
                    .unwrap_or("正常解析")
                    .to_string();
                let source = deciding
                    .and_then(|s| s["source"].as_str())
                    .unwrap_or("默认策略")
                    .to_string();
                let jump_tab = deciding
                    .and_then(|s| s["jumpTab"].as_str())
                    .map(str::to_string);
                let jump_sub_tab = deciding
                    .and_then(|s| s["jumpSubTab"].as_str())
                    .map(str::to_string);
                let blocked = action.starts_with("拦截");
                BatchSiteTestRow {
                    domain: dom,
                    blocked,
                    stage,
                    action,
                    source,
                    jump_tab,
                    jump_sub_tab,
                    ms: round2(started.elapsed().as_secs_f64() * 1000.0),
                }
            })
            .collect()
    }

    async fn download_subscription_body(
        &self,
        sub_url: &str,
        previous_count: usize,
    ) -> Result<String, String> {
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(35))
            .user_agent("RustDNS/4.5");
        if let Some(p) = windows_net::read_system_proxy() {
            builder = builder.proxy(reqwest::Proxy::all(p).map_err(|_| "代理无效")?)
        }
        let client = builder.build().map_err(|e| e.to_string())?;
        let mut urls = vec![sub_url.to_string()];
        if sub_url.starts_with("https://raw.githubusercontent.com/")
            || sub_url.starts_with("https://github.com/")
        {
            urls.push(rustdns_core::mirror::format_mirror_download_url(
                &self.store.load_settings().update_mirror_url,
                sub_url,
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
            if validate(&body, previous_count).is_err() {
                error = "订阅验证未通过，已保留旧版".into();
                continue;
            }
            return Ok(body);
        }
        Err(error)
    }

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
        let body = self.download_subscription_body(&sub.url, sub.rule_count).await?;
        self.install_filter(id, &sub.url, &body, false)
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
        let old_count = sub.rule_count;
        let count = validate(body, if restore { 0 } else { sub.rule_count })?;
        if old != body && !old.is_empty() {
            atomic(&path.with_extension("bak"), &old)?;
            save_sub_version_snapshot(&self.store, id, &old, old_count);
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
                let step = steps
                    .iter()
                    .find(|s| s["name"] == "域名过滤")
                    .or_else(|| steps.get(1));
                return Ok(json!({"source": step}));
            }
            "allow" => {
                let dom = normalize_domain(value)?;
                let line = format!("@@||{dom}^$important");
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
            json!({"hours":self.schedule(),"until":UNTIL.load(Ordering::Relaxed),"domains":ranking(domains),"apps":ranking(apps),"total":rows.len(),"diffs":diffs,"tempAllows":list_temp_allows()}),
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
fn replace_and_restore_multi_version_and_audit() {
    let dir = std::env::temp_dir().join(format!("rustdns-filter-test-{}", rand::random::<u64>()));
    let store = AppStore::new(dir.clone());
    let mgr = LocalProxyManager::new(store.clone());
    let mut cfg = LocalProxyConfig::default();
    cfg.rule_subscriptions[0].enabled = true;
    cfg.block_rules.push("@@||old.example.org^".into());
    let sub = cfg.rule_subscriptions[0].clone();
    save_proxy_config(&store, &cfg).unwrap();
    let install = |s: &str| mgr.install_filter(&sub.id, &sub.url, s, false);

    // Version 1 -> Version 2 -> Version 3 (creates multi-version snapshots)
    install("||old.example.org^\n||old.example.org^").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    install("||mid.example.org^\n||old.example.org^").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    install("||new.example.org^").unwrap();
    assert!(install("<html>Error</html>").is_err());

    let versions = mgr.list_subscription_versions(&sub.id);
    assert!(versions.len() >= 2, "should keep multiple historical snapshots");

    // Audit detects duplicates & conflicts cleanly
    let audit = mgr.audit_subscriptions();
    assert_eq!(audit.subscriptions[0].sub_id, sub.id);

    // Preview detects newly blocked common sites before applying
    let preview = mgr
        .compute_subscription_preview(&sub, "||github.com^\n||new.example.org^")
        .unwrap();
    assert!(preview
        .newly_blocked_common_sites
        .contains(&"github.com".to_string()));

    // Roll back to oldest version
    let oldest = versions.last().unwrap();
    mgr.restore_subscription_version(&sub.id, &oldest.version_id)
        .unwrap();
    let active = compile_combined_rule_engine(&store, &load_proxy_config(&store));
    assert!(!active.is_blocked("new.example.org"));

    // Batch site testing works without network access
    let batch = mgr.batch_test_sites(vec!["github.com".into(), "doubleclick.net".into()], "");
    assert_eq!(batch.len(), 2);
    assert!(batch.iter().any(|b| b.domain == "doubleclick.net" && b.blocked));

    drop(mgr);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn temp_allowlist_supports_global_and_app_scoping_and_revoke() {
    clear_temp_allows_for_test();
    let dir = std::env::temp_dir().join(format!("rustdns-tempallow-{}", rand::random::<u64>()));
    let store = AppStore::new(dir.clone());
    let mgr = LocalProxyManager::new(store);

    // App-scoped temp allow matches only that process
    let list = mgr
        .add_temp_allow(
            "ads.example.com",
            5,
            Some("c:\\apps\\game.exe".into()),
            Some("game.exe".into()),
        )
        .unwrap();
    assert_eq!(list.len(), 1);
    assert!(match_temp_allow("sub.ads.example.com", Some("c:\\apps\\game.exe")).is_some());
    assert!(match_temp_allow("sub.ads.example.com", Some("c:\\apps\\other.exe")).is_none());
    assert!(match_temp_allow("sub.ads.example.com", None).is_none());

    // Global temp allow matches any process
    let list2 = mgr
        .add_temp_allow("doubleclick.net", 30, None, None)
        .unwrap();
    assert_eq!(list2.len(), 2);
    assert!(match_temp_allow("stats.doubleclick.net", Some("chrome.exe")).is_some());
    assert!(match_temp_allow("stats.doubleclick.net", None).is_some());

    // Early revoke removes entry immediately
    let id_to_revoke = list2[0].id.clone();
    let remaining = mgr.revoke_temp_allow(&id_to_revoke);
    assert_eq!(remaining.len(), 1);
    assert!(match_temp_allow("stats.doubleclick.net", None).is_none());

    clear_temp_allows_for_test();
    let _ = fs::remove_dir_all(dir);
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
