use arc_swap::ArcSwapOption;
use chrono::{Datelike, Local, Timelike, Utc};
use rhai::{Array, Dynamic, Engine, Map, Scope, AST};
use rustdns_core::presets::AppStore;
use rustdns_win::windows_net;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_RECENT_EVENTS: usize = 30;
const WEBHOOK_COOLDOWN_SECS: u64 = 30;
const HOOK_MAX_OPERATIONS: u64 = 5_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HookStage {
    Pre,
    Post,
    Both,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HookScript {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub stage: HookStage,
    pub code: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct HooksConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default)]
    pub scripts: Vec<HookScript>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HookRuntimeEvent {
    pub timestamp: String,
    pub script_name: String,
    pub stage: String,
    pub domain: String,
    pub outcome: String,
    pub is_error: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HooksStatusSnapshot {
    pub enabled: bool,
    pub active_scripts: usize,
    pub total_scripts: usize,
    pub webhook_configured: bool,
    pub pre_hits: u64,
    pub post_hits: u64,
    pub errors: u64,
    pub webhooks_sent: u64,
    pub recent_events: Vec<HookRuntimeEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HookTestInput {
    pub code: String,
    pub stage: HookStage,
    pub domain: String,
    pub qtype: String,
    #[serde(default)]
    pub process: String,
    #[serde(default)]
    pub rcode: String,
    #[serde(default)]
    pub upstream: String,
    #[serde(default)]
    pub ips: Vec<String>,
    pub hour: Option<i64>,
    pub weekday: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HookTestResult {
    pub ok: bool,
    pub elapsed_us: u64,
    pub stage: String,
    pub action: String,
    pub upstream: Option<String>,
    pub redirect_ip: Option<String>,
    pub override_ttl: Option<u32>,
    pub tag: Option<String>,
    pub webhook_event: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreHookAction {
    Allow,
    Block,
    NoData,
    Redirect(IpAddr, u32),
}

#[derive(Debug, Clone)]
pub struct PreHookDecision {
    pub action: PreHookAction,
    pub upstream_preset_id: Option<String>,
    pub tag: Option<String>,
    pub webhook_event: Option<String>,
    pub script_name: String,
}

#[derive(Debug, Clone)]
pub struct PostHookDecision {
    pub override_ttl: Option<u32>,
    pub block: bool,
    pub tag: Option<String>,
    pub webhook_event: Option<String>,
    pub script_name: String,
}

struct CompiledScript {
    name: String,
    stage: HookStage,
    ast: AST,
    has_on_request: bool,
    has_on_response: bool,
}

struct CompiledHookRuntime {
    engine: Engine,
    scripts: Vec<CompiledScript>,
    webhook_url: Option<String>,
}

struct HookMetrics {
    pre_hits: AtomicU64,
    post_hits: AtomicU64,
    errors: AtomicU64,
    webhooks_sent: AtomicU64,
    recent_events: Mutex<VecDeque<HookRuntimeEvent>>,
    webhook_cooldown: Mutex<HashMap<String, Instant>>,
}

impl Default for HookMetrics {
    fn default() -> Self {
        Self {
            pre_hits: AtomicU64::new(0),
            post_hits: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            webhooks_sent: AtomicU64::new(0),
            recent_events: Mutex::new(VecDeque::with_capacity(MAX_RECENT_EVENTS)),
            webhook_cooldown: Mutex::new(HashMap::new()),
        }
    }
}

static HOOKS: ArcSwapOption<CompiledHookRuntime> = ArcSwapOption::const_empty();
static METRICS: OnceLock<HookMetrics> = OnceLock::new();

fn metrics() -> &'static HookMetrics {
    METRICS.get_or_init(HookMetrics::default)
}

fn push_event(script_name: &str, stage: &str, domain: &str, outcome: String, is_error: bool) {
    if let Ok(mut guard) = metrics().recent_events.lock() {
        if guard.len() >= MAX_RECENT_EVENTS {
            guard.pop_front();
        }
        guard.push_back(HookRuntimeEvent {
            timestamp: Utc::now().to_rfc3339(),
            script_name: script_name.to_string(),
            stage: stage.to_string(),
            domain: domain.to_string(),
            outcome,
            is_error,
        });
    }
}

pub fn hooks_config_path(store: &AppStore) -> PathBuf {
    store.base_dir.join("hooks.json")
}

pub fn load_hooks_config(store: &AppStore) -> HooksConfig {
    fs::read_to_string(hooks_config_path(store))
        .ok()
        .and_then(|s| serde_json::from_str::<HooksConfig>(&s).ok())
        .unwrap_or_default()
}

pub fn save_hooks_config(store: &AppStore, cfg: &HooksConfig) -> Result<HooksConfig, String> {
    fs::create_dir_all(&store.base_dir).map_err(|e| format!("无法创建配置目录: {}", e))?;
    // Validate compilation whenever enabled or scripts exist so broken scripts are caught immediately
    compile_runtime_checked(cfg)?;
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("序列化脚本钩子配置失败: {}", e))?;
    let path = hooks_config_path(store);
    let tmp = path.with_extension(format!("{}.tmp", rand::random::<u64>()));
    fs::write(&tmp, json)
        .and_then(|_| fs::rename(&tmp, &path))
        .map_err(|e| format!("保存脚本钩子配置失败: {}", e))?;
    apply_hooks_config(cfg)?;
    Ok(cfg.clone())
}

pub fn apply_hooks_config(cfg: &HooksConfig) -> Result<usize, String> {
    if !cfg.enabled {
        HOOKS.store(None);
        return Ok(0);
    }
    let runtime = compile_runtime_checked(cfg)?;
    let count = runtime.scripts.len();
    if count == 0 {
        HOOKS.store(None);
    } else {
        HOOKS.store(Some(Arc::new(runtime)));
    }
    Ok(count)
}

pub fn init_hooks_from_store(store: &AppStore) {
    let cfg = load_hooks_config(store);
    if cfg.enabled {
        let _ = apply_hooks_config(&cfg);
    } else {
        HOOKS.store(None);
    }
}

pub fn get_hooks_status(store: &AppStore) -> HooksStatusSnapshot {
    let cfg = load_hooks_config(store);
    let active = HOOKS
        .load()
        .as_ref()
        .map(|rt| rt.scripts.len())
        .unwrap_or(0);
    let m = metrics();
    let recent_events = m
        .recent_events
        .lock()
        .map(|g| g.iter().rev().cloned().collect())
        .unwrap_or_default();
    HooksStatusSnapshot {
        enabled: cfg.enabled,
        active_scripts: active,
        total_scripts: cfg.scripts.len(),
        webhook_configured: !cfg.webhook_url.trim().is_empty(),
        pre_hits: m.pre_hits.load(Ordering::Relaxed),
        post_hits: m.post_hits.load(Ordering::Relaxed),
        errors: m.errors.load(Ordering::Relaxed),
        webhooks_sent: m.webhooks_sent.load(Ordering::Relaxed),
        recent_events,
    }
}

pub fn domain_matches_pattern(domain: &str, pattern: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let p = pattern
        .trim()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if d.is_empty() || p.is_empty() {
        return false;
    }
    d == p || (d.len() > p.len() && d.ends_with(&p) && d.as_bytes()[d.len() - p.len() - 1] == b'.')
}

pub fn hour_in_range(hour: i64, start_hour: i64, end_hour: i64) -> bool {
    let h = hour.rem_euclid(24);
    let s = start_hour.rem_euclid(24);
    let e = end_hour.rem_euclid(24);
    if s == e {
        return true;
    }
    if s < e {
        h >= s && h < e
    } else {
        // Overnight window, e.g. 23 -> 7
        h >= s || h < e
    }
}

fn build_sandbox_engine() -> Engine {
    let mut engine = Engine::new();
    engine.set_max_operations(HOOK_MAX_OPERATIONS);
    engine.set_max_call_levels(8);
    engine.set_max_expr_depths(32, 16);
    engine.set_max_string_size(4096);
    engine.set_max_array_size(64);
    engine.set_max_map_size(64);
    engine.set_allow_loop_expressions(false);

    engine.register_fn("domain_matches", |domain: &str, pattern: &str| -> bool {
        domain_matches_pattern(domain, pattern)
    });
    engine.register_fn("in_time_range", |start_hour: i64, end_hour: i64| -> bool {
        let h = Local::now().hour() as i64;
        hour_in_range(h, start_hour, end_hour)
    });
    engine.register_fn(
        "hour_in_range",
        |hour: i64, start_hour: i64, end_hour: i64| -> bool {
            hour_in_range(hour, start_hour, end_hour)
        },
    );
    engine.register_fn("local_hour", || -> i64 { Local::now().hour() as i64 });
    engine.register_fn("local_weekday", || -> i64 {
        Local::now().weekday().number_from_monday() as i64
    });
    engine.register_fn("has_ip_prefix", |ips: Array, prefix: &str| -> bool {
        ips.iter().any(|v| {
            v.clone()
                .into_string()
                .map(|s| s.starts_with(prefix))
                .unwrap_or(false)
        })
    });
    engine
}

fn compile_runtime_checked(cfg: &HooksConfig) -> Result<CompiledHookRuntime, String> {
    let engine = build_sandbox_engine();
    let mut compiled = Vec::new();
    for s in &cfg.scripts {
        if !s.enabled {
            continue;
        }
        let ast = engine
            .compile(&s.code)
            .map_err(|e| format!("脚本「{}」编译失败: {}", s.name, e))?;
        let has_on_request = ast
            .iter_functions()
            .any(|f| f.name == "on_request" && f.params.len() == 1);
        let has_on_response = ast
            .iter_functions()
            .any(|f| f.name == "on_response" && f.params.len() == 1);
        if matches!(s.stage, HookStage::Pre) && !has_on_request {
            return Err(format!("脚本「{}」设为请求前阶段，但缺少 fn on_request(ctx)", s.name));
        }
        if matches!(s.stage, HookStage::Post) && !has_on_response {
            return Err(format!("脚本「{}」设为响应后阶段，但缺少 fn on_response(ctx)", s.name));
        }
        if matches!(s.stage, HookStage::Both) && !has_on_request && !has_on_response {
            return Err(format!(
                "脚本「{}」需至少定义 fn on_request(ctx) 或 fn on_response(ctx)",
                s.name
            ));
        }
        compiled.push(CompiledScript {
            name: s.name.clone(),
            stage: s.stage,
            ast,
            has_on_request,
            has_on_response,
        });
    }
    let webhook_url = {
        let u = cfg.webhook_url.trim();
        if u.is_empty() {
            None
        } else if u.starts_with("https://") || u.starts_with("http://") {
            Some(u.to_string())
        } else {
            return Err("Webhook URL 必须以 http:// 或 https:// 开头".to_string());
        }
    };
    Ok(CompiledHookRuntime {
        engine,
        scripts: compiled,
        webhook_url,
    })
}

fn map_str(map: &Map, key: &str) -> Option<String> {
    map.get(key)
        .and_then(|v| v.clone().into_string().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn map_i64(map: &Map, key: &str) -> Option<i64> {
    map.get(key).and_then(|v| v.as_int().ok())
}

fn map_bool(map: &Map, key: &str) -> bool {
    map.get(key).and_then(|v| v.as_bool().ok()).unwrap_or(false)
}

fn parse_pre_result(script_name: &str, ret: Dynamic) -> Option<PreHookDecision> {
    let map = ret.try_cast::<Map>()?;
    let action_str = map_str(&map, "action")
        .unwrap_or_else(|| "allow".to_string())
        .to_ascii_lowercase();
    let ttl = map_i64(&map, "ttl").unwrap_or(60).clamp(5, 86_400) as u32;
    let action = match action_str.as_str() {
        "block" => PreHookAction::Block,
        "nodata" => PreHookAction::NoData,
        "redirect" => {
            let ip = map_str(&map, "ip").and_then(|s| s.parse::<IpAddr>().ok())?;
            PreHookAction::Redirect(ip, ttl)
        }
        _ => PreHookAction::Allow,
    };
    let upstream_preset_id = map_str(&map, "upstream");
    let tag = map_str(&map, "tag");
    let webhook_event = map_str(&map, "webhook_event");

    if action == PreHookAction::Allow
        && upstream_preset_id.is_none()
        && tag.is_none()
        && webhook_event.is_none()
    {
        return None;
    }

    Some(PreHookDecision {
        action,
        upstream_preset_id,
        tag,
        webhook_event,
        script_name: script_name.to_string(),
    })
}

fn parse_post_result(script_name: &str, ret: Dynamic) -> Option<PostHookDecision> {
    let map = ret.try_cast::<Map>()?;
    let override_ttl = map_i64(&map, "ttl").map(|t| t.clamp(5, 86_400) as u32);
    let block = map_bool(&map, "block")
        || map_str(&map, "action")
            .map(|a| a.eq_ignore_ascii_case("block"))
            .unwrap_or(false);
    let tag = map_str(&map, "tag");
    let webhook_event = map_str(&map, "webhook_event");

    if override_ttl.is_none() && !block && tag.is_none() && webhook_event.is_none() {
        return None;
    }

    Some(PostHookDecision {
        override_ttl,
        block,
        tag,
        webhook_event,
        script_name: script_name.to_string(),
    })
}

fn dispatch_webhook_async(
    webhook_url: Option<&str>,
    script_name: &str,
    stage: &str,
    domain: &str,
    process: &str,
    event_msg: &str,
) {
    let Some(url) = webhook_url.map(str::trim).filter(|u| !u.is_empty()) else {
        return;
    };
    let dedup_key = format!("{}|{}|{}", script_name, domain, event_msg);
    let now = Instant::now();
    {
        let Ok(mut guard) = metrics().webhook_cooldown.lock() else {
            return;
        };
        if let Some(prev) = guard.get(&dedup_key) {
            if now.duration_since(*prev) < Duration::from_secs(WEBHOOK_COOLDOWN_SECS) {
                return;
            }
        }
        if guard.len() > 256 {
            guard.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(WEBHOOK_COOLDOWN_SECS));
        }
        guard.insert(dedup_key, now);
    }

    let url = url.to_string();
    let payload = serde_json::json!({
        "source": "RustDNS-Hook",
        "timestamp": Utc::now().to_rfc3339(),
        "script": script_name,
        "stage": stage,
        "domain": domain,
        "process": process,
        "event": event_msg,
    });
    tokio::spawn(async move {
        let mut builder = reqwest::Client::builder()
            .user_agent("RustDNS-Hook/4.0")
            .timeout(Duration::from_secs(6));
        if let Some(proxy) = windows_net::read_system_proxy() {
            if let Ok(p) = reqwest::Proxy::all(&proxy) {
                builder = builder.proxy(p);
            }
        }
        if let Ok(client) = builder.build() {
            if let Ok(resp) = client.post(&url).json(&payload).send().await {
                if resp.status().is_success() {
                    metrics().webhooks_sent.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });
}

/// Fast-path pre-request hook evaluation. Single atomic load when hooks are disabled.
pub fn run_pre_request(
    domain: &str,
    qtype: &str,
    process: &str,
    is_tcp: bool,
) -> Option<PreHookDecision> {
    let guard = HOOKS.load();
    let rt = guard.as_ref()?;
    let now = Local::now();
    let mut ctx = Map::new();
    ctx.insert("domain".into(), Dynamic::from(domain.to_string()));
    ctx.insert("qtype".into(), Dynamic::from(qtype.to_string()));
    ctx.insert("process".into(), Dynamic::from(process.to_string()));
    ctx.insert("is_tcp".into(), Dynamic::from(is_tcp));
    ctx.insert("hour".into(), Dynamic::from(now.hour() as i64));
    ctx.insert(
        "weekday".into(),
        Dynamic::from(now.weekday().number_from_monday() as i64),
    );

    for script in &rt.scripts {
        if !script.has_on_request || matches!(script.stage, HookStage::Post) {
            continue;
        }
        let mut scope = Scope::new();
        match rt
            .engine
            .call_fn::<Dynamic>(&mut scope, &script.ast, "on_request", (ctx.clone(),))
        {
            Ok(ret) => {
                if let Some(dec) = parse_pre_result(&script.name, ret) {
                    metrics().pre_hits.fetch_add(1, Ordering::Relaxed);
                    if let Some(ref msg) = dec.webhook_event {
                        dispatch_webhook_async(
                            rt.webhook_url.as_deref(),
                            &script.name,
                            "pre",
                            domain,
                            process,
                            msg,
                        );
                    }
                    let summary = format!(
                        "{:?}{}",
                        dec.action,
                        dec.upstream_preset_id
                            .as_deref()
                            .map(|u| format!(" · upstream={}", u))
                            .unwrap_or_default()
                    );
                    push_event(&script.name, "pre", domain, summary, false);
                    return Some(dec);
                }
            }
            Err(e) => {
                metrics().errors.fetch_add(1, Ordering::Relaxed);
                push_event(&script.name, "pre", domain, format!("执行异常: {}", e), true);
            }
        }
    }
    None
}

/// Fast-path post-response hook evaluation. Single atomic load when hooks are disabled.
pub fn run_post_response(
    domain: &str,
    qtype: &str,
    process: &str,
    rcode: &str,
    upstream: &str,
    ips: &[String],
) -> Option<PostHookDecision> {
    let guard = HOOKS.load();
    let rt = guard.as_ref()?;
    let now = Local::now();
    let mut ctx = Map::new();
    ctx.insert("domain".into(), Dynamic::from(domain.to_string()));
    ctx.insert("qtype".into(), Dynamic::from(qtype.to_string()));
    ctx.insert("process".into(), Dynamic::from(process.to_string()));
    ctx.insert("rcode".into(), Dynamic::from(rcode.to_string()));
    ctx.insert("upstream".into(), Dynamic::from(upstream.to_string()));
    let ip_arr: Array = ips.iter().cloned().map(Dynamic::from).collect();
    ctx.insert("ips".into(), Dynamic::from(ip_arr));
    ctx.insert("hour".into(), Dynamic::from(now.hour() as i64));
    ctx.insert(
        "weekday".into(),
        Dynamic::from(now.weekday().number_from_monday() as i64),
    );

    for script in &rt.scripts {
        if !script.has_on_response || matches!(script.stage, HookStage::Pre) {
            continue;
        }
        let mut scope = Scope::new();
        match rt
            .engine
            .call_fn::<Dynamic>(&mut scope, &script.ast, "on_response", (ctx.clone(),))
        {
            Ok(ret) => {
                if let Some(dec) = parse_post_result(&script.name, ret) {
                    metrics().post_hits.fetch_add(1, Ordering::Relaxed);
                    if let Some(ref msg) = dec.webhook_event {
                        dispatch_webhook_async(
                            rt.webhook_url.as_deref(),
                            &script.name,
                            "post",
                            domain,
                            process,
                            msg,
                        );
                    }
                    let summary = if dec.block {
                        "block".to_string()
                    } else if let Some(ttl) = dec.override_ttl {
                        format!("ttl={}s", ttl)
                    } else {
                        dec.tag.clone().unwrap_or_else(|| "tag/webhook".to_string())
                    };
                    push_event(&script.name, "post", domain, summary, false);
                    return Some(dec);
                }
            }
            Err(e) => {
                metrics().errors.fetch_add(1, Ordering::Relaxed);
                push_event(&script.name, "post", domain, format!("执行异常: {}", e), true);
            }
        }
    }
    None
}

/// Pure sandbox dry-run for UI script editor and rollback safety drill.
pub fn test_hook_script(input: &HookTestInput) -> HookTestResult {
    let started = Instant::now();
    let engine = build_sandbox_engine();
    let ast = match engine.compile(&input.code) {
        Ok(a) => a,
        Err(e) => {
            return HookTestResult {
                ok: false,
                elapsed_us: started.elapsed().as_micros() as u64,
                stage: format!("{:?}", input.stage).to_lowercase(),
                action: "error".to_string(),
                upstream: None,
                redirect_ip: None,
                override_ttl: None,
                tag: None,
                webhook_event: None,
                error: Some(format!("语法编译错误: {}", e)),
            };
        }
    };

    let now = Local::now();
    let hour = input.hour.unwrap_or_else(|| now.hour() as i64);
    let weekday = input
        .weekday
        .unwrap_or_else(|| now.weekday().number_from_monday() as i64);

    let mut ctx = Map::new();
    ctx.insert("domain".into(), Dynamic::from(input.domain.clone()));
    ctx.insert("qtype".into(), Dynamic::from(input.qtype.clone()));
    ctx.insert("process".into(), Dynamic::from(input.process.clone()));
    ctx.insert("is_tcp".into(), Dynamic::from(false));
    ctx.insert("rcode".into(), Dynamic::from(if input.rcode.is_empty() { "NOERROR".to_string() } else { input.rcode.clone() }));
    ctx.insert("upstream".into(), Dynamic::from(input.upstream.clone()));
    let ip_arr: Array = input.ips.iter().cloned().map(Dynamic::from).collect();
    ctx.insert("ips".into(), Dynamic::from(ip_arr));
    ctx.insert("hour".into(), Dynamic::from(hour));
    ctx.insert("weekday".into(), Dynamic::from(weekday));

    let run_post = matches!(input.stage, HookStage::Post)
        || (matches!(input.stage, HookStage::Both)
            && !ast.iter_functions().any(|f| f.name == "on_request")
            && ast.iter_functions().any(|f| f.name == "on_response"));

    let fn_name = if run_post { "on_response" } else { "on_request" };
    let mut scope = Scope::new();
    match engine.call_fn::<Dynamic>(&mut scope, &ast, fn_name, (ctx,)) {
        Ok(ret) => {
            let elapsed_us = started.elapsed().as_micros() as u64;
            if run_post {
                if let Some(dec) = parse_post_result("sandbox", ret) {
                    HookTestResult {
                        ok: true,
                        elapsed_us,
                        stage: "post".to_string(),
                        action: if dec.block { "block" } else { "modify" }.to_string(),
                        upstream: None,
                        redirect_ip: None,
                        override_ttl: dec.override_ttl,
                        tag: dec.tag,
                        webhook_event: dec.webhook_event,
                        error: None,
                    }
                } else {
                    HookTestResult {
                        ok: true,
                        elapsed_us,
                        stage: "post".to_string(),
                        action: "passthrough".to_string(),
                        upstream: None,
                        redirect_ip: None,
                        override_ttl: None,
                        tag: None,
                        webhook_event: None,
                        error: None,
                    }
                }
            } else if let Some(dec) = parse_pre_result("sandbox", ret) {
                let (action, redirect_ip, override_ttl) = match dec.action {
                    PreHookAction::Allow => ("allow".to_string(), None, None),
                    PreHookAction::Block => ("block".to_string(), None, None),
                    PreHookAction::NoData => ("nodata".to_string(), None, None),
                    PreHookAction::Redirect(ip, ttl) => {
                        ("redirect".to_string(), Some(ip.to_string()), Some(ttl))
                    }
                };
                HookTestResult {
                    ok: true,
                    elapsed_us,
                    stage: "pre".to_string(),
                    action,
                    upstream: dec.upstream_preset_id,
                    redirect_ip,
                    override_ttl,
                    tag: dec.tag,
                    webhook_event: dec.webhook_event,
                    error: None,
                }
            } else {
                HookTestResult {
                    ok: true,
                    elapsed_us,
                    stage: "pre".to_string(),
                    action: "passthrough".to_string(),
                    upstream: None,
                    redirect_ip: None,
                    override_ttl: None,
                    tag: None,
                    webhook_event: None,
                    error: None,
                }
            }
        }
        Err(e) => HookTestResult {
            ok: false,
            elapsed_us: started.elapsed().as_micros() as u64,
            stage: if run_post { "post" } else { "pre" }.to_string(),
            action: "error".to_string(),
            upstream: None,
            redirect_ip: None,
            override_ttl: None,
            tag: None,
            webhook_event: None,
            error: Some(format!("运行时错误: {}", e)),
        },
    }
}

pub fn builtin_hook_examples() -> Vec<HookScript> {
    let now = Utc::now().to_rfc3339();
    vec![
        HookScript {
            id: "example-night-doh".to_string(),
            name: "分时段策略（夜间切加密上游）".to_string(),
            enabled: false,
            stage: HookStage::Pre,
            description: "23:00-07:00 夜间时段将视频/社媒域名切至阿里 DoH，其余时间保持默认路由".to_string(),
            updated_at: now.clone(),
            code: r#"// 请求前钩子：按时段动态切换上游预设
fn on_request(ctx) {
    if hour_in_range(ctx.hour, 23, 7) && domain_matches(ctx.domain, "bilibili.com") {
        return #{
            action: "allow",
            upstream: "builtin-doh-ali",
            tag: "夜间DoH"
        };
    }
    #{}
}"#.to_string(),
        },
        HookScript {
            id: "example-dev-ttl".to_string(),
            name: "开发域名动态延长 TTL".to_string(),
            enabled: false,
            stage: HookStage::Post,
            description: "将 GitHub / npm / crates.io 正常响应 TTL 延长至 600 秒，减少高频构建重复查询".to_string(),
            updated_at: now.clone(),
            code: r#"// 响应后钩子：动态改写成功应答 TTL
fn on_response(ctx) {
    if ctx.rcode == "NOERROR" && (
        domain_matches(ctx.domain, "github.com") ||
        domain_matches(ctx.domain, "npmjs.org") ||
        domain_matches(ctx.domain, "crates.io")
    ) {
        return #{
            ttl: 600,
            tag: "开发长TTL"
        };
    }
    #{}
}"#.to_string(),
        },
        HookScript {
            id: "example-webhook-watch".to_string(),
            name: "特定域名命中推送自动化 Webhook".to_string(),
            enabled: false,
            stage: HookStage::Post,
            description: "当指定内部或高敏域名解析完成时，异步推送事件到外部自动化 Webhook（带 30 秒去重冷却）".to_string(),
            updated_at: now,
            code: r#"// 响应后钩子：命中后异步推送事件到外部自动化系统
fn on_response(ctx) {
    if domain_matches(ctx.domain, "api.github.com") && has_ip_prefix(ctx.ips, "140.82.") {
        return #{
            tag: "已上报",
            webhook_event: "检测到 " + ctx.process + " 访问 " + ctx.domain
        };
    }
    #{}
}"#.to_string(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_and_time_helpers_work() {
        assert!(domain_matches_pattern("api.github.com", "github.com"));
        assert!(domain_matches_pattern("github.com.", "*.github.com"));
        assert!(!domain_matches_pattern("evilgithub.com", "github.com"));

        assert!(hour_in_range(23, 23, 7));
        assert!(hour_in_range(3, 23, 7));
        assert!(!hour_in_range(12, 23, 7));
        assert!(hour_in_range(10, 9, 18));
        assert!(!hour_in_range(19, 9, 18));
    }

    #[test]
    fn sandbox_pre_hook_overrides_upstream_and_blocks() {
        let code = r#"
fn on_request(ctx) {
    if domain_matches(ctx.domain, "ads.test") {
        return #{ action: "block", tag: "脚本拦截" };
    }
    if domain_matches(ctx.domain, "github.com") {
        return #{ action: "allow", upstream: "builtin-doh-cloudflare", tag: "开发直达" };
    }
    #{}
}
"#;
        let blocked = test_hook_script(&HookTestInput {
            code: code.to_string(),
            stage: HookStage::Pre,
            domain: "track.ads.test".to_string(),
            qtype: "A".to_string(),
            process: "chrome.exe".to_string(),
            rcode: String::new(),
            upstream: String::new(),
            ips: vec![],
            hour: Some(14),
            weekday: Some(2),
        });
        assert!(blocked.ok);
        assert_eq!(blocked.action, "block");
        assert_eq!(blocked.tag.as_deref(), Some("脚本拦截"));

        let routed = test_hook_script(&HookTestInput {
            code: code.to_string(),
            stage: HookStage::Pre,
            domain: "api.github.com".to_string(),
            qtype: "A".to_string(),
            process: "git.exe".to_string(),
            rcode: String::new(),
            upstream: String::new(),
            ips: vec![],
            hour: Some(14),
            weekday: Some(2),
        });
        assert!(routed.ok);
        assert_eq!(routed.upstream.as_deref(), Some("builtin-doh-cloudflare"));
    }

    #[test]
    fn sandbox_post_hook_rewrites_ttl_and_stops_infinite_loop() {
        let post = test_hook_script(&HookTestInput {
            code: r#"
fn on_response(ctx) {
    if ctx.rcode == "NOERROR" && has_ip_prefix(ctx.ips, "140.82.") {
        return #{ ttl: 600, tag: "TTL600", webhook_event: "hit" };
    }
    #{}
}
"#
            .to_string(),
            stage: HookStage::Post,
            domain: "github.com".to_string(),
            qtype: "A".to_string(),
            process: "code.exe".to_string(),
            rcode: "NOERROR".to_string(),
            upstream: "阿里 DoH".to_string(),
            ips: vec!["140.82.114.4".to_string()],
            hour: Some(10),
            weekday: Some(1),
        });
        assert!(post.ok);
        assert_eq!(post.override_ttl, Some(600));
        assert_eq!(post.webhook_event.as_deref(), Some("hit"));

        // Infinite loop must be killed by max_operations sandbox cap
        let dos = test_hook_script(&HookTestInput {
            code: "fn on_request(ctx) { loop { } }".to_string(),
            stage: HookStage::Pre,
            domain: "example.com".to_string(),
            qtype: "A".to_string(),
            process: String::new(),
            rcode: String::new(),
            upstream: String::new(),
            ips: vec![],
            hour: Some(10),
            weekday: Some(1),
        });
        assert!(!dos.ok);
        assert!(dos.error.is_some());
    }
}
