use chrono::{DateTime, Utc};
use maxminddb::geoip2::Asn;
pub(crate) use rustdns_wfp::{tcp, Geo, Session};
use rustdns_win::process_info::ProcessCache;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap},
    net::IpAddr,
    path::Path,
    sync::{Arc, Mutex},
};

pub const OBSERVATION_LIMITATION_NOTE: &str =
    "外联监测基于 Windows TCP 连接表快照（约 2.5 秒轮询）：极短生命周期 TCP 连接与无状态 UDP 流量可能未被快照捕获；未匹配到本地 DNS 代理记录的连接仅表示缺少 DNS 证据，不等同于确认绕过。";

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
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
    /// `"confirmed_rule_hit" | "dns_verified" | "dns_evidence_missing"`
    pub(crate) evidence_status: String,
    pub(crate) evidence_label: String,
    pub(crate) matched_rules: Vec<String>,
}

/// Serializable rule specification (stored for undo history and rule reconciliation).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuleSpec {
    pub id: String,
    pub path: String,
    pub target: String,
    pub enabled: bool,
    /// `"permanent" | "timed" | "until_exit"`
    pub mode: String,
    pub created_at: String,
    pub expires_at_ts: Option<i64>,
    pub duration_mins: Option<u32>,
    pub release_on_exit: bool,
    #[serde(default)]
    pub note: String,
}

/// View model returned to the UI for every managed firewall rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FwRuleView {
    pub id: String,
    pub path: String,
    pub app_name: String,
    pub target: String,
    pub target_label: String,
    pub enabled: bool,
    pub active_in_wfp: bool,
    pub filter_count: usize,
    pub mode: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub remaining_secs: Option<i64>,
    pub duration_mins: Option<u32>,
    pub release_on_exit: bool,
    pub effective_summary: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FwRulesState {
    pub rules: Vec<FwRuleView>,
    pub active_wfp_count: usize,
    pub can_undo: bool,
    pub undo_depth: usize,
    pub notice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FwRulePreview {
    pub valid: bool,
    pub error: Option<String>,
    pub path: String,
    pub app_name: String,
    pub target: String,
    pub target_label: String,
    pub range_count: usize,
    pub total_app_connections: usize,
    pub affected_connections: usize,
    pub sample_affected_endpoints: Vec<String>,
    pub impact_summary: String,
    pub observation_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppTimelineEntry {
    pub timestamp: String,
    /// `"dns_query" | "tcp_endpoint" | "rule_event"`
    pub kind: String,
    pub title: String,
    pub detail: String,
    /// `"confirmed_rule_hit" | "dns_verified" | "dns_evidence_missing" | "info"`
    pub evidence_status: String,
    pub evidence_label: String,
    pub latency_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FwAppTimeline {
    pub path: String,
    pub app_name: String,
    pub proxy_running: bool,
    pub active_rules: Vec<FwRuleView>,
    pub entries: Vec<AppTimelineEntry>,
    pub observation_note: String,
}

struct ActiveRuleEntry {
    spec: RuleSpec,
    nets: Vec<(IpAddr, u8)>,
    filter_count: usize,
    session: Option<Session>,
}

#[derive(Default)]
struct RuleRegistry {
    /// Keyed by `(path.to_lowercase(), target.to_uppercase())`
    entries: HashMap<(String, String), ActiveRuleEntry>,
    undo_stack: Vec<Vec<RuleSpec>>,
    watcher_running: bool,
    notice: String,
}

#[derive(Default)]
pub struct Firewall {
    strict: Mutex<Strict>,
    monitor: Mutex<Option<Arc<(Geo, ProcessCache)>>>,
    registry: Mutex<RuleRegistry>,
}

fn rule_key(path: &str, target: &str) -> (String, String) {
    (path.trim().to_ascii_lowercase(), target.trim().to_ascii_uppercase())
}

fn make_rule_id(path: &str, target: &str) -> String {
    let (p, t) = rule_key(path, target);
    format!("{p}|{t}")
}

fn exe_display_name(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path)
        .to_string()
}

fn format_target_label(target: &str) -> String {
    if target == "*" {
        "所有出站连接 (IPv4/IPv6)".into()
    } else if target.starts_with("AS") {
        format!("自治系统 {target}")
    } else if target.len() == 2 && target.bytes().all(|b| b.is_ascii_uppercase()) {
        format!("国家/地区 {target}")
    } else {
        format!("目标地址 {target}")
    }
}

pub fn ip_matches_nets(ip: IpAddr, nets: &[(IpAddr, u8)]) -> bool {
    if nets.is_empty() {
        return true;
    }
    for &(net, bits) in nets {
        match (ip, net) {
            (IpAddr::V4(v4), IpAddr::V4(n4)) => {
                let mask = if bits == 0 {
                    0
                } else {
                    u32::MAX.checked_shl(32 - bits as u32).unwrap_or(0)
                };
                if (u32::from(v4) & mask) == (u32::from(n4) & mask) {
                    return true;
                }
            }
            (IpAddr::V6(v6), IpAddr::V6(n6)) => {
                let mask = if bits == 0 {
                    0
                } else {
                    u128::MAX.checked_shl(128 - bits as u32).unwrap_or(0)
                };
                if (u128::from(v6) & mask) == (u128::from(n6) & mask) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

impl RuleRegistry {
    fn snapshot_specs(&self) -> Vec<RuleSpec> {
        let mut out: Vec<RuleSpec> = self.entries.values().map(|e| e.spec.clone()).collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    fn push_undo(&mut self) {
        let snap = self.snapshot_specs();
        if self.undo_stack.last() != Some(&snap) {
            self.undo_stack.push(snap);
            if self.undo_stack.len() > 10 {
                self.undo_stack.remove(0);
            }
        }
    }

    fn has_ephemeral_active_rules(&self) -> bool {
        self.entries.values().any(|e| {
            e.spec.enabled && (e.spec.expires_at_ts.is_some() || e.spec.release_on_exit)
        })
    }

    fn to_views(&self) -> Vec<FwRuleView> {
        let now_ts = Utc::now().timestamp();
        let mut views: Vec<FwRuleView> = self
            .entries
            .values()
            .map(|e| {
                let remaining = e
                    .spec
                    .expires_at_ts
                    .map(|exp| (exp - now_ts).max(0));
                let expires_at = e
                    .spec
                    .expires_at_ts
                    .and_then(|ts| DateTime::<Utc>::from_timestamp(ts, 0))
                    .map(|d| d.to_rfc3339());
                let active_in_wfp = e.session.is_some();
                let mode_desc = match e.spec.mode.as_str() {
                    "timed" => format!(
                        "限时 {} 分钟{}",
                        e.spec.duration_mins.unwrap_or(0),
                        remaining
                            .map(|s| format!("（剩余 {} 分 {} 秒）", s / 60, s % 60))
                            .unwrap_or_default()
                    ),
                    "until_exit" => "进程退出后自动解除".to_string(),
                    _ => "持久规则（本次拦截期间生效）".to_string(),
                };
                let effective_summary = if !e.spec.enabled {
                    format!("已停用（未挂载 WFP）· {}", format_target_label(&e.spec.target))
                } else if active_in_wfp {
                    format!(
                        "WFP 已生效（{} 条过滤）· {} · {}",
                        e.filter_count,
                        format_target_label(&e.spec.target),
                        mode_desc
                    )
                } else {
                    format!(
                        "仅保存（未提权/只读模式，未挂载 WFP）· {} · {}",
                        format_target_label(&e.spec.target),
                        mode_desc
                    )
                };
                FwRuleView {
                    id: e.spec.id.clone(),
                    path: e.spec.path.clone(),
                    app_name: exe_display_name(&e.spec.path),
                    target: e.spec.target.clone(),
                    target_label: format_target_label(&e.spec.target),
                    enabled: e.spec.enabled,
                    active_in_wfp,
                    filter_count: e.filter_count,
                    mode: e.spec.mode.clone(),
                    created_at: e.spec.created_at.clone(),
                    expires_at,
                    remaining_secs: remaining,
                    duration_mins: e.spec.duration_mins,
                    release_on_exit: e.spec.release_on_exit,
                    effective_summary,
                    note: e.spec.note.clone(),
                }
            })
            .collect();
        views.sort_by(|a, b| a.app_name.cmp(&b.app_name).then_with(|| a.target.cmp(&b.target)));
        views
    }

    fn state_snapshot(&self) -> FwRulesState {
        let rules = self.to_views();
        let active_wfp_count = rules.iter().filter(|r| r.active_in_wfp).count();
        FwRulesState {
            rules,
            active_wfp_count,
            can_undo: !self.undo_stack.is_empty(),
            undo_depth: self.undo_stack.len(),
            notice: self.notice.clone(),
        }
    }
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
        let rules = self
            .registry
            .lock()
            .map(|g| g.entries.values().filter(|e| e.session.is_some()).count())
            .unwrap_or(0);
        (
            loaded,
            rules + self.strict.lock().map(|s| s.apps.len()).unwrap_or_default(),
        )
    }

    pub fn release_idle_cache(&self) -> bool {
        let has_rules = self
            .registry
            .lock()
            .map(|g| g.entries.values().any(|e| e.session.is_some()))
            .unwrap_or(false);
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
    pub fn lookup_asn_info_ip(&self, ip_addr: IpAddr) -> Option<rustdns_netdiag::mtr::AsnInfo> {
        let monitor = self.monitor().ok()?;
        let db = &monitor.0;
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

    pub fn lookup_asn_info(&self, ip: std::net::Ipv4Addr) -> Option<rustdns_netdiag::mtr::AsnInfo> {
        self.lookup_asn_info_ip(IpAddr::V4(ip))
    }

    fn resolve_target_nets(&self, target: &str) -> Result<Vec<(IpAddr, u8)>, String> {
        if target == "*" {
            Ok(vec![])
        } else {
            self.monitor()?.0.ranges(target)
        }
    }

    fn ensure_ephemeral_watcher(self: &Arc<Self>, reg: &mut RuleRegistry) {
        if reg.watcher_running || !reg.has_ephemeral_active_rules() {
            return;
        }
        reg.watcher_running = true;
        let weak = Arc::downgrade(self);
        let _ = std::thread::Builder::new()
            .name("wfp-rule-timer".into())
            .spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(2));
                let Some(fw) = weak.upgrade() else { break };
                let running_procs = rustdns_netdiag::focus_mode::list_running_process_names().ok();
                let now_ts = Utc::now().timestamp();
                let Ok(mut reg) = fw.registry.lock() else { break };

                let mut released_msgs = Vec::new();
                let keys: Vec<(String, String)> = reg.entries.keys().cloned().collect();
                for key in keys {
                    let Some(entry) = reg.entries.get(&key) else {
                        continue;
                    };
                    if !entry.spec.enabled {
                        continue;
                    }
                    let expired = entry
                        .spec
                        .expires_at_ts
                        .is_some_and(|exp| now_ts >= exp);
                    let proc_exited = entry.spec.release_on_exit
                        && running_procs.as_ref().is_some_and(|procs| {
                            let app = exe_display_name(&entry.spec.path).to_ascii_lowercase();
                            !procs.iter().any(|p| p == &app)
                        });
                    if expired || proc_exited {
                        let app = exe_display_name(&entry.spec.path);
                        let tgt = entry.spec.target.clone();
                        reg.entries.remove(&key);
                        released_msgs.push(if expired {
                            format!("{app} → {tgt} 限时规则已到期自动解除")
                        } else {
                            format!("{app} 已退出，关联规则 ({tgt}) 已自动解除")
                        });
                    }
                }
                if !released_msgs.is_empty() {
                    reg.notice = released_msgs.join(" · ");
                }
                if !reg.has_ephemeral_active_rules() {
                    reg.watcher_running = false;
                    break;
                }
            });
    }

    /// Reconciles live WFP sessions to match a target `Vec<RuleSpec>` (used by Undo and Batch ops).
    pub fn apply_rule_specs(
        self: &Arc<Self>,
        specs: Vec<RuleSpec>,
        push_undo: bool,
        enforce_wfp: bool,
    ) -> Result<FwRulesState, String> {
        let mut reg = self.registry.lock().map_err(|e| e.to_string())?;
        if push_undo {
            reg.push_undo();
        }
        let mut next_entries: HashMap<(String, String), ActiveRuleEntry> = HashMap::new();
        let mut warnings = Vec::new();
        for spec in specs {
            let key = rule_key(&spec.path, &spec.target);
            if let Some(mut existing) = reg.entries.remove(&key) {
                existing.spec = spec.clone();
                if spec.enabled && enforce_wfp && crate::windows_net::is_admin() {
                    if existing.session.is_none() {
                        match Session::open(&spec.path, &existing.nets) {
                            Ok(s) => existing.session = Some(s),
                            Err(e) => warnings.push(format!("{}: {e}", exe_display_name(&spec.path))),
                        }
                    }
                } else {
                    existing.session = None;
                }
                next_entries.insert(key, existing);
            } else {
                let nets = self.resolve_target_nets(&spec.target)?;
                let filter_count = if nets.is_empty() { 2 } else { nets.len() };
                let session = if spec.enabled && enforce_wfp && crate::windows_net::is_admin() {
                    match Session::open(&spec.path, &nets) {
                        Ok(s) => Some(s),
                        Err(e) => {
                            warnings.push(format!("{}: {e}", exe_display_name(&spec.path)));
                            None
                        }
                    }
                } else {
                    None
                };
                next_entries.insert(
                    key,
                    ActiveRuleEntry {
                        spec,
                        nets,
                        filter_count,
                        session,
                    },
                );
            }
        }
        reg.entries = next_entries;
        reg.notice = warnings.join(" · ");
        self.ensure_ephemeral_watcher(&mut reg);
        Ok(reg.state_snapshot())
    }

    pub fn upsert_rule_internal(
        self: &Arc<Self>,
        path: String,
        target: String,
        enabled: bool,
        duration_mins: Option<u32>,
        release_on_exit: bool,
        note: String,
        enforce_wfp: bool,
    ) -> Result<FwRulesState, String> {
        let clean_path = path.trim().trim_matches('"').to_string();
        let clean_target = target.trim().to_ascii_uppercase();
        if clean_target.is_empty() {
            return Err("请填写限制目标（*、IP、两位国家代码或 AS 编号）".into());
        }
        validate_exe(&clean_path)?;
        if enabled && enforce_wfp && !crate::windows_net::is_admin() {
            return Err("应用拦截规则需要管理员权限".into());
        }

        let nets = self.resolve_target_nets(&clean_target)?;
        let filter_count = if nets.is_empty() { 2 } else { nets.len() };
        let key = rule_key(&clean_path, &clean_target);

        let now = Utc::now();
        let dur = duration_mins.filter(|&m| m > 0).map(|m| m.clamp(1, 1440));
        let expires_at_ts = dur.map(|m| now.timestamp() + (m as i64) * 60);
        let mode = if dur.is_some() {
            "timed".to_string()
        } else if release_on_exit {
            "until_exit".to_string()
        } else {
            "permanent".to_string()
        };

        let mut reg = self.registry.lock().map_err(|e| e.to_string())?;
        if !reg.entries.contains_key(&key) && reg.entries.len() >= 128 {
            return Err("已达到 128 条活动规则上限".into());
        }
        reg.push_undo();

        let session = if enabled && enforce_wfp {
            Some(Session::open(&clean_path, &nets)?)
        } else {
            None
        };
        let spec = RuleSpec {
            id: make_rule_id(&clean_path, &clean_target),
            path: clean_path,
            target: clean_target,
            enabled,
            mode,
            created_at: now.to_rfc3339(),
            expires_at_ts,
            duration_mins: dur,
            release_on_exit,
            note: note.trim().to_string(),
        };
        reg.entries.insert(
            key,
            ActiveRuleEntry {
                spec,
                nets,
                filter_count,
                session,
            },
        );
        reg.notice.clear();
        self.ensure_ephemeral_watcher(&mut reg);
        Ok(reg.state_snapshot())
    }

    pub fn batch_rules_internal(
        self: &Arc<Self>,
        action: &str,
        rule_ids: &[String],
        enforce_wfp: bool,
    ) -> Result<FwRulesState, String> {
        if !matches!(action, "enable" | "disable" | "delete") {
            return Err("批量操作仅支持 enable、disable 或 delete".into());
        }
        if action == "enable" && enforce_wfp && !crate::windows_net::is_admin() {
            return Err("启用拦截规则需要管理员权限".into());
        }
        let target_set: BTreeSet<String> = rule_ids.iter().map(|s| s.to_ascii_lowercase()).collect();
        let mut reg = self.registry.lock().map_err(|e| e.to_string())?;
        if target_set.is_empty() {
            return Ok(reg.state_snapshot());
        }
        reg.push_undo();

        let mut errs = Vec::new();
        match action {
            "delete" => {
                reg.entries
                    .retain(|_, e| !target_set.contains(&e.spec.id.to_ascii_lowercase()));
            }
            "disable" => {
                for entry in reg.entries.values_mut() {
                    if target_set.contains(&entry.spec.id.to_ascii_lowercase()) {
                        entry.spec.enabled = false;
                        entry.session = None;
                    }
                }
            }
            "enable" => {
                for entry in reg.entries.values_mut() {
                    if target_set.contains(&entry.spec.id.to_ascii_lowercase()) {
                        entry.spec.enabled = true;
                        if enforce_wfp && entry.session.is_none() {
                            match Session::open(&entry.spec.path, &entry.nets) {
                                Ok(s) => entry.session = Some(s),
                                Err(e) => errs.push(format!(
                                    "{}: {e}",
                                    exe_display_name(&entry.spec.path)
                                )),
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        reg.notice = errs.join(" · ");
        self.ensure_ephemeral_watcher(&mut reg);
        Ok(reg.state_snapshot())
    }

    pub fn undo_last_internal(self: &Arc<Self>, enforce_wfp: bool) -> Result<FwRulesState, String> {
        let prev = {
            let mut reg = self.registry.lock().map_err(|e| e.to_string())?;
            reg.undo_stack
                .pop()
                .ok_or_else(|| "没有可撤销的最近一次规则修改".to_string())?
        };
        let mut state = self.apply_rule_specs(prev, false, enforce_wfp)?;
        if let Ok(mut reg) = self.registry.lock() {
            reg.notice = "已恢复至最近一次规则修改前的状态".into();
            state.notice = reg.notice.clone();
        }
        Ok(state)
    }

    /// Read-only rule impact preview (zero WFP mutation, zero admin required).
    pub fn preview_rule_internal(
        &self,
        proxy: &rustdns_proxy::LocalProxyManager,
        path: &str,
        target: &str,
    ) -> FwRulePreview {
        let clean_path = path.trim().trim_matches('"').to_string();
        let clean_target = target.trim().to_ascii_uppercase();
        let app_name = exe_display_name(&clean_path);
        let target_label = format_target_label(&clean_target);

        if let Err(err) = validate_exe(&clean_path) {
            return FwRulePreview {
                valid: false,
                error: Some(err),
                path: clean_path,
                app_name,
                target: clean_target,
                target_label,
                range_count: 0,
                total_app_connections: 0,
                affected_connections: 0,
                sample_affected_endpoints: vec![],
                impact_summary: "路径校验未通过，无法预览影响范围".into(),
                observation_note: OBSERVATION_LIMITATION_NOTE.into(),
            };
        }

        let nets = match self.resolve_target_nets(&clean_target) {
            Ok(n) => n,
            Err(err) => {
                return FwRulePreview {
                    valid: false,
                    error: Some(err),
                    path: clean_path,
                    app_name,
                    target: clean_target,
                    target_label,
                    range_count: 0,
                    total_app_connections: 0,
                    affected_connections: 0,
                    sample_affected_endpoints: vec![],
                    impact_summary: "目标范围无效，无法预览影响范围".into(),
                    observation_note: OBSERVATION_LIMITATION_NOTE.into(),
                };
            }
        };

        let range_count = if nets.is_empty() { 2 } else { nets.len() };
        let live_rows = scan(self, proxy, true).unwrap_or_default();
        let app_rows: Vec<&Connection> = live_rows
            .iter()
            .filter(|r| r.path.eq_ignore_ascii_case(&clean_path))
            .collect();
        let affected: Vec<&Connection> = app_rows
            .iter()
            .copied()
            .filter(|r| ip_matches_nets(r.ip, &nets))
            .collect();

        let sample_affected_endpoints: Vec<String> = affected
            .iter()
            .take(6)
            .map(|r| {
                let ep = if r.ip.is_ipv6() {
                    format!("[{}]:{}", r.ip, r.port)
                } else {
                    format!("{}:{}", r.ip, r.port)
                };
                if let Some(ref d) = r.domain {
                    format!("{ep} ({d})")
                } else {
                    ep
                }
            })
            .collect();

        let impact_summary = if clean_target == "*" {
            format!(
                "将阻断 {} 全部 IPv4/IPv6 出站连接（2 条全局 WFP 过滤）；当前观测到 {} 条活跃 TCP 连接，将影响全部 {} 条。",
                app_name,
                app_rows.len(),
                affected.len()
            )
        } else {
            format!(
                "将对 {} 添加 {} 条 WFP 网段过滤（{}）；当前观测到 {} 条活跃 TCP 连接，其中 {} 条命中该规则。",
                app_name,
                range_count,
                target_label,
                app_rows.len(),
                affected.len()
            )
        };

        FwRulePreview {
            valid: true,
            error: None,
            path: clean_path,
            app_name,
            target: clean_target,
            target_label,
            range_count,
            total_app_connections: app_rows.len(),
            affected_connections: affected.len(),
            sample_affected_endpoints,
            impact_summary,
            observation_note: OBSERVATION_LIMITATION_NOTE.into(),
        }
    }
}

#[tauri::command]
pub async fn fw_reset(fw: tauri::State<'_, Arc<Firewall>>) -> Result<(), String> {
    let fw = fw.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        {
            let mut reg = fw.registry.lock().map_err(|e| e.to_string())?;
            if !reg.entries.is_empty() {
                reg.push_undo();
            }
            for entry in reg.entries.values_mut() {
                entry.session = None;
                entry.spec.enabled = false;
            }
            reg.notice.clear();
        }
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

/// Backward-compatible single rule add/remove command.
#[tauri::command]
pub async fn fw_rule(
    fw: tauri::State<'_, Arc<Firewall>>,
    path: String,
    target: String,
    add: bool,
) -> Result<usize, String> {
    let fw = fw.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        if !add {
            let rid = make_rule_id(&path, &target);
            let _ = fw.batch_rules_internal("delete", &[rid], true)?;
            return Ok(0);
        }
        let state = fw.upsert_rule_internal(
            path.clone(),
            target.clone(),
            true,
            None,
            false,
            String::new(),
            true,
        )?;
        let rid = make_rule_id(&path, &target);
        Ok(state
            .rules
            .into_iter()
            .find(|r| r.id == rid)
            .map(|r| r.filter_count)
            .unwrap_or(0))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn fw_rules_list(fw: tauri::State<'_, Arc<Firewall>>) -> Result<FwRulesState, String> {
    let reg = fw.registry.lock().map_err(|e| e.to_string())?;
    Ok(reg.state_snapshot())
}

#[tauri::command]
pub async fn fw_rule_upsert(
    fw: tauri::State<'_, Arc<Firewall>>,
    path: String,
    target: String,
    enabled: Option<bool>,
    duration_mins: Option<u32>,
    release_on_exit: Option<bool>,
    note: Option<String>,
    enforce_wfp: Option<bool>,
) -> Result<FwRulesState, String> {
    let fw = fw.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        fw.upsert_rule_internal(
            path,
            target,
            enabled.unwrap_or(true),
            duration_mins,
            release_on_exit.unwrap_or(false),
            note.unwrap_or_default(),
            enforce_wfp.unwrap_or(true),
        )
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn fw_rules_batch(
    fw: tauri::State<'_, Arc<Firewall>>,
    action: String,
    rule_ids: Vec<String>,
    enforce_wfp: Option<bool>,
) -> Result<FwRulesState, String> {
    let fw = fw.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        fw.batch_rules_internal(&action, &rule_ids, enforce_wfp.unwrap_or(true))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn fw_undo_last(
    fw: tauri::State<'_, Arc<Firewall>>,
    enforce_wfp: Option<bool>,
) -> Result<FwRulesState, String> {
    let fw = fw.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        fw.undo_last_internal(enforce_wfp.unwrap_or(true))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn fw_preview_rule(
    fw: tauri::State<'_, Arc<Firewall>>,
    state: tauri::State<'_, crate::AppState>,
    path: String,
    target: String,
) -> Result<FwRulePreview, String> {
    let fw = fw.inner().clone();
    let proxy = state.local_proxy.clone();
    tauri::async_runtime::spawn_blocking(move || Ok(fw.preview_rule_internal(&proxy, &path, &target)))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn fw_app_timeline(
    fw: tauri::State<'_, Arc<Firewall>>,
    state: tauri::State<'_, crate::AppState>,
    path: String,
) -> Result<FwAppTimeline, String> {
    let fw = fw.inner().clone();
    let proxy = state.local_proxy.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let clean = path.trim().trim_matches('"').to_string();
        let lower = clean.to_ascii_lowercase();
        let app_name = exe_display_name(&clean);
        let proxy_running = proxy.is_running();

        let active_rules: Vec<FwRuleView> = fw
            .registry
            .lock()
            .map_err(|e| e.to_string())?
            .to_views()
            .into_iter()
            .filter(|r| r.path.eq_ignore_ascii_case(&clean))
            .collect();

        let mut entries: Vec<AppTimelineEntry> = Vec::new();
        let now_iso = Utc::now().to_rfc3339();

        // 1. Live TCP endpoints attributed to this exe
        if let Ok(live_rows) = scan(&fw, &proxy, true) {
            for r in live_rows.into_iter().filter(|r| r.path.eq_ignore_ascii_case(&clean)) {
                let ep = if r.ip.is_ipv6() {
                    format!("[{}]:{}", r.ip, r.port)
                } else {
                    format!("{}:{}", r.ip, r.port)
                };
                let geo = format!(
                    "{}{}",
                    r.country.as_deref().unwrap_or("未知地区"),
                    r.asn.map(|a| format!(" · AS{a} {}", r.org)).unwrap_or_default()
                );
                entries.push(AppTimelineEntry {
                    timestamp: now_iso.clone(),
                    kind: "tcp_endpoint".into(),
                    title: format!(
                        "TCP 外联 {}{}",
                        ep,
                        r.domain.as_deref().map(|d| format!(" ({d})")).unwrap_or_default()
                    ),
                    detail: format!(
                        "PID {} · {}{}",
                        r.pid,
                        geo,
                        if r.matched_rules.is_empty() {
                            String::new()
                        } else {
                            format!(" · 命中规则：{}", r.matched_rules.join(", "))
                        }
                    ),
                    evidence_status: r.evidence_status,
                    evidence_label: r.evidence_label,
                    latency_ms: None,
                });
            }
        }

        // 2. Recent local proxy DNS queries attributed to this exe
        for log in proxy.get_logs().into_iter().take(400) {
            if log
                .process_path
                .as_deref()
                .is_some_and(|p| p.to_ascii_lowercase() == lower)
            {
                let is_blocked = log.action == "block";
                entries.push(AppTimelineEntry {
                    timestamp: log.timestamp,
                    kind: "dns_query".into(),
                    title: format!("DNS {} {} ({})", log.qtype, log.domain, log.rcode),
                    detail: format!(
                        "动作：{} · 来源：{} · 结果：{}",
                        log.action,
                        log.upstream,
                        if log.answers.is_empty() {
                            "—".to_string()
                        } else {
                            log.answers.join(", ")
                        }
                    ),
                    evidence_status: if is_blocked {
                        "confirmed_rule_hit"
                    } else {
                        "dns_verified"
                    }
                    .into(),
                    evidence_label: if is_blocked {
                        "已确认规则拦截"
                    } else {
                        "DNS 解析证据已确认"
                    }
                    .into(),
                    latency_ms: Some(log.latency_ms),
                });
            }
        }

        entries.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
        entries.truncate(120);

        Ok(FwAppTimeline {
            path: clean,
            app_name,
            proxy_running,
            active_rules,
            entries,
            observation_note: OBSERVATION_LIMITATION_NOTE.into(),
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

fn validate_exe(path: &str) -> Result<(), String> {
    let p = Path::new(path);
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
    rules_state: FwRulesState,
    observation_note: String,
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
        let rules_state = fw.registry.lock().map_err(|e| e.to_string())?.state_snapshot();
        Ok(Snapshot {
            rows,
            strict: strict.paths(),
            proxy_running: proxy.is_running(),
            warning: if !strict.warning.is_empty() {
                strict.warning.clone()
            } else {
                rules_state.notice.clone()
            },
            rules_state,
            observation_note: OBSERVATION_LIMITATION_NOTE.into(),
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
    let proxy_running = proxy.is_running();
    let domains = if resolve_domains && proxy_running {
        domains(proxy)
    } else {
        Domains::new()
    };

    // Snapshot active rule matchers without holding registry lock across Win32 calls
    let active_matchers: Vec<(String, String, Vec<(IpAddr, u8)>)> = fw
        .registry
        .lock()
        .map(|reg| {
            reg.entries
                .values()
                .filter(|e| e.session.is_some())
                .map(|e| (e.spec.path.to_ascii_lowercase(), e.spec.target.clone(), e.nets.clone()))
                .collect()
        })
        .unwrap_or_default();
    let strict_apps: BTreeSet<String> = fw
        .strict
        .lock()
        .map(|s| s.apps.keys().cloned().collect())
        .unwrap_or_default();

    let mut out = Vec::new();
    let mut profiles = HashMap::new();
    for (pid, ip, port) in rows {
        let p = profiles
            .entry(pid)
            .or_insert_with(|| cache.resolve_pid(pid));
        let Some(path) = p.exe_path.as_ref() else {
            continue;
        };
        let lower_path = path.to_ascii_lowercase();
        let a = db.asn.lookup::<Asn>(ip).ok();
        let domain = domains
            .get(&lower_path)
            .and_then(|ips| ips.get(&ip))
            .cloned();

        let mut matched_rules: Vec<String> = active_matchers
            .iter()
            .filter(|(rp, _, nets)| rp == &lower_path && ip_matches_nets(ip, nets))
            .map(|(_, tgt, _)| format!("WFP {}", format_target_label(tgt)))
            .collect();
        if domain.is_none() && strict_apps.contains(&lower_path) {
            matched_rules.push("WFP 裸 IP 拦截".into());
        }

        let (evidence_status, evidence_label) = if !matched_rules.is_empty() {
            (
                "confirmed_rule_hit".to_string(),
                format!("已确认命中生效规则 ({})", matched_rules[0]),
            )
        } else if domain.is_some() {
            (
                "dns_verified".to_string(),
                "已关联本地 DNS 解析证据".to_string(),
            )
        } else if proxy_running {
            (
                "dns_evidence_missing".to_string(),
                "缺少 DNS 证据（可能为裸 IP、缓存、自带 DoH 或开启代理前的连接）".to_string(),
            )
        } else {
            (
                "dns_evidence_missing".to_string(),
                "缺少 DNS 证据（本地 DNS 代理未启动）".to_string(),
            )
        };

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
            domain,
            evidence_status,
            evidence_label,
            matched_rules,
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
    fn ip_cidr_matcher_covers_v4_v6_and_wildcard() {
        assert!(ip_matches_nets("1.1.1.1".parse().unwrap(), &[]));
        let nets = vec![
            ("1.1.1.0".parse().unwrap(), 24),
            ("2606:4700::".parse().unwrap(), 32),
        ];
        assert!(ip_matches_nets("1.1.1.88".parse().unwrap(), &nets));
        assert!(!ip_matches_nets("1.1.2.1".parse().unwrap(), &nets));
        assert!(ip_matches_nets("2606:4700:4700::1111".parse().unwrap(), &nets));
        assert!(!ip_matches_nets("2001:4860:4860::8888".parse().unwrap(), &nets));
    }

    #[test]
    fn readonly_rules_batch_timed_preview_and_undo_work_without_admin() {
        let fw = Arc::new(Firewall::default());
        let store = rustdns_core::presets::AppStore::new(
            std::env::temp_dir().join(format!("rustdns-fw-v470-{}", rand::random::<u64>())),
        );
        let proxy = rustdns_proxy::LocalProxyManager::new(store.clone());

        // Use cmd.exe as a guaranteed existing Windows binary distinct from current test exe
        let cmd_exe = std::env::var("ComSpec").unwrap_or_else(|_| "C:\\Windows\\System32\\cmd.exe".into());
        if Path::new(&cmd_exe).is_file() {
            // Read-only impact preview must succeed without admin or WFP mutation
            let preview = fw.preview_rule_internal(&proxy, &cmd_exe, "1.1.1.1");
            assert!(preview.valid, "preview error: {:?}", preview.error);
            assert_eq!(preview.range_count, 1);
            assert!(preview.observation_note.contains("UDP"));

            // Add timed rule (30m) in read-only/staged mode (enforce_wfp = false)
            let st1 = fw
                .upsert_rule_internal(cmd_exe.clone(), "1.1.1.1".into(), true, Some(30), false, "test".into(), false)
                .unwrap();
            assert_eq!(st1.rules.len(), 1);
            assert_eq!(st1.rules[0].mode, "timed");
            assert!(st1.rules[0].remaining_secs.unwrap_or(0) > 1700);
            assert!(st1.can_undo);

            // Batch disable then undo
            let rid = st1.rules[0].id.clone();
            let st2 = fw.batch_rules_internal("disable", &[rid.clone()], false).unwrap();
            assert!(!st2.rules[0].enabled);

            let st3 = fw.undo_last_internal(false).unwrap();
            assert!(st3.rules[0].enabled);

            // Batch delete cleans up
            let st4 = fw.batch_rules_internal("delete", &[rid], false).unwrap();
            assert!(st4.rules.is_empty());
        }
        let _ = std::fs::remove_dir_all(&store.base_dir);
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
