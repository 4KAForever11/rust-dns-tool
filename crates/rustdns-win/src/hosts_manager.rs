use crate::windows_net;
use rustdns_core::mirror;
use rustdns_core::models::{
    HostsConflict, HostsConflictCandidate, HostsGroup, HostsGroupKind, HostsMatchInfo,
    HostsSuspendState, HostsSyncOutcome, HostsSyntaxIssue, HostsWorkbenchState, OperationOutcome,
};
use rustdns_core::presets::AppStore;
use chrono::Utc;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const MANAGED_START: &str = "# >>> RustDNS Managed Start (Do not edit manually) >>>";
pub const MANAGED_END: &str = "# <<< RustDNS Managed End <<<";

const MANAGED_START_PREFIX: &str = "# >>> RustDNS Managed Start";
const MANAGED_END_PREFIX: &str = "# <<< RustDNS Managed End";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHostsEntry {
    pub ip: String,
    pub domain: String,
    pub line: usize,
}

pub fn system_hosts_path() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(root) = std::env::var("SystemRoot") {
            if !root.trim().is_empty() {
                return PathBuf::from(root)
                    .join("System32")
                    .join("drivers")
                    .join("etc")
                    .join("hosts");
            }
        }
        PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/hosts")
    }
}

pub fn app_backup_hosts_path(store: &AppStore) -> PathBuf {
    store.base_dir.join("hosts.rustdns.orig")
}

pub fn system_sidecar_backup_path(hosts_path: &Path) -> PathBuf {
    hosts_path
        .parent()
        .map(|p| p.join("hosts.rustdns.orig"))
        .unwrap_or_else(|| PathBuf::from("hosts.rustdns.orig"))
}

fn groups_file_path(store: &AppStore) -> PathBuf {
    store.base_dir.join("hosts_groups.json")
}

fn hosts_suspend_state_path(store: &AppStore) -> PathBuf {
    store.base_dir.join("hosts_suspended.json")
}

pub fn read_hosts_suspend_state(store: &AppStore) -> Option<HostsSuspendState> {
    fs::read_to_string(hosts_suspend_state_path(store))
        .ok()
        .and_then(|s| serde_json::from_str::<HostsSuspendState>(&s).ok())
}

pub fn clear_hosts_suspend_state(store: &AppStore) {
    let p = hosts_suspend_state_path(store);
    if p.exists() {
        let _ = fs::remove_file(p);
    }
}

fn write_hosts_suspend_state(store: &AppStore, state: &HostsSuspendState) -> Result<(), String> {
    fs::create_dir_all(&store.base_dir).map_err(|e| format!("无法创建配置目录: {}", e))?;
    let json = serde_json::to_string_pretty(state)
        .map_err(|e| format!("序列化 Hosts 暂停状态失败: {}", e))?;
    fs::write(hosts_suspend_state_path(store), json)
        .map_err(|e| format!("保存 Hosts 暂停状态失败: {}", e))
}

pub fn has_active_managed_hosts(store: &AppStore) -> bool {
    let hosts_path = system_hosts_path();
    let live = fs::read_to_string(&hosts_path).unwrap_or_default();
    if live.contains(MANAGED_START_PREFIX) {
        return true;
    }
    load_groups(store).iter().any(|g| g.enabled)
}

pub fn default_starter_groups() -> Vec<HostsGroup> {
    vec![
        HostsGroup {
            id: "hosts-local-dev".to_string(),
            name: "Local Dev (本地开发)".to_string(),
            kind: HostsGroupKind::Local,
            enabled: false,
            priority: 10,
            content: "# 本地开发与测试环境示例（取消注释并启用分组后生效）\n# 127.0.0.1 api.local.test\n# 127.0.0.1 admin.local.test\n".to_string(),
            remote_url: None,
            update_interval_hours: 0,
            etag: None,
            last_modified: None,
            last_synced_at: None,
            last_sync_status: None,
            last_sync_error: None,
            note: "用于本地联调、微前端或测试环境域名映射".to_string(),
        },
        HostsGroup {
            id: "hosts-github520".to_string(),
            name: "GitHub520 加速订阅".to_string(),
            kind: HostsGroupKind::Remote,
            enabled: false,
            priority: 20,
            content: String::new(),
            remote_url: Some("https://raw.hellogithub.com/hosts".to_string()),
            update_interval_hours: 12,
            etag: None,
            last_modified: None,
            last_synced_at: None,
            last_sync_status: None,
            last_sync_error: None,
            note: "定时拉取社区维护的 GitHub 访问加速 Hosts（支持 ETag 增量更新）".to_string(),
        },
    ]
}

pub fn load_groups(store: &AppStore) -> Vec<HostsGroup> {
    let path = groups_file_path(store);
    if !path.exists() {
        return default_starter_groups();
    }
    let mut groups: Vec<HostsGroup> = fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<HostsGroup>>(&s).ok())
        .unwrap_or_else(default_starter_groups);
    groups.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.name.cmp(&b.name)));
    groups
}

pub fn save_groups(store: &AppStore, groups: &[HostsGroup]) -> Result<Vec<HostsGroup>, String> {
    fs::create_dir_all(&store.base_dir).map_err(|e| format!("无法创建配置目录: {}", e))?;
    let mut sorted = groups.to_vec();
    sorted.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.name.cmp(&b.name)));
    let data = serde_json::to_string_pretty(&sorted)
        .map_err(|e| format!("序列化 Hosts 分组失败: {}", e))?;
    fs::write(groups_file_path(store), data)
        .map_err(|e| format!("保存 Hosts 分组失败: {}", e))?;
    Ok(sorted)
}

pub fn save_single_group(
    store: &AppStore,
    mut group: HostsGroup,
) -> Result<Vec<HostsGroup>, String> {
    if group.name.trim().is_empty() {
        return Err("Hosts 分组名称不能为空".to_string());
    }
    group.name = group.name.trim().to_string();
    if group.kind == HostsGroupKind::Remote {
        let url = group
            .remote_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "远程订阅分组必须填写订阅 URL".to_string())?;
        if !url.starts_with("https://") && !url.starts_with("http://") {
            return Err("远程订阅 URL 必须以 https:// 或 http:// 开头".to_string());
        }
        group.remote_url = Some(url.to_string());
    } else {
        group.remote_url = None;
    }

    if group.id.trim().is_empty() {
        group.id = format!("hosts-{:08x}", rand::random::<u32>());
    }

    let mut groups = load_groups(store);
    if group.priority == 0 {
        let max_p = groups.iter().map(|g| g.priority).max().unwrap_or(0);
        group.priority = max_p + 10;
    }

    if let Some(existing) = groups.iter_mut().find(|g| g.id == group.id) {
        *existing = group;
    } else {
        groups.push(group);
    }
    save_groups(store, &groups)
}

pub fn delete_group(store: &AppStore, group_id: &str) -> Result<Vec<HostsGroup>, String> {
    let mut groups = load_groups(store);
    groups.retain(|g| g.id != group_id);
    save_groups(store, &groups)
}

pub fn reorder_groups(
    store: &AppStore,
    ordered_ids: &[String],
) -> Result<Vec<HostsGroup>, String> {
    let mut groups = load_groups(store);
    for (idx, id) in ordered_ids.iter().enumerate() {
        if let Some(g) = groups.iter_mut().find(|item| &item.id == id) {
            g.priority = ((idx as u32) + 1) * 10;
        }
    }
    save_groups(store, &groups)
}

/// Strips the `# >>> RustDNS Managed Start ... # <<< RustDNS Managed End <<<` section,
/// leaving all system, Docker Desktop, WSL, and manual third-party sections completely untouched.
pub fn strip_managed_block(raw: &str) -> String {
    let mut out_lines: Vec<&str> = Vec::new();
    let mut in_managed = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with(MANAGED_START_PREFIX) {
            in_managed = true;
            continue;
        }
        if in_managed {
            if trimmed.starts_with(MANAGED_END_PREFIX) {
                in_managed = false;
            }
            continue;
        }
        out_lines.push(line);
    }

    while out_lines.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        out_lines.pop();
    }

    if out_lines.is_empty() {
        String::new()
    } else {
        format!("{}\r\n", out_lines.join("\r\n"))
    }
}

/// Composes the RustDNS Managed Block from enabled groups sorted by ascending priority
/// (smaller priority number appears earlier and therefore takes precedence in Windows).
pub fn compose_managed_block(groups: &[HostsGroup]) -> String {
    let mut active: Vec<&HostsGroup> = groups.iter().filter(|g| g.enabled).collect();
    active.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.name.cmp(&b.name)));

    let mut sections: Vec<String> = Vec::new();
    for g in active {
        let mut clean_lines: Vec<String> = Vec::new();
        for line in g.content.lines() {
            let trimmed = line.trim();
            // Never allow nested RustDNS markers inside group body
            if trimmed.starts_with(MANAGED_START_PREFIX) || trimmed.starts_with(MANAGED_END_PREFIX) {
                continue;
            }
            if !trimmed.is_empty() {
                clean_lines.push(line.trim_end().to_string());
            }
        }
        if !clean_lines.is_empty() {
            let safe_name = g.name.replace(['\r', '\n', ']'], " ");
            let mut sec = format!("# [Group: {}]\r\n", safe_name.trim());
            sec.push_str(&clean_lines.join("\r\n"));
            sections.push(sec);
        }
    }

    if sections.is_empty() {
        return String::new();
    }

    format!(
        "{}\r\n{}\r\n{}\r\n",
        MANAGED_START,
        sections.join("\r\n\r\n"),
        MANAGED_END
    )
}

pub fn merge_hosts_document(unmanaged_base: &str, groups: &[HostsGroup]) -> String {
    let base = strip_managed_block(unmanaged_base);
    let managed = compose_managed_block(groups);

    match (base.trim().is_empty(), managed.is_empty()) {
        (true, true) => String::new(),
        (false, true) => base,
        (true, false) => managed,
        (false, false) => format!("{}\r\n{}", base, managed),
    }
}

fn is_valid_hosts_ip(token: &str) -> bool {
    let clean = token.split('%').next().unwrap_or(token);
    clean.parse::<IpAddr>().is_ok()
}

fn normalize_domain_token(token: &str) -> Option<String> {
    let trimmed = token.trim().trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains(':')
        || trimmed.len() > 253
    {
        return None;
    }
    let ascii = if trimmed.is_ascii() {
        trimmed.to_ascii_lowercase()
    } else {
        idna::domain_to_ascii(trimmed).ok()?.to_ascii_lowercase()
    };
    if ascii.is_empty() || ascii.starts_with('-') || ascii.ends_with('-') {
        return None;
    }
    for label in ascii.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
    }
    Some(ascii)
}

/// Parses hosts text into valid `(ip, domain, line)` entries and syntax issues.
pub fn parse_and_validate_hosts(content: &str) -> (Vec<ParsedHostsEntry>, Vec<HostsSyntaxIssue>) {
    let mut entries = Vec::new();
    let mut issues = Vec::new();
    let mut seen_in_group: HashMap<String, (String, usize)> = HashMap::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let without_comment = raw_line.split('#').next().unwrap_or("").trim();
        if without_comment.is_empty() {
            continue;
        }

        let mut tokens = without_comment.split_whitespace();
        let Some(ip_tok) = tokens.next() else {
            continue;
        };

        if !is_valid_hosts_ip(ip_tok) {
            issues.push(HostsSyntaxIssue {
                line: line_no,
                severity: "error".to_string(),
                message: format!("无效的 IP 地址「{}」", ip_tok),
                raw: raw_line.to_string(),
            });
            continue;
        }

        let hosts: Vec<&str> = tokens.collect();
        if hosts.is_empty() {
            issues.push(HostsSyntaxIssue {
                line: line_no,
                severity: "error".to_string(),
                message: format!("IP「{}」后缺少对应的域名", ip_tok),
                raw: raw_line.to_string(),
            });
            continue;
        }

        for h in hosts {
            match normalize_domain_token(h) {
                Some(norm_dom) => {
                    if let Some((prev_ip, prev_line)) = seen_in_group.get(&norm_dom) {
                        if !prev_ip.eq_ignore_ascii_case(ip_tok) {
                            issues.push(HostsSyntaxIssue {
                                line: line_no,
                                severity: "warning".to_string(),
                                message: format!(
                                    "域名「{}」在本分组第 {} 行已指向 {}，此处重复指向 {}（上方规则优先）",
                                    norm_dom, prev_line, prev_ip, ip_tok
                                ),
                                raw: raw_line.to_string(),
                            });
                        }
                    } else {
                        seen_in_group.insert(norm_dom.clone(), (ip_tok.to_string(), line_no));
                    }
                    entries.push(ParsedHostsEntry {
                        ip: ip_tok.to_string(),
                        domain: norm_dom,
                        line: line_no,
                    });
                }
                None => {
                    issues.push(HostsSyntaxIssue {
                        line: line_no,
                        severity: "error".to_string(),
                        message: format!("非法域名格式「{}」（不能含协议前缀、端口或路径）", h),
                        raw: raw_line.to_string(),
                    });
                }
            }
        }
    }

    (entries, issues)
}

/// Detects cross-group (and system unmanaged vs managed) domain conflicts where multiple
/// active entries map the same domain to DIFFERENT IP addresses.
pub fn detect_hosts_conflicts(
    groups: &[HostsGroup],
    system_unmanaged: &str,
) -> Vec<HostsConflict> {
    let mut by_domain: BTreeMap<String, Vec<HostsConflictCandidate>> = BTreeMap::new();

    // 1. Unmanaged system entries appear BEFORE RustDNS Managed Block in Windows hosts,
    // so they have highest natural precedence (priority 0).
    let (sys_entries, _) = parse_and_validate_hosts(system_unmanaged);
    for e in sys_entries {
        by_domain
            .entry(e.domain)
            .or_default()
            .push(HostsConflictCandidate {
                group_id: "__system__".to_string(),
                group_name: "系统原生段 (非托管)".to_string(),
                priority: 0,
                ip: e.ip,
                line: e.line,
                is_winner: false,
            });
    }

    // 2. Enabled RustDNS managed groups sorted by ascending priority
    let mut enabled: Vec<&HostsGroup> = groups.iter().filter(|g| g.enabled).collect();
    enabled.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.name.cmp(&b.name)));

    for g in enabled {
        let (entries, _) = parse_and_validate_hosts(&g.content);
        for e in entries {
            by_domain
                .entry(e.domain)
                .or_default()
                .push(HostsConflictCandidate {
                    group_id: g.id.clone(),
                    group_name: g.name.clone(),
                    priority: g.priority,
                    ip: e.ip,
                    line: e.line,
                    is_winner: false,
                });
        }
    }

    let mut conflicts = Vec::new();
    for (domain, mut candidates) in by_domain {
        // Deduplicate identical (group_id, ip) pairs to avoid noisy duplicates
        let mut dedup: Vec<HostsConflictCandidate> = Vec::new();
        for c in candidates.drain(..) {
            if !dedup
                .iter()
                .any(|d| d.group_id == c.group_id && d.ip.eq_ignore_ascii_case(&c.ip))
            {
                dedup.push(c);
            }
        }
        if dedup.len() < 2 {
            continue;
        }
        // Only flag as conflict if at least two entries point to DIFFERENT IPs
        let first_ip = dedup[0].ip.clone();
        let has_diff_ip = dedup
            .iter()
            .skip(1)
            .any(|c| !c.ip.eq_ignore_ascii_case(&first_ip));
        if !has_diff_ip {
            continue;
        }
        dedup[0].is_winner = true;
        conflicts.push(HostsConflict {
            domain,
            winning_ip: dedup[0].ip.clone(),
            winning_group_id: dedup[0].group_id.clone(),
            winning_group_name: dedup[0].group_name.clone(),
            candidates: dedup,
        });
    }

    conflicts
}

/// Checks whether a queried domain is currently taken over in the LIVE Windows `hosts` file,
/// identifying whether it belongs to a RustDNS Managed Group (`# [Group: Name]`) or the
/// unmanaged system section (e.g. Docker Desktop / WSL / manual entries).
pub fn lookup_hosts_takeover_in_text(
    domain: &str,
    live_system_hosts: &str,
    groups: &[HostsGroup],
) -> Option<HostsMatchInfo> {
    let target = normalize_domain_token(domain)?;

    let mut in_managed = false;
    let mut current_group_name: Option<String> = None;
    let mut matches: Vec<(String, String, Option<String>, String, usize)> = Vec::new();

    for (idx, raw_line) in live_system_hosts.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();

        if trimmed.starts_with(MANAGED_START_PREFIX) {
            in_managed = true;
            current_group_name = Some("RustDNS 托管规则".to_string());
            continue;
        }
        if trimmed.starts_with(MANAGED_END_PREFIX) {
            in_managed = false;
            current_group_name = None;
            continue;
        }
        if in_managed {
            if let Some(rest) = trimmed.strip_prefix("# [Group:") {
                let gname = rest.trim_end_matches(']').trim().to_string();
                if !gname.is_empty() {
                    current_group_name = Some(gname);
                }
                continue;
            }
        }

        let body = raw_line.split('#').next().unwrap_or("").trim();
        if body.is_empty() {
            continue;
        }
        let mut toks = body.split_whitespace();
        let Some(ip_tok) = toks.next() else {
            continue;
        };
        if !is_valid_hosts_ip(ip_tok) {
            continue;
        }

        for h in toks {
            if let Some(norm) = normalize_domain_token(h) {
                if norm == target {
                    let (source_kind, grp_id, grp_name) = if in_managed {
                        let gname = current_group_name
                            .clone()
                            .unwrap_or_else(|| "RustDNS 托管规则".to_string());
                        let gid = groups
                            .iter()
                            .find(|g| g.name == gname)
                            .map(|g| g.id.clone());
                        ("managed".to_string(), gid, gname)
                    } else {
                        (
                            "system_unmanaged".to_string(),
                            None,
                            "系统原生 Hosts (非托管段)".to_string(),
                        )
                    };
                    matches.push((ip_tok.to_string(), source_kind, grp_id, grp_name, line_no));
                }
            }
        }
    }

    let first = matches.first()?.clone();
    let has_conflict = matches
        .iter()
        .skip(1)
        .any(|m| !m.0.eq_ignore_ascii_case(&first.0));

    Some(HostsMatchInfo {
        domain: target,
        ip: first.0,
        source_kind: first.1,
        group_id: first.2,
        group_name: first.3,
        line: first.4,
        has_conflict,
        shadowed_count: matches.len().saturating_sub(1),
    })
}

pub fn lookup_hosts_takeover(store: &AppStore, domain: &str) -> Option<HostsMatchInfo> {
    let hosts_path = system_hosts_path();
    let live_text = fs::read_to_string(&hosts_path).unwrap_or_default();
    let groups = load_groups(store);
    lookup_hosts_takeover_in_text(domain, &live_text, &groups)
}

pub fn get_workbench_state(store: &AppStore) -> HostsWorkbenchState {
    let hosts_path = system_hosts_path();
    let backup_path = app_backup_hosts_path(store);
    let sidecar_backup = system_sidecar_backup_path(&hosts_path);
    let has_original_backup = backup_path.exists() || sidecar_backup.exists();

    let live_text = fs::read_to_string(&hosts_path).unwrap_or_default();
    let system_unmanaged_content = strip_managed_block(&live_text);
    let (unmanaged_entries, _) = parse_and_validate_hosts(&system_unmanaged_content);

    let groups = load_groups(store);
    let conflicts = detect_hosts_conflicts(&groups, &system_unmanaged_content);
    let merged_preview = merge_hosts_document(&system_unmanaged_content, &groups);

    let active_entry_count: usize = groups
        .iter()
        .filter(|g| g.enabled)
        .map(|g| parse_and_validate_hosts(&g.content).0.len())
        .sum();

    let normalize_eol = |s: &str| s.replace("\r\n", "\n").trim_end().to_string();
    let is_dirty = normalize_eol(&live_text) != normalize_eol(&merged_preview);
    let suspend = read_hosts_suspend_state(store);
    let suspended_by_proxy = suspend.as_ref().map(|s| s.suspended).unwrap_or(false);
    let suspended_reason = suspend
        .as_ref()
        .filter(|s| s.suspended)
        .map(|s| s.reason.clone());

    HostsWorkbenchState {
        hosts_path: hosts_path.to_string_lossy().to_string(),
        backup_path: backup_path.to_string_lossy().to_string(),
        has_original_backup,
        groups,
        system_unmanaged_content,
        system_unmanaged_entry_count: unmanaged_entries.len(),
        active_entry_count,
        conflicts,
        merged_preview,
        is_dirty,
        suspended_by_proxy,
        suspended_reason,
    }
}

// ── Win32 Read-Only Attribute Removal + Atomic Retry Writer (AV Compatible) ──

#[cfg(windows)]
fn clear_readonly_attribute(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_READONLY, INVALID_FILE_ATTRIBUTES,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let attrs = GetFileAttributesW(wide.as_ptr());
        if attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY) != 0 {
            let _ = SetFileAttributesW(wide.as_ptr(), attrs & !FILE_ATTRIBUTE_READONLY);
        }
    }
}

#[cfg(not(windows))]
fn clear_readonly_attribute(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

fn ensure_original_backup_once(
    hosts_path: &Path,
    app_backup: &Path,
    sidecar_backup: &Path,
) -> Result<(), String> {
    if app_backup.exists() {
        return Ok(());
    }
    if let Some(parent) = app_backup.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("无法创建备份目录: {}", e))?;
    }
    let current_raw = fs::read_to_string(hosts_path).unwrap_or_default();
    let clean_orig = strip_managed_block(&current_raw);
    fs::write(app_backup, clean_orig.as_bytes())
        .map_err(|e| format!("保存原始 Hosts 备份失败: {}", e))?;

    // Best-effort sidecar `C:\Windows\System32\drivers\etc\hosts.rustdns.orig`
    if !sidecar_backup.exists() {
        let _ = fs::write(sidecar_backup, clean_orig.as_bytes());
    }
    Ok(())
}

/// Writes `content` to `target_path` with `FILE_ATTRIBUTE_READONLY` removal and
/// 3-attempt exponential backoff (150ms -> 350ms -> 750ms) to survive transient antivirus locks.
pub fn write_hosts_file_with_retry(target_path: &Path, content: &str) -> Result<String, String> {
    let backoff_ms = [150u64, 350, 750];
    let mut last_err: Option<std::io::Error> = None;

    for (attempt, delay) in backoff_ms.iter().enumerate() {
        clear_readonly_attribute(target_path);

        // Try atomic temp-file + rename first when parent directory is writable,
        // and fall back to direct in-place truncate+write if AV blocks file rename on `etc\hosts`.
        let tmp_path = target_path.with_extension(format!("rustdns.{}.tmp", attempt));
        let atomic_res = fs::write(&tmp_path, content.as_bytes()).and_then(|_| {
            fs::rename(&tmp_path, target_path).or_else(|rename_err| {
                let _ = fs::remove_file(&tmp_path);
                // Direct in-place overwrite (often allowed by Windows Defender / Huorong when rename is blocked)
                let mut f = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(target_path)?;
                f.write_all(content.as_bytes())?;
                f.sync_all()?;
                let _ = rename_err;
                Ok(())
            })
        });

        match atomic_res {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path);
                return Ok(if attempt == 0 {
                    "已原子写入系统 Hosts".to_string()
                } else {
                    format!("第 {} 次重试后成功写入系统 Hosts", attempt + 1)
                });
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                last_err = Some(e);
                if attempt + 1 < backoff_ms.len() {
                    std::thread::sleep(Duration::from_millis(*delay));
                }
            }
        }
    }

    let err = last_err.unwrap_or_else(|| std::io::Error::other("未知写入错误"));
    let code = err.raw_os_error().unwrap_or(0);
    let guidance = match code {
        5 => format!(
            "写入系统 Hosts 被拒绝 (错误码 5: Access Denied)。请确认已使用管理员权限运行，并检查火绒、360、Windows Defender 等安全软件是否开启了「Hosts 文件修改防护」：{}",
            target_path.display()
        ),
        32 | 33 => format!(
            "系统 Hosts 文件持续被其他进程或杀毒软件占用锁定 (错误码 {})，已重试 3 次均失败。请稍后再试或暂时放行 RustDNS 写入：{}",
            code,
            target_path.display()
        ),
        _ => format!(
            "写入系统 Hosts 失败 (错误码 {}: {})。请检查安全软件拦截或文件权限。",
            code, err
        ),
    };
    Err(guidance)
}

pub fn apply_hosts_to_system(store: &AppStore) -> Result<OperationOutcome, String> {
    if !windows_net::is_admin() {
        return Ok(OperationOutcome {
            ok: false,
            message: "写入系统 Hosts 需要管理员权限，请点击右上角「提权重启」".to_string(),
            detail: None,
            snapshot_id: None,
        });
    }

    let hosts_path = system_hosts_path();
    let app_backup = app_backup_hosts_path(store);
    let sidecar_backup = system_sidecar_backup_path(&hosts_path);

    ensure_original_backup_once(&hosts_path, &app_backup, &sidecar_backup)?;

    let live_text = fs::read_to_string(&hosts_path).unwrap_or_default();
    let groups = load_groups(store);
    let merged = merge_hosts_document(&live_text, &groups);

    let write_note = write_hosts_file_with_retry(&hosts_path, &merged)?;
    clear_hosts_suspend_state(store);
    let _ = windows_net::flush_dns_cache();

    let active_groups = groups.iter().filter(|g| g.enabled).count();
    let active_entries: usize = groups
        .iter()
        .filter(|g| g.enabled)
        .map(|g| parse_and_validate_hosts(&g.content).0.len())
        .sum();

    Ok(OperationOutcome {
        ok: true,
        message: format!(
            "{}（生效 {} 个分组 / {} 条映射），并已自动刷新系统 DNS 缓存",
            write_note, active_groups, active_entries
        ),
        detail: Some(hosts_path.to_string_lossy().to_string()),
        snapshot_id: None,
    })
}

pub fn restore_original_hosts(store: &AppStore) -> Result<OperationOutcome, String> {
    if !windows_net::is_admin() {
        return Ok(OperationOutcome {
            ok: false,
            message: "还原系统 Hosts 需要管理员权限，请点击右上角「提权重启」".to_string(),
            detail: None,
            snapshot_id: None,
        });
    }

    let hosts_path = system_hosts_path();
    let app_backup = app_backup_hosts_path(store);
    let sidecar_backup = system_sidecar_backup_path(&hosts_path);

    let restored_text = if app_backup.exists() {
        fs::read_to_string(&app_backup).map_err(|e| format!("读取原始备份失败: {}", e))?
    } else if sidecar_backup.exists() {
        fs::read_to_string(&sidecar_backup).map_err(|e| format!("读取原始备份失败: {}", e))?
    } else {
        let live = fs::read_to_string(&hosts_path).unwrap_or_default();
        strip_managed_block(&live)
    };

    write_hosts_file_with_retry(&hosts_path, &restored_text)?;
    let _ = windows_net::flush_dns_cache();

    // Also disable all managed groups in store so workbench stays consistent with system hosts
    let mut groups = load_groups(store);
    for g in &mut groups {
        g.enabled = false;
    }
    let _ = save_groups(store, &groups);
    clear_hosts_suspend_state(store);

    Ok(OperationOutcome {
        ok: true,
        message: "已还原原始系统 Hosts（保留第三方段落并移除 RustDNS 托管块），并刷新了 DNS 缓存"
            .to_string(),
        detail: Some(hosts_path.to_string_lossy().to_string()),
        snapshot_id: None,
    })
}

/// Temporarily strips the RustDNS managed block from system `hosts` back to the clean default/unmanaged
/// state (preserving Docker/WSL/system entries AND keeping all user group `enabled` toggles intact)
/// so active third-party proxies (Clash Verge / v2rayN / TUN) never suffer stale Hosts conflicts.
pub fn suspend_managed_hosts_for_proxy(
    store: &AppStore,
    reason: &str,
) -> Result<OperationOutcome, String> {
    if !windows_net::is_admin() {
        return Ok(OperationOutcome {
            ok: false,
            message: format!("{}，暂停系统托管 Hosts 需要管理员权限", reason),
            detail: None,
            snapshot_id: None,
        });
    }

    let hosts_path = system_hosts_path();
    let app_backup = app_backup_hosts_path(store);
    let sidecar_backup = system_sidecar_backup_path(&hosts_path);
    ensure_original_backup_once(&hosts_path, &app_backup, &sidecar_backup)?;

    let live_text = fs::read_to_string(&hosts_path).unwrap_or_default();
    let had_managed_block = live_text.contains(MANAGED_START_PREFIX);
    let groups = load_groups(store);
    let had_enabled_groups = groups.iter().any(|g| g.enabled);

    if had_managed_block {
        let cleaned = strip_managed_block(&live_text);
        write_hosts_file_with_retry(&hosts_path, &cleaned)?;
        let _ = windows_net::flush_dns_cache();
    }

    let state = HostsSuspendState {
        suspended: true,
        suspended_at: Utc::now().to_rfc3339(),
        reason: reason.to_string(),
        had_enabled_groups,
    };
    write_hosts_suspend_state(store, &state)?;

    Ok(OperationOutcome {
        ok: true,
        message: format!(
            "{}：已自动暂停 RustDNS 托管 Hosts 并恢复默认（保留 Docker/WSL 原生段，关闭代理后自动还原）",
            reason
        ),
        detail: Some(hosts_path.to_string_lossy().to_string()),
        snapshot_id: None,
    })
}

/// Restores previously suspended managed Hosts groups once the external System Proxy / TUN turns off.
pub fn resume_managed_hosts_after_proxy(store: &AppStore) -> Result<OperationOutcome, String> {
    let Some(state) = read_hosts_suspend_state(store) else {
        return Ok(OperationOutcome {
            ok: true,
            message: "当前没有处于代理暂停状态的 Hosts 配置".to_string(),
            detail: None,
            snapshot_id: None,
        });
    };

    if !windows_net::is_admin() {
        return Ok(OperationOutcome {
            ok: false,
            message: "外部代理已关闭，恢复托管 Hosts 需要管理员权限".to_string(),
            detail: None,
            snapshot_id: None,
        });
    }

    clear_hosts_suspend_state(store);
    let groups = load_groups(store);
    if state.had_enabled_groups && groups.iter().any(|g| g.enabled) {
        let mut out = apply_hosts_to_system(store)?;
        if out.ok {
            out.message = format!("外部代理已关闭，已自动恢复受管 Hosts（{}）", out.message);
        }
        return Ok(out);
    }

    Ok(OperationOutcome {
        ok: true,
        message: "已解除 Hosts 代理暂停标记".to_string(),
        detail: None,
        snapshot_id: None,
    })
}

// ── Remote Subscription Fetching with ETag / If-Modified-Since Incremental Updates ──

fn is_github_raw_or_release_url(url: &str) -> bool {
    let low = url.to_ascii_lowercase();
    low.starts_with("https://github.com/") || low.starts_with("https://raw.githubusercontent.com/")
}

pub async fn sync_remote_group(
    store: &AppStore,
    group_id: &str,
) -> Result<HostsSyncOutcome, String> {
    let mut groups = load_groups(store);
    let idx = groups
        .iter()
        .position(|g| g.id == group_id)
        .ok_or_else(|| "未找到指定的 Hosts 分组".to_string())?;
    let mut group = groups[idx].clone();

    if group.kind != HostsGroupKind::Remote {
        return Err("仅远程订阅类型的分组支持在线拉取".to_string());
    }
    let raw_url = group
        .remote_url
        .clone()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "该分组未配置远程订阅 URL".to_string())?;

    let settings = store.load_settings();
    let proxy_opt = tokio::task::spawn_blocking(windows_net::read_system_proxy)
        .await
        .ok()
        .flatten();

    let mut candidate_urls = vec![raw_url.clone()];
    if is_github_raw_or_release_url(&raw_url)
        && !settings.update_mirror_url.trim().is_empty()
    {
        let proxied = mirror::format_mirror_download_url(&settings.update_mirror_url, &raw_url);
        if settings.update_route_mode == "mirror" {
            candidate_urls = vec![proxied, raw_url.clone()];
        } else {
            candidate_urls.push(proxied);
        }
    }

    let mut last_err = String::new();
    for (url_idx, target_url) in candidate_urls.iter().enumerate() {
        let mut builder = reqwest::Client::builder()
            .user_agent("RustDNS-HostsSync/2.1")
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(20));

        let using_mirror = url_idx > 0
            || (settings.update_route_mode == "mirror" && is_github_raw_or_release_url(&raw_url));
        if using_mirror {
            builder = builder.no_proxy();
        } else if let Some(ref p) = proxy_opt {
            if let Ok(pr) = reqwest::Proxy::all(p) {
                builder = builder.proxy(pr);
            }
        }

        let client = match builder.build() {
            Ok(c) => c,
            Err(e) => {
                last_err = e.to_string();
                continue;
            }
        };

        let mut req = client.get(target_url);
        if !group.content.trim().is_empty() {
            if let Some(ref etag) = group.etag {
                req = req.header(reqwest::header::IF_NONE_MATCH, etag);
            }
            if let Some(ref lm) = group.last_modified {
                req = req.header(reqwest::header::IF_MODIFIED_SINCE, lm);
            }
        }

        match req.send().await {
            Ok(resp) if resp.status() == reqwest::StatusCode::NOT_MODIFIED => {
                group.last_synced_at = Some(Utc::now().to_rfc3339());
                group.last_sync_status = Some("not_modified".to_string());
                group.last_sync_error = None;
                groups[idx] = group.clone();
                let _ = save_groups(store, &groups);
                return Ok(HostsSyncOutcome {
                    ok: true,
                    status: "not_modified".to_string(),
                    message: format!("「{}」远端内容未变化 (HTTP 304)，继续沿用本地缓存", group.name),
                    group,
                    changed: false,
                });
            }
            Ok(resp) if resp.status().is_success() => {
                let new_etag = resp
                    .headers()
                    .get(reqwest::header::ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                let new_lm = resp
                    .headers()
                    .get(reqwest::header::LAST_MODIFIED)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());

                match resp.text().await {
                    Ok(body) => {
                        let (parsed, _) = parse_and_validate_hosts(&body);
                        if parsed.is_empty() && !body.trim().is_empty() && body.to_ascii_lowercase().contains("<html") {
                            last_err = "订阅地址返回了 HTML 页面而非 Hosts 文本".to_string();
                            continue;
                        }
                        let changed = group.content != body;
                        group.content = body;
                        group.etag = new_etag;
                        group.last_modified = new_lm;
                        group.last_synced_at = Some(Utc::now().to_rfc3339());
                        group.last_sync_status = Some("ok".to_string());
                        group.last_sync_error = None;
                        groups[idx] = group.clone();
                        let _ = save_groups(store, &groups);

                        return Ok(HostsSyncOutcome {
                            ok: true,
                            status: "ok".to_string(),
                            message: format!(
                                "「{}」拉取成功，共解析 {} 条有效 Hosts 映射",
                                group.name,
                                parsed.len()
                            ),
                            group,
                            changed,
                        });
                    }
                    Err(e) => {
                        last_err = format!("读取响应体失败: {}", e);
                    }
                }
            }
            Ok(resp) => {
                last_err = format!("HTTP 状态码异常: {}", resp.status());
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
    }

    // Failure preserves previous cached `group.content` untouched!
    group.last_synced_at = Some(Utc::now().to_rfc3339());
    group.last_sync_status = Some("error".to_string());
    group.last_sync_error = Some(last_err.clone());
    groups[idx] = group.clone();
    let _ = save_groups(store, &groups);

    Ok(HostsSyncOutcome {
        ok: false,
        status: "error".to_string(),
        message: format!(
            "「{}」拉取失败（已保留上次缓存）：{}",
            group.name, last_err
        ),
        group,
        changed: false,
    })
}

/// Checks if any enabled remote group is due for scheduled refresh based on `update_interval_hours`.
pub fn is_group_due_for_refresh(group: &HostsGroup, now: chrono::DateTime<Utc>) -> bool {
    if !group.enabled || group.kind != HostsGroupKind::Remote || group.update_interval_hours == 0 {
        return false;
    }
    let Some(ref last) = group.last_synced_at else {
        return true;
    };
    match chrono::DateTime::parse_from_rfc3339(last) {
        Ok(dt) => {
            let elapsed_hours = (now - dt.with_timezone(&Utc)).num_minutes();
            elapsed_hours >= (group.update_interval_hours as i64) * 60
        }
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_local_group(id: &str, name: &str, enabled: bool, priority: u32, content: &str) -> HostsGroup {
        HostsGroup {
            id: id.to_string(),
            name: name.to_string(),
            kind: HostsGroupKind::Local,
            enabled,
            priority,
            content: content.to_string(),
            remote_url: None,
            update_interval_hours: 0,
            etag: None,
            last_modified: None,
            last_synced_at: None,
            last_sync_status: None,
            last_sync_error: None,
            note: String::new(),
        }
    }

    #[test]
    fn preserves_docker_and_wsl_sections_when_merging_managed_block() {
        let existing = "\
# Copyright (c) Microsoft Corp.
127.0.0.1 localhost

# Added by Docker Desktop
192.168.31.108 host.docker.internal
192.168.31.108 gateway.docker.internal
# End of section

# >>> RustDNS Managed Start (Do not edit manually) >>>
# [Group: Old Group]
127.0.0.1 old.test
# <<< RustDNS Managed End <<<
";
        let g1 = mk_local_group("g1", "Local Dev", true, 10, "127.0.0.1 api.local.test");
        let g2 = mk_local_group("g2", "Disabled", false, 20, "10.0.0.1 ignored.test");

        let merged = merge_hosts_document(existing, &[g2, g1]);
        assert!(merged.contains("# Added by Docker Desktop"));
        assert!(merged.contains("192.168.31.108 host.docker.internal"));
        assert!(merged.contains("# [Group: Local Dev]"));
        assert!(merged.contains("127.0.0.1 api.local.test"));
        assert!(!merged.contains("old.test"));
        assert!(!merged.contains("ignored.test"));
    }

    #[test]
    fn validates_syntax_and_detects_cross_group_conflicts_by_priority() {
        let g_dev = mk_local_group(
            "g-dev",
            "Local Dev",
            true,
            10,
            "127.0.0.1 api.example.com # local\nnot-an-ip bad.example.com\n127.0.0.1 https://bad.url\n",
        );
        let g_stage = mk_local_group(
            "g-stage",
            "Staging",
            true,
            20,
            "10.0.0.8 api.example.com\n::1 ipv6.example.com\n",
        );

        let (entries, issues) = parse_and_validate_hosts(&g_dev.content);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].domain, "api.example.com");
        assert_eq!(issues.len(), 2);

        let conflicts = detect_hosts_conflicts(&[g_stage.clone(), g_dev.clone()], "");
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].domain, "api.example.com");
        assert_eq!(conflicts[0].winning_ip, "127.0.0.1");
        assert_eq!(conflicts[0].winning_group_name, "Local Dev");
        assert_eq!(conflicts[0].candidates.len(), 2);
        assert!(conflicts[0].candidates[0].is_winner);
        assert!(!conflicts[0].candidates[1].is_winner);
    }

    #[test]
    fn detects_domain_takeover_in_live_hosts_for_diagnostics_integration() {
        let live = "\
192.168.1.99 docker.local
# >>> RustDNS Managed Start (Do not edit manually) >>>
# [Group: GitHub Accelerate]
140.82.113.4 github.com
# [Group: Backup]
140.82.114.4 github.com
# <<< RustDNS Managed End <<<
";
        let groups = vec![mk_local_group(
            "gh",
            "GitHub Accelerate",
            true,
            10,
            "140.82.113.4 github.com",
        )];

        let m1 = lookup_hosts_takeover_in_text("GitHub.com.", live, &groups).unwrap();
        assert_eq!(m1.ip, "140.82.113.4");
        assert_eq!(m1.source_kind, "managed");
        assert_eq!(m1.group_name, "GitHub Accelerate");
        assert_eq!(m1.group_id.as_deref(), Some("gh"));
        assert!(m1.has_conflict);
        assert_eq!(m1.shadowed_count, 1);

        let m2 = lookup_hosts_takeover_in_text("docker.local", live, &groups).unwrap();
        assert_eq!(m2.source_kind, "system_unmanaged");
        assert_eq!(m2.ip, "192.168.1.99");

        assert!(lookup_hosts_takeover_in_text("www.baidu.com", live, &groups).is_none());
    }

    #[test]
    fn writes_readonly_file_safely_and_preserves_original_backup() {
        let dir = std::env::temp_dir().join(format!(
            "rustdns_hosts_test_{}",
            rand::random::<u32>()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let fake_hosts = dir.join("hosts");
        let orig_backup = dir.join("hosts.rustdns.orig");
        let sidecar = dir.join("sidecar.orig");

        fs::write(&fake_hosts, "127.0.0.1 localhost\r\n").unwrap();
        // Set read-only attribute to verify removal
        let mut perms = fs::metadata(&fake_hosts).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&fake_hosts, perms).unwrap();

        ensure_original_backup_once(&fake_hosts, &orig_backup, &sidecar).unwrap();
        assert!(orig_backup.exists());

        write_hosts_file_with_retry(&fake_hosts, "127.0.0.1 localhost\r\n127.0.0.1 dev.test\r\n")
            .unwrap();
        let after = fs::read_to_string(&fake_hosts).unwrap();
        assert!(after.contains("dev.test"));

        // Ensure original backup is NEVER overwritten by later writes
        ensure_original_backup_once(&fake_hosts, &orig_backup, &sidecar).unwrap();
        let orig_content = fs::read_to_string(&orig_backup).unwrap();
        assert!(!orig_content.contains("dev.test"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn checks_remote_subscription_refresh_schedule() {
        let mut g = mk_local_group("r1", "Remote", true, 10, "");
        g.kind = HostsGroupKind::Remote;
        g.update_interval_hours = 6;
        let now = Utc::now();
        assert!(is_group_due_for_refresh(&g, now));

        g.last_synced_at = Some((now - chrono::Duration::hours(2)).to_rfc3339());
        assert!(!is_group_due_for_refresh(&g, now));

        g.last_synced_at = Some((now - chrono::Duration::hours(7)).to_rfc3339());
        assert!(is_group_due_for_refresh(&g, now));
    }
}
