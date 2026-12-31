//! Process-aware Game & Video Meeting Focus Mode (`rustdns-netdiag::focus_mode`).
//!
//! Monitors whitelisted foreground game/meeting executables on demand (zero threads
//! when disabled). When a whitelisted process starts, activates an ephemeral proxy
//! overlay (StrictRace fastest-IP selection + updater/telemetry domain suppression +
//! optional background updater deferral). Automatically reverts on process exit.

use serde::{Deserialize, Serialize};

/// Built-in curated telemetry & background updater domains suppressed while Focus Mode is active.
pub const DEFAULT_TELEMETRY_UPDATER_DOMAINS: &[&str] = &[
    "update.googleapis.com",
    "edgedl.me.gvt1.com",
    "telemetry.microsoft.com",
    "vortex.data.microsoft.com",
    "watson.telemetry.microsoft.com",
    "settings-win.data.microsoft.com",
    "download.windowsupdate.com",
    "ctldl.windowsupdate.com",
    "telemetry.nvidia.com",
    "events.gfe.nvidia.com",
    "metrics.icloud.com",
    "adobeupdateservice.adobe.com",
];

/// Default background updater processes whose DNS lookups are deferred during Focus Mode.
pub const DEFAULT_BACKGROUND_UPDATERS: &[&str] = &[
    "tiworker.exe",
    "usoclient.exe",
    "wuauclt.exe",
    "googleupdate.exe",
    "microsoftedgeupdate.exe",
    "onedrive.exe",
    "adobeupdateservice.exe",
];

/// Configuration for a Focus Mode scene (sent from UI or loaded from a built-in preset).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FocusSceneConfig {
    #[serde(default = "default_preset_id")]
    pub preset_id: String,
    pub apps: Vec<String>,
    pub domains: Vec<String>,
    #[serde(default)]
    pub background: Vec<String>,
    #[serde(default = "default_true")]
    pub suppress_telemetry: bool,
    #[serde(default)]
    pub suppressed_domains: Vec<String>,
    #[serde(default = "default_upstream")]
    pub upstream: String,
}

fn default_preset_id() -> String {
    "custom".to_string()
}

fn default_true() -> bool {
    true
}

fn default_upstream() -> String {
    "auto".to_string()
}

/// Curated one-click preset shown in the Focus Mode UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FocusPreset {
    pub id: String,
    pub name_zh: String,
    pub name_en: String,
    pub subtitle_zh: String,
    pub subtitle_en: String,
    pub scene: FocusSceneConfig,
}

/// Live runtime telemetry of the Focus Mode watcher.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FocusStatus {
    pub listening: bool,
    pub active: bool,
    pub preset_id: String,
    pub matched_process: Option<String>,
    pub proxy_running: bool,
    pub active_upstream: Option<String>,
    pub strict_race_active: bool,
    pub suppressed_domain_count: usize,
    pub accelerated_hits: u64,
    pub suppressed_hits: u64,
    pub deferred_hits: u64,
    pub activated_at: Option<String>,
    pub summary: String,
}

impl FocusSceneConfig {
    /// Normalizes entries (lowercase, trimmed, deduplicated) and fills default telemetry suppression
    /// domains when `suppress_telemetry` is enabled and no custom suppression list was provided.
    pub fn normalized(&self) -> Self {
        let clean = |list: &[String]| -> Vec<String> {
            let mut out = Vec::new();
            for item in list {
                let s = item.trim().to_ascii_lowercase();
                if !s.is_empty() && !out.contains(&s) {
                    out.push(s);
                }
            }
            out
        };
        let mut suppressed = clean(&self.suppressed_domains);
        if self.suppress_telemetry && suppressed.is_empty() {
            suppressed = DEFAULT_TELEMETRY_UPDATER_DOMAINS
                .iter()
                .map(|s| (*s).to_string())
                .collect();
        }
        Self {
            preset_id: if self.preset_id.trim().is_empty() {
                "custom".into()
            } else {
                self.preset_id.trim().to_string()
            },
            apps: clean(&self.apps),
            domains: clean(&self.domains),
            background: clean(&self.background),
            suppress_telemetry: self.suppress_telemetry,
            suppressed_domains: if self.suppress_telemetry {
                suppressed
            } else {
                Vec::new()
            },
            upstream: if self.upstream.trim().is_empty() {
                "auto".into()
            } else {
                self.upstream.trim().to_string()
            },
        }
    }

    pub fn validate(&self) -> Result<Self, String> {
        let norm = self.normalized();
        if norm.apps.is_empty() {
            return Err("请至少填写一个触发进程（如 cs2.exe 或 zoom.exe）".into());
        }
        if norm
            .apps
            .iter()
            .chain(norm.background.iter())
            .any(|a| !a.ends_with(".exe") || a.contains('\\') || a.contains('/'))
        {
            return Err("进程名必须为完整的 .exe 文件名（不含路径）".into());
        }
        if norm.domains.is_empty() && !norm.suppress_telemetry {
            return Err("请至少配置一个加速域名，或开启后台遥测/更新压制".into());
        }
        let invalid_domain = |s: &str| !s.contains('.') || s.contains('/') || s == "*.*" || s == "*";
        if norm.domains.iter().any(|s| invalid_domain(s)) {
            return Err("加速域名格式无效（支持 example.com 或 *.example.com）".into());
        }
        if norm.suppressed_domains.iter().any(|s| invalid_domain(s)) {
            return Err("压制域名格式无效（支持 example.com 或 *.example.com）".into());
        }
        if norm.background.iter().any(|a| norm.apps.contains(a)) {
            return Err("触发进程与延后后台进程不能存在重叠项".into());
        }
        Ok(norm)
    }
}

/// Returns curated one-click Focus Mode presets for Competitive Gaming and Video Meetings.
pub fn builtin_presets() -> Vec<FocusPreset> {
    let default_suppressed: Vec<String> = DEFAULT_TELEMETRY_UPDATER_DOMAINS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let default_bg: Vec<String> = DEFAULT_BACKGROUND_UPDATERS
        .iter()
        .map(|s| (*s).to_string())
        .collect();

    vec![
        FocusPreset {
            id: "gaming".into(),
            name_zh: "竞技游戏加速".into(),
            name_en: "Competitive Gaming".into(),
            subtitle_zh: "检测常见竞技游戏启动后开启 StrictRace 最速 IP 优选，自动压制系统/驱动更新与遥测域名".into(),
            subtitle_en: "Enables StrictRace fastest-IP selection for game servers and suppresses OS/driver updaters & telemetry while playing".into(),
            scene: FocusSceneConfig {
                preset_id: "gaming".into(),
                apps: vec![
                    "valorant-win64-shipping.exe".into(),
                    "cs2.exe".into(),
                    "dota2.exe".into(),
                    "league of legends.exe".into(),
                    "r5apex.exe".into(),
                    "tslgame.exe".into(),
                    "overwatch.exe".into(),
                    "deltaforceclient-win64-shipping.exe".into(),
                    "naraka.exe".into(),
                    "yuanshen.exe".into(),
                    "starrail.exe".into(),
                ],
                domains: vec![
                    "*.steampowered.com".into(),
                    "*.steamserver.net".into(),
                    "*.riotgames.com".into(),
                    "*.battle.net".into(),
                    "*.ea.com".into(),
                    "*.epicgames.com".into(),
                    "*.hoyoverse.com".into(),
                    "*.mihoyo.com".into(),
                ],
                background: default_bg.clone(),
                suppress_telemetry: true,
                suppressed_domains: default_suppressed.clone(),
                upstream: "auto".into(),
            },
        },
        FocusPreset {
            id: "meeting".into(),
            name_zh: "视频会议专注".into(),
            name_en: "Video Meeting Focus".into(),
            subtitle_zh: "检测腾讯会议 / Zoom / Teams / 飞书 / 钉钉 / Discord 启动后优选低抖动节点并抑制后台更新抢网".into(),
            subtitle_en: "Prioritizes low-jitter endpoints for Zoom, Teams, Feishu, DingTalk & Discord while holding back background updaters".into(),
            scene: FocusSceneConfig {
                preset_id: "meeting".into(),
                apps: vec![
                    "wemeetapp.exe".into(),
                    "zoom.exe".into(),
                    "ms-teams.exe".into(),
                    "teams.exe".into(),
                    "feishu.exe".into(),
                    "lark.exe".into(),
                    "dingtalk.exe".into(),
                    "discord.exe".into(),
                    "obs64.exe".into(),
                ],
                domains: vec![
                    "*.meeting.qq.com".into(),
                    "*.zoom.us".into(),
                    "*.teams.microsoft.com".into(),
                    "*.feishu.cn".into(),
                    "*.larksuite.com".into(),
                    "*.dingtalk.com".into(),
                    "*.discord.gg".into(),
                    "*.discord.media".into(),
                ],
                background: default_bg,
                suppress_telemetry: true,
                suppressed_domains: default_suppressed,
                upstream: "auto".into(),
            },
        },
    ]
}

/// Enumerates currently running executable names (lowercased) via Win32 ToolHelp snapshot.
#[cfg(windows)]
pub fn list_running_process_names() -> Result<Vec<String>, String> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
        System::Diagnostics::ToolHelp::*,
    };

    unsafe {
        let handle = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if handle == INVALID_HANDLE_VALUE {
            return Err("读取系统进程列表失败".into());
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of_val(&entry) as u32;
        let mut out = Vec::with_capacity(128);
        let mut ok = Process32FirstW(handle, &mut entry);
        while ok != 0 {
            let end = entry
                .szExeFile
                .iter()
                .position(|v| *v == 0)
                .unwrap_or(entry.szExeFile.len());
            out.push(String::from_utf16_lossy(&entry.szExeFile[..end]).to_ascii_lowercase());
            ok = Process32NextW(handle, &mut entry);
        }
        CloseHandle(handle);
        Ok(out)
    }
}

#[cfg(not(windows))]
pub fn list_running_process_names() -> Result<Vec<String>, String> {
    Ok(Vec::new())
}

/// Finds the first configured trigger app that is currently running.
pub fn find_matching_process(running: &[String], target_apps: &[String]) -> Option<String> {
    target_apps
        .iter()
        .find(|target| running.iter().any(|r| r.eq_ignore_ascii_case(target)))
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_pass_validation_and_include_telemetry_suppression() {
        let presets = builtin_presets();
        assert!(presets.len() >= 2);
        for p in presets {
            let valid = p.scene.validate().expect("builtin preset must be valid");
            assert!(!valid.apps.is_empty());
            assert!(!valid.domains.is_empty());
            assert!(valid.suppress_telemetry);
            assert!(!valid.suppressed_domains.is_empty());
        }
    }

    #[test]
    fn validation_rejects_overlap_and_bad_patterns() {
        let overlap = FocusSceneConfig {
            preset_id: "custom".into(),
            apps: vec!["game.exe".into()],
            domains: vec!["*.game.com".into()],
            background: vec!["GAME.EXE".into()],
            suppress_telemetry: true,
            suppressed_domains: vec![],
            upstream: "auto".into(),
        };
        assert!(overlap.validate().is_err());

        let bad_exe = FocusSceneConfig {
            preset_id: "custom".into(),
            apps: vec!["C:\\game.exe".into()],
            domains: vec!["*.game.com".into()],
            background: vec![],
            suppress_telemetry: false,
            suppressed_domains: vec![],
            upstream: "auto".into(),
        };
        assert!(bad_exe.validate().is_err());

        let wildcard_all = FocusSceneConfig {
            preset_id: "custom".into(),
            apps: vec!["game.exe".into()],
            domains: vec!["*.*".into()],
            background: vec![],
            suppress_telemetry: false,
            suppressed_domains: vec![],
            upstream: "auto".into(),
        };
        assert!(wildcard_all.validate().is_err());
    }

    #[test]
    fn matching_process_is_case_insensitive_and_detects_current_exe() {
        let running = list_running_process_names().unwrap();
        let current = std::env::current_exe()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_ascii_lowercase();
        assert!(find_matching_process(&running, &[current.clone()]).is_some());
        assert!(find_matching_process(&running, &["__nonexistent_rustdns_proc__.exe".into()]).is_none());
    }
}
