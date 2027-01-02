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

/// Saved end-of-session telemetry report for Focus Mode 2.0.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FocusSessionReport {
    pub id: String,
    pub preset_id: String,
    pub preset_name: String,
    pub matched_process: String,
    pub started_at: String,
    pub ended_at: String,
    pub duration_secs: u64,
    /// Stage 1: Queries matching accelerated Focus domains.
    pub matched_hits: u64,
    /// Stage 2: Queries that actually initiated IP latency probes.
    pub probe_started_hits: u64,
    /// Stage 3: Queries that obtained a valid fastest-IP pick result.
    pub pick_succeeded_hits: u64,
    /// Stage 4: Queries where the returned IP order was actually changed.
    pub order_changed_hits: u64,
    pub suppressed_hits: u64,
    pub deferred_hits: u64,
    pub baseline_dns_avg_ms: Option<f64>,
    pub focus_dns_avg_ms: Option<f64>,
    pub dns_latency_samples: u64,
    pub active_upstream: Option<String>,
    /// `"process_exited" | "manual_stop" | "shutdown"`
    pub end_reason: String,
    pub honest_note: String,
}

/// Live runtime telemetry of the Focus Mode watcher.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FocusStatus {
    pub listening: bool,
    pub active: bool,
    pub preset_id: String,
    pub preset_name: String,
    pub matched_process: Option<String>,
    pub proxy_running: bool,
    pub active_upstream: Option<String>,
    pub strict_race_active: bool,
    pub suppressed_domain_count: usize,
    /// Legacy alias kept equal to `matched_hits` for backward compatibility.
    pub accelerated_hits: u64,
    pub matched_hits: u64,
    pub probe_started_hits: u64,
    pub pick_succeeded_hits: u64,
    pub order_changed_hits: u64,
    pub suppressed_hits: u64,
    pub deferred_hits: u64,
    pub baseline_dns_avg_ms: Option<f64>,
    pub focus_dns_avg_ms: Option<f64>,
    pub dns_latency_samples: u64,
    pub duration_secs: u64,
    pub activated_at: Option<String>,
    pub last_report: Option<FocusSessionReport>,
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

/// Returns curated one-click Focus Mode 2.0 presets:
/// Steam Gaming, Tencent Gaming, Discord Voice, Tencent Meeting, Zoom Meetings, and Live Streaming.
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
            id: "steam".into(),
            name_zh: "Steam 游戏模式".into(),
            name_en: "Steam Gaming".into(),
            subtitle_zh: "针对 Steam / CS2 / Dota 2 / Apex / PUBG / 永劫无间，开启 StrictRace 最速 IP 优选并压制后台更新".into(),
            subtitle_en: "Enables StrictRace IP selection for Steam, CS2, Dota 2, Apex & PUBG while suppressing OS/driver updaters".into(),
            scene: FocusSceneConfig {
                preset_id: "steam".into(),
                apps: vec![
                    "steam.exe".into(),
                    "cs2.exe".into(),
                    "dota2.exe".into(),
                    "r5apex.exe".into(),
                    "tslgame.exe".into(),
                    "naraka.exe".into(),
                    "overwatch.exe".into(),
                    "eldenring.exe".into(),
                ],
                domains: vec![
                    "*.steampowered.com".into(),
                    "*.steamserver.net".into(),
                    "*.steamcontent.com".into(),
                    "*.steamstatic.com".into(),
                    "*.valvesoftware.com".into(),
                    "*.ea.com".into(),
                    "*.epicgames.com".into(),
                ],
                background: default_bg.clone(),
                suppress_telemetry: true,
                suppressed_domains: default_suppressed.clone(),
                upstream: "auto".into(),
            },
        },
        FocusPreset {
            id: "tencent_game".into(),
            name_zh: "腾讯游戏模式".into(),
            name_en: "Tencent Gaming".into(),
            subtitle_zh: "针对英雄联盟 / 无畏契约 / 三角洲行动 / CF / WeGame，优选低抖动解析并抑制遥测抢网".into(),
            subtitle_en: "Optimizes DNS resolution for LoL, Valorant, Delta Force & WeGame while holding back background updaters".into(),
            scene: FocusSceneConfig {
                preset_id: "tencent_game".into(),
                apps: vec![
                    "league of legends.exe".into(),
                    "valorant-win64-shipping.exe".into(),
                    "deltaforceclient-win64-shipping.exe".into(),
                    "crossfire.exe".into(),
                    "dnf.exe".into(),
                    "wegame.exe".into(),
                    "yuanshen.exe".into(),
                    "starrail.exe".into(),
                ],
                domains: vec![
                    "*.riotgames.com".into(),
                    "*.qq.com".into(),
                    "*.gtimg.cn".into(),
                    "*.wegame.com.cn".into(),
                    "*.battle.net".into(),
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
            id: "discord".into(),
            name_zh: "Discord 语音模式".into(),
            name_en: "Discord Voice".into(),
            subtitle_zh: "开黑语音连麦专注：为 Discord 语音信令与媒体域开启低抖动优选并抑制后台更新".into(),
            subtitle_en: "Low-jitter DNS routing for Discord voice/media domains while suppressing noisy background updaters".into(),
            scene: FocusSceneConfig {
                preset_id: "discord".into(),
                apps: vec![
                    "discord.exe".into(),
                    "discordptb.exe".into(),
                    "discordcanary.exe".into(),
                ],
                domains: vec![
                    "*.discord.gg".into(),
                    "*.discord.com".into(),
                    "*.discord.media".into(),
                    "*.discordapp.com".into(),
                    "*.discordapp.net".into(),
                ],
                background: default_bg.clone(),
                suppress_telemetry: true,
                suppressed_domains: default_suppressed.clone(),
                upstream: "auto".into(),
            },
        },
        FocusPreset {
            id: "tencent_meeting".into(),
            name_zh: "腾讯会议模式".into(),
            name_en: "Tencent Meeting".into(),
            subtitle_zh: "会议防卡顿：检测腾讯会议 / 飞书 / 钉钉启动后优先稳定 DNS 节点并延后系统更新".into(),
            subtitle_en: "Protects Tencent Meeting, Feishu & DingTalk calls by deferring background updaters and picking stable endpoints".into(),
            scene: FocusSceneConfig {
                preset_id: "tencent_meeting".into(),
                apps: vec![
                    "wemeetapp.exe".into(),
                    "feishu.exe".into(),
                    "lark.exe".into(),
                    "dingtalk.exe".into(),
                ],
                domains: vec![
                    "*.meeting.qq.com".into(),
                    "*.wemeet.qq.com".into(),
                    "*.voovmeeting.com".into(),
                    "*.feishu.cn".into(),
                    "*.dingtalk.com".into(),
                ],
                background: default_bg.clone(),
                suppress_telemetry: true,
                suppressed_domains: default_suppressed.clone(),
                upstream: "auto".into(),
            },
        },
        FocusPreset {
            id: "zoom".into(),
            name_zh: "Zoom 会议模式".into(),
            name_en: "Zoom Meetings".into(),
            subtitle_zh: "跨国/远程会议专注：为 Zoom 与 Teams 会议域优选低抖动入口并压制遥测".into(),
            subtitle_en: "Prioritizes low-jitter endpoints for Zoom & Microsoft Teams while holding back background telemetry".into(),
            scene: FocusSceneConfig {
                preset_id: "zoom".into(),
                apps: vec![
                    "zoom.exe".into(),
                    "ms-teams.exe".into(),
                    "teams.exe".into(),
                ],
                domains: vec![
                    "*.zoom.us".into(),
                    "*.zoom.com".into(),
                    "*.zoomgov.com".into(),
                    "*.teams.microsoft.com".into(),
                ],
                background: default_bg.clone(),
                suppress_telemetry: true,
                suppressed_domains: default_suppressed.clone(),
                upstream: "auto".into(),
            },
        },
        FocusPreset {
            id: "streaming".into(),
            name_zh: "直播推流模式".into(),
            name_en: "Live Streaming".into(),
            subtitle_zh: "面向 OBS / B站直播姬 / 斗鱼 / 虎牙推流：优选推流入口并防止系统更新抢占带宽".into(),
            subtitle_en: "Keeps OBS, Twitch, Bilibili & YouTube ingest DNS snappy and suppresses background OS updates during broadcasts".into(),
            scene: FocusSceneConfig {
                preset_id: "streaming".into(),
                apps: vec![
                    "obs64.exe".into(),
                    "obs32.exe".into(),
                    "streamlabs obs.exe".into(),
                    "livehime.exe".into(),
                    "huyaclient.exe".into(),
                ],
                domains: vec![
                    "*.live-video.net".into(),
                    "*.twitch.tv".into(),
                    "*.bilibili.com".into(),
                    "*.bilivideo.com".into(),
                    "*.douyu.com".into(),
                    "*.huya.com".into(),
                    "*.youtube.com".into(),
                ],
                background: default_bg,
                suppress_telemetry: true,
                suppressed_domains: default_suppressed,
                upstream: "auto".into(),
            },
        },
    ]
}

/// Resolves a human-readable Chinese preset name from preset ID.
pub fn preset_display_name(preset_id: &str) -> String {
    builtin_presets()
        .into_iter()
        .find(|p| p.id == preset_id)
        .map(|p| p.name_zh)
        .unwrap_or_else(|| match preset_id {
            "gaming" => "竞技游戏加速".into(),
            "meeting" => "视频会议专注".into(),
            _ => "自定义专注档案".into(),
        })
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
        assert_eq!(presets.len(), 6);
        let ids: Vec<&str> = presets.iter().map(|p| p.id.as_str()).collect();
        for expected in ["steam", "tencent_game", "discord", "tencent_meeting", "zoom", "streaming"] {
            assert!(ids.contains(&expected), "missing builtin preset {expected}");
        }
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
    fn accepts_process_names_with_spaces_such_as_league_of_legends() {
        let cfg = FocusSceneConfig {
            preset_id: "gaming".into(),
            apps: vec![
                "  League of Legends.exe ".into(),
                "valorant-win64-shipping.exe".into(),
            ],
            domains: vec!["*.riotgames.com".into()],
            background: vec!["Adobe Update Service.exe".into()],
            suppress_telemetry: true,
            suppressed_domains: vec![],
            upstream: "auto".into(),
        };
        let valid = cfg.validate().expect("exe names with spaces must validate");
        assert_eq!(valid.apps[0], "league of legends.exe");
        assert_eq!(valid.background[0], "adobe update service.exe");
        assert_eq!(
            find_matching_process(&["league of legends.exe".into()], &valid.apps).as_deref(),
            Some("league of legends.exe")
        );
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
