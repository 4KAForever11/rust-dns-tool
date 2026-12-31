pub use rustdns_core::mirror::{
    format_mirror_download_url, normalize_mirror_base, DEFAULT_MIRROR_URL,
};
use rustdns_core::models::{
    DownloadedUpdateInfo, OperationOutcome, UpdateCheckResult, UpdateDownloadProgressEvent,
    UpdateNetworkProfile,
};
use rustdns_win::windows_net;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const GITHUB_OWNER: &str = "4KAForever11";
pub const GITHUB_REPO: &str = "rust-dns-tool";
pub const OFFICIAL_LATEST_JSON_URL: &str =
    "https://github.com/4KAForever11/rust-dns-tool/releases/latest/download/latest.json";

/// Official Tauri `tauri-plugin-updater` static manifest (`latest.json`) schema.
#[derive(Debug, Clone, Deserialize)]
pub struct TauriLatestManifest {
    pub version: String,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub pub_date: Option<String>,
    #[serde(default)]
    pub platforms: HashMap<String, TauriPlatformArtifact>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TauriPlatformArtifact {
    pub signature: String,
    pub url: String,
    #[serde(default)]
    pub portable_url: Option<String>,
    #[serde(default)]
    pub portable_sha256: Option<String>,
    #[serde(default)]
    pub portable_size: Option<u64>,
}

/// Builds prioritized `latest.json` endpoint list for `tauri-plugin-updater`
/// so China / mirror users fetch the static manifest through `gh-proxy.gdpicp.top`
/// while Proxy / TUN / overseas users hit GitHub Releases directly with mirror fallback.
pub fn build_tauri_updater_endpoints(route: &str, mirror_url: &str) -> Vec<String> {
    let mirrored = format_mirror_download_url(mirror_url, OFFICIAL_LATEST_JSON_URL);
    if route == "mirror" {
        vec![mirrored, OFFICIAL_LATEST_JSON_URL.to_string()]
    } else {
        vec![OFFICIAL_LATEST_JSON_URL.to_string(), mirrored]
    }
}

pub fn parse_tauri_latest_manifest(json_text: &str) -> Result<TauriLatestManifest, String> {
    let manifest: TauriLatestManifest = serde_json::from_str(json_text)
        .map_err(|e| format!("解析 latest.json 更新清单失败: {}", e))?;
    version(&manifest.version)?;
    Ok(manifest)
}

/// Removes leftover `<exe>.old` created during a previous self-update replacement.
pub fn cleanup_old_update_artifacts() {
    if let Ok(exe) = std::env::current_exe() {
        let old_path = exe.with_extension("exe.old");
        if old_path.exists() {
            let _ = fs::remove_file(old_path);
        }
    }
}

fn version(raw: &str) -> Result<semver::Version, String> {
    semver::Version::parse(raw.trim().trim_start_matches(['v', 'V']))
        .map_err(|_| "发布版本号无效".into())
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    matches!((version(current), version(latest)), (Ok(a), Ok(b)) if b.cmp_precedence(&a) == Ordering::Greater)
}

/// Pure route decision helper (unit-tested for all combinations of Proxy, TUN, China IP, and manual modes).
pub fn decide_update_route(
    route_mode: &str,
    system_proxy: Option<&str>,
    tun_adapters: &[String],
    country_code: Option<&str>,
    mirror_url: &str,
) -> (String, String) {
    let mirror_host = normalize_mirror_base(mirror_url)
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .to_string();
    let tun_active = !tun_adapters.is_empty();
    let is_cn = country_code
        .map(|c| c.eq_ignore_ascii_case("CN"))
        .unwrap_or(false);

    match route_mode.trim().to_ascii_lowercase().as_str() {
        "mirror" => (
            "mirror".to_string(),
            format!("指定加速站下载 ({})", mirror_host),
        ),
        "direct" => {
            if let Some(p) = system_proxy {
                (
                    "proxy_github".to_string(),
                    format!("系统代理直连 GitHub ({})", p),
                )
            } else {
                (
                    "direct_github".to_string(),
                    "强制 GitHub 官方直连".to_string(),
                )
            }
        }
        _ => {
            // Smart Auto Mode:
            // 1. System Proxy enabled -> use that proxy to connect to GitHub
            // 2. TUN virtual adapter active -> use TUN route directly to GitHub
            // 3. China IP detected -> auto switch to gh-proxy mirror
            // 4. Otherwise -> direct GitHub
            if let Some(p) = system_proxy {
                (
                    "proxy_github".to_string(),
                    format!("已启用系统代理 ({}) · 走代理连接 GitHub", p),
                )
            } else if tun_active {
                let first_tun = tun_adapters
                    .first()
                    .map(|s| s.split('(').next().unwrap_or(s).trim())
                    .unwrap_or("TUN");
                (
                    "tun_github".to_string(),
                    format!("检测到 TUN 虚拟网卡 ({}) · 走隧道连接 GitHub", first_tun),
                )
            } else if is_cn {
                (
                    "mirror".to_string(),
                    format!("检测到中国大陆 IP · 自动使用加速站 ({})", mirror_host),
                )
            } else {
                (
                    "direct_github".to_string(),
                    "直连网络 · GitHub 官方源下载".to_string(),
                )
            }
        }
    }
}

async fn probe_country_code() -> Option<String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(1800))
        .user_agent("RustDNS-GeoCheck/2.0")
        .build()
        .ok()?;

    // 1. Fast Cloudflare trace endpoint (`loc=CN`)
    if let Ok(resp) = client
        .get("https://www.cloudflare.com/cdn-cgi/trace")
        .send()
        .await
    {
        if let Ok(text) = resp.text().await {
            for line in text.lines() {
                if let Some(code) = line.strip_prefix("loc=") {
                    let c = code.trim().to_ascii_uppercase();
                    if c.len() == 2 {
                        return Some(c);
                    }
                }
            }
        }
    }

    // 2. Fallback plain-text country endpoint
    if let Ok(resp) = client.get("https://ipinfo.io/country").send().await {
        if let Ok(text) = resp.text().await {
            let c = text.trim().to_ascii_uppercase();
            if c.len() == 2 {
                return Some(c);
            }
        }
    }

    None
}

pub async fn detect_update_network_profile(
    route_mode: &str,
    mirror_url: &str,
) -> UpdateNetworkProfile {
    let (system_proxy, tun_adapters) = tokio::task::spawn_blocking(|| {
        (
            windows_net::read_system_proxy(),
            windows_net::detect_active_vpn_or_tun_adapters(),
        )
    })
    .await
    .unwrap_or((None, Vec::new()));

    let tun_active = !tun_adapters.is_empty();
    let country_code = if route_mode == "auto" && system_proxy.is_none() && !tun_active {
        probe_country_code().await
    } else {
        None
    };

    let is_china_ip = country_code
        .as_deref()
        .map(|c| c.eq_ignore_ascii_case("CN"))
        .unwrap_or(false);

    let normalized_mirror = format!("{}/", normalize_mirror_base(mirror_url));
    let (chosen_route, chosen_route_label) = decide_update_route(
        route_mode,
        system_proxy.as_deref(),
        &tun_adapters,
        country_code.as_deref(),
        &normalized_mirror,
    );

    UpdateNetworkProfile {
        system_proxy,
        tun_active,
        tun_adapters,
        country_code,
        is_china_ip,
        chosen_route,
        chosen_route_label,
        mirror_url: normalized_mirror,
    }
}

fn build_http_client_for_profile(
    profile: &UpdateNetworkProfile,
    timeout_secs: u64,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .https_only(true)
        .user_agent("RustDNS-Updater/2.0")
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(timeout_secs));

    if profile.chosen_route == "proxy_github" {
        if let Some(proxy_url) = &profile.system_proxy {
            let proxy = reqwest::Proxy::all(proxy_url)
                .map_err(|e| format!("系统代理地址解析失败 ({}): {}", proxy_url, e))?;
            builder = builder.proxy(proxy);
        }
    } else {
        builder = builder.no_proxy();
    }

    builder
        .build()
        .map_err(|e| format!("构建更新 HTTP 客户端失败: {}", e))
}

#[derive(Debug, Deserialize, Clone)]
struct GithubReleaseDto {
    tag_name: String,
    name: Option<String>,
    body: Option<String>,
    published_at: Option<String>,
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GithubAssetDto>,
}

#[derive(Debug, Deserialize, Clone)]
struct GithubAssetDto {
    name: String,
    size: u64,
    browser_download_url: String,
    digest: Option<String>,
}

pub fn normalize_update_channel(raw: &str) -> &'static str {
    if raw.trim().eq_ignore_ascii_case("beta") {
        "beta"
    } else {
        "stable"
    }
}

/// Selects the highest valid semver release matching the requested channel:
/// - `stable`: excludes `draft` and `prerelease` (or semver with pre-release tag)
/// - `beta`: includes both stable releases and prereleases (whichever is newer)
fn select_release_for_channel(
    releases: &[GithubReleaseDto],
    channel: &str,
) -> Option<GithubReleaseDto> {
    let allow_beta = normalize_update_channel(channel) == "beta";
    releases
        .iter()
        .filter(|r| !r.draft)
        .filter_map(|r| {
            let parsed = version(&r.tag_name).ok()?;
            let is_pre = r.prerelease || !parsed.pre.is_empty();
            if !allow_beta && is_pre {
                return None;
            }
            Some((parsed, r.clone()))
        })
        .max_by(|a, b| a.0.cmp_precedence(&b.0))
        .map(|(_, r)| r)
}

const MAX_BYTES: u64 = 128 * 1024 * 1024;
struct VerifiedPackage {
    path: PathBuf,
    digest: String,
}
impl Drop for VerifiedPackage {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
static READY: Mutex<Option<VerifiedPackage>> = Mutex::new(None);
static DOWNLOAD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn digest_string(hash: Sha256) -> String {
    use std::fmt::Write;
    hash.finalize()
        .iter()
        .fold(String::from("sha256:"), |mut s, b| {
            write!(s, "{b:02x}").unwrap();
            s
        })
}

fn valid_digest(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|c| c.is_ascii_hexdigit()))
}

fn portable_asset(release: &GithubReleaseDto) -> Option<&GithubAssetDto> {
    let tag = &release.tag_name;
    let name = format!("RustDNS-{tag}-windows-x64-portable.exe");
    let url =
        format!("https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}/releases/download/{tag}/{name}");
    release.assets.iter().find(|a| {
        a.name == name
            && a.browser_download_url == url
            && (524288..=MAX_BYTES).contains(&a.size)
            && a.digest.as_deref().is_some_and(valid_digest)
    })
}

// Keep the expected hash independent from the file mirror.
async fn official_release(
    profile: &UpdateNetworkProfile,
    channel: &str,
) -> Result<GithubReleaseDto, String> {
    let client = build_http_client_for_profile(profile, 15)?;
    if normalize_update_channel(channel) == "beta" {
        let releases = client
            .get(format!(
                "https://api.github.com/repos/{GITHUB_OWNER}/{GITHUB_REPO}/releases?per_page=10"
            ))
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| format!("无法获取 GitHub Beta 通道版本和校验值，请检查网络或代理：{e}"))?
            .json::<Vec<GithubReleaseDto>>()
            .await
            .map_err(|e| e.to_string())?;
        return select_release_for_channel(&releases, "beta")
            .ok_or_else(|| "GitHub 仓库暂无可用的 Stable/Beta 发行版".into());
    }

    let release = client
        .get(format!(
            "https://api.github.com/repos/{GITHUB_OWNER}/{GITHUB_REPO}/releases/latest"
        ))
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| format!("无法获取 GitHub 官方版本和校验值，请检查网络或代理：{e}"))?
        .json::<GithubReleaseDto>()
        .await
        .map_err(|e| e.to_string())?;
    version(&release.tag_name)?;
    Ok(release)
}

async fn fetch_static_latest_manifest(
    profile: &UpdateNetworkProfile,
) -> Result<TauriLatestManifest, String> {
    let client = build_http_client_for_profile(profile, 15)?;
    let mut last_err = String::from("未能拉取 latest.json 更新清单");
    for endpoint in build_tauri_updater_endpoints(&profile.chosen_route, &profile.mirror_url) {
        match client.get(&endpoint).send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(text) = resp.text().await {
                    if let Ok(manifest) = parse_tauri_latest_manifest(&text) {
                        return Ok(manifest);
                    }
                }
            }
            Ok(resp) if matches!(resp.status().as_u16(), 403 | 429) => {
                return Err(format!("更新服务暂时限制请求 {}", resp.status()));
            }
            Ok(resp) => {
                last_err = format!("{} 返回状态 {}", endpoint, resp.status());
            }
            Err(e) => {
                last_err = format!("{} 请求失败: {}", endpoint, e);
            }
        }
    }
    Err(last_err)
}

// Startup never downloads a binary; on Stable channel it reads static `latest.json` first
// to avoid consuming GitHub REST quota, falling back to Releases API when Beta channel is enabled.
pub async fn startup_version(mode: &str, mirror: &str, channel: &str) -> Result<bool, String> {
    let profile = detect_update_network_profile(mode, mirror).await;
    let effective_channel = normalize_update_channel(channel);
    if effective_channel == "beta" {
        let release = official_release(&profile, "beta").await?;
        return Ok(is_newer_version(
            env!("CARGO_PKG_VERSION"),
            release.tag_name.trim().trim_start_matches(['v', 'V']),
        ));
    }
    if let Ok(manifest) = fetch_static_latest_manifest(&profile).await {
        return Ok(is_newer_version(
            env!("CARGO_PKG_VERSION"),
            manifest.version.trim().trim_start_matches(['v', 'V']),
        ));
    }
    let release = official_release(&profile, "stable").await?;
    Ok(is_newer_version(
        env!("CARGO_PKG_VERSION"),
        release.tag_name.trim().trim_start_matches(['v', 'V']),
    ))
}

pub async fn check_for_updates(
    route_mode: &str,
    mirror_url: &str,
    channel: &str,
) -> Result<UpdateCheckResult, String> {
    let current_version = env!("CARGO_PKG_VERSION").to_string();
    let effective_channel = normalize_update_channel(channel).to_string();
    let profile = detect_update_network_profile(route_mode, mirror_url).await;

    // Prefer official GitHub Releases API (provides exact portable EXE SHA-256 digest and Beta channel).
    // When GitHub API is unreachable or rate-limited (e.g. China IP), fall back to the
    // static Tauri `latest.json` manifest accelerated via `gh-proxy.gdpicp.top` (Stable channel).
    if let Ok(release) = official_release(&profile, &effective_channel).await {
        let latest_clean = release
            .tag_name
            .trim()
            .trim_start_matches(['v', 'V'])
            .to_string();
        let has_update = is_newer_version(&current_version, &latest_clean);
        let best_asset = portable_asset(&release);
        if has_update && best_asset.is_none() {
            return Err(
                "新版本未提供可校验的 Windows x64 便携包，请查看 GitHub Releases".into(),
            );
        }
        let best_asset = best_asset.filter(|_| has_update);
        let is_prerelease = release.prerelease
            || version(&release.tag_name)
                .map(|v| !v.pre.is_empty())
                .unwrap_or(false);

        let github_download_url = best_asset.map(|a| a.browser_download_url.clone());
        let resolved_download_url = github_download_url.as_ref().map(|gh_url| {
            if profile.chosen_route == "mirror" {
                format_mirror_download_url(&profile.mirror_url, gh_url)
            } else {
                gh_url.clone()
            }
        });

        return Ok(UpdateCheckResult {
            current_version,
            latest_version: latest_clean,
            has_update,
            release_name: release
                .name
                .clone()
                .unwrap_or_else(|| format!("RustDNS {}", release.tag_name)),
            release_notes: release
                .body
                .clone()
                .unwrap_or_else(|| "暂无详细发行说明。".to_string()),
            published_at: release.published_at.clone(),
            html_url: release.html_url.clone(),
            asset_name: best_asset.map(|a| a.name.clone()),
            asset_size: best_asset.and_then(|a| if a.size > 0 { Some(a.size) } else { None }),
            github_download_url,
            resolved_download_url,
            channel: effective_channel,
            is_prerelease,
            network: profile,
        });
    }

    let manifest = fetch_static_latest_manifest(&profile).await?;
    let latest_clean = manifest
        .version
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_string();
    let has_update = is_newer_version(&current_version, &latest_clean);
    let win_platform = manifest
        .platforms
        .get("windows-x86_64")
        .or_else(|| manifest.platforms.get("windows-x86_64-nsis"));

    let github_download_url = if has_update {
        win_platform.and_then(|p| p.portable_url.clone().or_else(|| Some(p.url.clone())))
    } else {
        None
    };
    let resolved_download_url = github_download_url.as_ref().map(|gh_url| {
        if profile.chosen_route == "mirror" {
            format_mirror_download_url(&profile.mirror_url, gh_url)
        } else {
            gh_url.clone()
        }
    });

    Ok(UpdateCheckResult {
        current_version,
        latest_version: latest_clean.clone(),
        has_update,
        release_name: format!("RustDNS v{}", latest_clean),
        release_notes: manifest
            .notes
            .unwrap_or_else(|| "通过静态 latest.json 清单获取最新版本信息。".to_string()),
        published_at: manifest.pub_date,
        html_url: format!(
            "https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}/releases/tag/v{latest_clean}"
        ),
        asset_name: Some(format!("RustDNS-v{latest_clean}-windows-x64-portable.exe")),
        asset_size: win_platform.and_then(|p| p.portable_size),
        github_download_url,
        resolved_download_url,
        channel: "stable".to_string(),
        is_prerelease: false,
        network: profile,
    })
}

pub async fn download_update_binary<F>(
    github_download_url: &str,
    version: &str,
    route_mode: &str,
    mirror_url: &str,
    channel: &str,
    mut on_progress: F,
) -> Result<DownloadedUpdateInfo, String>
where
    F: FnMut(UpdateDownloadProgressEvent),
{
    let profile = detect_update_network_profile(route_mode, mirror_url).await;
    let _download = DOWNLOAD.try_lock().map_err(|_| "已有更新正在下载")?;
    let release = official_release(&profile, channel).await?;
    let asset = portable_asset(&release).ok_or("找不到带 SHA-256 的官方便携包")?;
    if asset.browser_download_url != github_download_url
        || release.tag_name.trim_start_matches(['v', 'V']) != version
        || !is_newer_version(env!("CARGO_PKG_VERSION"), version)
    {
        return Err("版本信息已变化，请重新检查更新".into());
    }
    let expected = asset.digest.as_deref().ok_or("缺少校验值")?;
    let primary_url = if profile.chosen_route == "mirror" {
        format_mirror_download_url(&profile.mirror_url, github_download_url)
    } else {
        github_download_url.trim().to_string()
    };

    let client = build_http_client_for_profile(&profile, 300)?;
    let (mut resp, actual_route_label) = match client.get(&primary_url).send().await {
        Ok(r) if r.status().is_success() => (r, profile.chosen_route_label.clone()),
        err_or_bad if route_mode == "auto" && profile.chosen_route == "direct_github" => {
            // Auto fallback to acceleration mirror if direct/proxy connection failed
            let fallback_url = format_mirror_download_url(&profile.mirror_url, github_download_url);
            let mirror_client = reqwest::Client::builder()
                .no_proxy()
                .https_only(true)
                .user_agent("RustDNS-Updater/2.0")
                .connect_timeout(Duration::from_secs(8))
                .timeout(Duration::from_secs(300))
                .build()
                .map_err(|e| e.to_string())?;
            let r2 =
                mirror_client.get(&fallback_url).send().await.map_err(|e| {
                    format!("直连与加速站下载均失败 ({:?} / {})", err_or_bad.err(), e)
                })?;
            if !r2.status().is_success() {
                return Err(format!("加速站下载返回错误状态: {}", r2.status()));
            }
            (
                r2,
                format!(
                    "直连受阻 · 已自动切换加速站 ({})",
                    normalize_mirror_base(&profile.mirror_url)
                ),
            )
        }
        Ok(r) => return Err(format!("下载安装包失败，HTTP 状态码: {}", r.status())),
        Err(e) => return Err(format!("下载连接中断或超时: {}", e)),
    };

    let total_bytes = Some(asset.size);
    let safe_ver = version.to_owned();
    let final_path =
        std::env::temp_dir().join(format!("RustDNS-{:032x}.exe.part", rand::random::<u128>()));
    let mut file = File::create_new(&final_path).map_err(|e| e.to_string())?;
    let package = VerifiedPackage {
        path: final_path.clone(),
        digest: expected.to_string(),
    };
    let mut hash = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut header_magic = [0u8; 2];
    let mut last_emit = Instant::now();

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("读取更新数据流失败: {}", e))?
    {
        if downloaded < 2 {
            for (i, b) in chunk.iter().enumerate() {
                let pos = (downloaded as usize) + i;
                if pos < 2 {
                    header_magic[pos] = *b;
                } else {
                    break;
                }
            }
        }
        if downloaded + chunk.len() as u64 > asset.size {
            return Err("下载内容超过官方文件大小".into());
        }
        hash.update(&chunk);
        file.write_all(&chunk)
            .map_err(|e| format!("写入磁盘失败: {}", e))?;
        downloaded += chunk.len() as u64;

        if last_emit.elapsed() >= Duration::from_millis(80) {
            let pct = total_bytes.and_then(|t| {
                if t > 0 {
                    Some(((downloaded as f64 / t as f64) * 100.0).min(100.0))
                } else {
                    None
                }
            });
            on_progress(UpdateDownloadProgressEvent {
                downloaded_bytes: downloaded,
                total_bytes,
                percent: pct,
                route_used: actual_route_label.clone(),
                stage: "downloading".to_string(),
            });
            last_emit = Instant::now();
        }
    }
    file.flush()
        .map_err(|e| format!("刷新文件缓冲失败: {}", e))?;
    drop(file);

    on_progress(UpdateDownloadProgressEvent {
        downloaded_bytes: downloaded,
        total_bytes: Some(downloaded),
        percent: Some(100.0),
        route_used: actual_route_label.clone(),
        stage: "verifying".to_string(),
    });

    if downloaded != asset.size || header_magic != *b"MZ" || digest_string(hash) != expected {
        return Err("更新文件与 GitHub 官方 SHA-256 或大小不符，已拒绝安装".into());
    }
    *READY.lock().map_err(|_| "更新状态不可用")? = Some(package);

    on_progress(UpdateDownloadProgressEvent {
        downloaded_bytes: downloaded,
        total_bytes: Some(downloaded),
        percent: Some(100.0),
        route_used: actual_route_label.clone(),
        stage: "ready".to_string(),
    });

    Ok(DownloadedUpdateInfo {
        version: safe_ver,
        file_path: final_path.to_string_lossy().to_string(),
        file_size: downloaded,
        sha256_or_note: format!(
            "SHA-256 校验通过 ({:.2} MB)",
            (downloaded as f64) / (1024.0 * 1024.0)
        ),
        route_used: actual_route_label,
    })
}

pub fn apply_downloaded_update_and_spawn(
    downloaded_path: &str,
) -> Result<OperationOutcome, String> {
    let mut ready = READY.lock().map_err(|_| "更新状态不可用")?;
    let pkg = ready
        .as_ref()
        .filter(|p| p.path == std::path::Path::new(downloaded_path))
        .ok_or("请先下载并验证官方更新包")?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let backup = exe.with_extension("exe.old");
    let stage = exe.with_extension(format!("{:016x}.new", rand::random::<u64>()));
    let mut output =
        File::create_new(&stage).map_err(|e| format!("无法写入程序目录，请检查权限：{e}"))?;
    let result = (|| -> Result<(), String> {
        let mut input = File::open(&pkg.path).map_err(|e| e.to_string())?;
        let mut hash = Sha256::new();
        use std::io::Read;
        let mut buf = [0; 65536];
        for _ in 0..=MAX_BYTES / 65536 {
            let n = input.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
            output.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        }
        output.sync_all().map_err(|e| e.to_string())?;
        drop(output);
        if digest_string(hash) != pkg.digest {
            return Err("更新包已变化，请重新下载".into());
        }
        fs::rename(&exe, &backup).map_err(|e| format!("无法备份当前版本：{e}"))?;
        if let Err(e) = fs::rename(&stage, &exe).and_then(|_| {
            std::process::Command::new(&exe)
                .arg(format!("--wait-parent={}", std::process::id()))
                .spawn()
        }) {
            fs::rename(&backup, &exe).map_err(|err| {
                format!(
                    "启动失败 {e}，恢复失败 {err}，原程序位于 {}",
                    backup.display()
                )
            })?;
            return Err(format!("启动失败，已恢复旧版本：{e}"));
        }
        Ok(())
    })();
    let _ = fs::remove_file(stage);
    result?;
    ready.take();
    Ok(OperationOutcome {
        ok: true,
        message: "更新完成，正在重启 RustDNS…".into(),
        detail: None,
        snapshot_id: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unverified_packages_and_invalid_versions() {
        assert!(apply_downloaded_update_and_spawn("untrusted.exe").is_err());
        assert!(!is_newer_version("2.0.0", "9.bad"));
        assert!(is_newer_version("2.0.0-beta.2", "2.0.0-beta.10"));
        assert_eq!(
            digest_string(Sha256::new()),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert!(!valid_digest("sha256:bad"));
    }

    #[test]
    fn formats_gh_proxy_next_urls_cleanly() {
        let gh =
            "https://github.com/4KAForever11/rust-dns-tool/releases/download/v2.0.0/RustDNS.exe";
        assert_eq!(
            format_mirror_download_url("https://gh-proxy.gdpicp.top/", gh),
            "https://gh-proxy.gdpicp.top/https://github.com/4KAForever11/rust-dns-tool/releases/download/v2.0.0/RustDNS.exe"
        );
        assert_eq!(
            format_mirror_download_url("gh-proxy.gdpicp.top", gh),
            "https://gh-proxy.gdpicp.top/https://github.com/4KAForever11/rust-dns-tool/releases/download/v2.0.0/RustDNS.exe"
        );
    }

    #[test]
    fn compares_semantic_versions_accurately() {
        assert!(is_newer_version("1.0.0", "2.0.0"));
        assert!(is_newer_version("v2.0.0", "v2.0.1"));
        assert!(is_newer_version("2.0.0-beta.1", "2.0.0"));
        assert!(!is_newer_version("2.0.0", "2.0.0"));
        assert!(!is_newer_version("2.1.0", "2.0.9"));
    }

    #[test]
    fn smart_route_prioritizes_proxy_and_tun_then_china_mirror() {
        // 1. China IP WITHOUT proxy or TUN -> auto mirror
        let (r1, _) = decide_update_route("auto", None, &[], Some("CN"), DEFAULT_MIRROR_URL);
        assert_eq!(r1, "mirror");

        // 2. China IP WITH System Proxy -> use proxy to connect to GitHub!
        let (r2, _) = decide_update_route(
            "auto",
            Some("http://127.0.0.1:7890"),
            &[],
            Some("CN"),
            DEFAULT_MIRROR_URL,
        );
        assert_eq!(r2, "proxy_github");

        // 3. China IP WITH TUN virtual adapter -> use TUN to connect to GitHub!
        let tuns = vec!["Mihomo (Meta Wintun)".to_string()];
        let (r3, _) = decide_update_route("auto", None, &tuns, Some("CN"), DEFAULT_MIRROR_URL);
        assert_eq!(r3, "tun_github");

        // 4. Overseas IP without proxy/TUN -> direct GitHub
        let (r4, _) = decide_update_route("auto", None, &[], Some("US"), DEFAULT_MIRROR_URL);
        assert_eq!(r4, "direct_github");

        // 5. Explicit mirror mode always uses mirror even with proxy/overseas
        let (r5, _) = decide_update_route(
            "mirror",
            Some("http://127.0.0.1:7890"),
            &tuns,
            Some("US"),
            "https://gh-proxy.gdpicp.top/",
        );
        assert_eq!(r5, "mirror");
    }

    #[test]
    fn builds_prioritized_latest_json_endpoints_and_parses_tauri_manifest() {
        let cn_endpoints = build_tauri_updater_endpoints("mirror", DEFAULT_MIRROR_URL);
        assert_eq!(
            cn_endpoints[0],
            "https://gh-proxy.gdpicp.top/https://github.com/4KAForever11/rust-dns-tool/releases/latest/download/latest.json"
        );
        assert_eq!(cn_endpoints[1], OFFICIAL_LATEST_JSON_URL);

        let direct_endpoints = build_tauri_updater_endpoints("direct_github", DEFAULT_MIRROR_URL);
        assert_eq!(direct_endpoints[0], OFFICIAL_LATEST_JSON_URL);
        assert_eq!(direct_endpoints[1], cn_endpoints[0]);

        let sample = r#"{
            "version": "2.3.0",
            "notes": "Cargo Workspace + CLI + Tauri Updater",
            "pub_date": "2026-12-26T12:00:00Z",
            "platforms": {
                "windows-x86_64": {
                    "signature": "dW50cnVzdGVkIGNvbW1lbnQ6...",
                    "url": "https://github.com/4KAForever11/rust-dns-tool/releases/download/v2.3.0/RustDNS_2.3.0_x64-setup.nsis.zip"
                }
            }
        }"#;
        let parsed = parse_tauri_latest_manifest(sample).unwrap();
        assert_eq!(parsed.version, "2.3.0");
        assert!(parsed.platforms.contains_key("windows-x86_64"));
    }

    #[test]
    fn stable_and_beta_channels_filter_prereleases_accurately() {
        let mk = |tag: &str, pre: bool, draft: bool| GithubReleaseDto {
            tag_name: tag.into(),
            name: Some(tag.into()),
            body: None,
            published_at: None,
            html_url: format!("https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}/releases/tag/{tag}"),
            draft,
            prerelease: pre,
            assets: vec![],
        };
        let list = vec![
            mk("v4.1.0-beta.2", true, false),
            mk("v4.1.0-beta.3", true, true), // draft must always be ignored
            mk("v4.0.0", false, false),
            mk("v3.6.0", false, false),
        ];

        let stable = select_release_for_channel(&list, "stable").unwrap();
        assert_eq!(stable.tag_name, "v4.0.0");

        let beta = select_release_for_channel(&list, "beta").unwrap();
        assert_eq!(beta.tag_name, "v4.1.0-beta.2");
    }
}
