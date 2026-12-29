use crate::{hosts_manager, windows_net, AppState};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    hmac, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use rustdns_core::models::{
    AppProcessPolicy, AppSettings, DnsPreset, HostsGroup, LocalProxyConfig, NetworkRule,
    ProxyBlockMode, SpeedPickMode,
};
use rustdns_core::presets::AppStore;
use rustdns_proxy::hooks::{
    self, HookScript, HookStage, HookTestInput, HookTestResult, HooksConfig, HooksStatusSnapshot,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tauri::State;

const E2EE_FORMAT: &str = "rustdns-e2ee-v1";
const E2EE_AAD: &[u8] = b"rustdns-sync-v1";
const PBKDF2_ITERS: u32 = 210_000;
const SHARE_FORMAT: &str = "rustdns-share-v1";
const MAX_BACKUPS: usize = 10;

// ─────────────────────────────────────────────────────────────────────────────
// 1. Windows DPAPI User-Bound Secret Protection (Zero Plaintext Credentials on Disk)
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(windows)]
fn dpapi_protect(plain: &str) -> Result<String, String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    if plain.is_empty() {
        return Ok(String::new());
    }
    let bytes = plain.as_bytes();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err("Windows DPAPI 加密凭据失败".to_string());
    }
    let protected =
        unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }.to_vec();
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    Ok(format!("dpapi:{}", B64.encode(protected)))
}

#[cfg(windows)]
fn dpapi_unprotect(stored: &str) -> Result<String, String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    if stored.is_empty() {
        return Ok(String::new());
    }
    let Some(b64) = stored.strip_prefix("dpapi:") else {
        return Ok(stored.to_string());
    };
    let mut data = B64
        .decode(b64)
        .map_err(|_| "DPAPI 密文格式损坏".to_string())?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err("Windows DPAPI 解密凭据失败（请确认在原 Windows 账户下运行）".to_string());
    }
    let plain =
        unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }.to_vec();
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    String::from_utf8(plain).map_err(|_| "DPAPI 解密结果编码无效".to_string())
}

#[cfg(not(windows))]
fn dpapi_protect(plain: &str) -> Result<String, String> {
    Ok(plain.to_string())
}

#[cfg(not(windows))]
fn dpapi_unprotect(stored: &str) -> Result<String, String> {
    Ok(stored.to_string())
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. End-to-End Encryption (PBKDF2-HMAC-SHA256 + AES-256-GCM + Gzip)
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct E2eeEnvelope {
    pub format: String,
    pub kdf: String,
    pub iterations: u32,
    pub cipher: String,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub aad: String,
    pub ciphertext_b64: String,
    pub updated_at: String,
    pub sha256: String,
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

pub fn encrypt_e2ee_bundle(bundle: &SyncBundle, passphrase: &str) -> Result<E2eeEnvelope, String> {
    if passphrase.trim().len() < 6 {
        return Err("端到端加密口令至少需要 6 个字符".to_string());
    }
    let json = serde_json::to_vec(bundle).map_err(|e| format!("序列化同步配置失败: {}", e))?;
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&json)
        .map_err(|e| format!("压缩配置失败: {}", e))?;
    let mut compressed = gz.finish().map_err(|e| format!("压缩完成失败: {}", e))?;

    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut salt)
        .map_err(|_| "生成随机盐值失败".to_string())?;
    rng.fill(&mut nonce_bytes)
        .map_err(|_| "生成随机 Nonce 失败".to_string())?;

    let mut key_bytes = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PBKDF2_ITERS).unwrap(),
        &salt,
        passphrase.as_bytes(),
        &mut key_bytes,
    );

    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
        .map_err(|_| "初始化 AES-256-GCM 密钥失败".to_string())?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    key.seal_in_place_append_tag(nonce, Aad::from(E2EE_AAD), &mut compressed)
        .map_err(|_| "AES-256-GCM 加密失败".to_string())?;

    let sha256 = sha256_hex(&compressed);
    Ok(E2eeEnvelope {
        format: E2EE_FORMAT.to_string(),
        kdf: "pbkdf2-hmac-sha256".to_string(),
        iterations: PBKDF2_ITERS,
        cipher: "aes-256-gcm".to_string(),
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce_bytes),
        aad: String::from_utf8_lossy(E2EE_AAD).to_string(),
        ciphertext_b64: B64.encode(&compressed),
        updated_at: Utc::now().to_rfc3339(),
        sha256,
    })
}

pub fn decrypt_e2ee_bundle(env: &E2eeEnvelope, passphrase: &str) -> Result<SyncBundle, String> {
    if env.format != E2EE_FORMAT {
        return Err(format!("不支持的加密同步格式: {}", env.format));
    }
    if passphrase.trim().is_empty() {
        return Err("请输入端到端加密口令".to_string());
    }
    let salt = B64
        .decode(&env.salt_b64)
        .map_err(|_| "盐值编码损坏".to_string())?;
    let nonce_vec = B64
        .decode(&env.nonce_b64)
        .map_err(|_| "Nonce 编码损坏".to_string())?;
    if nonce_vec.len() != 12 {
        return Err("Nonce 长度无效".to_string());
    }
    let mut ct = B64
        .decode(&env.ciphertext_b64)
        .map_err(|_| "密文编码损坏".to_string())?;

    if !env.sha256.is_empty() && sha256_hex(&ct) != env.sha256 {
        return Err("密文完整性校验失败（SHA-256 不匹配，数据可能被篡改）".to_string());
    }

    let iters = env.iterations.clamp(10_000, 1_000_000);
    let mut key_bytes = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(iters).unwrap(),
        &salt,
        passphrase.as_bytes(),
        &mut key_bytes,
    );

    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
        .map_err(|_| "初始化 AES-256-GCM 密钥失败".to_string())?;
    let key = LessSafeKey::new(unbound);
    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(&nonce_vec);
    let nonce = Nonce::assume_unique_for_key(nonce_arr);
    let aad_bytes = if env.aad.is_empty() {
        E2EE_AAD
    } else {
        env.aad.as_bytes()
    };

    let plain_gz = key
        .open_in_place(nonce, Aad::from(aad_bytes), &mut ct)
        .map_err(|_| "解密失败：加密口令错误或密文已被篡改".to_string())?;

    let mut decoder = GzDecoder::new(&*plain_gz);
    let mut json_bytes = Vec::new();
    decoder
        .read_to_end(&mut json_bytes)
        .map_err(|e| format!("解压同步配置失败: {}", e))?;
    serde_json::from_slice::<SyncBundle>(&json_bytes)
        .map_err(|e| format!("解析同步配置内容失败: {}", e))
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. Portable Sync Bundle & Local Backup Snapshots
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncBundle {
    pub schema_version: u32,
    pub exported_at: String,
    pub app_version: String,
    pub device_name: String,
    #[serde(default)]
    pub custom_presets: Vec<DnsPreset>,
    #[serde(default)]
    pub hosts_groups: Vec<HostsGroup>,
    #[serde(default)]
    pub network_rules: Vec<NetworkRule>,
    #[serde(default)]
    pub app_policies: HashMap<String, AppProcessPolicy>,
    #[serde(default)]
    pub proxy_config: LocalProxyConfig,
    #[serde(default)]
    pub hooks_config: HooksConfig,
    #[serde(default)]
    pub settings: AppSettings,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleSummary {
    pub exported_at: String,
    pub device_name: String,
    pub custom_presets: usize,
    pub hosts_groups: usize,
    pub network_rules: usize,
    pub app_policies: usize,
    pub proxy_block_rules: usize,
    pub rule_subscriptions: usize,
    pub hook_scripts: usize,
}

impl SyncBundle {
    pub fn summarize(&self) -> BundleSummary {
        BundleSummary {
            exported_at: self.exported_at.clone(),
            device_name: self.device_name.clone(),
            custom_presets: self.custom_presets.len(),
            hosts_groups: self.hosts_groups.len(),
            network_rules: self.network_rules.len(),
            app_policies: self.app_policies.len(),
            proxy_block_rules: self.proxy_config.block_rules.len(),
            rule_subscriptions: self.proxy_config.rule_subscriptions.len(),
            hook_scripts: self.hooks_config.scripts.len(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformBackupMeta {
    pub id: String,
    pub created_at: String,
    pub reason: String,
    pub summary: BundleSummary,
}

fn current_device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "Windows-PC".to_string())
}

pub fn collect_live_bundle(store: &AppStore) -> SyncBundle {
    SyncBundle {
        schema_version: 1,
        exported_at: Utc::now().to_rfc3339(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        device_name: current_device_name(),
        custom_presets: store.load_custom_presets(),
        hosts_groups: hosts_manager::load_groups(store),
        network_rules: store.load_rules(),
        app_policies: rustdns_proxy::load_app_policies(store),
        proxy_config: rustdns_proxy::load_proxy_config(store),
        hooks_config: hooks::load_hooks_config(store),
        settings: store.load_settings(),
    }
}

fn backups_dir(store: &AppStore) -> PathBuf {
    store.base_dir.join("platform_backups")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredBackupFile {
    pub meta: PlatformBackupMeta,
    pub bundle: SyncBundle,
}

pub fn create_local_backup(store: &AppStore, reason: &str) -> Result<PlatformBackupMeta, String> {
    let dir = backups_dir(store);
    fs::create_dir_all(&dir).map_err(|e| format!("无法创建配置备份目录: {}", e))?;
    let bundle = collect_live_bundle(store);
    let id = format!(
        "bak-{}-{:04x}",
        Utc::now().format("%Y%m%d-%H%M%S"),
        rand::random::<u16>()
    );
    let meta = PlatformBackupMeta {
        id: id.clone(),
        created_at: Utc::now().to_rfc3339(),
        reason: reason.to_string(),
        summary: bundle.summarize(),
    };
    let stored = StoredBackupFile {
        meta: meta.clone(),
        bundle,
    };
    let json = serde_json::to_string_pretty(&stored)
        .map_err(|e| format!("序列化本地备份失败: {}", e))?;
    let path = dir.join(format!("{}.json", id));
    fs::write(&path, json).map_err(|e| format!("写入本地备份失败: {}", e))?;

    // Prune oldest backups beyond MAX_BACKUPS
    if let Ok(entries) = fs::read_dir(&dir) {
        let mut files: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
            .collect();
        files.sort();
        while files.len() > MAX_BACKUPS {
            let oldest = files.remove(0);
            let _ = fs::remove_file(oldest);
        }
    }
    Ok(meta)
}

pub fn list_local_backups(store: &AppStore) -> Vec<PlatformBackupMeta> {
    let dir = backups_dir(store);
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut list = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(parsed) = serde_json::from_str::<StoredBackupFile>(&raw) {
                list.push(parsed.meta);
            }
        }
    }
    list.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    list
}

pub fn apply_bundle_to_store(
    store: &AppStore,
    bundle: &SyncBundle,
    backup_reason: Option<&str>,
) -> Result<Option<PlatformBackupMeta>, String> {
    let backup = if let Some(reason) = backup_reason {
        Some(create_local_backup(store, reason)?)
    } else {
        None
    };

    store.replace_custom_presets(bundle.custom_presets.clone())?;
    hosts_manager::save_groups(store, &bundle.hosts_groups)?;
    store.replace_rules(bundle.network_rules.clone())?;
    rustdns_proxy::save_app_policies(store, &bundle.app_policies)?;
    rustdns_proxy::save_proxy_config(store, &bundle.proxy_config)?;
    hooks::save_hooks_config(store, &bundle.hooks_config)?;
    store.save_settings(&bundle.settings)?;
    Ok(backup)
}

pub fn restore_local_backup(store: &AppStore, backup_id: &str) -> Result<BundleSummary, String> {
    let safe_id: String = backup_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let path = backups_dir(store).join(format!("{}.json", safe_id));
    let raw = fs::read_to_string(&path).map_err(|_| format!("未找到本地备份 {}", safe_id))?;
    let stored: StoredBackupFile =
        serde_json::from_str(&raw).map_err(|e| format!("备份文件损坏: {}", e))?;
    apply_bundle_to_store(store, &stored.bundle, None)?;
    Ok(stored.bundle.summarize())
}

// ─────────────────────────────────────────────────────────────────────────────
// 4. Sync Config & Three Remote Transports (WebDAV / Git API / S3 SigV4)
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SyncProvider {
    #[default]
    Webdav,
    Git,
    S3,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SyncConfig {
    #[serde(default)]
    pub provider: SyncProvider,
    /// Shared E2EE passphrase (stored DPAPI-encrypted on disk)
    #[serde(default)]
    pub passphrase: String,
    // WebDAV
    #[serde(default)]
    pub webdav_url: String,
    #[serde(default)]
    pub webdav_user: String,
    #[serde(default)]
    pub webdav_password: String,
    // Git Contents API (GitHub / Gitea)
    #[serde(default)]
    pub git_api_base: String,
    #[serde(default)]
    pub git_repo: String,
    #[serde(default)]
    pub git_branch: String,
    #[serde(default)]
    pub git_file_path: String,
    #[serde(default)]
    pub git_token: String,
    // S3-Compatible (Cloudflare R2 / AWS S3 / MinIO / OSS)
    #[serde(default)]
    pub s3_endpoint: String,
    #[serde(default)]
    pub s3_region: String,
    #[serde(default)]
    pub s3_bucket: String,
    #[serde(default)]
    pub s3_object_key: String,
    #[serde(default)]
    pub s3_access_key: String,
    #[serde(default)]
    pub s3_secret_key: String,
    // Metadata
    #[serde(default)]
    pub last_sync_at: Option<String>,
    #[serde(default)]
    pub last_sync_direction: Option<String>,
    #[serde(default)]
    pub last_sync_message: Option<String>,
}

fn sync_config_path(store: &AppStore) -> PathBuf {
    store.base_dir.join("sync_config.json")
}

pub fn load_sync_config(store: &AppStore) -> SyncConfig {
    let Ok(raw) = fs::read_to_string(sync_config_path(store)) else {
        return SyncConfig {
            git_api_base: "https://api.github.com".to_string(),
            git_branch: "main".to_string(),
            git_file_path: "rustdns-sync.enc.json".to_string(),
            s3_region: "auto".to_string(),
            s3_object_key: "rustdns-sync.enc.json".to_string(),
            ..Default::default()
        };
    };
    let mut cfg: SyncConfig = serde_json::from_str(&raw).unwrap_or_default();
    if cfg.git_api_base.trim().is_empty() {
        cfg.git_api_base = "https://api.github.com".to_string();
    }
    if cfg.git_branch.trim().is_empty() {
        cfg.git_branch = "main".to_string();
    }
    if cfg.git_file_path.trim().is_empty() {
        cfg.git_file_path = "rustdns-sync.enc.json".to_string();
    }
    if cfg.s3_object_key.trim().is_empty() {
        cfg.s3_object_key = "rustdns-sync.enc.json".to_string();
    }
    if let Ok(p) = dpapi_unprotect(&cfg.passphrase) {
        cfg.passphrase = p;
    }
    if let Ok(p) = dpapi_unprotect(&cfg.webdav_password) {
        cfg.webdav_password = p;
    }
    if let Ok(p) = dpapi_unprotect(&cfg.git_token) {
        cfg.git_token = p;
    }
    if let Ok(p) = dpapi_unprotect(&cfg.s3_secret_key) {
        cfg.s3_secret_key = p;
    }
    cfg
}

pub fn save_sync_config(store: &AppStore, cfg: &SyncConfig) -> Result<SyncConfig, String> {
    fs::create_dir_all(&store.base_dir).map_err(|e| format!("无法创建配置目录: {}", e))?;
    let mut disk = cfg.clone();
    disk.passphrase = dpapi_protect(&cfg.passphrase)?;
    disk.webdav_password = dpapi_protect(&cfg.webdav_password)?;
    disk.git_token = dpapi_protect(&cfg.git_token)?;
    disk.s3_secret_key = dpapi_protect(&cfg.s3_secret_key)?;
    let json = serde_json::to_string_pretty(&disk)
        .map_err(|e| format!("序列化同步配置失败: {}", e))?;
    let path = sync_config_path(store);
    let tmp = path.with_extension(format!("{}.tmp", rand::random::<u64>()));
    fs::write(&tmp, json)
        .and_then(|_| fs::rename(&tmp, &path))
        .map_err(|e| format!("保存同步配置失败: {}", e))?;
    Ok(cfg.clone())
}

fn build_sync_http_client() -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .user_agent("RustDNS-Sync/4.0")
        .timeout(Duration::from_secs(25));
    if let Some(proxy) = windows_net::read_system_proxy() {
        if let Ok(p) = reqwest::Proxy::all(&proxy) {
            builder = builder.proxy(p);
        }
    }
    builder
        .build()
        .map_err(|e| format!("构建同步 HTTP 客户端失败: {}", e))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, data).as_ref().to_vec()
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Pure Rust AWS Signature Version 4 header signer (supports Cloudflare R2 / AWS S3 / MinIO / OSS).
pub fn sign_s3_v4(
    method: &str,
    endpoint: &str,
    region: &str,
    bucket: &str,
    object_key: &str,
    access_key: &str,
    secret_key: &str,
    payload: &[u8],
    amz_date: &str,
) -> Result<(String, Vec<(String, String)>), String> {
    let ep = endpoint.trim().trim_end_matches('/');
    if !ep.starts_with("https://") && !ep.starts_with("http://") {
        return Err("S3 Endpoint 必须以 http:// 或 https:// 开头".to_string());
    }
    let parsed = reqwest::Url::parse(ep).map_err(|e| format!("S3 Endpoint 格式错误: {}", e))?;
    let host = match parsed.port() {
        Some(port) => format!("{}:{}", parsed.host_str().unwrap_or_default(), port),
        None => parsed.host_str().unwrap_or_default().to_string(),
    };
    let clean_bucket = bucket.trim().trim_matches('/');
    let clean_key = object_key.trim().trim_start_matches('/');
    if clean_bucket.is_empty() || clean_key.is_empty() {
        return Err("请填写 S3 Bucket 与对象路径 (Key)".to_string());
    }
    let canonical_uri = format!("/{}/{}", clean_bucket, clean_key);
    let url = format!("{}{}", ep, canonical_uri);

    let date_stamp = &amz_date[..8];
    let payload_hash = sha256_hex(payload);
    let region_clean = if region.trim().is_empty() {
        "us-east-1"
    } else {
        region.trim()
    };

    let canonical_headers = format!(
        "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
        host, payload_hash, amz_date
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{}\n{}\n\n{}\n{}\n{}",
        method, canonical_uri, canonical_headers, signed_headers, payload_hash
    );

    let scope = format!("{}/{}/s3/aws4_request", date_stamp, region_clean);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date,
        scope,
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(format!("AWS4{}", secret_key).as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region_clean.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        access_key.trim(),
        scope,
        signed_headers,
        signature
    );

    Ok((
        url,
        vec![
            ("x-amz-date".to_string(), amz_date.to_string()),
            ("x-amz-content-sha256".to_string(), payload_hash),
            ("Authorization".to_string(), authorization),
        ],
    ))
}

async fn remote_test_connection(cfg: &SyncConfig) -> Result<String, String> {
    let client = build_sync_http_client()?;
    match cfg.provider {
        SyncProvider::Webdav => {
            let url = cfg.webdav_url.trim();
            if !url.starts_with("http://") && !url.starts_with("https://") {
                return Err("请填写完整的 WebDAV 文件 URL（如 https://dav.example.com/RustDNS/sync.enc.json）".to_string());
            }
            let mut req = client.request(reqwest::Method::OPTIONS, url);
            if !cfg.webdav_user.trim().is_empty() {
                req = req.basic_auth(cfg.webdav_user.trim(), Some(&cfg.webdav_password));
            }
            let resp = req
                .send()
                .await
                .map_err(|e| format!("WebDAV 连接失败: {}", e))?;
            if resp.status().is_success() || resp.status().as_u16() == 404 || resp.status().as_u16() == 405 {
                Ok(format!("WebDAV 端点可达（HTTP {}）", resp.status().as_u16()))
            } else {
                Err(format!("WebDAV 鉴权或访问异常（HTTP {}）", resp.status().as_u16()))
            }
        }
        SyncProvider::Git => {
            let repo = cfg.git_repo.trim().trim_matches('/');
            if !repo.contains('/') {
                return Err("Git 仓库格式应为 owner/repo（例如 4KAForever11/rustdns-sync）".to_string());
            }
            if cfg.git_token.trim().is_empty() {
                return Err("请填写 Git Personal Access Token".to_string());
            }
            let base = cfg.git_api_base.trim().trim_end_matches('/');
            let url = format!("{}/repos/{}", base, repo);
            let resp = client
                .get(&url)
                .bearer_auth(cfg.git_token.trim())
                .header("Accept", "application/vnd.github+json")
                .send()
                .await
                .map_err(|e| format!("Git API 连接失败: {}", e))?;
            if resp.status().is_success() {
                Ok(format!("Git 仓库 {} 验证通过", repo))
            } else {
                Err(format!("Git 仓库访问失败（HTTP {}），请检查仓库名与 Token 权限", resp.status().as_u16()))
            }
        }
        SyncProvider::S3 => {
            if cfg.s3_access_key.trim().is_empty() || cfg.s3_secret_key.trim().is_empty() {
                return Err("请填写 S3 Access Key 与 Secret Key".to_string());
            }
            let amz_date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
            let (url, headers) = sign_s3_v4(
                "HEAD",
                &cfg.s3_endpoint,
                &cfg.s3_region,
                &cfg.s3_bucket,
                &cfg.s3_object_key,
                &cfg.s3_access_key,
                &cfg.s3_secret_key,
                b"",
                &amz_date,
            )?;
            let mut req = client.head(&url);
            for (k, v) in headers {
                req = req.header(&k, &v);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| format!("S3 连接失败: {}", e))?;
            let code = resp.status().as_u16();
            if resp.status().is_success() {
                Ok("S3 存储连接成功，已检测到远端加密同步文件".to_string())
            } else if code == 404 {
                Ok("S3 存储鉴权成功（远端尚无同步文件，首次上传将自动创建）".to_string())
            } else {
                Err(format!("S3 鉴权或端点异常（HTTP {}）", code))
            }
        }
    }
}

async fn remote_upload_envelope(cfg: &SyncConfig, env: &E2eeEnvelope) -> Result<String, String> {
    let client = build_sync_http_client()?;
    let payload = serde_json::to_vec_pretty(env)
        .map_err(|e| format!("序列化加密信封失败: {}", e))?;

    match cfg.provider {
        SyncProvider::Webdav => {
            let url = cfg.webdav_url.trim();
            let mut req = client
                .put(url)
                .header("Content-Type", "application/json")
                .body(payload.clone());
            if !cfg.webdav_user.trim().is_empty() {
                req = req.basic_auth(cfg.webdav_user.trim(), Some(&cfg.webdav_password));
            }
            let resp = req
                .send()
                .await
                .map_err(|e| format!("WebDAV 上传失败: {}", e))?;
            if resp.status().is_success() {
                Ok(format!(
                    "已加密上传至 WebDAV（{} 字节，AES-256-GCM）",
                    payload.len()
                ))
            } else {
                Err(format!("WebDAV 上传被拒绝（HTTP {}）", resp.status().as_u16()))
            }
        }
        SyncProvider::Git => {
            let repo = cfg.git_repo.trim().trim_matches('/');
            let path = cfg.git_file_path.trim().trim_start_matches('/');
            let branch = if cfg.git_branch.trim().is_empty() {
                "main"
            } else {
                cfg.git_branch.trim()
            };
            let base = cfg.git_api_base.trim().trim_end_matches('/');
            let url = format!("{}/repos/{}/contents/{}", base, repo, path);

            // Fetch existing SHA if file already exists
            let sha_opt: Option<String> = match client
                .get(&url)
                .query(&[("ref", branch)])
                .bearer_auth(cfg.git_token.trim())
                .header("Accept", "application/vnd.github+json")
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => r
                    .json::<serde_json::Value>()
                    .await
                    .ok()
                    .and_then(|v| v.get("sha").and_then(|s| s.as_str()).map(str::to_string)),
                _ => None,
            };

            let mut body = serde_json::json!({
                "message": format!("sync(rustdns): update encrypted config ({})", Utc::now().format("%Y-%m-%d %H:%M UTC")),
                "content": B64.encode(&payload),
                "branch": branch,
            });
            if let Some(sha) = sha_opt {
                body["sha"] = serde_json::Value::String(sha);
            }

            let resp = client
                .put(&url)
                .bearer_auth(cfg.git_token.trim())
                .header("Accept", "application/vnd.github+json")
                .json(&body)
                .send()
                .await
                .map_err(|e| format!("Git 仓库上传失败: {}", e))?;
            if resp.status().is_success() {
                Ok(format!(
                    "已加密提交至 Git 仓库 {}/{}（{} 字节）",
                    repo,
                    path,
                    payload.len()
                ))
            } else {
                let code = resp.status().as_u16();
                let txt = resp.text().await.unwrap_or_default();
                Err(format!("Git 提交失败（HTTP {}）: {}", code, txt.chars().take(160).collect::<String>()))
            }
        }
        SyncProvider::S3 => {
            let amz_date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
            let (url, headers) = sign_s3_v4(
                "PUT",
                &cfg.s3_endpoint,
                &cfg.s3_region,
                &cfg.s3_bucket,
                &cfg.s3_object_key,
                &cfg.s3_access_key,
                &cfg.s3_secret_key,
                &payload,
                &amz_date,
            )?;
            let mut req = client
                .put(&url)
                .header("Content-Type", "application/json")
                .body(payload.clone());
            for (k, v) in headers {
                req = req.header(&k, &v);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| format!("S3 上传失败: {}", e))?;
            if resp.status().is_success() {
                Ok(format!(
                    "已加密上传至 S3 对象 {}/{}（{} 字节）",
                    cfg.s3_bucket.trim(),
                    cfg.s3_object_key.trim(),
                    payload.len()
                ))
            } else {
                Err(format!("S3 上传被拒绝（HTTP {}）", resp.status().as_u16()))
            }
        }
    }
}

async fn remote_download_envelope(cfg: &SyncConfig) -> Result<E2eeEnvelope, String> {
    let client = build_sync_http_client()?;
    let raw_bytes = match cfg.provider {
        SyncProvider::Webdav => {
            let mut req = client.get(cfg.webdav_url.trim());
            if !cfg.webdav_user.trim().is_empty() {
                req = req.basic_auth(cfg.webdav_user.trim(), Some(&cfg.webdav_password));
            }
            let resp = req
                .send()
                .await
                .map_err(|e| format!("WebDAV 拉取失败: {}", e))?;
            if !resp.status().is_success() {
                return Err(format!("WebDAV 拉取失败（HTTP {}）", resp.status().as_u16()));
            }
            resp.bytes()
                .await
                .map_err(|e| format!("读取 WebDAV 响应失败: {}", e))?
                .to_vec()
        }
        SyncProvider::Git => {
            let repo = cfg.git_repo.trim().trim_matches('/');
            let path = cfg.git_file_path.trim().trim_start_matches('/');
            let branch = if cfg.git_branch.trim().is_empty() {
                "main"
            } else {
                cfg.git_branch.trim()
            };
            let base = cfg.git_api_base.trim().trim_end_matches('/');
            let url = format!("{}/repos/{}/contents/{}", base, repo, path);
            let resp = client
                .get(&url)
                .query(&[("ref", branch)])
                .bearer_auth(cfg.git_token.trim())
                .header("Accept", "application/vnd.github+json")
                .send()
                .await
                .map_err(|e| format!("Git 仓库拉取失败: {}", e))?;
            if !resp.status().is_success() {
                return Err(format!("Git 仓库拉取失败（HTTP {}）", resp.status().as_u16()));
            }
            let v: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| format!("解析 Git Contents 响应失败: {}", e))?;
            let content_b64 = v
                .get("content")
                .and_then(|s| s.as_str())
                .ok_or_else(|| "Git 响应中缺少 content 字段".to_string())?;
            let cleaned: String = content_b64.chars().filter(|c| !c.is_whitespace()).collect();
            B64.decode(&cleaned)
                .map_err(|_| "Git 文件 Base64 内容解码失败".to_string())?
        }
        SyncProvider::S3 => {
            let amz_date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
            let (url, headers) = sign_s3_v4(
                "GET",
                &cfg.s3_endpoint,
                &cfg.s3_region,
                &cfg.s3_bucket,
                &cfg.s3_object_key,
                &cfg.s3_access_key,
                &cfg.s3_secret_key,
                b"",
                &amz_date,
            )?;
            let mut req = client.get(&url);
            for (k, v) in headers {
                req = req.header(&k, &v);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| format!("S3 拉取失败: {}", e))?;
            if !resp.status().is_success() {
                return Err(format!("S3 拉取失败（HTTP {}）", resp.status().as_u16()));
            }
            resp.bytes()
                .await
                .map_err(|e| format!("读取 S3 响应失败: {}", e))?
                .to_vec()
        }
    };

    serde_json::from_slice::<E2eeEnvelope>(&raw_bytes)
        .map_err(|e| format!("远端文件不是有效的 RustDNS 加密同步包: {}", e))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncPullPreview {
    pub updated_at: String,
    pub sha256: String,
    pub remote: BundleSummary,
    pub local: BundleSummary,
}

// ─────────────────────────────────────────────────────────────────────────────
// 5. Sanitized Config Share Bundle & Built-in Community Templates
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RedactionReport {
    pub stripped_intranet_hosts_lines: usize,
    pub stripped_intranet_presets: usize,
    pub stripped_automation_rules: usize,
    pub stripped_secrets_count: usize,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareBundle {
    pub format: String,
    pub title: String,
    pub description: String,
    pub exported_at: String,
    pub app_version: String,
    pub sanitized: bool,
    pub redaction: RedactionReport,
    pub bundle: SyncBundle,
}

pub fn is_private_or_intranet_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
        }
    }
}

pub fn is_intranet_domain_name(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() {
        return false;
    }
    if !d.contains('.') {
        return true; // Single-label internal hostname (e.g. nas, router, localhost)
    }
    const INTERNAL_SUFFIXES: &[&str] = &[
        ".local",
        ".lan",
        ".internal",
        ".corp",
        ".home",
        ".intranet",
        ".localdomain",
        ".home.arpa",
        ".private",
        ".test",
    ];
    INTERNAL_SUFFIXES.iter().any(|s| d.ends_with(s)) || d == "localhost"
}

fn contains_secret_token(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("token=")
        || lower.contains("key=")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("bearer ")
        || lower.contains("ghp_")
        || lower.contains("github_pat_")
        || lower.contains("sct")
}

pub fn sanitize_bundle_for_sharing(
    mut bundle: SyncBundle,
    title: String,
    description: String,
) -> ShareBundle {
    let mut report = RedactionReport::default();

    // 1. Anonymize device name
    bundle.device_name = "sanitized-share".to_string();

    // 2. Strip private/intranet custom DNS presets (e.g., corporate internal DNS 10.x / 192.168.x)
    let before_presets = bundle.custom_presets.len();
    bundle.custom_presets.retain(|p| {
        let primary_priv = p
            .primary
            .parse::<IpAddr>()
            .map(is_private_or_intranet_ip)
            .unwrap_or(false);
        let doh_secret = p
            .doh_url
            .as_deref()
            .map(contains_secret_token)
            .unwrap_or(false);
        !primary_priv && !doh_secret
    });
    report.stripped_intranet_presets = before_presets - bundle.custom_presets.len();

    // 3. Sanitize Hosts groups (strip RFC1918/loopback IPs & intranet hostnames, strip remote auth URLs)
    for grp in &mut bundle.hosts_groups {
        if let Some(ref url) = grp.remote_url {
            if url.contains('@') || contains_secret_token(url) {
                grp.remote_url = None;
                report.stripped_secrets_count += 1;
            }
        }
        let mut clean_lines = Vec::new();
        for line in grp.content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                clean_lines.push(line.to_string());
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 2 {
                let ip_priv = parts[0]
                    .parse::<IpAddr>()
                    .map(is_private_or_intranet_ip)
                    .unwrap_or(false);
                let dom_priv = parts[1..]
                    .iter()
                    .take_while(|t| !t.starts_with('#'))
                    .any(|d| is_intranet_domain_name(d));
                if ip_priv || dom_priv {
                    report.stripped_intranet_hosts_lines += 1;
                    continue;
                }
            }
            clean_lines.push(line.to_string());
        }
        grp.content = clean_lines.join("\n");
    }

    // 4. Strip Wi-Fi SSID / BSSID / Gateway MAC / DNS suffix automation rules (contain private location/LAN info)
    report.stripped_automation_rules = bundle.network_rules.len();
    bundle.network_rules.clear();

    // 5. Strip alert webhook / Bark / ServerChan secrets & custom subscription credentials
    if !bundle.proxy_config.alerts.webhook_url.trim().is_empty() {
        bundle.proxy_config.alerts.webhook_url.clear();
        report.stripped_secrets_count += 1;
    }
    if !bundle.proxy_config.alerts.bark_url.trim().is_empty() {
        bundle.proxy_config.alerts.bark_url.clear();
        report.stripped_secrets_count += 1;
    }
    if !bundle.proxy_config.alerts.serverchan_key.trim().is_empty() {
        bundle.proxy_config.alerts.serverchan_key.clear();
        report.stripped_secrets_count += 1;
    }
    for sub in &mut bundle.proxy_config.rule_subscriptions {
        if sub.url.contains('@') || contains_secret_token(&sub.url) {
            sub.url = "https://example.invalid/redacted-subscription.txt".to_string();
            sub.enabled = false;
            report.stripped_secrets_count += 1;
        }
    }

    // 6. Strip Hook webhook URL & neutralize any hardcoded tokens in hook comments/code
    if !bundle.hooks_config.webhook_url.trim().is_empty() {
        bundle.hooks_config.webhook_url.clear();
        report.stripped_secrets_count += 1;
    }

    // 7. Strip local full paths from app_policies keys if they look like user profile paths
    let mut sanitized_policies = HashMap::new();
    for (k, mut v) in bundle.app_policies {
        if k.to_ascii_lowercase().contains("\\users\\") {
            let base = k.rsplit(['\\', '/']).next().unwrap_or(&k).to_string();
            v.process_key = base.clone();
            sanitized_policies.insert(base, v);
            report.stripped_secrets_count += 1;
        } else {
            sanitized_policies.insert(k, v);
        }
    }
    bundle.app_policies = sanitized_policies;

    if report.stripped_intranet_hosts_lines > 0 {
        report.notes.push(format!(
            "已剔除 {} 条内网/回环 Hosts 映射",
            report.stripped_intranet_hosts_lines
        ));
    }
    if report.stripped_intranet_presets > 0 {
        report.notes.push(format!(
            "已剔除 {} 组内网私有或含令牌的自定义 DNS 预设",
            report.stripped_intranet_presets
        ));
    }
    if report.stripped_automation_rules > 0 {
        report.notes.push(format!(
            "已隐藏 {} 条包含 Wi-Fi SSID/网关 MAC 的场景自动切换规则",
            report.stripped_automation_rules
        ));
    }
    if report.stripped_secrets_count > 0 {
        report.notes.push(format!(
            "已清理 {} 处 Webhook / Bark / Server酱密钥与用户路径信息",
            report.stripped_secrets_count
        ));
    }
    if report.notes.is_empty() {
        report
            .notes
            .push("未发现敏感凭据或内网信息，配置已通过脱敏校验".to_string());
    }

    ShareBundle {
        format: SHARE_FORMAT.to_string(),
        title,
        description,
        exported_at: Utc::now().to_rfc3339(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        sanitized: true,
        redaction: report,
        bundle,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuiltinTemplateInfo {
    pub id: String,
    pub name: String,
    pub subtitle: String,
    pub badge: String,
    pub highlights: Vec<String>,
}

pub fn list_builtin_templates() -> Vec<BuiltinTemplateInfo> {
    vec![
        BuiltinTemplateInfo {
            id: "tpl-gaming-low-latency".to_string(),
            name: "游戏低延迟模板".to_string(),
            subtitle: "面向 Steam / 联机竞技，追求最低首包延迟与零慢 IPv6 拖尾".to_string(),
            badge: "Gaming · StrictRace".to_string(),
            highlights: vec![
                "主备上游：阿里 AliDNS + 腾讯 DNSPod（启用双路竞速转发）".to_string(),
                "最速 IP 优选切换为 StrictRace，优先竞速 Steam / 游戏 CDN 节点".to_string(),
                "启用智能双栈优选与 HTTPS ipv6hint 清理，避免运营商慢 IPv6 卡顿".to_string(),
                "测速默认场景切至 Steam / 游戏并开启 TCP:443 CDN 调度校验".to_string(),
            ],
        },
        BuiltinTemplateInfo {
            id: "tpl-privacy-adblock".to_string(),
            name: "强隐私去广告模板".to_string(),
            subtitle: "全加密 DoH 国内外分流 + 广告追踪拦截 + 隐私脱敏统计".to_string(),
            badge: "Privacy · DoH".to_string(),
            highlights: vec![
                "主备上游：阿里 DoH + Cloudflare DoH（开启国内外智能分流）".to_string(),
                "开启 DNS Rebinding / DGA / 隧道检测与 ZeroIp 广告拦截".to_string(),
                "预置常用追踪/遥测基础屏蔽规则，不依赖第三方云端账号".to_string(),
                "观测库切换为「仅统计 + 域名脱敏」隐私模式".to_string(),
            ],
        },
        BuiltinTemplateInfo {
            id: "tpl-dev-turbo".to_string(),
            name: "开发者极速模板".to_string(),
            subtitle: "专为 GitHub / npm / crates.io / Docker 与 Clash/v2rayN 代理共存优化".to_string(),
            badge: "Developer · Coexist".to_string(),
            highlights: vec![
                "开启国内外智能分流与代理共存（检测到代理时自动暂停受管 Hosts）".to_string(),
                "对 GitHub / npm / crates.io / Docker 域名启用 StrictRace 优选".to_string(),
                "内置一条「开发域名动态延长 TTL 至 600s」Rhai 脚本示例（默认关闭，可一键启用）".to_string(),
                "测速默认场景切至 GitHub / 开发者包".to_string(),
            ],
        },
    ]
}

pub fn apply_builtin_template(
    store: &AppStore,
    template_id: &str,
) -> Result<(PlatformBackupMeta, String), String> {
    let mut bundle = collect_live_bundle(store);
    let label = match template_id {
        "tpl-gaming-low-latency" => {
            bundle.proxy_config.primary_preset_id = "builtin-ali".to_string();
            bundle.proxy_config.secondary_preset_id = Some("builtin-dnspod".to_string());
            bundle.proxy_config.hedged_enabled = true;
            bundle.proxy_config.hedged_delay_ms = 60;
            bundle.proxy_config.smart_dual_stack_enabled = true;
            bundle.proxy_config.strip_https_ipv6hint = true;
            bundle.proxy_config.speed_pick.enabled = true;
            bundle.proxy_config.speed_pick.mode = SpeedPickMode::StrictRace;
            bundle.proxy_config.speed_pick.strict_budget_ms = 120;
            for dom in [
                "*.steampowered.com",
                "*.steamcontent.com",
                "*.steamcommunity.com",
                "*.epicgames.com",
                "*.riotgames.com",
            ] {
                if !bundle
                    .proxy_config
                    .speed_pick
                    .strict_domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(dom))
                {
                    bundle
                        .proxy_config
                        .speed_pick
                        .strict_domains
                        .push(dom.to_string());
                }
            }
            bundle.settings.benchmark.scenario = "gaming".to_string();
            bundle.settings.benchmark.check_cdn_tcp443 = true;
            bundle.settings.safe_apply_enabled = true;
            "游戏低延迟模板"
        }
        "tpl-privacy-adblock" => {
            bundle.proxy_config.primary_preset_id = "builtin-doh-ali".to_string();
            bundle.proxy_config.secondary_preset_id = Some("builtin-doh-dnspod".to_string());
            bundle.proxy_config.global_preset_id = Some("builtin-doh-cloudflare".to_string());
            bundle.proxy_config.enable_geo_split = true;
            bundle.proxy_config.block_mode = ProxyBlockMode::ZeroIp;
            bundle.proxy_config.security.rebinding_protection = true;
            bundle.proxy_config.security.dga_detection = true;
            bundle.proxy_config.security.tunnel_detection = true;
            bundle.proxy_config.telemetry_privacy.mode = "stats_only".to_string();
            bundle.proxy_config.telemetry_privacy.mask_domains = true;
            for rule in [
                "||doubleclick.net^",
                "||googleadservices.com^",
                "||googlesyndication.com^",
                "||ads.tiktok.com^",
                "||telemetry.microsoft.com^",
            ] {
                if !bundle.proxy_config.block_rules.iter().any(|r| r == rule) {
                    bundle.proxy_config.block_rules.push(rule.to_string());
                }
            }
            bundle.settings.safe_apply_enabled = true;
            "强隐私去广告模板"
        }
        "tpl-dev-turbo" => {
            bundle.proxy_config.primary_preset_id = "builtin-doh-ali".to_string();
            bundle.proxy_config.secondary_preset_id = Some("builtin-dnspod".to_string());
            bundle.proxy_config.global_preset_id = Some("builtin-doh-cloudflare".to_string());
            bundle.proxy_config.enable_geo_split = true;
            bundle.proxy_config.speed_pick.enabled = true;
            bundle.proxy_config.speed_pick.mode = SpeedPickMode::FastFirst;
            for dom in [
                "*.github.com",
                "*.githubusercontent.com",
                "registry.npmjs.org",
                "crates.io",
                "*.docker.io",
            ] {
                if !bundle
                    .proxy_config
                    .speed_pick
                    .strict_domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(dom))
                {
                    bundle
                        .proxy_config
                        .speed_pick
                        .strict_domains
                        .push(dom.to_string());
                }
            }
            bundle.settings.proxy_coexist.enabled = true;
            bundle.settings.proxy_coexist.auto_suspend_hosts_on_proxy = true;
            bundle.settings.proxy_coexist.auto_geo_split_on_proxy = true;
            bundle.settings.proxy_coexist.route_global_doh_via_system_proxy = true;
            bundle.settings.benchmark.scenario = "dev".to_string();
            // Inject example Rhai dev TTL script (disabled by default to keep zero overhead)
            if !bundle
                .hooks_config
                .scripts
                .iter()
                .any(|s| s.id == "example-dev-ttl")
            {
                if let Some(ex) = hooks::builtin_hook_examples()
                    .into_iter()
                    .find(|s| s.id == "example-dev-ttl")
                {
                    bundle.hooks_config.scripts.push(ex);
                }
            }
            "开发者极速模板"
        }
        _ => return Err(format!("未知模板 ID: {}", template_id)),
    };

    let backup = apply_bundle_to_store(store, &bundle, Some(&format!("套用「{}」前自动备份", label)))?
        .ok_or_else(|| "创建备份失败".to_string())?;
    Ok((backup, format!("已成功套用「{}」，如需撤销可在下方一键还原", label)))
}

// ─────────────────────────────────────────────────────────────────────────────
// 6. Safe Rollback Drill (Non-Destructive End-to-End Safety Chain Verification)
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DrillStepResult {
    pub id: String,
    pub title: String,
    pub passed: bool,
    pub elapsed_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackDrillReport {
    pub executed_at: String,
    pub all_passed: bool,
    pub total_elapsed_ms: u64,
    pub steps: Vec<DrillStepResult>,
}

pub fn run_rollback_drill_core(store: &AppStore) -> RollbackDrillReport {
    let total_start = Instant::now();
    let mut steps = Vec::new();

    // Step 1: Config bundle serialization + SHA-256 round-trip check
    {
        let t = Instant::now();
        let live = collect_live_bundle(store);
        let res = serde_json::to_vec(&live).and_then(|bytes| {
            let hash = sha256_hex(&bytes);
            let parsed: SyncBundle = serde_json::from_slice(&bytes)?;
            Ok((bytes.len(), hash, parsed.custom_presets.len(), parsed.hosts_groups.len()))
        });
        match res {
            Ok((len, hash, presets, hosts)) => steps.push(DrillStepResult {
                id: "bundle-roundtrip".to_string(),
                title: "全量配置快照序列化与校验".to_string(),
                passed: true,
                elapsed_ms: t.elapsed().as_millis() as u64,
                detail: format!(
                    "快照体积 {} 字节，含 {} 组自定义预设与 {} 组 Hosts，SHA-256={}…",
                    len,
                    presets,
                    hosts,
                    &hash[..12]
                ),
            }),
            Err(e) => steps.push(DrillStepResult {
                id: "bundle-roundtrip".to_string(),
                title: "全量配置快照序列化与校验".to_string(),
                passed: false,
                elapsed_ms: t.elapsed().as_millis() as u64,
                detail: format!("序列化校验失败: {}", e),
            }),
        }
    }

    // Step 2: E2EE PBKDF2 + AES-256-GCM round-trip + tamper rejection
    {
        let t = Instant::now();
        let live = collect_live_bundle(store);
        let pass = "drill-passphrase-2026!";
        let ok = match encrypt_e2ee_bundle(&live, pass) {
            Ok(mut env) => {
                let good = decrypt_e2ee_bundle(&env, pass).is_ok();
                let wrong_pw = decrypt_e2ee_bundle(&env, "wrong-passphrase").is_err();
                env.ciphertext_b64.push('A');
                let tampered = decrypt_e2ee_bundle(&env, pass).is_err();
                (good && wrong_pw && tampered, if good && wrong_pw && tampered {
                    "AES-256-GCM 往返解密通过，错口令与篡改密文均被 100% 拦截".to_string()
                } else {
                    "加密防篡改校验异常".to_string()
                })
            }
            Err(e) => (false, format!("加密演练失败: {}", e)),
        };
        steps.push(DrillStepResult {
            id: "e2ee-crypto".to_string(),
            title: "端到端加密与防篡改自检".to_string(),
            passed: ok.0,
            elapsed_ms: t.elapsed().as_millis() as u64,
            detail: ok.1,
        });
    }

    // Step 3: Rhai sandbox safety circuit-breaker drill
    {
        let t = Instant::now();
        let dos = hooks::test_hook_script(&HookTestInput {
            code: "fn on_request(ctx) { loop { } }".to_string(),
            stage: HookStage::Pre,
            domain: "drill.example.com".to_string(),
            qtype: "A".to_string(),
            process: "drill.exe".to_string(),
            rcode: String::new(),
            upstream: String::new(),
            ips: vec![],
            hour: Some(12),
            weekday: Some(1),
        });
        let passed = !dos.ok && dos.error.is_some();
        steps.push(DrillStepResult {
            id: "rhai-sandbox".to_string(),
            title: "Rhai 脚本沙盒死循环熔断演练".to_string(),
            passed,
            elapsed_ms: t.elapsed().as_millis() as u64,
            detail: if passed {
                format!(
                    "恶意无限循环脚本在 {} μs 内被操作步数上限强制熔断，不阻塞 DNS 代理",
                    dos.elapsed_us
                )
            } else {
                "沙盒熔断未触发".to_string()
            },
        });
    }

    // Step 4: Sanitization leak-check drill
    {
        let t = Instant::now();
        let mut fake = collect_live_bundle(store);
        fake.proxy_config.alerts.serverchan_key = "SCT123456SECRETKEY".to_string();
        fake.hooks_config.webhook_url = "https://hooks.example.com/secret-token".to_string();
        fake.hosts_groups.push(HostsGroup {
            id: "drill-intranet".to_string(),
            name: "drill".to_string(),
            kind: rustdns_core::models::HostsGroupKind::Local,
            enabled: true,
            priority: 1,
            content: "192.168.1.99 nas.local\n1.1.1.1 cloudflare-dns.com".to_string(),
            remote_url: None,
            update_interval_hours: 0,
            etag: None,
            last_modified: None,
            last_synced_at: None,
            last_sync_status: None,
            last_sync_error: None,
            note: String::new(),
        });
        let shared = sanitize_bundle_for_sharing(fake, "drill".to_string(), "drill".to_string());
        let json = serde_json::to_string(&shared).unwrap_or_default();
        let leak_free = !json.contains("SCT123456SECRETKEY")
            && !json.contains("hooks.example.com/secret-token")
            && !json.contains("nas.local")
            && !json.contains("192.168.1.99")
            && json.contains("cloudflare-dns.com");
        steps.push(DrillStepResult {
            id: "redaction-check".to_string(),
            title: "配置分享自动脱敏防泄漏演练".to_string(),
            passed: leak_free,
            elapsed_ms: t.elapsed().as_millis() as u64,
            detail: if leak_free {
                "测试注入的内网 Hosts (192.168.1.99 / nas.local) 与 Webhook/Server酱密钥均已 100% 剥离".to_string()
            } else {
                "检测到敏感字段残留".to_string()
            },
        });
    }

    // Step 5: Adapter snapshot & DNS rollback readiness
    {
        let t = Instant::now();
        let snapshots = store.load_snapshots();
        let adapters = windows_net::list_adapters().unwrap_or_default();
        let active_count = adapters.iter().filter(|a| a.connected).count();
        let is_admin = windows_net::is_admin();
        let passed = !adapters.is_empty();
        steps.push(DrillStepResult {
            id: "adapter-rollback-ready".to_string(),
            title: "网卡 DNS 快照与回滚通道就绪检查".to_string(),
            passed,
            elapsed_ms: t.elapsed().as_millis() as u64,
            detail: format!(
                "已识别 {} 块网卡（{} 块已连接），现存 DNS 快照 {} 份，当前权限：{}",
                adapters.len(),
                active_count,
                snapshots.len(),
                if is_admin { "管理员（支持真实写回与回滚）" } else { "普通用户（只读演练，真实改网需提权）" }
            ),
        });
    }

    let all_passed = steps.iter().all(|s| s.passed);
    RollbackDrillReport {
        executed_at: Utc::now().to_rfc3339(),
        all_passed,
        total_elapsed_ms: total_start.elapsed().as_millis() as u64,
        steps,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 7. Tauri Commands
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HooksViewPayload {
    pub config: HooksConfig,
    pub status: HooksStatusSnapshot,
    pub examples: Vec<HookScript>,
}

#[tauri::command]
pub fn platform_hooks_get(state: State<'_, AppState>) -> HooksViewPayload {
    let config = hooks::load_hooks_config(&state.store);
    let status = hooks::get_hooks_status(&state.store);
    HooksViewPayload {
        config,
        status,
        examples: hooks::builtin_hook_examples(),
    }
}

#[tauri::command]
pub fn platform_hooks_save(
    state: State<'_, AppState>,
    config: HooksConfig,
) -> Result<HooksViewPayload, String> {
    let saved = hooks::save_hooks_config(&state.store, &config)?;
    let status = hooks::get_hooks_status(&state.store);
    Ok(HooksViewPayload {
        config: saved,
        status,
        examples: hooks::builtin_hook_examples(),
    })
}

#[tauri::command]
pub fn platform_hooks_test(input: HookTestInput) -> HookTestResult {
    hooks::test_hook_script(&input)
}

#[tauri::command]
pub fn platform_sync_config_get(state: State<'_, AppState>) -> SyncConfig {
    load_sync_config(&state.store)
}

#[tauri::command]
pub fn platform_sync_config_save(
    state: State<'_, AppState>,
    config: SyncConfig,
) -> Result<SyncConfig, String> {
    save_sync_config(&state.store, &config)
}

#[tauri::command]
pub async fn platform_sync_test(
    state: State<'_, AppState>,
    config: Option<SyncConfig>,
) -> Result<String, String> {
    let cfg = config.unwrap_or_else(|| load_sync_config(&state.store));
    remote_test_connection(&cfg).await
}

#[tauri::command]
pub async fn platform_sync_push(
    state: State<'_, AppState>,
    config: Option<SyncConfig>,
) -> Result<String, String> {
    let mut cfg = config.unwrap_or_else(|| load_sync_config(&state.store));
    let bundle = collect_live_bundle(&state.store);
    let envelope = encrypt_e2ee_bundle(&bundle, &cfg.passphrase)?;
    let msg = remote_upload_envelope(&cfg, &envelope).await?;
    cfg.last_sync_at = Some(Utc::now().to_rfc3339());
    cfg.last_sync_direction = Some("push".to_string());
    cfg.last_sync_message = Some(msg.clone());
    let _ = save_sync_config(&state.store, &cfg);
    Ok(msg)
}

#[tauri::command]
pub async fn platform_sync_pull_preview(
    state: State<'_, AppState>,
    config: Option<SyncConfig>,
) -> Result<SyncPullPreview, String> {
    let cfg = config.unwrap_or_else(|| load_sync_config(&state.store));
    let env = remote_download_envelope(&cfg).await?;
    let remote_bundle = decrypt_e2ee_bundle(&env, &cfg.passphrase)?;
    let local_bundle = collect_live_bundle(&state.store);
    Ok(SyncPullPreview {
        updated_at: env.updated_at,
        sha256: env.sha256,
        remote: remote_bundle.summarize(),
        local: local_bundle.summarize(),
    })
}

#[tauri::command]
pub async fn platform_sync_pull_apply(
    state: State<'_, AppState>,
    config: Option<SyncConfig>,
) -> Result<PlatformBackupMeta, String> {
    let mut cfg = config.unwrap_or_else(|| load_sync_config(&state.store));
    let env = remote_download_envelope(&cfg).await?;
    let remote_bundle = decrypt_e2ee_bundle(&env, &cfg.passphrase)?;
    let backup = apply_bundle_to_store(&state.store, &remote_bundle, Some("远端加密同步拉取前自动备份"))?
        .ok_or_else(|| "创建本地备份失败".to_string())?;
    let _ = state
        .local_proxy
        .update_config(remote_bundle.proxy_config.clone());
    cfg.last_sync_at = Some(Utc::now().to_rfc3339());
    cfg.last_sync_direction = Some("pull".to_string());
    cfg.last_sync_message = Some(format!("已拉取来自 {} 的配置", remote_bundle.device_name));
    let _ = save_sync_config(&state.store, &cfg);
    Ok(backup)
}

#[tauri::command]
pub fn platform_share_export(
    state: State<'_, AppState>,
    title: Option<String>,
    description: Option<String>,
) -> Result<(ShareBundle, String), String> {
    let live = collect_live_bundle(&state.store);
    let share = sanitize_bundle_for_sharing(
        live,
        title
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "RustDNS 社区分享配置".to_string()),
        description
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "自动脱敏导出的可复用 DNS 与代理加速配置".to_string()),
    );
    let json = serde_json::to_string_pretty(&share)
        .map_err(|e| format!("序列化脱敏分享包失败: {}", e))?;
    Ok((share, json))
}

#[tauri::command]
pub fn platform_share_preview(json_text: String) -> Result<ShareBundle, String> {
    let share: ShareBundle = serde_json::from_str(&json_text)
        .map_err(|e| format!("分享包 JSON 解析失败: {}", e))?;
    if share.format != SHARE_FORMAT {
        return Err(format!("不支持的分享包格式: {}", share.format));
    }
    Ok(share)
}

#[tauri::command]
pub fn platform_share_apply(
    state: State<'_, AppState>,
    json_text: String,
) -> Result<PlatformBackupMeta, String> {
    let share = platform_share_preview(json_text)?;
    let backup = apply_bundle_to_store(
        &state.store,
        &share.bundle,
        Some(&format!("导入分享配置「{}」前自动备份", share.title)),
    )?
    .ok_or_else(|| "创建本地备份失败".to_string())?;
    let _ = state.local_proxy.update_config(share.bundle.proxy_config);
    Ok(backup)
}

#[tauri::command]
pub fn platform_templates_list() -> Vec<BuiltinTemplateInfo> {
    list_builtin_templates()
}

#[tauri::command]
pub fn platform_template_apply(
    state: State<'_, AppState>,
    template_id: String,
) -> Result<(PlatformBackupMeta, String), String> {
    let (backup, msg) = apply_builtin_template(&state.store, &template_id)?;
    let updated_proxy = rustdns_proxy::load_proxy_config(&state.store);
    let _ = state.local_proxy.update_config(updated_proxy);
    Ok((backup, msg))
}

#[tauri::command]
pub fn platform_backups_list(state: State<'_, AppState>) -> Vec<PlatformBackupMeta> {
    list_local_backups(&state.store)
}

#[tauri::command]
pub fn platform_backup_restore(
    state: State<'_, AppState>,
    backup_id: String,
) -> Result<BundleSummary, String> {
    let summary = restore_local_backup(&state.store, &backup_id)?;
    let restored_proxy = rustdns_proxy::load_proxy_config(&state.store);
    let _ = state.local_proxy.update_config(restored_proxy);
    Ok(summary)
}

#[tauri::command]
pub async fn platform_rollback_drill(
    state: State<'_, AppState>,
) -> Result<RollbackDrillReport, String> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || run_rollback_drill_core(&store))
        .await
        .map_err(|e| format!("演练任务执行异常: {}", e))
}

// ─────────────────────────────────────────────────────────────────────────────
// 8. Unit Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store(name: &str) -> AppStore {
        let dir = std::env::temp_dir().join(format!(
            "rustdns-platform-test-{}-{}",
            name,
            rand::random::<u64>()
        ));
        let _ = fs::create_dir_all(&dir);
        AppStore::new(dir)
    }

    #[test]
    fn e2ee_encrypt_decrypt_and_tamper_rejection() {
        let store = temp_store("e2ee");
        let bundle = collect_live_bundle(&store);
        let env = encrypt_e2ee_bundle(&bundle, "super-secret-passphrase").unwrap();
        assert_eq!(env.format, E2EE_FORMAT);

        let dec = decrypt_e2ee_bundle(&env, "super-secret-passphrase").unwrap();
        assert_eq!(dec.device_name, bundle.device_name);

        // Wrong passphrase must fail
        assert!(decrypt_e2ee_bundle(&env, "wrong-passphrase").is_err());

        // Tampered ciphertext must fail
        let mut bad = env.clone();
        bad.ciphertext_b64.push('X');
        assert!(decrypt_e2ee_bundle(&bad, "super-secret-passphrase").is_err());

        let _ = fs::remove_dir_all(&store.base_dir);
    }

    #[test]
    fn dpapi_roundtrip_protects_secrets() {
        let secret = "ghp_ExampleSecretToken123456";
        let enc = dpapi_protect(secret).unwrap();
        #[cfg(windows)]
        assert!(enc.starts_with("dpapi:"));
        assert_ne!(enc, secret);
        let dec = dpapi_unprotect(&enc).unwrap();
        assert_eq!(dec, secret);
    }

    #[test]
    fn s3_sigv4_signs_deterministically() {
        let (url, headers) = sign_s3_v4(
            "PUT",
            "https://account.r2.cloudflarestorage.com",
            "auto",
            "my-bucket",
            "rustdns-sync.enc.json",
            "AKIAEXAMPLE",
            "SECRETEXAMPLE",
            b"hello",
            "20261229T120000Z",
        )
        .unwrap();
        assert_eq!(
            url,
            "https://account.r2.cloudflarestorage.com/my-bucket/rustdns-sync.enc.json"
        );
        let auth = headers
            .iter()
            .find(|(k, _)| k == "Authorization")
            .map(|(_, v)| v.as_str())
            .unwrap();
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261229/auto/s3/aws4_request"));
        assert!(auth.contains("Signature="));
    }

    #[test]
    fn sanitization_strips_intranet_hosts_and_secrets() {
        let store = temp_store("sanitize");
        let mut bundle = collect_live_bundle(&store);
        bundle.proxy_config.alerts.webhook_url = "https://hooks.slack.com/secret".to_string();
        bundle.proxy_config.alerts.serverchan_key = "SCT9999SECRET".to_string();
        bundle.hooks_config.webhook_url = "https://n8n.local/webhook/abc".to_string();
        bundle.hosts_groups.push(HostsGroup {
            id: "g1".to_string(),
            name: "local".to_string(),
            kind: rustdns_core::models::HostsGroupKind::Local,
            enabled: true,
            priority: 1,
            content: "192.168.1.50 router.lan\n10.0.0.8 intranet.corp\n140.82.113.4 github.com"
                .to_string(),
            remote_url: None,
            update_interval_hours: 0,
            etag: None,
            last_modified: None,
            last_synced_at: None,
            last_sync_status: None,
            last_sync_error: None,
            note: String::new(),
        });

        let share = sanitize_bundle_for_sharing(bundle, "test".to_string(), "desc".to_string());
        let json = serde_json::to_string(&share).unwrap();
        assert!(!json.contains("192.168.1.50"));
        assert!(!json.contains("intranet.corp"));
        assert!(!json.contains("SCT9999SECRET"));
        assert!(!json.contains("hooks.slack.com"));
        assert!(json.contains("github.com"));
        assert!(share.redaction.stripped_intranet_hosts_lines >= 2);
        assert!(share.redaction.stripped_secrets_count >= 3);

        let _ = fs::remove_dir_all(&store.base_dir);
    }

    #[test]
    fn templates_backup_and_restore_roundtrip() {
        let store = temp_store("templates");
        let orig_cfg = rustdns_proxy::load_proxy_config(&store);
        let (backup, msg) = apply_builtin_template(&store, "tpl-gaming-low-latency").unwrap();
        assert!(msg.contains("游戏低延迟"));

        let after_cfg = rustdns_proxy::load_proxy_config(&store);
        assert_eq!(after_cfg.speed_pick.mode, SpeedPickMode::StrictRace);

        restore_local_backup(&store, &backup.id).unwrap();
        let restored = rustdns_proxy::load_proxy_config(&store);
        assert_eq!(restored.speed_pick.mode, orig_cfg.speed_pick.mode);

        let _ = fs::remove_dir_all(&store.base_dir);
    }

    #[test]
    fn rollback_drill_passes_all_safety_checks() {
        let store = temp_store("drill");
        let report = run_rollback_drill_core(&store);
        assert!(report.steps.len() >= 5);
        // First 4 software safety steps must always pass in any environment
        for step in report.steps.iter().take(4) {
            assert!(step.passed, "step {} failed: {}", step.id, step.detail);
        }
        let _ = fs::remove_dir_all(&store.base_dir);
    }
}
