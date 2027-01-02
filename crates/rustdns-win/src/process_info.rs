use dashmap::DashMap;
use rustdns_core::models::ProcessProfile;
use std::path::Path;

#[derive(Debug, Clone)]
struct ExeStaticMeta {
    name: String,
    product_name: Option<String>,
    company: Option<String>,
    signed: bool,
    signer: Option<String>,
    icon_data_url: Option<String>,
}

/// Thread-safe cache of Windows process metadata (path, version info, Authenticode signature,
/// and base64 PNG icon).
///
/// Keyed by `(pid, creation_time_100ns)` to defend against PID reuse, and deduplicated by
/// normalized executable path so `WinVerifyTrust`, `GetFileVersionInfoW`, and icon extraction
/// only execute once per unique binary across the entire session.
pub struct ProcessCache {
    by_pid_key: DashMap<(u32, u64), ProcessProfile>,
    by_path_meta: DashMap<String, ExeStaticMeta>,
}

impl Default for ProcessCache {
    fn default() -> Self {
        Self::new()
    }
}

pub fn normalize_process_key(exe_path: Option<&str>, name: &str) -> String {
    if let Some(p) = exe_path {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            return trimmed.to_ascii_lowercase();
        }
    }
    name.trim().to_ascii_lowercase()
}

pub fn is_system_dns_host_process(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    low == "svchost.exe" || low == "system" || low == "system idle process"
}

impl ProcessCache {
    pub fn new() -> Self {
        Self {
            by_pid_key: DashMap::new(),
            by_path_meta: DashMap::new(),
        }
    }

    pub fn resolve_pid(&self, pid: u32) -> ProcessProfile {
        if pid == 0 {
            return ProcessProfile {
                pid: 0,
                creation_time: 0,
                process_key: "system idle process".to_string(),
                name: "System Idle Process".to_string(),
                exe_path: None,
                product_name: Some("Windows Kernel".to_string()),
                company: Some("Microsoft Corporation".to_string()),
                signed: true,
                signer: Some("Microsoft Windows".to_string()),
                icon_data_url: None,
            };
        }
        if pid == 4 {
            return ProcessProfile {
                pid: 4,
                creation_time: 0,
                process_key: "system".to_string(),
                name: "System".to_string(),
                exe_path: None,
                product_name: Some("NT Kernel & System".to_string()),
                company: Some("Microsoft Corporation".to_string()),
                signed: true,
                signer: Some("Microsoft Windows".to_string()),
                icon_data_url: None,
            };
        }
        let (creation_time, exe_path) = read_pid_creation_and_path(pid);
        let cache_key = (pid, creation_time);

        if let Some(hit) = self.by_pid_key.get(&cache_key) {
            return hit.clone();
        }

        // Fast path for our own PID: keep real creation_time + exe_path + cache entry,
        // but skip synchronous WinVerifyTrust / GetFileVersionInfoW / ExtractIconExW GDI calls
        // so self-test UDP packets never stall waiting on Authenticode/OCSP verification.
        let profile = if pid == std::process::id() {
            let path_str = exe_path.or_else(|| {
                std::env::current_exe()
                    .ok()
                    .map(|p| p.to_string_lossy().to_string())
            });
            let name = path_str
                .as_deref()
                .and_then(|p| std::path::Path::new(p).file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("rust-dns-tool.exe")
                .to_string();
            let key = normalize_process_key(path_str.as_deref(), &name);
            ProcessProfile {
                pid,
                creation_time,
                process_key: key,
                name,
                exe_path: path_str,
                product_name: Some("RustDNS".to_string()),
                company: Some("RustDNS".to_string()),
                signed: false,
                signer: None,
                icon_data_url: None,
            }
        } else if let Some(path) = exe_path {
            let path_key = normalize_process_key(Some(&path), "");
            let meta = if let Some(existing) = self.by_path_meta.get(&path_key) {
                existing.clone()
            } else {
                let extracted = extract_exe_static_meta(&path);
                if self.by_path_meta.len() < 2048 {
                    self.by_path_meta.insert(path_key.clone(), extracted.clone());
                }
                extracted
            };

            ProcessProfile {
                pid,
                creation_time,
                process_key: path_key,
                name: meta.name,
                exe_path: Some(path),
                product_name: meta.product_name,
                company: meta.company,
                signed: meta.signed,
                signer: meta.signer,
                icon_data_url: meta.icon_data_url,
            }
        } else {
            let fallback_name = format!("PID {}", pid);
            ProcessProfile {
                pid,
                creation_time,
                process_key: format!("pid:{}", pid),
                name: fallback_name,
                exe_path: None,
                product_name: None,
                company: None,
                signed: false,
                signer: None,
                icon_data_url: None,
            }
        };

        if self.by_pid_key.len() > 4096 {
            self.by_pid_key.clear();
        }
        self.by_pid_key.insert(cache_key, profile.clone());
        profile
    }
}

fn extract_exe_static_meta(exe_path: &str) -> ExeStaticMeta {
    let name = Path::new(exe_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(exe_path)
        .to_string();

    #[cfg(windows)]
    {
        let (product_name, company) = win_imp::read_version_strings(exe_path);
        let (signed, signer) = win_imp::verify_authenticode_signature(exe_path);
        let icon_data_url = win_imp::extract_exe_icon_data_url(exe_path);
        ExeStaticMeta {
            name,
            product_name,
            company,
            signed,
            signer,
            icon_data_url,
        }
    }
    #[cfg(not(windows))]
    {
        ExeStaticMeta {
            name,
            product_name: None,
            company: None,
            signed: false,
            signer: None,
            icon_data_url: None,
        }
    }
}

#[cfg(not(windows))]
fn read_pid_creation_and_path(_pid: u32) -> (u64, Option<String>) {
    (0, None)
}

#[cfg(windows)]
fn read_pid_creation_and_path(pid: u32) -> (u64, Option<String>) {
    win_imp::read_pid_creation_and_path(pid)
}

#[cfg(windows)]
mod win_imp {
    use base64::Engine as _;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Graphics::Gdi::{
        DeleteObject, GetDC, GetDIBits, GetObjectW, ReleaseDC, BITMAP, BITMAPINFO,
        BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
    };
    use windows_sys::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext, CryptCATAdminCalcHashFromFileHandle,
        CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
        CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CertCloseStore, CertEnumCertificatesInStore, CertGetNameStringW, CryptMsgClose,
        CryptQueryObject, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
        WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::UI::Shell::ExtractIconExW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

    const WINTRUST_ACTION_GENERIC_VERIFY_V2: GUID = GUID::from_u128(0x00aac56b_cd44_11d0_8cc2_00c04fc295ee);

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    pub fn read_pid_creation_and_path(pid: u32) -> (u64, Option<String>) {
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return (0, None);
            }

            let mut create_ft: FILETIME = std::mem::zeroed();
            let mut exit_ft: FILETIME = std::mem::zeroed();
            let mut kernel_ft: FILETIME = std::mem::zeroed();
            let mut user_ft: FILETIME = std::mem::zeroed();
            let creation_time = if GetProcessTimes(
                handle,
                &mut create_ft,
                &mut exit_ft,
                &mut kernel_ft,
                &mut user_ft,
            ) != 0
            {
                ((create_ft.dwHighDateTime as u64) << 32) | (create_ft.dwLowDateTime as u64)
            } else {
                0
            };

            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            let path = if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) != 0
                && len > 0
            {
                Some(String::from_utf16_lossy(&buf[..len as usize]))
            } else {
                None
            };

            CloseHandle(handle);
            (creation_time, path)
        }
    }

    fn query_version_string(info_buf: &[u8], sub_block: &str) -> Option<String> {
        let wide_sub = to_wide_null(sub_block);
        let mut ptr: *mut std::ffi::c_void = std::ptr::null_mut();
        let mut len: u32 = 0;
        let ok = unsafe {
            VerQueryValueW(
                info_buf.as_ptr() as *const _,
                wide_sub.as_ptr(),
                &mut ptr,
                &mut len,
            )
        };
        if ok == 0 || ptr.is_null() || len == 0 {
            return None;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr as *const u16, len as usize) };
        let nul_pos = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        let text = String::from_utf16_lossy(&slice[..nul_pos]).trim().to_string();
        if text.is_empty() {
            None
        } else {
            Some(text)
        }
    }

    pub fn read_version_strings(exe_path: &str) -> (Option<String>, Option<String>) {
        let wide_path = to_wide_null(exe_path);
        let mut dummy: u32 = 0;
        let size = unsafe { GetFileVersionInfoSizeW(wide_path.as_ptr(), &mut dummy) };
        if size == 0 || size > 4 * 1024 * 1024 {
            return (None, None);
        }
        let mut buf = vec![0u8; size as usize];
        let ok = unsafe {
            GetFileVersionInfoW(wide_path.as_ptr(), 0, size, buf.as_mut_ptr() as *mut _)
        };
        if ok == 0 {
            return (None, None);
        }

        let mut lang_cp_candidates = Vec::new();
        let trans_sub = to_wide_null(r"\VarFileInfo\Translation");
        let mut trans_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
        let mut trans_len: u32 = 0;
        if unsafe {
            VerQueryValueW(
                buf.as_ptr() as *const _,
                trans_sub.as_ptr(),
                &mut trans_ptr,
                &mut trans_len,
            )
        } != 0
            && !trans_ptr.is_null()
            && trans_len >= 4
        {
            let pairs = unsafe { std::slice::from_raw_parts(trans_ptr as *const u16, 2) };
            lang_cp_candidates.push(format!("{:04x}{:04x}", pairs[0], pairs[1]));
        }
        lang_cp_candidates.push("040904b0".to_string());
        lang_cp_candidates.push("080404b0".to_string());
        lang_cp_candidates.push("040904e4".to_string());

        let mut product = None;
        let mut company = None;
        for lc in lang_cp_candidates {
            if product.is_none() {
                product = query_version_string(&buf, &format!(r"\StringFileInfo\{}\ProductName", lc))
                    .or_else(|| {
                        query_version_string(
                            &buf,
                            &format!(r"\StringFileInfo\{}\FileDescription", lc),
                        )
                    });
            }
            if company.is_none() {
                company = query_version_string(&buf, &format!(r"\StringFileInfo\{}\CompanyName", lc));
            }
            if product.is_some() && company.is_some() {
                break;
            }
        }
        (product, company)
    }

    pub fn verify_authenticode_signature(exe_path: &str) -> (bool, Option<String>) {
        let wide_path = to_wide_null(exe_path);

        let mut file_info: WINTRUST_FILE_INFO = unsafe { std::mem::zeroed() };
        file_info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        file_info.pcwszFilePath = wide_path.as_ptr();

        let mut trust_data: WINTRUST_DATA = unsafe { std::mem::zeroed() };
        trust_data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        trust_data.dwUIChoice = WTD_UI_NONE;
        trust_data.fdwRevocationChecks = WTD_REVOKE_NONE;
        trust_data.dwUnionChoice = WTD_CHOICE_FILE;
        trust_data.Anonymous = WINTRUST_DATA_0 {
            pFile: &mut file_info,
        };
        trust_data.dwStateAction = WTD_STATEACTION_VERIFY;
        trust_data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = unsafe {
            WinVerifyTrust(
                INVALID_HANDLE_VALUE,
                &mut action,
                &mut trust_data as *mut _ as *mut _,
            )
        };

        // Close WinVerifyTrust state handle to avoid leaks
        trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
        unsafe {
            let _ = WinVerifyTrust(
                INVALID_HANDLE_VALUE,
                &mut action,
                &mut trust_data as *mut _ as *mut _,
            );
        }

        let signed = status == 0;
        if signed {
            let signer = extract_embedded_signer_name(&wide_path);
            return (true, signer);
        }

        // Fallback: Windows OS binaries (powershell.exe, svchost.exe, cmd.exe, etc.) are signed via
        // system security catalogs (.cat) rather than embedded Authenticode signatures.
        verify_catalog_signature(exe_path, &wide_path)
    }

    fn verify_catalog_signature(exe_path: &str, wide_path: &[u16]) -> (bool, Option<String>) {
        use std::os::windows::io::AsRawHandle;
        let Ok(file) = std::fs::File::open(exe_path) else {
            return (false, None);
        };
        let raw_handle = file.as_raw_handle();

        unsafe {
            let mut cat_admin: isize = 0;
            if CryptCATAdminAcquireContext(&mut cat_admin, std::ptr::null(), 0) == 0 {
                return (false, None);
            }

            let res = (|| -> (bool, Option<String>) {
                let mut hash_len: u32 = 0;
                let _ = CryptCATAdminCalcHashFromFileHandle(
                    raw_handle,
                    &mut hash_len,
                    std::ptr::null_mut(),
                    0,
                );
                if hash_len == 0 || hash_len > 128 {
                    return (false, None);
                }
                let mut hash = vec![0u8; hash_len as usize];
                if CryptCATAdminCalcHashFromFileHandle(
                    raw_handle,
                    &mut hash_len,
                    hash.as_mut_ptr(),
                    0,
                ) == 0
                {
                    return (false, None);
                }

                let cat_info_handle = CryptCATAdminEnumCatalogFromHash(
                    cat_admin,
                    hash.as_ptr(),
                    hash_len,
                    0,
                    std::ptr::null_mut(),
                );
                if cat_info_handle == 0 {
                    return (false, None);
                }

                let mut cat_info: CATALOG_INFO = std::mem::zeroed();
                cat_info.cbStruct = std::mem::size_of::<CATALOG_INFO>() as u32;
                let got_info = CryptCATCatalogInfoFromContext(cat_info_handle, &mut cat_info, 0);
                CryptCATAdminReleaseCatalogContext(cat_admin, cat_info_handle, 0);
                if got_info == 0 {
                    return (false, None);
                }

                let member_tag: String = hash.iter().map(|b| format!("{:02X}", b)).collect();
                let wide_tag = to_wide_null(&member_tag);

                let mut wt_cat: WINTRUST_CATALOG_INFO = std::mem::zeroed();
                wt_cat.cbStruct = std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32;
                wt_cat.pcwszCatalogFilePath = cat_info.wszCatalogFile.as_ptr();
                wt_cat.pcwszMemberFilePath = wide_path.as_ptr();
                wt_cat.pcwszMemberTag = wide_tag.as_ptr();
                wt_cat.hMemberFile = raw_handle;
                wt_cat.pbCalculatedFileHash = hash.as_mut_ptr();
                wt_cat.cbCalculatedFileHash = hash_len;

                let mut trust_data: WINTRUST_DATA = std::mem::zeroed();
                trust_data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
                trust_data.dwUIChoice = WTD_UI_NONE;
                trust_data.fdwRevocationChecks = WTD_REVOKE_NONE;
                trust_data.dwUnionChoice = WTD_CHOICE_CATALOG;
                trust_data.Anonymous = WINTRUST_DATA_0 {
                    pCatalog: &mut wt_cat,
                };
                trust_data.dwStateAction = WTD_STATEACTION_VERIFY;
                trust_data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

                let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                let st = WinVerifyTrust(
                    INVALID_HANDLE_VALUE,
                    &mut action,
                    &mut trust_data as *mut _ as *mut _,
                );
                trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
                let _ = WinVerifyTrust(
                    INVALID_HANDLE_VALUE,
                    &mut action,
                    &mut trust_data as *mut _ as *mut _,
                );

                if st == 0 {
                    let cat_path_len = cat_info
                        .wszCatalogFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(cat_info.wszCatalogFile.len());
                    let signer = extract_embedded_signer_name(&cat_info.wszCatalogFile[..=cat_path_len])
                        .or_else(|| Some("Microsoft Windows (Catalog)".to_string()));
                    (true, signer)
                } else {
                    (false, None)
                }
            })();

            CryptCATAdminReleaseContext(cat_admin, 0);
            res
        }
    }

    fn extract_embedded_signer_name(wide_path: &[u16]) -> Option<String> {
        unsafe {
            let mut store = std::ptr::null_mut();
            let mut msg = std::ptr::null_mut();
            let ok = CryptQueryObject(
                CERT_QUERY_OBJECT_FILE,
                wide_path.as_ptr() as *const _,
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                CERT_QUERY_FORMAT_FLAG_BINARY,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut store,
                &mut msg,
                std::ptr::null_mut(),
            );
            if ok == 0 {
                return None;
            }

            let mut best_name: Option<String> = None;
            if !store.is_null() {
                let mut prev = std::ptr::null();
                loop {
                    let cert = CertEnumCertificatesInStore(store, prev);
                    if cert.is_null() {
                        break;
                    }
                    let mut name_buf = vec![0u16; 256];
                    let chars = CertGetNameStringW(
                        cert,
                        CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        0,
                        std::ptr::null(),
                        name_buf.as_mut_ptr(),
                        name_buf.len() as u32,
                    );
                    if chars > 1 {
                        let candidate = String::from_utf16_lossy(&name_buf[..(chars - 1) as usize])
                            .trim()
                            .to_string();
                        if !candidate.is_empty() {
                            // Prefer non-CA leaf signer certificate name
                            let low = candidate.to_ascii_lowercase();
                            let is_leaf = !low.contains("root")
                                && !low.contains("authority")
                                && !low.contains("timestamp");
                            if is_leaf || best_name.is_none() {
                                best_name = Some(candidate);
                            }
                        }
                    }
                    prev = cert;
                }
                CertCloseStore(store, 0);
            }
            if !msg.is_null() {
                CryptMsgClose(msg);
            }
            best_name
        }
    }

    pub fn extract_exe_icon_data_url(exe_path: &str) -> Option<String> {
        let wide_path = to_wide_null(exe_path);
        unsafe {
            let mut small_icon: HICON = std::ptr::null_mut();
            let mut large_icon: HICON = std::ptr::null_mut();
            let count = ExtractIconExW(wide_path.as_ptr(), 0, &mut large_icon, &mut small_icon, 1);
            if count == 0 {
                return None;
            }

            let chosen = if !small_icon.is_null() {
                small_icon
            } else {
                large_icon
            };

            let result = icon_to_png_data_url(chosen);

            if !small_icon.is_null() {
                DestroyIcon(small_icon);
            }
            if !large_icon.is_null() {
                DestroyIcon(large_icon);
            }
            result
        }
    }

    unsafe fn icon_to_png_data_url(hicon: HICON) -> Option<String> {
        if hicon.is_null() {
            return None;
        }
        let mut info: ICONINFO = std::mem::zeroed();
        if GetIconInfo(hicon, &mut info) == 0 {
            return None;
        }

        let res = (|| -> Option<String> {
            let bmp_handle = if !info.hbmColor.is_null() {
                info.hbmColor
            } else {
                return None;
            };

            let mut bm: BITMAP = std::mem::zeroed();
            if GetObjectW(
                bmp_handle as *mut _,
                std::mem::size_of::<BITMAP>() as i32,
                &mut bm as *mut _ as *mut _,
            ) == 0
            {
                return None;
            }

            let w = bm.bmWidth.clamp(1, 64) as u32;
            let h = bm.bmHeight.abs().clamp(1, 64) as u32;

            let mut bmi: BITMAPINFO = std::mem::zeroed();
            bmi.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w as i32,
                biHeight: -(h as i32), // top-down DIB
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                biSizeImage: 0,
                biXPelsPerMeter: 0,
                biYPelsPerMeter: 0,
                biClrUsed: 0,
                biClrImportant: 0,
            };

            let hdc = GetDC(std::ptr::null_mut());
            if hdc.is_null() {
                return None;
            }

            let mut bgra = vec![0u8; (w * h * 4) as usize];
            let lines = GetDIBits(
                hdc,
                bmp_handle,
                0,
                h,
                bgra.as_mut_ptr() as *mut _,
                &mut bmi,
                DIB_RGB_COLORS,
            );
            ReleaseDC(std::ptr::null_mut(), hdc);

            if lines == 0 {
                return None;
            }

            let mut has_nonzero_alpha = false;
            for px in bgra.as_chunks_mut::<4>().0 {
                px.swap(0, 2); // BGRA -> RGBA
                if px[3] != 0 {
                    has_nonzero_alpha = true;
                }
            }
            if !has_nonzero_alpha {
                for px in bgra.as_chunks_mut::<4>().0 {
                    px[3] = 255;
                }
            }

            let mut png_bytes = Vec::with_capacity(1024);
            {
                let mut encoder = png::Encoder::new(&mut png_bytes, w, h);
                encoder.set_color(png::ColorType::Rgba);
                encoder.set_depth(png::BitDepth::Eight);
                let mut writer = encoder.write_header().ok()?;
                writer.write_image_data(&bgra).ok()?;
            }

            let encoded = base64::engine::general_purpose::STANDARD.encode(&png_bytes);
            Some(format!("data:image/png;base64,{}", encoded))
        })();

        if !info.hbmColor.is_null() {
            DeleteObject(info.hbmColor as *mut _);
        }
        if !info.hbmMask.is_null() {
            DeleteObject(info.hbmMask as *mut _);
        }

        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_current_process_and_caches_by_pid_and_creation_time() {
        let cache = ProcessCache::new();
        let pid = std::process::id();
        let p1 = cache.resolve_pid(pid);
        let p2 = cache.resolve_pid(pid);

        assert_eq!(p1.pid, pid);
        assert_eq!(p1.process_key, p2.process_key);
        assert!(!p1.name.is_empty());
        #[cfg(windows)]
        {
            assert!(p1.exe_path.is_some());
            assert!(p1.creation_time > 0);
        }
    }

    #[test]
    fn normalizes_process_keys_and_identifies_svchost() {
        assert_eq!(
            normalize_process_key(Some(r"C:\Program Files\Chrome\chrome.exe"), "chrome.exe"),
            r"c:\program files\chrome\chrome.exe"
        );
        assert!(is_system_dns_host_process("svchost.exe"));
        assert!(is_system_dns_host_process("SVCHOST.EXE"));
        assert!(!is_system_dns_host_process("chrome.exe"));
    }
}
