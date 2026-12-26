pub const DEFAULT_MIRROR_URL: &str = "https://gh-proxy.gdpicp.top/";

pub fn normalize_mirror_base(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return DEFAULT_MIRROR_URL.trim_end_matches('/').to_string();
    }
    let with_scheme = if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        trimmed.to_string()
    } else {
        format!("https://{}", trimmed)
    };
    with_scheme.trim_end_matches('/').to_string()
}

/// Formats a GitHub asset/release URL through `gh-proxy` / `gh-proxy-next`:
/// e.g. `https://gh-proxy.gdpicp.top/https://github.com/4KAForever11/rust-dns-tool/releases/download/...`
pub fn format_mirror_download_url(mirror_base: &str, github_url: &str) -> String {
    let base = normalize_mirror_base(mirror_base);
    let target = github_url.trim().trim_start_matches('/');
    format!("{}/{}", base, target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_gh_proxy_next_urls_cleanly() {
        let gh =
            "https://github.com/4KAForever11/rust-dns-tool/releases/download/v2.3.0/RustDNS.exe";
        assert_eq!(
            format_mirror_download_url("https://gh-proxy.gdpicp.top/", gh),
            "https://gh-proxy.gdpicp.top/https://github.com/4KAForever11/rust-dns-tool/releases/download/v2.3.0/RustDNS.exe"
        );
        assert_eq!(
            format_mirror_download_url("gh-proxy.gdpicp.top", gh),
            "https://gh-proxy.gdpicp.top/https://github.com/4KAForever11/rust-dns-tool/releases/download/v2.3.0/RustDNS.exe"
        );
    }
}
