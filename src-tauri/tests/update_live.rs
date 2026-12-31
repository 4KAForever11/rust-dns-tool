use rust_dns_tool_lib::updater::{check_for_updates, is_newer_version, DEFAULT_MIRROR_URL};

#[tokio::test]
#[ignore = "requires access to the public GitHub Releases API"]
async fn official_release_only_offers_upgrades() {
    let result = check_for_updates("auto", DEFAULT_MIRROR_URL, "stable").await.unwrap();
    println!(
        "{} -> {} ({})",
        result.current_version, result.latest_version, result.network.chosen_route
    );
    assert_eq!(
        result.has_update,
        is_newer_version(&result.current_version, &result.latest_version)
    );
    assert_eq!(result.github_download_url.is_some(), result.has_update);
    assert_eq!(result.resolved_download_url.is_some(), result.has_update);
}
