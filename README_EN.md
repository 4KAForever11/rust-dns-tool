<div align="center">

# RustDNS

Driverless Windows DNS Hub, SmartDNS Proxy, Fault Analysis Center, WFP App Firewall & Network Acceleration Workbench — Built with **Rust + Tauri 2 + Native Win32 APIs**.

<img src="src-tauri/icons/128x128.png" alt="RustDNS" width="20" align="absmiddle">&nbsp; [简体中文](README.md) | **English**

<a href="https://github.com/4KAForever11/rust-dns-tool/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/4KAForever11/rust-dns-tool?style=flat-square&color=0f766e"></a> <a href="https://github.com/4KAForever11/rust-dns-tool/actions"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/4KAForever11/rust-dns-tool/ci.yml?style=flat-square&label=CI"></a> <a href="https://github.com/4KAForever11/rust-dns-tool/actions/workflows/dns-parser-fuzz.yml"><img alt="DNS Fuzz" src="https://img.shields.io/github/actions/workflow/status/4KAForever11/rust-dns-tool/dns-parser-fuzz.yml?style=flat-square&label=DNS%20Fuzz"></a> <a href="./LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-blue?style=flat-square"></a> <a href="https://github.com/4KAForever11/rust-dns-tool/releases/latest"><img alt="Platform" src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D4?style=flat-square"></a>

[Interactive Docs Portal](https://4kaforever11.github.io/rust-dns-tool/) · [GitHub Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki) · [Roadmap & Discussions](https://github.com/4KAForever11/rust-dns-tool/discussions/1) · [Report a Bug](https://github.com/4KAForever11/rust-dns-tool/issues/new?template=bug_report.yml) · [Releases](https://github.com/4KAForever11/rust-dns-tool/releases/latest)

</div>

![RustDNS v4.7.0 Simple Mode (English) with bottom-left ZH/EN toggle](docs-site/images/home-simple-en.png)

---

## Contents

| Getting Started | Core Capabilities & UI | Docs, Community & Build |
| :--- | :--- | :--- |
| [Download](#download)<br />[What This Is](#what-this-is)<br />[Quick Start & Permissions](#quick-start--permissions) | [Core Capabilities](#core-capabilities)<br />[Live Screenshots](#live-screenshots-v470)<br />[Roadmap & Discussions](#roadmap--discussions) | [Contributing Community Templates](#contributing-community-templates-rustdns-share-v1)<br />[Complete Documentation](#complete-documentation-docs-portal--github-wiki)<br />[Code Signing & Privacy Policy](#code-signing--privacy-policy)<br />[Build & Regression Verification](#build--automated-regression-verification) |

---

## Download

<div align="center">

<a href="https://github.com/4KAForever11/rust-dns-tool/releases/latest"><img alt="Latest Release" src="https://img.shields.io/github/v/release/4KAForever11/rust-dns-tool?sort=semver&label=release&color=0f766e&style=for-the-badge"></a> <a href="https://github.com/4KAForever11/rust-dns-tool/releases/latest"><img alt="Windows x64 Portable" src="https://img.shields.io/badge/Windows%20x64-Portable%20EXE-0078D4?style=for-the-badge"></a> <a href="https://github.com/4KAForever11/rust-dns-tool/discussions/1"><img alt="Roadmap Discussions" src="https://img.shields.io/badge/Roadmap-Discussions-6e5494?style=for-the-badge"></a>

</div>

| Artifact | Description | Download |
| :--- | :--- | :--- |
| **Desktop Portable GUI** | `RustDNS-v<version>-windows-x64-portable.exe` — single-file portable executable, zero kernel drivers, zero Npcap | [Download from Releases](https://github.com/4KAForever11/rust-dns-tool/releases/latest) |
| **Headless CLI + MCP** | `rustdns-v<version>-windows-x64.exe` — ideal for shell automation and local stdio MCP diagnostics | [Download from Releases](https://github.com/4KAForever11/rust-dns-tool/releases/latest) |
| **Checksums & Provenance** | Every official release ships with `SHA-256` checksums and GitHub Actions SLSA Build Provenance | [View Checksums](https://github.com/4KAForever11/rust-dns-tool/releases/latest) |

> Version numbers above automatically track the latest GitHub Release. RustDNS includes a **6-second startup auto-update modal** with smart routing (System Proxy / TUN / China `gh-proxy.gdpicp.top` mirror / Direct), official SHA-256 verification, **Stable / Beta dual channels**, and 1-click download & restart.

---

## What This Is

**RustDNS** is a **driverless, Rust-native Windows 10/11 DNS & network control center** engineered with strict 4-gate discipline (**7 decoupled Cargo crates**, **7 on-demand modules**, zero kernel drivers, keeping idle backend RAM under `30 MB` and idle CPU under `1%`).

| If you want to… | Start here |
| :--- | :--- |
| **Run speed tests, 9-item health checks, Site Doctor 2.0, or 1-click restore** | Launch in **Simple Mode** (switch ZH/EN anytime via the bottom-left `中 \| EN` toggle) |
| **Isolate home/work/hotspot profiles, run 5-tier precision benchmarks & 30d quality analytics** | Switch to **Pro Mode → Benchmark & Auto-Quality**, zero cross-network pollution |
| **Use SmartDNS, granular cache control, Filter Audit 2.0 & Acrylic wildcard overrides** | Switch to **Pro Mode → Local Proxy & Security**, with right-click temp allow & 5-version rollback |
| **Inspect Fault Timelines, IPv6 WinMTR Pro, 6-scene Focus Mode 2.0 or timed WFP firewall rules** | Switch to **Pro Mode → Health / Link Tools / WFP Firewall** — completely driverless & on demand |
| **Coexist with Clash Verge / v2rayN / Mihomo or automate via CLI/MCP** | Enable **Proxy Coexistence** (auto-suspends Hosts & geo-splits traffic) or run `rustdns.exe` CLI / MCP |

---

## Core Capabilities

| Pillar | Detailed Capabilities |
| :--- | :--- |
| **5-Tier Precision Benchmark, Isolated Network Profiles & Quality 2.0** (`rustdns-core`, `insights.rs`) | Native `UDP / TCP / DoH / DoT / DoQ` **5 precision tiers** (`3 / 10 / 30 / 100` rounds + continuous), P50/P95 tail latency (`>=5` sample gate), multi-IP `TCP:443` CDN checks, recommendation confidence grading, and **strictly isolated per-network profiles** (GUID/SSID/Gateway/Proxy). **Smart Quality Analysis 2.0** tracks 3–10 candidate resolvers across `24h / 7d / 30d` & 4 time-of-day buckets with guarded auto-failover and recovery switchback; 15s Safe Apply prevents lockouts. |
| **Local Proxy, Granular Cache Manager & Filter Audit 2.0** (`rustdns-proxy`) | Dual-stack `127.0.0.1:53` proxy featuring **concurrent DoH bootstrap + hot-swap loop prevention**, SmartDNS fastest-IP selection, **Acrylic wildcard/regex/CNAME/NX overrides** & `AcrylicHosts.txt` import; **Cache Manager** splits fresh/stale/bg-refresh/negative entries with per-entry refresh, suffix purge, 30-domain warm-up, RAM budgets & selective invalidation; right-click **temporary domain allowlist (`5/30/60 min` global or per-app)**; **Filter Health Audit 2.0** with overlap stats, pre-update 18-site impact preview, 5-version rollback & direct **Edit Rule →** jumps from Path Trace. |
| **Fault Analysis Center, Site Doctor 2.0 & Driverless WinMTR Pro** (`fault_center.rs`, `site_probe.rs`, `rustdns-netdiag`) | Short-lived SQLite WAL **Network Fault Timeline** (8 categories, incident grouping, honest *"Cause unknown"* labeling), **Common Site Monitor & 24h Quality Daily Report (`A+`–`D`)**, and **pre-export sensitive field preview & redaction** (CSV/JSON/offline HTML); **Site Doctor 2.0** breaks down multi-source A/AAAA, multi-IP IPv4/IPv6 TCP 443, TLS cipher/CN/chain, HTTP TTFB, Proxy vs. Direct diff, and automatic Before/After fix verification; **WinMTR Pro** adds Win32 `Icmp6SendEcho2` IPv6 + dual-stack comparison, hop sparklines, **ICMP rate-limit detection**, and SQLite snapshot diffing. |
| **Focus Mode 2.0 & Independent WFP App Firewall 2.0** (`rustdns-netdiag`, `rustdns-wfp`) | **Focus Mode 2.0** includes **6 curated presets** (Steam, Tencent Gaming, Discord Voice, Tencent Meeting, Zoom, Live Streaming) + Custom Scene, **4-stage honest counters** (`Matched → Probed → Selected → Reordered`), and automatic **Session End Reports**; **WFP Firewall 2.0** enforces `FWPM_SESSION_FLAG_DYNAMIC` (kernel auto-clears on crash), adding **timed blocks (`5/30/60 min`) & auto-release on process exit**, **read-only rule impact preview**, **app-grouped batch controls + 1-click Undo**, offline GeoIP/ASN audit, and **per-app timelines** honestly distinguishing evidence levels. |
| **Platform Extensions, Smart Updater & Engineering Discipline** | Sandboxed **Rhai script hooks**, zero-knowledge **E2EE multi-machine config sync** (WebDAV / Git / S3 + Windows DPAPI), **sanitized community templates (`rustdns-share-v1`)**, **6s startup auto-update modal + Stable/Beta channels**, and headless CLI + stdio MCP Server. **7 on-demand modules** (`8.7–9.9 MB` private / `28.8 MB` WS idle, `0.62%` CPU), verified by **160 automated tests (151 unit + 9 integration regressions)**, 100k malformed-packet fuzz resilience, weekly `cargo-fuzz` CI, and live `taskkill /F` recovery checks. |

---

## Live Screenshots (v4.7.0)

| Site Doctor 2.0 (TLS Cert · HTTP TTFB · Multi-Source A/AAAA) | Driverless WinMTR Pro (IPv4/IPv6 · Sparklines · ICMP Rate-Limit) |
| :---: | :---: |
| ![Site Doctor 2.0](docs-site/images/site-doctor.png) | ![WinMTR Pro](docs-site/images/links-mtr.png) |
| **Focus Mode 2.0 (6 Presets · 4-Stage Counters · End Reports)** | **WFP Firewall 2.0 (Timed/Exit Rules · Read-Only Preview · GeoIP/ASN)** |
| ![Focus Mode 2.0](docs-site/images/links-focus.png) | ![WFP Firewall 2.0](docs-site/images/firewall.png) |
| **Network Fault Timeline & 24h Site Monitor (Redacted Export)** | **Granular Cache Manager & Path Trace Rule Jumps** |
| ![Fault Timeline](docs-site/images/fault-timeline.png) | ![Cache Manager](docs-site/images/cache-manager.png) |

---

## Quick Start & Permissions

1. Download **`RustDNS-v4.7.0-windows-x64-portable.exe`** (desktop GUI) and/or **`rustdns-v4.7.0-windows-x64.exe`** (CLI) from [GitHub Releases](https://github.com/4KAForever11/rust-dns-tool/releases/latest).
2. Double-click to launch — no installer, no kernel driver, no Npcap. Choose **Simple Mode** (everyday speed test, 9-item health check, Site Doctor 2.0, ad filter, 1-click restore) or **Pro Mode** (isolated network profiles, Quality 2.0, Cache Manager, Fault Timeline, WinMTR Pro, Focus Mode 2.0, WFP Firewall 2.0, Rhai hooks, E2EE sync).
3. Switch languages anytime via the **`中 | EN`** button at the bottom-left of the sidebar or in **Settings → Appearance & Language** (defaults to Simplified Chinese).
4. **Permissions**: Benchmarking, diagnostics, health checks, Site Doctor 2.0, Fault Timeline, WinMTR Pro, PMTU, Bufferbloat, ARP guard, and read-only WFP audit/preview run **without elevation**; writing adapter DNS, binding port 53, or enforcing WFP block rules requests UAC elevation transparently.

---

## Roadmap & Discussions

Follow upcoming roadmap milestones toward **`v5.0.0`** or report issues via our structured bilingual template:

- 📢 **[Read the Roadmap & Announcements (Discussions #1)](https://github.com/4KAForever11/rust-dns-tool/discussions/1)**
- 🐛 **[Submit a Bug Report (Structured ZH/EN Form)](https://github.com/4KAForever11/rust-dns-tool/issues/new?template=bug_report.yml)**
- 💡 Feature Requests & Community Chat: [GitHub Discussions](https://github.com/4KAForever11/rust-dns-tool/discussions)

---

## Contributing Community Templates (`rustdns-share-v1`)

1. Go to **Pro Mode → Platform → Templates · Share · Drill**, and click **Generate Sanitized Share Bundle**.
2. Inspect the **Redaction Audit Report** (automatically strips intranet Hosts, private DNS presets, Wi-Fi SSID/MAC rules, and all Webhook/Bark/Sync secrets).
3. Save the `.json` file and follow our [**Community Template Guide**](./templates/community/README_EN.md) to submit via Pull Request to `templates/community/` or via a GitHub Issue titled `[Template] <Name>`.

---

## Complete Documentation (Docs Portal & GitHub Wiki)

Both the [Interactive Docs Portal](https://4kaforever11.github.io/rust-dns-tool/) and the [GitHub Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki) are kept 1:1 synchronized across **5 clear categories & 15 guides**:

| Category | Guides |
| :--- | :--- |
| **1. Getting Started** | [Documentation Home](https://4kaforever11.github.io/rust-dns-tool/docs/Home/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki)) · [Quick Start, Dual Modes & Auto-Update](https://4kaforever11.github.io/rust-dns-tool/docs/Quick-Start/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Quick-Start)) |
| **2. Benchmarking, Quality & Fault Analysis** | [Precision Benchmark, Network Profiles & Rollback](https://4kaforever11.github.io/rust-dns-tool/docs/Benchmark-and-Switching/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Benchmark-and-Switching)) · [Health Check, Path Trace & Smart Quality 2.0](https://4kaforever11.github.io/rust-dns-tool/docs/Health-Doctor-and-Insights/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Health-Doctor-and-Insights)) · [Fault Analysis Center, Site Doctor 2.0 & Redacted Reports](https://4kaforever11.github.io/rust-dns-tool/docs/Fault-Center-and-Monitoring/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Fault-Center-and-Monitoring)) |
| **3. Local Proxy, Cache & Filtering** | [Local Proxy, Cache Manager & Acrylic Rules](https://4kaforever11.github.io/rust-dns-tool/docs/Local-Proxy-and-SpeedPick/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Local-Proxy-and-SpeedPick)) · [100k+ Filter Audit 2.0 & Anti-Leak Lock](https://4kaforever11.github.io/rust-dns-tool/docs/Security-and-Rule-Engine/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Security-and-Rule-Engine)) · [Proxy Coexistence (Clash / v2rayN / TUN)](https://4kaforever11.github.io/rust-dns-tool/docs/Proxy-Coexistence-and-Split/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Proxy-Coexistence-and-Split)) · [Hosts Workbench & Auto-Profile](https://4kaforever11.github.io/rust-dns-tool/docs/Hosts-and-AutoProfile/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Hosts-and-AutoProfile)) |
| **4. Firewall, Focus Mode, WinMTR & Extensions** | [WFP Firewall 2.0, Focus Mode 2.0, WinMTR Pro & Platform](https://4kaforever11.github.io/rust-dns-tool/docs/Platform-Firewall-Links-and-Risk/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Platform-Firewall-Links-and-Risk)) · [ETW Process Attribution & GeoIP/ASN Audit](https://4kaforever11.github.io/rust-dns-tool/docs/Process-Attribution-and-Apps/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Process-Attribution-and-Apps)) · [Diagnostics, SQLite & Alerts](https://4kaforever11.github.io/rust-dns-tool/docs/Diagnostics-and-Telemetry/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Diagnostics-and-Telemetry)) |
| **5. CLI, Troubleshooting & Architecture** | [CLI & Local MCP Server Reference](https://4kaforever11.github.io/rust-dns-tool/docs/CLI-Reference/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/CLI-Reference)) · [FAQ & Troubleshooting](https://4kaforever11.github.io/rust-dns-tool/docs/FAQ-and-Troubleshooting/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/FAQ-and-Troubleshooting)) · [7-Crate Architecture, Budget & Regression](https://4kaforever11.github.io/rust-dns-tool/docs/Architecture-and-Development/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Architecture-and-Development)) |

---

## Code Signing & Privacy Policy

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org) *(enrollment in progress; all official builds are compiled on GitHub-hosted runners with SHA-256 checksums and SLSA Build Provenance)*.

- **Authors / Committers & Reviewers**: [`@4KAForever11`](https://github.com/4KAForever11)
- **Approvers**: [`@4KAForever11`](https://github.com/4KAForever11) (2FA enforced on GitHub & SignPath)
- **Privacy policy**: This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it. See [`PRIVACY.md`](./PRIVACY.md), [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md) (DB-IP Lite CC BY 4.0), and [`CODE_SIGNING_POLICY.md`](./CODE_SIGNING_POLICY.md).

---

## Build & Automated Regression Verification

```powershell
# Install frontend dependencies
npm ci

# Run complete verification suite (TS check + Vite build + 151 workspace unit tests + 9 rollback/WFP/budget regression tests)
.\scripts\verify-regression.ps1

# Build portable Windows GUI EXE (embeds dist/ via Tauri custom-protocol) & headless CLI EXE
npm run tauri build -- --no-bundle
cargo build --release -p rustdns-cli
```
