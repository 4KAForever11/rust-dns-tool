<div align="center">

# RustDNS

Driverless Windows DNS Hub, SmartDNS Proxy, WFP App Firewall & Network Acceleration Center — Built with **Rust + Tauri 2 + Native Win32 APIs**.

<img src="src-tauri/icons/128x128.png" alt="RustDNS" width="20" align="absmiddle">&nbsp; [简体中文](README.md) | **English**

<a href="https://github.com/4KAForever11/rust-dns-tool/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/4KAForever11/rust-dns-tool?style=flat-square&color=0f766e"></a> <a href="https://github.com/4KAForever11/rust-dns-tool/actions"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/4KAForever11/rust-dns-tool/ci.yml?style=flat-square&label=CI"></a> <a href="https://github.com/4KAForever11/rust-dns-tool/actions/workflows/dns-parser-fuzz.yml"><img alt="DNS Fuzz" src="https://img.shields.io/github/actions/workflow/status/4KAForever11/rust-dns-tool/dns-parser-fuzz.yml?style=flat-square&label=DNS%20Fuzz"></a> <a href="./LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-blue?style=flat-square"></a> <a href="https://github.com/4KAForever11/rust-dns-tool/releases/latest"><img alt="Platform" src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D4?style=flat-square"></a>

[Interactive Docs Portal](https://4kaforever11.github.io/rust-dns-tool/) · [GitHub Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki) · [Roadmap & Announcements](https://github.com/4KAForever11/rust-dns-tool/discussions/1) · [Releases](https://github.com/4KAForever11/rust-dns-tool/releases/latest) · [Community Templates](./templates/community/README_EN.md)

</div>

![RustDNS Simple Mode (English) with bottom-left ZH/EN toggle](docs-site/images/home-simple-en.png)

---

## Contents

| Getting Started | Core Capabilities & UI | Docs, Community & Build |
| :--- | :--- | :--- |
| [Download](#download)<br />[What This Is](#what-this-is)<br />[Quick Start & Permissions](#quick-start--permissions) | [Core Capabilities](#core-capabilities)<br />[Live Screenshots](#live-screenshots)<br />[Upcoming Roadmap & Discussions](#upcoming-roadmap--discussions) | [Contributing Community Templates](#contributing-community-templates-rustdns-share-v1)<br />[Complete Documentation](#complete-documentation-docs-portal--github-wiki)<br />[Code Signing & Privacy Policy](#code-signing--privacy-policy)<br />[Build & Regression Verification](#build--automated-regression-verification) |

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

> Version numbers above automatically track the latest GitHub Release. RustDNS includes a **6-second startup auto-update modal** with smart routing (System Proxy / TUN / China `gh-proxy.gdpicp.top` mirror / Direct), official SHA-256 verification, and 1-click download & restart.

---

## What This Is

**RustDNS** is a **driverless, Rust-native Windows 10/11 DNS & network control center** engineered with strict modular discipline (**7 decoupled Cargo crates**, zero kernel drivers, lazy on-demand mounting keeping idle backend RAM under `30 MB`).

| If you want to… | Start here |
| :--- | :--- |
| **Run speed tests, 9-item health checks, site doctor, or 1-click restore** | Launch in **Simple Mode** (switch ZH/EN anytime via the bottom-left `中 \| EN` toggle) |
| **Accelerate lookups with SmartDNS, ad filtering, and Acrylic wildcard overrides** | Switch to **Pro Mode → Local Proxy & Local Rules** for wildcard/regex overrides with lock-free hot reload |
| **Audit outbound apps, block bare-IPs, run driverless WinMTR, or boost games** | Switch to **Pro Mode → WFP Firewall / Link Tools** — completely driverless and loaded on demand |
| **Coexist with Clash Verge / v2rayN / Mihomo or automate via CLI/MCP** | Enable **Proxy Coexistence** (auto-suspends Hosts & geo-splits traffic) or run `rustdns.exe` CLI / MCP |

---

## Core Capabilities

| Pillar | Detailed Capabilities |
| :--- | :--- |
| **5-Protocol Benchmark, Safe Apply & Acrylic Local Overrides** (`crates/rustdns-core`, `crates/rustdns-proxy`) | Native `UDP / TCP / DoH / DoT / DoQ` benchmarking, anti-cache cold probing, CDN `TCP:443` verification, and 15-second Safe Apply auto-rollback. Built-in local port-53 proxy delivers fastest-IP selection, 100k-rule lock-free hot reload, wildcard (`127.0.0.1 *.test`, `::1 *.dev.local`), regex (`NX /^ads?\.example\.org$/`), and `CNAME` local overrides, plus 1-click **`AcrylicHosts.txt`** drag-and-drop import. |
| **Independent WFP App Firewall** (`crates/rustdns-wfp`) | Decoupled user-mode Windows Filtering Platform crate enforcing **`FWPM_SESSION_FLAG_DYNAMIC`** — Windows kernel automatically clears all filters on crash or exit so you are never locked offline. Includes offline **GeoIP + ASN outbound audit** (synced into App Profiles), single-app **Kill Switch**, **bare-IP outbound blocking**, and **unsigned new-app outbound alerts**. |
| **Independent Driverless NetDiag & Focus Mode** (`crates/rustdns-netdiag`) | Pure Rust Win32 **`IcmpSendEcho2` WinMTR** (zero Npcap) with per-hop packet loss/jitter, shared lazy GeoIP/ASN labels, Markdown export, and 1-click right-click slow-domain route tracing from Proxy logs; **Process-Aware Game & Meeting Focus Mode** with built-in Gaming/Meeting presets, `StrictRace` fastest-IP selection, background updater/telemetry suppression, and automatic revert on exit; **Bufferbloat** unloaded-vs-loaded test (`A+`–`F`), **DF-bit PMTU discovery**, and **native Win32 `SendARP` gateway MAC jump guard**. |
| **6-Second Auto-Update Modal & Smart Routing** (`UpdateModal.tsx`, `updater.rs`) | Automatically checks for updates **6 seconds after launch** (toggleable in About; zero GitHub API quota burn on Stable via static `latest.json`). Presents release notes, smart route selection (System Proxy / TUN / `gh-proxy.gdpicp.top` mirror / Direct), live SHA-256 verification progress, **1-click "Download & Restart"**, and **Stable / Beta dual channels**. |
| **Platform Extensions & Engineering Discipline** | Sandboxed **Rhai script hooks**, zero-knowledge **E2EE multi-machine config sync** (WebDAV / Git / S3 + Windows DPAPI), **sanitized community template bundles & rollback drill**, and a **headless CLI + stdio MCP Server**. Optional heavy modules mount strictly on demand (`~10–11 MB` idle private RAM), backed by **130+ workspace tests, crash self-healing regressions**, and weekly **`cargo-fuzz` DNS parser fuzzing CI**. |

---

## Live Screenshots

| Driverless WinMTR + Live ASN (`IcmpSendEcho2`) | Game & Meeting Focus Mode (`StrictRace` + Suppression) |
| :---: | :---: |
| ![Driverless WinMTR](docs-site/images/links-mtr.png) | ![Focus Mode](docs-site/images/links-focus.png) |
| **WFP User-Mode Firewall & GeoIP/ASN Audit** | **Acrylic Wildcard/Regex Local Overrides** |
| ![WFP Firewall](docs-site/images/firewall.png) | ![Acrylic Local Rules](docs-site/images/local-rules.png) |
| **Network Stack Health (Bufferbloat · SendARP · PMTU)** | **Smart Updater (6s Popup · Stable/Beta · Proxy/Mirror)** |
| ![Stack Health & ARP](docs-site/images/links-health.png) | ![About & Smart Updater](docs-site/images/about.png) |

---

## Quick Start & Permissions

1. Download **`RustDNS-v4.3.0-windows-x64-portable.exe`** (desktop GUI) and/or **`rustdns-v4.3.0-windows-x64.exe`** (CLI) from [GitHub Releases](https://github.com/4KAForever11/rust-dns-tool/releases/latest).
2. Double-click to launch — no installer, no kernel driver, no Npcap. Choose **Simple Mode** (everyday speed test, 9-item health check, site doctor, ad filter, 1-click restore) or **Pro Mode** (Local Proxy + Acrylic Overrides, WFP Firewall, Link Tools / WinMTR / Focus Mode, Threat & Behavior Risk, Rhai Hooks, E2EE Sync).
3. Switch languages anytime via the **`中 | EN`** button at the bottom-left of the sidebar or in **Settings → Appearance & Language** (defaults to Simplified Chinese).
4. **Permissions**: Benchmarking, diagnostics, health checks, WinMTR, PMTU, Bufferbloat, ARP guard, and read-only WFP audit run **without elevation**; writing adapter DNS, binding port 53, or enforcing WFP block rules requests UAC elevation transparently.

---

## Upcoming Roadmap & Discussions

Our full upcoming roadmap from **`v4.4.0` (Isolated Per-Network Profiles, 5-Tier Precision Benchmarking, Long-Term Smart Quality Analysis 2.0) → `v5.0.0`** is published in GitHub Discussions:

- 📢 **[Read the Full Roadmap & Upcoming Release Announcement (Discussions #1)](https://github.com/4KAForever11/rust-dns-tool/discussions/1)**
- 💡 Feature Requests & Community Chat: [GitHub Discussions](https://github.com/4KAForever11/rust-dns-tool/discussions) · Bug Reports: [GitHub Issues](https://github.com/4KAForever11/rust-dns-tool/issues)

---

## Contributing Community Templates (`rustdns-share-v1`)

1. Go to **Pro Mode → Platform → Templates · Share · Drill**, and click **Generate Sanitized Share Bundle**.
2. Inspect the **Redaction Audit Report** (automatically strips intranet Hosts, private DNS presets, Wi-Fi SSID/MAC rules, and all Webhook/Bark/Sync secrets).
3. Save the `.json` file and follow our [**Community Template Guide**](./templates/community/README_EN.md) to submit via Pull Request to `templates/community/` or via a GitHub Issue titled `[Template] <Name>`.

---

## Complete Documentation (Docs Portal & GitHub Wiki)

Both the [Interactive Docs Portal](https://4kaforever11.github.io/rust-dns-tool/) and the [GitHub Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki) are kept 1:1 synchronized:

- [Documentation Home](https://4kaforever11.github.io/rust-dns-tool/docs/Home/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki))
- [Quick Start, Dual Modes & Auto-Update](https://4kaforever11.github.io/rust-dns-tool/docs/Quick-Start/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Quick-Start))
- [Local DNS Proxy, SpeedPick & Acrylic Local Rules](https://4kaforever11.github.io/rust-dns-tool/docs/Local-Proxy-and-SpeedPick/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Local-Proxy-and-SpeedPick))
- [WFP Firewall, Driverless WinMTR, Focus Mode, Bufferbloat & Platform Extensions](https://4kaforever11.github.io/rust-dns-tool/docs/Platform-Firewall-Links-and-Risk/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Platform-Firewall-Links-and-Risk))
- [Benchmark, Safe Apply & Rollback](https://4kaforever11.github.io/rust-dns-tool/docs/Benchmark-and-Switching/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Benchmark-and-Switching))
- [Proxy Coexistence (Clash Verge / v2rayN / TUN) & Geo-Split](https://4kaforever11.github.io/rust-dns-tool/docs/Proxy-Coexistence-and-Split/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Proxy-Coexistence-and-Split))
- [ETW Process Attribution & GeoIP/ASN Audit](https://4kaforever11.github.io/rust-dns-tool/docs/Process-Attribution-and-Apps/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Process-Attribution-and-Apps))
- [CLI & Local MCP Server Reference](https://4kaforever11.github.io/rust-dns-tool/docs/CLI-Reference/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/CLI-Reference))
- [7-Crate Architecture, Resource Budget & Regression Suite](https://4kaforever11.github.io/rust-dns-tool/docs/Architecture-and-Development/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Architecture-and-Development))
- [FAQ & Troubleshooting](https://4kaforever11.github.io/rust-dns-tool/docs/FAQ-and-Troubleshooting/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/FAQ-and-Troubleshooting))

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

# Run complete verification suite (TS check + Vite build + workspace unit tests + rollback/WFP/budget regression tests)
.\scripts\verify-regression.ps1

# Build portable Windows GUI EXE (embeds dist/ via Tauri custom-protocol) & headless CLI EXE
npm run tauri build -- --no-bundle
cargo build --release -p rustdns-cli
```
