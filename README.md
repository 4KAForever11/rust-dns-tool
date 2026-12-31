<div align="center">

# RustDNS v4.3.0

**Driverless Windows DNS Hub, SmartDNS Proxy, WFP App Firewall & Network Acceleration Center — Built with Rust + Tauri 2 + Native Win32 APIs**

**基于 Rust + Tauri 2 + 原生 Win32 API 打造的 Windows 免驱动高性能 DNS 中枢、本地代理、WFP 进程防火墙与链路加速工作台**

[English](#-english) · [简体中文](#-简体中文) · [Docs Portal / 独立文档站](https://4kaforever11.github.io/rust-dns-tool/) · [GitHub Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki) · [Download Releases / 下载发行版](https://github.com/4KAForever11/rust-dns-tool/releases) · [Community Templates / 社区模板](./templates/community/README.md)

[![Release](https://img.shields.io/github/v/release/4KAForever11/rust-dns-tool?style=flat-square&color=0f766e)](https://github.com/4KAForever11/rust-dns-tool/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/4KAForever11/rust-dns-tool/ci.yml?style=flat-square&label=CI)](https://github.com/4KAForever11/rust-dns-tool/actions)
[![Fuzz](https://img.shields.io/github/actions/workflow/status/4KAForever11/rust-dns-tool/dns-parser-fuzz.yml?style=flat-square&label=DNS%20Fuzz)](https://github.com/4KAForever11/rust-dns-tool/actions/workflows/dns-parser-fuzz.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](./LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D4?style=flat-square)](https://github.com/4KAForever11/rust-dns-tool/releases)

</div>

---

## 🌐 English

> **[Jump to 简体中文版 →](#-简体中文)** · **[Browse Interactive Bilingual Docs Site →](https://4kaforever11.github.io/rust-dns-tool/)**

**RustDNS** is a **driverless, Rust-native Windows 10/11 DNS & network control center** engineered around strict modular discipline (**7 decoupled Cargo crates**, zero kernel drivers, zero Npcap, lazy on-demand mounting keeping idle backend RAM under 30 MB). It combines **5-protocol DNS benchmarking**, **SmartDNS-grade local acceleration + Acrylic wildcard/regex local overrides**, a **dynamic user-mode WFP App Firewall**, a **pure Rust driverless WinMTR + Game/Meeting Focus Mode**, **Bufferbloat & Win32 SendARP gateway protection**, **sandboxed Rhai hooks**, **zero-knowledge E2EE config sync**, and a **headless CLI (`rustdns.exe`) with stdio MCP Server**.

![RustDNS v4.3.0 Simple Mode (English) with bottom-left EN/ZH toggle](docs-site/images/home-simple-en.png)

### ✨ What's New in v4.3.0

| Pillar | Detailed Capabilities |
| --- | --- |
| **Acrylic-Grade Local DNS Overrides** (`crates/rustdns-proxy`) | Full wildcard (`127.0.0.1 *.test`, `::1 *.dev.local`), regex (`NX /^ads?\.example\.org$/`), and `CNAME` rewrite rules with strict precedence (**Exact > Wildcard > Regex > System Hosts > Upstream**), lock-free `ArcSwap` hot reload (zero service restart), live draft tester, and one-click **`AcrylicHosts.txt` drag-and-drop importer**. |
| **Independent WFP App Firewall Crate** (`crates/rustdns-wfp`) | Cleanly decoupled user-mode Windows Filtering Platform crate (`FwpmEngineOpen0` + **`FWPM_SESSION_FLAG_DYNAMIC`** — Windows kernel automatically clears all filters on crash/exit so you are never locked offline). Includes read-only **GeoIP + ASN outbound audit** (embedded DB-IP Lite, synced into App Profiles), single-app **Kill Switch**, **bare-IP outbound blocking** (complement-range dynamic sessions), and **unsigned new-app outbound alerts**. |
| **Independent Driverless NetDiag Crate** (`crates/rustdns-netdiag`) | Pure Rust Win32 **`IcmpSendEcho2` WinMTR** (zero Npcap) with per-hop packet loss, min/avg/max/jitter, shared lazy GeoIP/ASN labels, Markdown export, and **1-click / right-click slow-domain route tracing** directly from Local Proxy logs; **Process-Aware Game & Meeting Focus Mode** with built-in Gaming/Meeting presets, `StrictRace` fastest-IP selection, **automatic background updater/telemetry domain suppression**, and instant auto-revert on process exit; **Bufferbloat** unloaded-vs-loaded test (`A+`–`F`, P50/P95, Mbps, cancellable), **DF-bit PMTU binary-search discovery**, and **native Win32 `SendARP` LAN gateway MAC jump monitor**. |
| **6-Second Auto-Update Modal & Stable/Beta Channels** (`UpdateModal.tsx`, `updater.rs`) | Automatically checks for updates **6 seconds after launch** (toggleable in About, zero GitHub API quota burn on Stable via static `latest.json`). Displays a dedicated update modal with release notes, smart route indicator (System Proxy / TUN / China `gh-proxy.gdpicp.top` mirror / Direct), live SHA-256 verification progress, and a **1-click "Download & Restart"** button, plus **Stable / Beta dual channels**. |
| **Engineering Discipline & Verification** | **On-demand mounting** (6 optional modules tracked in Settings → Resource Budget, measured **10.1 MB private / 3.6 MB WS** idle after trim); **Simple vs. Pro UI separation**; **130 automated workspace tests + 5 regression & crash self-healing tests** (`verify-regression.ps1`); weekly **`cargo-fuzz` DNS parser fuzzing CI** (`dns-parser-fuzz.yml`). |

### 📸 Live v4.3.0 Screenshots

| Driverless WinMTR + Live ASN (`IcmpSendEcho2`) | Game & Meeting Focus Mode (`StrictRace` + Suppression) |
| :---: | :---: |
| ![Driverless WinMTR](docs-site/images/links-mtr.png) | ![Focus Mode](docs-site/images/links-focus.png) |
| **WFP User-Mode Firewall & GeoIP/ASN Audit** | **Acrylic Wildcard/Regex Local Overrides** |
| ![WFP Firewall](docs-site/images/firewall.png) | ![Acrylic Local Rules](docs-site/images/local-rules.png) |
| **Network Stack Health (Bufferbloat · SendARP · PMTU)** | **Smart Updater (6s Popup · Stable/Beta · Proxy/Mirror)** |
| ![Stack Health & ARP](docs-site/images/links-health.png) | ![About & Smart Updater](docs-site/images/about.png) |

### 🚀 Quick Start

1. Download **`RustDNS-v4.3.0-windows-x64-portable.exe`** (desktop GUI) and/or **`rustdns-v4.3.0-windows-x64.exe`** (CLI) from [GitHub Releases](https://github.com/4KAForever11/rust-dns-tool/releases).
2. Double-click to launch — no installer, no kernel driver, no Npcap. Choose **Simple Mode** (everyday speed test, 9-item health check, site doctor, ad filter, 1-click restore) or **Pro Mode** (Local Proxy + Acrylic Overrides, WFP Firewall, Link Tools / WinMTR / Focus Mode, Threat & Behavior Risk, Rhai Hooks, E2EE Sync).
3. Switch languages anytime via the **`中 | EN`** button at the bottom-left of the sidebar or in **Settings → Appearance & Language** (defaults to Chinese).
4. **Permissions**: Benchmarking, diagnostics, health checks, WinMTR, PMTU, Bufferbloat, ARP guard, and read-only WFP audit run without elevation; writing adapter DNS, binding port 53, or enforcing WFP block rules requests UAC elevation transparently.

### 🤝 Contributing Community Templates (`rustdns-share-v1`)

1. Go to **Pro Mode → Platform (`平台扩展`) → Templates · Share · Drill**, and click **Generate Sanitized Share Bundle (`生成脱敏分享包`)**.
2. Inspect the **Redaction Audit Report** (automatically strips intranet Hosts, private DNS presets, Wi-Fi SSID/MAC rules, and all Webhook/Bark/Sync secrets).
3. Save `.json` and submit via Pull Request to [`templates/community/`](./templates/community/README.md) or via a GitHub Issue titled `[Template] <Name>`.

### 📖 Complete Bilingual Documentation (Docs Portal & GitHub Wiki)

Both the [Interactive Docs Portal](https://4kaforever11.github.io/rust-dns-tool/) and the [GitHub Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki) are kept 1:1 synchronized:

- [Documentation Home / 文档总览](https://4kaforever11.github.io/rust-dns-tool/docs/Home/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki))
- [Quick Start, Dual Modes & Auto-Update / 快速上手、双模式与自动更新](https://4kaforever11.github.io/rust-dns-tool/docs/Quick-Start/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Quick-Start))
- [Local DNS Proxy, SpeedPick & Acrylic Local Rules / 本地代理、优选与 Acrylic 本地覆写](https://4kaforever11.github.io/rust-dns-tool/docs/Local-Proxy-and-SpeedPick/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Local-Proxy-and-SpeedPick))
- [WFP Firewall, Driverless WinMTR, Focus Mode, Bufferbloat & Platform Extensions / 防火墙、无驱动 MTR、专注模式与平台扩展](https://4kaforever11.github.io/rust-dns-tool/docs/Platform-Firewall-Links-and-Risk/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Platform-Firewall-Links-and-Risk))
- [Benchmark, Safe Apply & Rollback / 测速、安全切换与回滚](https://4kaforever11.github.io/rust-dns-tool/docs/Benchmark-and-Switching/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Benchmark-and-Switching))
- [Proxy Coexistence (Clash Verge / v2rayN / TUN) / 代理共存与国内外分流](https://4kaforever11.github.io/rust-dns-tool/docs/Proxy-Coexistence-and-Split/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Proxy-Coexistence-and-Split))
- [ETW Process Attribution & GeoIP/ASN Audit / ETW 进程归因与外联审计](https://4kaforever11.github.io/rust-dns-tool/docs/Process-Attribution-and-Apps/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Process-Attribution-and-Apps))
- [CLI & Local MCP Server Reference / 命令行与 MCP 手册](https://4kaforever11.github.io/rust-dns-tool/docs/CLI-Reference/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/CLI-Reference))
- [Architecture, Resource Budget & Regression Suite / 7-Crate 架构、资源预算与自动化回归](https://4kaforever11.github.io/rust-dns-tool/docs/Architecture-and-Development/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Architecture-and-Development))
- [FAQ & Troubleshooting / 常见问题排查](https://4kaforever11.github.io/rust-dns-tool/docs/FAQ-and-Troubleshooting/) ([Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/FAQ-and-Troubleshooting))

### 🔐 Code Signing & Trust Policy

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org) *(enrollment in progress; all official builds are compiled on GitHub-hosted runners with SHA-256 checksums and SLSA Build Provenance)*.

- **Authors / Committers & Reviewers**: [`@4KAForever11`](https://github.com/4KAForever11)
- **Approvers**: [`@4KAForever11`](https://github.com/4KAForever11) (2FA enforced on GitHub & SignPath)
- **Privacy policy**: This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it. See [`PRIVACY.md`](./PRIVACY.md), [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md) (DB-IP Lite CC BY 4.0), and [`CODE_SIGNING_POLICY.md`](./CODE_SIGNING_POLICY.md).

### 🛠️ Build & Automated Regression Verification

```powershell
# Install frontend dependencies
npm ci

# Run complete verification suite (TS check + Vite build + 130 workspace tests + 5 integration regression tests)
.\scripts\verify-regression.ps1

# Build portable Windows GUI EXE (embeds dist/ via Tauri custom-protocol) & headless CLI EXE
npm run tauri build -- --no-bundle
cargo build --release -p rustdns-cli
```

---

## 🇨🇳 简体中文

> **[返回 English ↑](#-english)** · **[在线访问中英双语文档站 →](https://4kaforever11.github.io/rust-dns-tool/)**

**RustDNS** 是一款基于 **Rust + Tauri 2 + 原生 Win32 API** 打造的 **免驱动 Windows 10/11 一体化 DNS 与网络治理中枢**。项目严格遵守中大型工程纪律（**7 个解耦 Cargo Crate**、零内核驱动、免 Npcap、全部重能力按需加载、实测空闲内存 < 30 MB），集 **五协议 DNS 测速、SmartDNS 本地加速与 Acrylic 泛域名本地覆写、动态用户态 WFP 进程防火墙、纯 Rust 无驱动 WinMTR、进程感知游戏/会议专注模式、Bufferbloat 与 Win32 SendARP 网关守护、Rhai 脚本钩子、端到端加密同步** 以及 **无头 CLI + 本地 MCP Server** 于一身。

![RustDNS v4.3.0 专业模式网络首页与 24 小时延迟趋势](docs-site/images/home.png)

### ✨ v4.3.0 核心升级一览

| 升级模块 | 详细能力说明 |
| --- | --- |
| **Acrylic 级本地 DNS 覆写**（`crates/rustdns-proxy`） | 补齐 Windows 原生 Hosts 不支持泛域名的痛点：支持通配符（`127.0.0.1 *.test`、`::1 *.dev.local`）、正则表达式（`NX /^ads?\.example\.org$/`）与 `CNAME` 重写；严格遵循 **精确 > 通配符 > 正则 > 系统 Hosts > 上游转发** 优先级；复用 `ArcSwap` 无锁热加载（改完零延迟生效无需重启服务），内置草稿测试器与 **一键导入 / 拖入 `AcrylicHosts.txt`**。 |
| **独立 WFP 进程防火墙 Crate**（`crates/rustdns-wfp`） | 与 DNS 代理彻底解耦的用户态 WFP 引擎，强制开启 **`FWPM_SESSION_FLAG_DYNAMIC`**——即使程序崩溃或被强杀，Windows 内核也会瞬间自动撤销全部规则，彻底杜绝锁死断网。支持离线 **GeoIP + ASN 外联只读审计**（同步展示于「应用画像」）、单进程一键断网、未走 DNS 的 **裸 IP 出站拦截** 以及 **未签名新程序首次联网弹窗提示**。 |
| **独立无驱动诊断 Crate**（`crates/rustdns-netdiag`） | 纯 Rust Win32 **`IcmpSendEcho2` 连续路由追踪（WinMTR）**（免 Npcap 零驱动），支持共享按需 GeoIP/ASN 逐跳运营商标注、Markdown 报告复制，以及在本地代理实时日志中 **右键慢域名 / 点击行内「追踪」按钮一键发起路由追踪**；**进程感知游戏 / 会议专注模式**（内置竞技游戏与视频会议一键预设，自动切 `StrictRace` 最速 IP 优选并 **瞬时压制后台更新器/遥测域名**，进程退出自动无痕还原）；**Bufferbloat 空载 vs 满载延迟膨胀测试**（`A+`～`F`、中位/P95、Mbps、支持取消）、**DF 位二分法 PMTU 探测** 与 **原生 Win32 `SendARP` 局域网网关 MAC 跳变守护**。 |
| **启动 6 秒自动检测更新弹窗与 Stable/Beta 双通道** | 启动软件 **6 秒后自动检测更新**（支持在「关于与更新」随时开关），发现新版本时自动弹出原生更新提醒窗口，展示更新日志、智能线路（系统代理 / TUN / `gh-proxy.gdpicp.top` 加速站 / GitHub 直连）、官方 SHA-256 校验进度，并提供 **「下载更新并重启」** 一键原位替换重启按钮；同步支持 **Stable 正式版 / Beta 预览通道** 切换。 |
| **工程规范与可靠性闭环** | 全部重模块（WFP/GeoIP、NetDiag、本地代理、SQLite、威胁基线、Rhai）严格按需加载，设置页实时监控资源预算并支持一键裁剪工作集（实测空闲私有内存 `10.1 MB` / 工作集 `3.6 MB`）；简洁/专业双模式分层防界面淹没；**130 项全工作区测试 + 5 项断网回滚与崩溃自愈回归测试**；CI 接入每周定时 `cargo-fuzz` 畸形 DNS 报文模糊测试。 |

### 🚀 快速上手

1. 前往 [GitHub Releases](https://github.com/4KAForever11/rust-dns-tool/releases) 下载 **`RustDNS-v4.3.0-windows-x64-portable.exe`**（桌面便携版）或 **`rustdns-v4.3.0-windows-x64.exe`**（无头命令行版）。
2. 双击直接运行，无需安装、无需驱动。首次启动按需选择 **简洁模式** 或 **专业模式**；默认中文，随时点击左下角 **`中 | EN`** 一键切换双语。
3. 测速、解析诊断、健康体检、无驱动 WinMTR、Bufferbloat、PMTU、ARP 监测与 WFP 只读审计均无需管理员权限；仅修改网卡 DNS、监听 53 端口或下发 WFP 拦截规则时按需提权。

### 🤝 社区模板贡献（`rustdns-share-v1`）

1. 在 **专业模式 → 平台扩展 → 模板 · 分享 · 演练** 中点击 **「生成脱敏分享包」**，核对自动脱敏审计报告（内网 Hosts、私有预设、Wi-Fi SSID/MAC 与所有密钥均自动剔除）。
2. 保存 `.json` 后，通过 Pull Request 提交至 [`templates/community/`](./templates/community/README.md) 或新建 `[Template] 模板名称` Issue 附上内容即可。
