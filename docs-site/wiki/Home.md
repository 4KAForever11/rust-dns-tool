# RustDNS Official Documentation (Wiki) / RustDNS 官方文档

[English](#-english) · [简体中文](#-简体中文) · [Docs Portal](https://4kaforever11.github.io/rust-dns-tool/) · [Repository](https://github.com/4KAForever11/rust-dns-tool) · [Releases](https://github.com/4KAForever11/rust-dns-tool/releases) · [Issues](https://github.com/4KAForever11/rust-dns-tool/issues)

![RustDNS v4.3.0 Simple Mode (English) with bottom-left EN/ZH toggle](images/home-simple-en.png)

---

## 🌐 English

Welcome to the **RustDNS v4.3.0** documentation center. RustDNS is a **driverless, Rust-native Windows 10/11 DNS & network control center** built across **7 decoupled Cargo crates** + Tauri 2 + native Win32 APIs (shipping both a Simple/Pro dual-mode desktop GUI with instant `中 | EN` switching and a headless CLI `rustdns.exe` with stdio MCP Server).

### What's New in v4.3.0
- **Acrylic Local DNS Overrides**: Wildcard (`127.0.0.1 *.test`, `::1 *.dev.local`), regex (`NX /^ads?\.example\.org$/`), `CNAME` rewrites, lock-free `ArcSwap` hot reload, draft tester, and one-click `AcrylicHosts.txt` import ([Local Proxy & Acrylic Rules](Local-Proxy-and-SpeedPick)).
- **Independent `rustdns-wfp` Firewall Crate**: Strictly dynamic user-mode WFP sessions (`FWPM_SESSION_FLAG_DYNAMIC`), read-only GeoIP/ASN outbound audit synced to App Profiles, single-app Kill Switch, bare-IP outbound blocking, and unsigned new-app alerts ([WFP, WinMTR & Focus Guide](Platform-Firewall-Links-and-Risk)).
- **Independent `rustdns-netdiag` Diagnostics Crate**: Pure Rust Win32 `IcmpSendEcho2` WinMTR (zero Npcap) sharing Firewall's lazy releasable GeoIP/ASN index, right-click / slow-row 1-click MTR from Proxy logs, Game & Meeting Focus Mode with automatic background updater/telemetry suppression, Bufferbloat (`A+`–`F`, P50/P95, Mbps), binary-search PMTU, and native Win32 `SendARP` LAN gateway MAC jump monitor ([WFP, WinMTR & Focus Guide](Platform-Firewall-Links-and-Risk)).
- **6-Second Auto-Update Modal & Stable/Beta Channels**: Silent check 6s after startup with a native bilingual popup, live download + SHA-256 verification bar, and one-click **Download & Restart** ([Quick Start & Updating](Quick-Start)).

### Documentation Index

| Category | Page | What You'll Learn |
| --- | --- | --- |
| **Getting Started** | [Quick Start, Bilingual Modes & Auto-Update](Quick-Start) | Choosing GUI/CLI, Simple vs. Pro mode, bottom-left `中 \| EN` switcher, 6s startup auto-update modal, Stable/Beta channels, UAC & shortcuts |
| **Health & Insights** | [Health Check, Site Doctor, Trace & Auto-Quality](Health-Doctor-and-Insights) | 9-item 2-second network health score, 7-step Site Doctor, DNS Path Trace & Rule Simulator, per-network Auto-Quality |
| **v4.3 Network Hub** | [WFP Firewall, Driverless WinMTR, Focus Mode, Risk & Platform](Platform-Firewall-Links-and-Risk) | Independent `rustdns-wfp` firewall + GeoIP/ASN, independent `rustdns-netdiag` WinMTR + Focus Mode telemetry suppression + Bufferbloat + Win32 `SendARP` + PMTU, Threat Intel + MCP, **Rhai Hooks, E2EE Sync & Community Templates** |
| **Core DNS** | [Benchmark, Safe Apply & Rollback](Benchmark-and-Switching) | 5-factor DNS scoring, DoH/DoT/DoQ smart apply, Rust-owned 15s Safe Apply & crash recovery |
| **Acceleration & Acrylic** | [Local DNS Proxy, SpeedPick & Acrylic Overrides](Local-Proxy-and-SpeedPick) | Dual-stack `127.0.0.1:53` proxy, **Acrylic wildcard/regex/CNAME/NX & `AcrylicHosts.txt` import**, `ArcSwap` cache, `StrictRace` fastest-IP selection & right-click slow-domain MTR |
| **Process Visibility** | [ETW Process Attribution & GeoIP/ASN Audit](Process-Attribution-and-Apps) | Windows ETW + socket attribution, reliability badges, `NEW` domains, live WFP GeoIP/ASN endpoint audit, per-app timeline & policies |
| **Rules & Security** | [100k+ Rule Engine, Anti-Leak Lock & Threat Heuristics](Security-and-Rule-Engine) | AdGuard/Hosts/Regex/`geosite:` rules, safe atomic filter updates, Rebinding/DGA/Tunnel detection, anti-leak firewall lock |
| **Proxy Coexistence** | [Proxy Coexistence & Geo-Split (Clash Verge / v2rayN / TUN)](Proxy-Coexistence-and-Split) | Auto-suspend Hosts on proxy, global DoH over system proxy, TUN auto-yield, Fake-IP compatibility |
| **Local Governance** | [Hosts Workbench & Auto-Profile](Hosts-and-AutoProfile) | Managed Hosts groups, ETag sync, Docker/WSL preservation, Wi-Fi SSID / gateway MAC auto-switching |
| **Telemetry & Alerts** | [Diagnostics, SQLite Telemetry & Active Alerts](Diagnostics-and-Telemetry) | EDNS0 + ECS, IDN/PTR, incremental P50/P95/P99 histogram, privacy modes & Webhook/Bark/ServerChan alerts |
| **CLI & MCP** | [Headless CLI & Local MCP Server Reference](CLI-Reference) | All `rustdns` CLI subcommands, `--json` output, and `rustdns mcp` stdio setup for AI assistants |
| **Troubleshooting** | [FAQ & Troubleshooting](FAQ-and-Troubleshooting) | Port 53 conflicts, DoH fallback, crash lock recovery, WFP rule cleanup, proxy coexistence, SmartScreen & auto-update |
| **Developers** | [7-Crate Architecture, Resource Budget & Regression Suite](Architecture-and-Development) | 7-crate Cargo workspace (`rustdns-wfp`, `rustdns-netdiag`, etc.), <30 MB/<1% CPU budget monitor, `cargo-fuzz` CI, `verify-regression.ps1`, SignPath & Build Provenance |

### Code Signing Policy
Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org) *(enrollment in progress)*. See [CODE_SIGNING_POLICY.md](https://github.com/4KAForever11/rust-dns-tool/blob/main/CODE_SIGNING_POLICY.md), [PRIVACY.md](https://github.com/4KAForever11/rust-dns-tool/blob/main/PRIVACY.md), and [THIRD_PARTY_NOTICES.md](https://github.com/4KAForever11/rust-dns-tool/blob/main/THIRD_PARTY_NOTICES.md).

---

## 🇨🇳 简体中文

欢迎来到 **RustDNS（v4.3.0）** 官方文档中心。RustDNS 是一款基于 **Rust（7 Crate 模块化架构）+ Tauri 2 + 原生 Win32 API** 构建的免驱动 Windows 一体化 DNS 与网络治理中枢，涵盖五协议测速、SmartDNS 本地代理与 Acrylic 泛域名覆写、动态用户态 WFP 进程防火墙、纯 Rust 无驱动 WinMTR、游戏/会议专注模式、Bufferbloat 与 Win32 SendARP 网关守护、主动风控、Rhai 脚本钩子、端到端加密同步及启动 6 秒自动检测更新弹窗。

![RustDNS v4.3.0 专业模式网络首页 — 24 小时解析延迟曲线与完整模块导航](images/home.png)

### v4.3.0 重点文档直达
- **首次下载、双模式、中英文切换与启动 6 秒自动更新弹窗 / Stable-Beta 双通道** → [快速上手与双模式](Quick-Start)
- **体验 Acrylic 泛域名/正则本地覆写、拖入 `AcrylicHosts.txt` 与实时日志右键慢域名追踪** → [本地代理、优选与 Acrylic 覆写](Local-Proxy-and-SpeedPick)
- **深度了解独立 `rustdns-wfp` 防火墙、`rustdns-netdiag` 无驱动 WinMTR、游戏专注压制、Bufferbloat、Win32 SendARP、Rhai 脚本与加密同步** → [防火墙、无驱动 MTR、专注模式与平台扩展](Platform-Firewall-Links-and-Risk)
- **网站打不开 7 步排查 / 一键 9 项网络体检** → [体检、网站诊断、解析追踪与智能优选](Health-Doctor-and-Insights)
- **搭配 Clash Verge / v2rayN / TUN 自动分流与暂停 Hosts** → [代理共存与国内外分流指南](Proxy-Coexistence-and-Split)
- **查看 7-Crate 架构、资源预算红线（实测空闲 < 12 MB）与 `cargo-fuzz` 自动化回归** → [架构设计、资源预算与自动化回归](Architecture-and-Development)
- **遇到 53 端口冲突、断网回滚或 SmartScreen 校验问题** → [常见问题排查 (FAQ)](FAQ-and-Troubleshooting)
