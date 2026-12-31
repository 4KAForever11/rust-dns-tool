# RustDNS Official Documentation (Wiki) / RustDNS 官方文档

[English](#-english) · [简体中文](#-简体中文) · [Repository](https://github.com/4KAForever11/rust-dns-tool) · [Releases](https://github.com/4KAForever11/rust-dns-tool/releases) · [Issues](https://github.com/4KAForever11/rust-dns-tool/issues)

![RustDNS v4.0.0 Simple Mode (English) with bottom-left EN/ZH toggle](images/home-simple-en.png)

---

## 🌐 English

Welcome to the **RustDNS v4.0.0** documentation center. RustDNS is a **driverless, Rust-native Windows DNS & network control center** built with **Rust + Tauri 2 + native Win32 APIs** (shipping both a Simple/Pro dual-mode GUI with instant `中 | EN` switching and a headless CLI `rustdns.exe` with stdio MCP Server).

### Documentation Index

| Category | Page | What You'll Learn |
| --- | --- | --- |
| **Getting Started** | [Quick Start & Bilingual Modes](Quick-Start) | Choosing GUI/CLI, Simple vs. Pro mode, bottom-left `中 \| EN` switcher, UAC permission model, system tray & shortcuts |
| **Health & Insights** | [Health Check, Site Doctor, Trace & Auto-Quality](Health-Doctor-and-Insights) | 9-item 2-second network health score, 7-step Site Doctor, DNS Path Trace & Rule Simulator, per-network Auto-Quality |
| **v4.0 Network Hub** | [WFP Firewall, WinMTR, Behavior Risk & Platform Extensions](Platform-Firewall-Links-and-Risk) | Driverless WFP App Firewall + GeoIP/ASN, built-in WinMTR + Stack Tuning, Threat Intel + Behavior Drift + MCP, **Rhai Hooks, E2EE Sync, Community Template Contribution & Safe Rollback Drill** |
| **Core DNS** | [Benchmark, Safe Apply & Rollback](Benchmark-and-Switching) | 5-factor DNS scoring, DoH/DoT/DoQ smart apply, Rust-owned 15s Safe Apply & crash recovery |
| **Acceleration** | [Local DNS Proxy & SpeedPick](Local-Proxy-and-SpeedPick) | Dual-stack `127.0.0.1:53` proxy, lock-free `ArcSwap`, hot-domain prefetch, `StrictRace` fastest-IP selection |
| **Process Visibility** | [ETW Process Attribution & App Profiles](Process-Attribution-and-Apps) | Windows ETW + socket attribution, reliability badges, `NEW` domains, per-app timeline & policies |
| **Rules & Security** | [100k+ Rule Engine, Anti-Leak Lock & Threat Heuristics](Security-and-Rule-Engine) | AdGuard/Hosts/Regex/`geosite:` rules, safe atomic filter updates, Rebinding/DGA/Tunnel detection, WFP/Firewall anti-leak |
| **Proxy Coexistence** | [Proxy Coexistence & Geo-Split (Clash Verge / v2rayN / TUN)](Proxy-Coexistence-and-Split) | Auto-suspend Hosts on proxy, global DoH over system proxy, TUN auto-yield, Fake-IP compatibility |
| **Local Governance** | [Hosts Workbench & Auto-Profile](Hosts-and-AutoProfile) | Managed Hosts groups, ETag sync, Docker/WSL preservation, Wi-Fi SSID / gateway MAC auto-switching |
| **Telemetry & Alerts** | [Diagnostics, SQLite Telemetry & Active Alerts](Diagnostics-and-Telemetry) | EDNS0 + ECS, IDN/PTR, incremental P50/P95/P99 histogram, privacy modes & Webhook/Bark/ServerChan alerts |
| **CLI & MCP** | [Headless CLI & Local MCP Server Reference](CLI-Reference) | All `rustdns` CLI subcommands, `--json` output, and `rustdns mcp` stdio setup for AI assistants |
| **Troubleshooting** | [FAQ & Troubleshooting](FAQ-and-Troubleshooting) | Port 53 conflicts, DoH fallback, crash lock recovery, WFP rule cleanup, proxy coexistence |
| **Developers** | [Architecture, Resource Budget & Regression Suite](Architecture-and-Development) | 5-crate Cargo workspace, <30 MB/<1% CPU budget monitor, `verify-regression.ps1`, SignPath & Build Provenance |

### Code signing policy
Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org) *(enrollment in progress)*. See [CODE_SIGNING_POLICY.md](https://github.com/4KAForever11/rust-dns-tool/blob/main/CODE_SIGNING_POLICY.md), [PRIVACY.md](https://github.com/4KAForever11/rust-dns-tool/blob/main/PRIVACY.md), and [THIRD_PARTY_NOTICES.md](https://github.com/4KAForever11/rust-dns-tool/blob/main/THIRD_PARTY_NOTICES.md).

---

## 🇨🇳 简体中文

欢迎来到 **RustDNS（v4.0.0）** 官方文档中心。RustDNS 是一款基于 **Rust + Tauri 2 + 原生 Win32 API** 构建的免驱动 Windows DNS 测速、本地代理加速、进程防火墙、链路追踪、主动风控与多机加密协同工具（支持默认中文及左下角一键 `中 | EN` 双语切换）。

![RustDNS v4.0.0 网络首页 — 修复版 24 小时解析延迟曲线与专业模式分层导航](images/home.png)

### 快速直达
- **首次安装、切换简洁/专业模式与中英文切换** → [快速上手与双模式](Quick-Start)
- **体验 v4.0 WFP 进程防火墙、内置 WinMTR、Rhai 脚本、端到端加密同步与社区模板投稿** → [WFP 防火墙、链路工具、风控与平台扩展](Platform-Firewall-Links-and-Risk)
- **网站打不开排查 / 一键 9 项网络体检** → [体检、网站诊断、解析追踪与智能优选](Health-Doctor-and-Insights)
- **搭配 Clash Verge / v2rayN / TUN 自动分流与暂停 Hosts** → [代理共存与国内外分流指南](Proxy-Coexistence-and-Split)
- **AI 编程助手接入 `rustdns mcp` 或脚本自动化** → [命令行与 MCP 手册](CLI-Reference)
- **遇到端口冲突、断网回滚或 SmartScreen 校验问题** → [常见问题排查 (FAQ)](FAQ-and-Troubleshooting)
