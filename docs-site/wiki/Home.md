# RustDNS Official Documentation (Wiki) / RustDNS 官方文档 (v4.7.0)

[English](#-english) · [简体中文](#-简体中文) · [Docs Portal](https://4kaforever11.github.io/rust-dns-tool/) · [Repository](https://github.com/4KAForever11/rust-dns-tool) · [Releases](https://github.com/4KAForever11/rust-dns-tool/releases) · [Bug Report Form](https://github.com/4KAForever11/rust-dns-tool/issues/new?template=bug_report.yml)

![RustDNS v4.7.0 Simple Mode (English) with bottom-left EN/ZH toggle](images/home-simple-en.png)

---

## 🌐 English

Welcome to the **RustDNS v4.7.0** official documentation center. RustDNS is a **driverless, Rust-native Windows 10/11 DNS & network control center** architected across **7 decoupled Cargo crates** + Tauri 2 + native Win32 APIs, governed by 4 strict engineering gates (**7 on-demand modules**, `< 30 MB` idle backend RAM, `< 1%` idle CPU, **160 automated unit & regression tests**, 100k malformed-packet fuzz resilience, and destructive `taskkill /F` recovery).

### Major Milestones Consolidated in v4.7.0

| Track | Key Capabilities Delivered | Detailed Guide |
| --- | --- | --- |
| **Network Profiles & Precision Benchmark** | Isolated per-network profiles (GUID/SSID/Gateway/Proxy), 5 benchmark precision tiers (`3/10/30/100` + continuous), P50/P95 tail latency (`>=5` sample gate), recommendation confidence, multi-IP `TCP:443` CDN checks, and **Smart Quality Analysis 2.0** (3–10 candidates, `24h/7d/30d`, 4 time-of-day buckets, guarded auto-switch) | [Precision Benchmark](Benchmark-and-Switching) · [Smart Quality 2.0](Health-Doctor-and-Insights) |
| **Cache Manager & Filter Audit 2.0** | Granular Cache Manager (fresh/stale/bg-refresh/negative splits, per-entry refresh, suffix purge, 30-domain warm-up, RAM budgets, selective invalidation), log right-click temporary allowlist (`5/30/60 min` global or per-app), Filter Health Audit 2.0 (dedup/overlaps, 18-site pre-update impact preview, 5-version rollback, conflicts), and direct **Edit Rule →** jumps from Path Trace | [Local Proxy & Cache](Local-Proxy-and-SpeedPick) · [Filter Audit 2.0](Security-and-Rule-Engine) |
| **Fault Analysis Center & WinMTR Pro** | On-demand short-lived SQLite WAL **Network Fault Timeline** (8 categories, incident grouping, honest *"Cause unknown"* labeling), **Site Doctor 2.0** (multi-source A/AAAA, multi-IP TCP 443, TLS cert/CN, HTTP TTFB, Proxy vs. Direct, before/after verification), **Common Site Monitor & 24h Daily Report (`A+`–`D`)**, **pre-export sensitive field redaction**, and **Driverless WinMTR Pro** (Win32 `Icmp6SendEcho2` IPv6 + dual-stack, hop sparklines, ICMP rate-limit hints, snapshot diff) | [Fault Center & Site Doctor 2.0](Fault-Center-and-Monitoring) · [WinMTR Pro](Platform-Firewall-Links-and-Risk) |
| **Focus Mode 2.0 & WFP Firewall 2.0** | **Focus Mode 2.0**: 6 curated presets (Steam, Tencent Gaming, Discord, Tencent Meeting, Zoom, Live Streaming) + Custom Scene, 4-stage honest counters (`Matched → Probed → Selected → Reordered`), automatic session end reports; **WFP Firewall 2.0**: timed blocks (`5/30/60 min`) & auto-release on process exit, read-only rule impact preview, app-grouped batch controls + 1-click Undo, per-app timeline with honest DNS evidence badges | [Focus Mode 2.0 & WFP Firewall 2.0](Platform-Firewall-Links-and-Risk) |
| **Reliability & Self-Test Hardening** | Concurrent DoH bootstrap & `ArcSwap` hot-swap loop prevention, System Proxy fallback for overseas DoH primaries, `4500ms` concurrent local proxy self-test surfacing exact upstream errors, Windows `0.0.0.0:53` wildcard port-stealer detection, and fast self-PID attribution | [FAQ & Troubleshooting](FAQ-and-Troubleshooting) · [7-Crate Architecture](Architecture-and-Development) |

### Complete 5-Category Documentation Directory (15 Guides)

| Category | Guide | What You'll Learn |
| --- | --- | --- |
| **1. Getting Started** | [Quick Start, Dual Modes & Auto-Update](Quick-Start) | System requirements, Simple vs. Pro mode, bottom-left `中 \| EN` switcher, 6s startup auto-update modal, Stable/Beta channels, UAC & config directory |
| **2. Benchmark, Quality & Faults** | [Precision Benchmark, Network Profiles & Rollback](Benchmark-and-Switching) | Isolated network profiles, 5-tier precision benchmarking, P50/P95 & confidence, multi-IP CDN, Safe Apply & snapshot diff rollback |
| **2. Benchmark, Quality & Faults** | [Health Check, Path Trace & Smart Quality 2.0](Health-Doctor-and-Insights) | 9-item health check, DNS Path Trace + 18-site batch test + **Edit Rule →** jumps, and 3–10 candidate Smart Quality Analysis 2.0 |
| **2. Benchmark, Quality & Faults** | [Fault Analysis Center, Site Doctor 2.0 & Reports](Fault-Center-and-Monitoring) | SQLite WAL Fault Timeline, Site Doctor 2.0 (TLS/TTFB/Proxy vs. Direct & before/after re-test), Common Site Monitor, 24h Quality Daily Report & Redacted Export |
| **3. Local Proxy, Cache & Rules** | [Local Proxy, Cache Manager & Acrylic Rules](Local-Proxy-and-SpeedPick) | Dual-stack `127.0.0.1:53` proxy, Granular Cache Manager, selective invalidation, right-click temp allow, Acrylic wildcard/regex/CNAME/NX & `AcrylicHosts.txt` import |
| **3. Local Proxy, Cache & Rules** | [100k+ Filter Audit 2.0 & Anti-Leak Lock](Security-and-Rule-Engine) | Lock-free trie, Filter Subscription Health Audit 2.0 (pre-update 18-site impact preview, 5-version rollback, conflicts), threat heuristics & anti-leak firewall lock |
| **3. Local Proxy, Cache & Rules** | [Proxy Coexistence (Clash / v2rayN / TUN)](Proxy-Coexistence-and-Split) | Auto-suspend Hosts on proxy, global DoH over system proxy, TUN auto-yield & Fake-IP compatibility |
| **3. Local Proxy, Cache & Rules** | [Hosts Workbench & Auto-Profile](Hosts-and-AutoProfile) | Managed Hosts groups, ETag remote sync, Docker/WSL preservation & Wi-Fi SSID / gateway MAC auto-switching |
| **4. Firewall, Focus & Extensions** | [WFP Firewall 2.0, Focus Mode 2.0, WinMTR Pro & Platform](Platform-Firewall-Links-and-Risk) | Dynamic WFP Firewall 2.0 (timed/exit rules, read-only preview, batch/undo, timeline), Focus Mode 2.0 (6 presets, 4-stage counters, end reports), WinMTR Pro (IPv6, sparklines, ICMP rate-limit), Bufferbloat, SendARP, Rhai hooks, E2EE sync & community templates |
| **4. Firewall, Focus & Extensions** | [ETW Process Attribution & GeoIP/ASN Audit](Process-Attribution-and-Apps) | Windows ETW + socket process attribution, reliability badges, `NEW` domains, GeoIP/ASN sync & per-app resolver policies |
| **4. Firewall, Focus & Extensions** | [Diagnostics, SQLite Telemetry & Alerts](Diagnostics-and-Telemetry) | EDNS0 + ECS probing, IDN/PTR lookup, incremental P50/P95/P99 histograms, privacy modes & Webhook/Bark/ServerChan alerts |
| **5. CLI, Ops & Architecture** | [CLI & Local MCP Server Reference](CLI-Reference) | All `rustdns` CLI subcommands, `--json` automation & `rustdns mcp` stdio setup for AI coding tools |
| **5. CLI, Ops & Architecture** | [FAQ & Troubleshooting](FAQ-and-Troubleshooting) | Local proxy self-test failures, `0.0.0.0:53` wildcard conflicts, DoH bootstrap, crash lock recovery, WFP cleanup & SmartScreen verification |
| **5. CLI, Ops & Architecture** | [7-Crate Architecture, Budget & Regression](Architecture-and-Development) | 7-crate workspace, 4 engineering gates, 7 on-demand modules (`< 30 MB` RAM / `< 1%` CPU), 160 tests, `cargo-fuzz` CI, SignPath & SLSA Provenance |

### Code Signing & Privacy
Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org) *(enrollment in progress)*. See [CODE_SIGNING_POLICY.md](https://github.com/4KAForever11/rust-dns-tool/blob/main/CODE_SIGNING_POLICY.md), [PRIVACY.md](https://github.com/4KAForever11/rust-dns-tool/blob/main/PRIVACY.md), and [THIRD_PARTY_NOTICES.md](https://github.com/4KAForever11/rust-dns-tool/blob/main/THIRD_PARTY_NOTICES.md).

---

## 🇨🇳 简体中文

欢迎来到 **RustDNS（v4.7.0）** 官方文档中心。RustDNS 是一款基于 **Rust（7 Crate 解耦架构）+ Tauri 2 + 原生 Win32 API** 构建的免驱动 Windows 10/11 一体化 DNS 与网络治理中枢，严格执行中大型项目 **四道开发纪律**（**7 大重模块按需挂载**、空闲后端内存 `< 30 MB` / CPU `< 1%`、**160 项全量自动化测试**、10 万畸形包压测与实机 `taskkill /F` 断网自愈回归）。

![RustDNS v4.7.0 专业模式网络首页 — 当前网络概览、独立档案推荐与代理共存状态](images/home.png)

### v4.7.0 全景能力与五大分类导航（共 15 篇详尽文档）

#### 1. 入门与双模式
- **[快速上手、双模式与自动更新](Quick-Start)**：系统要求、SHA-256 校验、简洁/专业双模式分级、`中 | EN` 即时切换、启动 6 秒自动更新弹窗、Stable/Beta 双通道、UAC 权限边界与 `%APPDATA%\RustDNS\` 目录全解。

#### 2. 测速优选、长期质量与故障分析
- **[精准测速、独立网络档案与安全回滚](Benchmark-and-Switching)**：v4.4.0 按网卡/SSID/网关/代理隔离的网络档案、5 档测速精度（3/10/30/100 轮 + 持续监测）、P50/P95 分位数门控、多 IP CDN 校验、推荐可信度、Safe Apply 15 秒倒计时与快照 Diff 回滚。
- **[一键体检、解析追踪与长期质量分析 2.0](Health-Doctor-and-Insights)**：9 项网络体检、v4.5.0 解析追踪与 18 站批量测试 + **「前往编辑 →」** 一键直达规则、v4.4.0 **长期智能质量分析 2.0**（3–10 候选 DNS、24h/7d/30d 四时段拥堵识别与安全自动切换）。
- **[网络故障分析中心、网站诊断 2.0 与脱敏日报](Fault-Center-and-Monitoring)**：v4.6.0 按需短连接 SQLite WAL 故障时间轴、8 大分类归并与诚实未知标注、**网站诊断 2.0**（多源 A/AAAA、多 IP TCP 443、独立 TLS 证书/CN、HTTP TTFB、系统代理 vs 直连、修复前后自动复测）、常用网站监测与 24h 日报（A+~D）以及导出前敏感字段扫描脱敏。

#### 3. 本地代理、缓存与规则治理
- **[本地代理、精细化缓存与 Acrylic 本地覆写](Local-Proxy-and-SpeedPick)**：双栈 `127.0.0.1:53` 代理、DoH 并发预引导与热切换防自环、v4.5.0 **精细化缓存管理**（新鲜/宽限/后台刷新/负缓存、单条刷新、后缀批量清理、30 域名预热、内存预算与选择性失效）、**日志右键单域名临时放行（5/30/60 分钟）**、Acrylic 泛域名/正则/CNAME/NX 覆写与 `AcrylicHosts.txt` 导入、SmartDNS 最速优选。
- **[十万级规则订阅审计 2.0 与防泄漏锁](Security-and-Rule-Engine)**：十万级无锁反转前缀树、v4.5.0 **规则订阅健康审计 2.0**（重复/跨订阅重叠/贡献度、更新前 18 站影响预览、5 版本回滚、黑白名单冲突、18 站批量测试）、本地威胁启发式（Rebinding/DGA/隧道/QPS 限流）与防泄漏严格锁。
- **[代理共存（Clash Verge / v2rayN / TUN）与分流](Proxy-Coexistence-and-Split)**：系统代理与 TUN 实时感知、自动暂停 Hosts 防污染冲突、海外 DoH 经代理防污染转发与 Fake-IP 兼容。
- **[Hosts 工作台与场景自动切](Hosts-and-AutoProfile)**：分组 Hosts 编辑、ETag 远程订阅、Docker/WSL 原生段保护与按 Wi-Fi SSID / 网关 MAC 自动切换。

#### 4. 防火墙、专注模式、链路与平台扩展
- **[WFP 防火墙 2.0、专注模式 2.0、WinMTR Pro 与平台扩展](Platform-Firewall-Links-and-Risk)**：v4.7.0 **WFP 进程防火墙 2.0**（动态会话防断网、限时 5/30/60 分钟与进程退出自动解除、只读影响预览、按应用分组批量操作、一键撤销、应用联网时间轴与诚实证据分级）、v4.7.0 **专注模式 2.0**（6 大预设场景、4 阶段实效统计、自动结束报告）、v4.6.0 **无驱动 WinMTR Pro**（IPv6 + 双栈、每跳折线图、中间跳 ICMP 限速提示、SQLite 历史对比）、Bufferbloat、Win32 `SendARP`、Rhai 沙盒脚本、E2EE 加密同步与脱敏社区模板。
- **[ETW 进程归因与 GeoIP/ASN 外联审计](Process-Attribution-and-Apps)**：Windows ETW + 端口表双重归因、可信度徽章、离线 GeoIP/ASN 联动与单应用专属解析策略。
- **[协议诊断、SQLite 观测与主动告警](Diagnostics-and-Telemetry)**：EDNS0 + RFC 7871 ECS 分省排查、中文 IDN 与 IP 反查 PTR、SQLite 增量对数直方图 P50/P95/P99、隐私保护模式与 Webhook/Bark 告警。

#### 5. 命令行、排障与工程规范
- **[命令行 CLI 与本地 MCP 服务手册](CLI-Reference)**：`rustdns.exe` 全部无头子命令、`--json` 自动化脚本与 AI 编程助手 `rustdns mcp` 接入配置。
- **[常见问题与排障手册 (FAQ)](FAQ-and-Troubleshooting)**：「应用 DNS 提示本地代理自检失败 / 53 端口通配符占用 / DoH 引导超时」完整排查、断网自愈恢复、WFP 规则清理、SmartScreen 校验与自动更新设置。
- **[7-Crate 架构、资源预算与自动化回归](Architecture-and-Development)**：7 Crate 解耦结构、四道开发纪律门槛实测数据（`8.7–9.9 MB` 私有内存 / `0.62%` CPU）、7 大按需挂载模块、160 项全量自动化测试、`cargo-fuzz` CI 与可验证构建。
