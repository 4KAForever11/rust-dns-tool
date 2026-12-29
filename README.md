# RustDNS

<div align="center">

**面向 Windows 的现代化高性能 Rust DNS 加速、进程归因、安防治理与观测神器（GUI + CLI）**

*从 [`dgdns`](https://github.com/4KAForever11/dgdns) 全面重构并演进为 5-Crate Rust Workspace：纯 Rust RFC 1035 / DoH / DoT / DoQ 引擎 · Win32 原生接口 · ETW 进程级归因 · SmartDNS 最速 IP 优选 · 十万级规则树与防泄漏锁 · SQLite WAL 长期观测与主动告警*

[![Version](https://img.shields.io/badge/version-3.6.0-1b6c80.svg)](CHANGELOG.md)
[![Wiki](https://img.shields.io/badge/docs-GitHub%20Wiki-1b6c80.svg)](https://github.com/4KAForever11/rust-dns-tool/wiki)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%2F%2011%20x64-blue.svg)](https://github.com/4KAForever11/rust-dns-tool/releases)
[![Rust](https://img.shields.io/badge/rust-1.80%2B-orange.svg)](https://github.com/4KAForever11/rust-dns-tool/wiki/Architecture-and-Development)

[📖 官方文档（Wiki）](https://github.com/4KAForever11/rust-dns-tool/wiki) · [🚀 快速上手](https://github.com/4KAForever11/rust-dns-tool/wiki/Quick-Start) · [💻 CLI 手册](https://github.com/4KAForever11/rust-dns-tool/wiki/CLI-Reference) · [🛠️ 常见问题与排障 (FAQ)](https://github.com/4KAForever11/rust-dns-tool/wiki/FAQ-and-Troubleshooting) · [📦 下载发行版](https://github.com/4KAForever11/rust-dns-tool/releases)

</div>

---

<details open>
<summary><strong>中文说明</strong></summary>

## 核心特性

- **网络首页、双模式界面与一键体检排障（v3.6）**：提供面向普通用户的**简洁模式**与面向进阶用户的**专业模式**（首次引导可自选首选网卡与模式，随时切换）；内置**一键网络体检中心**（9 项全链路体检 + 可勾选/可预览/可撤销修复）与**网站打不开诊断助手**（Hosts/规则 → 多上游对比 → IPv4/IPv6 → TLS → HTTP → 代理分流 7 步自动定位原因）。
- **DNS 解析追踪、规则模拟器与智能 DNS 自动优选（v3.6）**：可视化追踪任意域名的全链路解析路径（每步耗时、匹配规则来源与执行结果），内置修改前**规则模拟器**；支持按网络环境独立学习的**智能 DNS 自动优选**（手动 / 智能推荐 / 全自动三档模式 + 冷却时间防抖动）。
- **全协议场景化 5 维智能测速与后端防断网切换**：纯 Rust 实现 **UDP / TCP / DoH (RFC 8484) / DoT (853) / DoQ (RFC 9250)** 测速与诊断，采用 **5 维综合评分算法**（延迟/成功率/CDN/抖动/历史稳定性）与 5 种推荐模式（综合/游戏/视频/开发/隐私）；DoH/DoT/DoQ/TCP 按协议统一自动路由；**Rust 后端托管 Safe Apply 15 秒三级校验自动回滚**（含异常崩溃恢复日志与本地代理热备切换）。
- **内置本地 DNS 代理 (`127.0.0.1:53` + `[::1]:53`) 与 SmartDNS 级加速**：采用无锁 `ArcSwap` 热路径、按网络命名空间隔离与代际防污染缓存、热点域名提前预刷新、全局并发限流的**最速 IP 优选**、动态双栈与 **Type 65 (`HTTPS`) `ipv6hint`/`ech` 改写**、Singleflight 合并、EWMA 熔断器，以及端口冲突诊断与关机/崩溃自愈锁。
- **ETW 进程级 DNS 归因与应用画像**：订阅 Windows `Microsoft-Windows-DNS-Client` ETW (`3006/3008/3018/3020`) + Socket + 系统代理连接发现，区分实测查询与观测事件并标注归因可信度，支持 **WinVerifyTrust + `.cat` Catalog 数字签名验证**、新域名 `NEW` 发现、单应用联网时间线与专属策略。
- **十万级规则引擎、广告过滤治理与本地网络安防**：反转标签前缀树 + `ArcSwap` 无锁热切换（兼容 AdGuard / Hosts / `/regex/` / `geosite:` / `geosite.dat`）；v3.6 增强规则订阅安全更新（校验/试编译防骤降/差异对比/一键回滚旧版）、拦截域名与应用排行榜、临时暂停过滤（5/30/60 分钟）及历史查询影响模拟；内置 Rebinding / DGA / 隧道 / QPS 防护、绕过审计与防火墙防泄漏严格锁。
- **SQLite WAL 增量直方图观测、隐私保护与主动告警**：异步批量落盘（25 桶对数直方图 O(1) 统计整小时 P50/P95/P99），支持完整/仅统计/关闭三种隐私模式、自定义保留天数、域名脱敏、按应用排除、容量上限、区间清除与 **CSV / JSON 导出**；支持 Windows 通知、Webhook（飞书/钉钉/企微/Discord/Slack）、Bark、Server酱主动推送。
- **外部代理共存与国内外智能分流（深度适配 Clash Verge / v2rayN / TUN）**：零轮询监听系统代理注册表与 TUN 虚拟网卡，自动识别 Clash Verge / Mihomo / v2rayN / Xray / Sing-box / FlClash；代理开启自动暂停受管 Hosts 恢复默认（保留 Docker/WSL，关闭自动还原），系统代理下自动激活国内外 DNS 分流，TUN 模式自动退让本地 53 端口代理并兼容 Fake-IP (`198.18.0.0/15`)。
- **Hosts 分组工作台 + 场景自动切换 + 无头 CLI + 启动自动更新检查**：左侧轨道式 Hosts 管理（ETag 远程订阅 + 冲突检测）、零轮询 Wi-Fi SSID / 网关 MAC / DNS 后缀自动切换、独立无头命令行工具 `rustdns.exe`（`--json`），以及支持启动后台检查、代理/TUN 自动识别与 [gh-proxy-next](https://gh-proxy.gdpicp.top/) 加速和 SHA-256 校验的应用内更新。

---

## 快速下载与使用

前往 **[GitHub Releases](https://github.com/4KAForever11/rust-dns-tool/releases)** 下载绿色单文件：

| 发行资产 | 适用人群 | 说明 |
| --- | --- | --- |
| `RustDNS-v3.6.0-windows-x64-portable.exe` | **桌面用户（推荐）** | 绿色便携单文件，双击即用（支持简洁/专业双模式；普通权限可测速体检，修改网卡/Hosts/启动代理时按需提权） |
| `rustdns-v3.6.0-windows-x64.exe` | **脚本 / 运维 / 终端** | 无头 CLI，可重命名为 `rustdns.exe` 加入 `PATH`，全命令支持 `--json` |

```powershell
# CLI 快速体验（完整 12 个子命令与自动化脚本示例请见 Wiki）
rustdns bench --preset cn --cdn --top 10
rustdns apply doh-ali
rustdns diag github.com --compare
rustdns security audit
rustdns coexist status
rustdns telemetry --hours 24
```

---

## 文档、使用示例与常见问题（GitHub Wiki）

详细的功能操作示例、规则写法、CLI 参数手册与常见排障方案均已整理至本仓库 **[GitHub Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki)**：

| 主题 | Wiki 页面 | 内容摘要 |
| --- | --- | --- |
| 🚀 **入门指南** | [快速上手与安装指南](https://github.com/4KAForever11/rust-dns-tool/wiki/Quick-Start) | 简洁/专业双模式、首次引导、网络首页、权限模型、快捷键、`Ctrl+K` 命令面板与托盘控制台 |
| 🩺 **体检与诊断（v3.6）** | [一键体检、网站诊断、解析追踪与智能优选](https://github.com/4KAForever11/rust-dns-tool/wiki/Health-Doctor-and-Insights) | **9 项网络体检与预览/撤销修复、网站打不开 7 步诊断助手、DNS 解析路径追踪与规则模拟器、按网络学习的智能 DNS 自动优选** |
| ⚡ **测速与切换** | [测速工作台、安全切换与快照回滚](https://github.com/4KAForever11/rust-dns-tool/wiki/Benchmark-and-Switching) | 5 维综合评分与 5 种推荐模式、DoH/DoT/DoQ 统一应用、Rust 后端 Safe Apply 三级校验与崩溃恢复 |
| 🌐 **本地代理加速** | [本地 DNS 代理与 SmartDNS 级加速](https://github.com/4KAForever11/rust-dns-tool/wiki/Local-Proxy-and-SpeedPick) | `127.0.0.1:53` 启动与自愈锁、最速 IP 优选 (`FastFirst`/`StrictRace`)、智能双栈与 Type 65 改写 |
| 🔍 **进程归因** | [ETW 进程级 DNS 归因与应用画像](https://github.com/4KAForever11/rust-dns-tool/wiki/Process-Attribution-and-Apps) | ETW + Socket 双重溯源、Catalog 数字签名验证、Chrome / VS Code / Steam 进程专属策略配置示例 |
| 🛡️ **规则与安防** | [十万级规则引擎、防泄漏锁与威胁检测](https://github.com/4KAForever11/rust-dns-tool/wiki/Security-and-Rule-Engine) | AdGuard / Hosts / Regex / `geosite:` 语法示例、规则订阅、Rebinding / DGA / 隧道防护与防火墙严格锁 |
| 🔀 **代理共存与分流** | [代理共存与国内外分流指南 (Clash Verge / v2rayN / TUN)](https://github.com/4KAForever11/rust-dns-tool/wiki/Proxy-Coexistence-and-Split) | **系统代理/TUN 自动暂停受管 Hosts 恢复默认、国内直连 + 海外 DoH 经代理防污染分流、TUN 自动退让、防泄漏白名单与 Fake-IP 兼容** |
| 🗂️ **Hosts 与自动切换** | [Hosts 分组工作台与网络场景自动切换](https://github.com/4KAForever11/rust-dns-tool/wiki/Hosts-and-AutoProfile) | 开发环境多分组切换、GitHub520 订阅、Docker/WSL 保护；公司内网/家庭宽带/VPN 自动切规则实战 |
| 📊 **诊断、观测与告警** | [解析诊断、SQLite 观测与主动告警](https://github.com/4KAForever11/rust-dns-tool/wiki/Diagnostics-and-Telemetry) | ECS 分省排查、IDN/PTR 反查、脱敏报告；P50/P95/P99 趋势检索；飞书/钉钉/企微/Bark/Server酱告警配置 |
| 💻 **命令行工具** | [无头命令行工具 `rustdns` 完整手册](https://github.com/4KAForever11/rust-dns-tool/wiki/CLI-Reference) | 12 个子命令参数详解、预设别名速查表与 PowerShell `--json` 自动化脚本示例 |
| 🛠️ **常见问题 (FAQ)** | [常见问题与排障手册](https://github.com/4KAForever11/rust-dns-tool/wiki/FAQ-and-Troubleshooting) | **53 端口冲突、DoH 断网、代理异常锁恢复、防泄漏锁与 Clash 共存、ETW 无数据、Hosts 只读占用、更新线路与彻底清理** |
| 🧩 **架构与开发** | [架构设计与二次开发指南](https://github.com/4KAForever11/rust-dns-tool/wiki/Architecture-and-Development) | 5-Crate Cargo Workspace 目录结构、源码编译步骤、77+ 项测试与 `cargo-fuzz` 协议模糊测试 |

> 遇到问题请先查阅 **[常见问题与排障手册 (FAQ)](https://github.com/4KAForever11/rust-dns-tool/wiki/FAQ-and-Troubleshooting)**；若仍未解决，欢迎使用软件内 **「解析诊断 → 复制脱敏诊断报告」** 并在 [Issues](https://github.com/4KAForever11/rust-dns-tool/issues) 中反馈。

---

## 从源码构建（简要）

需要 Windows 10/11 x64、Rust MSVC `1.80+` 与 Node.js `20+`（完整架构与 Fuzz 测试指南请查看 [架构设计与二次开发指南](https://github.com/4KAForever11/rust-dns-tool/wiki/Architecture-and-Development)）：

```powershell
git clone https://github.com/4KAForever11/rust-dns-tool.git
cd rust-dns-tool
npm install
cargo test --workspace
npm run build
cargo build --release -p rustdns-cli
npm run tauri build -- --no-bundle
```

## 更新日志与开源协议

- 版本演进历史详见 [CHANGELOG.md](CHANGELOG.md)
- 本项目基于 [MIT License](LICENSE) 开源

</details>

<details>
<summary><strong>English Documentation</strong></summary>

## Overview

**RustDNS** is a modern, high-performance Windows DNS acceleration, process attribution, security governance, and long-term telemetry suite built with **Rust + Tauri 2 + native Win32 APIs** (both **Desktop GUI** and **Headless CLI**).

- **Full Protocol Benchmark & Safe Switching**: Pure-Rust UDP / TCP / DoH / DoT / DoQ probes, scenario packs, anti-cache cold tests, CDN TCP:443 dispatch checks, and Safe Apply 15s auto-rollback.
- **Built-in Local DNS Proxy (`127.0.0.1:53`) & SmartDNS Acceleration**: System-wide DoH/DoT/DoQ bridge, fastest IP selection (`/24` & `/48` dedup + TCP:443/80 + Win32 ICMP), dynamic dual-stack + RFC 9460 Type 65 `HTTPS` `ipv6hint`/`ech` stripping, SWR cache, Singleflight, and EWMA circuit breaker.
- **ETW Process Attribution & 100k-Scale Security**: `Microsoft-Windows-DNS-Client` ETW (`3006`/`3008`) + WinVerifyTrust / `.cat` catalog signatures, Reversed-Label Prefix Trie + `ArcSwap` hot swaps (AdGuard / Hosts / Regex / `geosite:` / `geosite.dat`), Rebinding / DGA / Tunneling / QPS protection, bypass audit, and auto-cleaning Windows Firewall anti-leak lock.
- **SQLite WAL Telemetry, Alerting & CLI**: Non-blocking batched SQLite WAL (7-day history + 90-day hourly P50/P95/P99 curves), Windows / Webhook / Bark / ServerChan alerts, `cargo-fuzz` + 100k malformed-packet resilience tests, and headless `rustdns.exe` CLI (`--json`).

## Guides, Usage Examples & FAQ

Full usage guides, rule syntax examples, CLI reference, and troubleshooting solutions live in the **[GitHub Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki)**:

- [Quick Start & Installation](https://github.com/4KAForever11/rust-dns-tool/wiki/Quick-Start)
- [Health Check, Site Doctor, Trace & Auto-Quality (v3.6)](https://github.com/4KAForever11/rust-dns-tool/wiki/Health-Doctor-and-Insights)
- [Benchmark, Safe Apply & Snapshots](https://github.com/4KAForever11/rust-dns-tool/wiki/Benchmark-and-Switching)
- [Local DNS Proxy & SmartDNS Speed-Pick](https://github.com/4KAForever11/rust-dns-tool/wiki/Local-Proxy-and-SpeedPick)
- [ETW Process Attribution & App Profiles](https://github.com/4KAForever11/rust-dns-tool/wiki/Process-Attribution-and-Apps)
- [100k Rule Engine, Anti-Leak Lock & Threat Guard](https://github.com/4KAForever11/rust-dns-tool/wiki/Security-and-Rule-Engine)
- [Proxy Coexistence & Smart Geo-Split (Clash Verge / v2rayN / TUN)](https://github.com/4KAForever11/rust-dns-tool/wiki/Proxy-Coexistence-and-Split)
- [Hosts Workbench & Auto-Profile Rules](https://github.com/4KAForever11/rust-dns-tool/wiki/Hosts-and-AutoProfile)
- [Diagnostics, SQLite Telemetry & Proactive Alerts](https://github.com/4KAForever11/rust-dns-tool/wiki/Diagnostics-and-Telemetry)
- [Headless CLI (`rustdns`) Reference](https://github.com/4KAForever11/rust-dns-tool/wiki/CLI-Reference)
- [FAQ & Troubleshooting](https://github.com/4KAForever11/rust-dns-tool/wiki/FAQ-and-Troubleshooting)
- [Architecture & Development](https://github.com/4KAForever11/rust-dns-tool/wiki/Architecture-and-Development)

## License

MIT — see [LICENSE](LICENSE).

</details>
