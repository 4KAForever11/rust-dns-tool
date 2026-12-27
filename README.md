# RustDNS

<div align="center">

**面向 Windows 的现代化高性能 Rust DNS 加速、进程归因、安防治理与观测神器（GUI + CLI）**

*从 [`dgdns`](https://github.com/4KAForever11/dgdns) 全面重构并演进为 5-Crate Rust Workspace：纯 Rust RFC 1035 / DoH / DoT / DoQ 引擎 · Win32 原生接口 · ETW 进程级归因 · SmartDNS 最速 IP 优选 · 十万级规则树与防泄漏锁 · SQLite WAL 长期观测与主动告警*

[![Version](https://img.shields.io/badge/version-3.4.2-1b6c80.svg)](CHANGELOG.md)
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

- **全协议场景化测速与防断网安全切换**：纯 Rust 实现 **UDP / TCP / DoH (RFC 8484) / DoT (853) / DoQ (RFC 9250)** 测速与诊断，支持多场景域名包、随机子域冷测、**CDN TCP:443 调度质量探测**，以及 **Safe Apply 15 秒探活自动回滚** 与配置快照 Diff 还原。
- **内置本地 DNS 代理 (`127.0.0.1:53`) 与 SmartDNS 级加速**：按需一键桥接全系统 DoH / DoT / DoQ，内置 **最速 IP 优选（`/24` & `/48` 去重 + TCP:443/80 & Win32 ICMP）**、动态双栈与 **RFC 9460 Type 65 (`HTTPS`) `ipv6hint`/`ech` 改写**、乐观缓存（SWR）、Singleflight 合并、EWMA 熔断器，以及端口冲突诊断与关机/崩溃自愈锁。
- **ETW 进程级 DNS 归因与应用画像**：订阅 Windows `Microsoft-Windows-DNS-Client` ETW (`3006`/`3008`) + Socket 双重溯源，支持 **WinVerifyTrust + `.cat` Catalog 数字签名验证** 与按进程定制追踪拦截、最速优选及专属加密上游。
- **十万级规则引擎与本地网络安防**：反转标签前缀树 + `ArcSwap` 无锁热切换（兼容 AdGuard / Hosts / `/regex/` / `geosite:` / V2Ray `geosite.dat`）；内置 DNS Rebinding / DGA 熵突发 / DNS 隧道 / QPS 限流、外部 `53`/`853`/`DoH:443` 绕过审计与自动清理的 Windows 防火墙防泄漏严格锁。
- **SQLite WAL 长期观测与主动告警**：异步批量落盘（7 天历史检索 + 90 天小时级 P50 / P95 / P99 分位曲线），支持 Windows 通知、Webhook（飞书/钉钉/企业微信/Discord/Slack）、Bark、Server酱主动推送，并通过 `cargo-fuzz` 与 10 万畸形报文零 Panic 压力验证。
- **外部代理共存与国内外智能分流（v3.4，深度适配 Clash Verge / v2rayN / TUN）**：零轮询监听 Windows 系统代理注册表与 TUN 虚拟网卡，自动识别运行中的 **Clash Verge / Mihomo / v2rayN / Xray / Sing-box / FlClash** 进程；检测到代理或 TUN 开启时**自动暂停受管 Hosts 恢复默认**（保留 Docker/WSL，关闭后自动还原）；系统代理模式下**自动激活国内外 DNS 分流**（150+ 国内域名直连 + 海外 DoH 经由系统代理防污染转发）；TUN 模式自动退让本地 53 端口代理、原生兼容 Fake-IP (`198.18.0.0/15`)，并自动将代理客户端加入防泄漏严格锁白名单。
- **Hosts 分组工作台 + 网络场景自动切换 + 无头 CLI**：左侧轨道式 Hosts 管理（ETag 远程订阅 + 冲突检测 + 保留 Docker/WSL 区段）、零轮询 Wi-Fi SSID / 网关 MAC / DNS 后缀自动切换，以及覆盖全部 13 个模块的独立命令行工具 `rustdns.exe`（支持 `--json`）。
- **原生 Windows 体验与智能更新**：Win32 `SetInterfaceDnsSettings` 零黑窗写入、Windows 11 无边框标题栏与 Mica 材质、跟随系统无闪烁主题、`Ctrl+K` 命令面板、托盘快捷控制台，以及支持代理/TUN 识别与 [gh-proxy-next](https://gh-proxy.gdpicp.top/) 加速和 SHA-256 核验的应用内更新。

---

## 快速下载与使用

前往 **[GitHub Releases](https://github.com/4KAForever11/rust-dns-tool/releases)** 下载绿色单文件：

| 发行资产 | 适用人群 | 说明 |
| --- | --- | --- |
| `RustDNS-v3.4.2-windows-x64-portable.exe` | **桌面用户（推荐）** | 绿色便携单文件，双击即用（普通权限可测速与诊断，修改网卡/Hosts/启动代理时按需提权） |
| `rustdns-v3.4.2-windows-x64.exe` | **脚本 / 运维 / 终端** | 无头 CLI，可重命名为 `rustdns.exe` 加入 `PATH`，全命令支持 `--json` |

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
| 🚀 **入门指南** | [快速上手与安装指南](https://github.com/4KAForever11/rust-dns-tool/wiki/Quick-Start) | 环境要求、权限模型（只读 vs 提权）、快捷键、`Ctrl+K` 命令面板、托盘控制台与 `%APPDATA%\RustDNS\` 目录说明 |
| ⚡ **测速与切换** | [测速工作台、安全切换与快照回滚](https://github.com/4KAForever11/rust-dns-tool/wiki/Benchmark-and-Switching) | 场景包冷测、CDN 443 探测、Safe Apply 15 秒回滚、DoH 策略、自定义预设 JSON 示例与快照 Diff |
| 🌐 **本地代理加速** | [本地 DNS 代理与 SmartDNS 级加速](https://github.com/4KAForever11/rust-dns-tool/wiki/Local-Proxy-and-SpeedPick) | `127.0.0.1:53` 启动与自愈锁、最速 IP 优选 (`FastFirst`/`StrictRace`)、智能双栈与 Type 65 改写 |
| 🔍 **进程归因** | [ETW 进程级 DNS 归因与应用画像](https://github.com/4KAForever11/rust-dns-tool/wiki/Process-Attribution-and-Apps) | ETW + Socket 双重溯源、Catalog 数字签名验证、Chrome / VS Code / Steam 进程专属策略配置示例 |
| 🛡️ **规则与安防** | [十万级规则引擎、防泄漏锁与威胁检测](https://github.com/4KAForever11/rust-dns-tool/wiki/Security-and-Rule-Engine) | AdGuard / Hosts / Regex / `geosite:` 语法示例、规则订阅、Rebinding / DGA / 隧道防护与防火墙严格锁 |
| 🔀 **代理共存与分流** | [代理共存与国内外分流指南 (Clash Verge / v2rayN / TUN)](https://github.com/4KAForever11/rust-dns-tool/wiki/Proxy-Coexistence-and-Split) | **系统代理/TUN 自动暂停受管 Hosts 恢复默认、国内直连 + 海外 DoH 经代理防污染分流、TUN 自动退让、防泄漏白名单与 Fake-IP 兼容** |
| 🗂️ **Hosts 与自动切换** | [Hosts 分组工作台与网络场景自动切换](https://github.com/4KAForever11/rust-dns-tool/wiki/Hosts-and-AutoProfile) | 开发环境多分组切换、GitHub520 订阅、Docker/WSL 保护；公司内网/家庭宽带/VPN 自动切规则实战 |
| 📊 **诊断、观测与告警** | [解析诊断、SQLite 观测与主动告警](https://github.com/4KAForever11/rust-dns-tool/wiki/Diagnostics-and-Telemetry) | ECS 分省排查、IDN/PTR 反查、脱敏报告；P50/P95/P99 趋势检索；飞书/钉钉/企微/Bark/Server酱告警配置 |
| 💻 **命令行工具** | [无头命令行工具 `rustdns` 完整手册](https://github.com/4KAForever11/rust-dns-tool/wiki/CLI-Reference) | 12 个子命令参数详解、预设别名速查表与 PowerShell `--json` 自动化脚本示例 |
| 🛠️ **常见问题 (FAQ)** | [常见问题与排障手册](https://github.com/4KAForever11/rust-dns-tool/wiki/FAQ-and-Troubleshooting) | **53 端口冲突、DoH 断网、代理异常锁恢复、防泄漏锁与 Clash 共存、ETW 无数据、Hosts 只读占用、更新线路与彻底清理** |
| 🧩 **架构与开发** | [架构设计与二次开发指南](https://github.com/4KAForever11/rust-dns-tool/wiki/Architecture-and-Development) | 5-Crate Cargo Workspace 目录结构、源码编译步骤、67 项测试与 `cargo-fuzz` 协议模糊测试 |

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
