# RustDNS

<div align="center">

**面向 Windows 的现代化高性能 Rust DNS 加速、进程归因、安防治理与观测神器（GUI + CLI）**

*从 [`dgdns`](https://github.com/4KAForever11/dgdns) 全面重构并演进为 5-Crate Rust Workspace：纯 Rust RFC 1035 / DoH / DoT / DoQ 引擎 · Win32 原生接口 · ETW 进程级归因 · SmartDNS 最速 IP 优选 · 十万级规则树与防泄漏锁 · SQLite WAL 长期观测与主动告警*

[![Version](https://img.shields.io/badge/version-3.3.0-1b6c80.svg)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%2F%2011%20x64-blue.svg)](#安装与使用)
[![Rust](https://img.shields.io/badge/rust-1.80%2B-orange.svg)](#从源码构建)

</div>

---

<details open>
<summary><strong>中文说明</strong></summary>

## 核心亮点

- **原生 Windows 底层与视觉体验**：
  - Windows 10 (Build 19041+) / Windows 11 原生调用 Win32 `SetInterfaceDnsSettings` 写入 IPv4 / IPv6 / DoH（旧版本自动兼容隐藏 `netsh`），跨系统语言零黑窗闪烁。
  - Windows 11 一体化无边框标题栏与 Mica 材质，支持「跟随系统 / 浅色 / 深色」无闪烁主题切换、中英双语、系统托盘快捷控制台与 `Ctrl+K` 命令面板。
- **场景化高并发测速引擎**：
  - 纯 Rust 实现 **UDP / TCP / DoH (RFC 8484) / DoT (853) / DoQ (RFC 9250)** 全协议测速与解析，内置 40+ 组国内/海外/三大运营商/IPv6/加密 DNS 预设。
  - 支持多场景域名包（日常国内 / GitHub 开发 / 游戏 / 流媒体 / 防污染）、随机子域防缓存冷测、DoH 首包/复用拆分统计，以及解析 IP 的 **TCP:443 CDN 调度质量探测**。
  - 实时流式展示（等宽对齐数字、悬停冻结排序、Min–Avg–Max 区间哑铃图、交互延迟柱状图）与 **Safe Apply 防断网 15 秒自动回滚**。
- **内置本地 DNS 代理 `127.0.0.1:53` 与 SmartDNS 级加速（v2.2 / v3.1）**：
  - 默认关闭、按需一键启动，将 **DoH / DoT / DoQ** 桥接给全系统应用；内置 Port 53 冲突诊断、自检通过再切网卡、退出/关机（`WM_ENDSESSION`）/崩溃锁（`proxy_active.lock`）三重防断网自愈护栏。
  - **最速 IP 优选（Speed-Pick）**：对上游返回的多 IP 做 `/24` & `/48` 网段去重后并发探测 TCP:443/80 与 Win32 `IcmpSendEcho`，支持 `FastFirst`（极速放行 + 后台探测）与 `StrictRace`（严格竞速重排），显著降低跨网慢 CDN 延迟。
  - **智能双栈与 RFC 9460 Type 65 (HTTPS) 改写**：动态对比 IPv4/IPv6 RTT 智能压制劣质 AAAA，支持按域名规则禁用 IPv6 并同步剔除浏览器 `HTTPS` 记录中的 `ipv6hint` / `ech` 参数。
  - **Singleflight 并发合并 + 自适应健康熔断器**：合并并发重复查询；EWMA 实时评分上游健康度，连续失败自动指数退避熔断（`15s → 60s → 300s`）并半开探测自愈。
- **进程级 DNS 归因与应用画像（v3.0）**：
  - 集成 Windows ETW（`Microsoft-Windows-DNS-Client`，Event ID `3006`/`3008`）+ Win32 `GetExtendedUdpTable` / `GetExtendedTcpTable` 双重进程溯源。
  - 自动提取进程路径、版本信息、图标与 **WinVerifyTrust 内嵌 + Windows `.cat` Catalog 数字签名验证**；实时查询日志直接标注发起进程并支持右键快捷操作，可在「应用画像」页按进程配置追踪拦截、最速优选或专属加密上游。
- **十万级规则引擎与本地网络安防（v3.2）**：
  - 基于反转标签前缀树（Reversed-Label Prefix Trie）+ `ArcSwap` 无锁热切换，微秒级匹配十万级 AdGuard (`||domain^` / `@@||allow^` / `$important`)、Hosts、`/regex/`、内置 `geosite:` 与纯 Rust V2Ray `geosite.dat` 规则，支持一键订阅远程规则并热加载。
  - **本地威胁启发式引擎**：DNS Rebinding 公网返内网攻击拦截、基于香农熵（`> 3.8`）的 DGA 突发识别、超长标签 DNS 隧道检测、按进程 QPS 洪泛限流。
  - **DNS 绕过审计 & 防泄漏严格锁**：扫描绕过本地代理直连外部 `53`/`853`/已知 `DoH:443` 的进程；支持一键开启 Windows 防火墙出站防泄漏严格锁（带 `RustDNS_AntiLeak_` 前缀），停止代理或退出程序自动彻底清理。
- **SQLite WAL 长期观测、主动告警与协议 Fuzz 加固（v3.3）**：
  - 独立 `rusqlite` WAL 异步批量写入通道（2 秒或 200 条单事务落盘），两级留存策略（7 天明细检索 + 90 天小时级 P50/P95/P99 分位延迟、缓存命中、拦截与测速省时聚合）。
  - **主动告警引擎**：支持同类事件冷却去重，一键联动 Windows 托盘/应用内通知、Webhook JSON（飞书/钉钉/企业微信/Discord/Slack）、Bark 与 Server酱推送。
  - **协议层模糊测试加固**：提供官方 `cargo-fuzz` 靶点（`fuzz/fuzz_targets/fuzz_dns_parser.rs`）与 100,000 畸形报文确定性压力测试，确保解析与报文改写零 Panic。
- **Hosts 分组治理 + 网络场景自动切换 + 无头 CLI**：
  - 左侧轨道式 Hosts 分组工作台（本地 + ETag 远程订阅 + 冲突检测 + 原子化保留 Docker/WSL 区段）；零轮询 Win32 事件驱动的 SSID / BSSID / 网关 MAC / DNS 后缀自动切换；以及覆盖测速、切换、诊断、Hosts、代理、进程画像、安防审计与时序观测的独立 CLI `rustdns.exe`（全命令支持 `--json`）。

---

## 安装与使用

### 方式 1：直接下载绿色单文件（推荐）

前往 [GitHub Releases](https://github.com/4KAForever11/rust-dns-tool/releases) 下载：

- **桌面图形版**：`RustDNS-v3.3.0-windows-x64-portable.exe`（双击即用，依赖 Windows 10/11 自带 WebView2；普通权限即可测速、诊断与观测，修改网卡 / Hosts / 开启代理或防泄漏锁时按需提权）
- **命令行 CLI 版**：`rustdns-v3.3.0-windows-x64.exe`（可重命名为 `rustdns.exe` 并加入 `PATH`）

### CLI 快速上手

```powershell
# 查看当前所有网卡与生效 DNS / DoH 状态
rustdns adapters
rustdns adapters --json

# 并发测速（支持场景 cn / dev / game / stream / anti_pollution / all 或具体别名）
rustdns bench --preset cn --top 10
rustdns bench --preset alidns --anti-cache --cdn --json

# 一键应用 DNS（需管理员权限；支持 alidns / dnspod / cloudflare / google / doh-ali 或直接 IP）
rustdns apply alidns
rustdns apply 223.5.5.5 --secondary 223.6.6.6 --doh https://dns.alidns.com/dns-query

# 恢复 DHCP 与刷新系统 DNS 缓存
rustdns reset
rustdns flush

# DNS 记录查询与多解析器劫持对比（支持 EDNS0 / ECS / IDN / PTR / HTTPS）
rustdns diag github.com --compare
rustdns diag www.baidu.com --type A --ecs 221.130.33.0/24 --json

# Hosts 工作台与本地 53 端口代理管理
rustdns hosts status
rustdns hosts sync
rustdns proxy check
rustdns proxy start

# v3.0–v3.3 进程画像、安防绕过审计与 SQLite 长期时序观测
rustdns apps --pid 1234
rustdns security audit
rustdns security status
rustdns security lock on
rustdns telemetry --hours 24
rustdns telemetry --hours 72 --json
```

### 桌面版键盘快捷键

| 快捷键 | 功能 |
| --- | --- |
| `F5` | 开始对当前列表测速 |
| `Ctrl + B` | 一键应用当前列表最优 DNS |
| `Ctrl + Enter` | 应用当前选中的 DNS |
| `Ctrl + R` | 恢复当前网卡为自动获取 (DHCP) |
| `Ctrl + F` | 立即刷新系统 DNS 缓存 |
| `Ctrl + K` | 打开轻量命令面板（搜索预设或直接执行操作） |
| `Ctrl + Shift + R` | 刷新 Windows 网卡列表 |

---

## 从源码构建

环境要求：
- Windows 10 / 11 x64
- Rust 工具链（MSVC，1.80+）与 Node.js 20+

```bash
git clone https://github.com/4KAForever11/rust-dns-tool.git
cd rust-dns-tool
npm install

# 运行全部 5 个 Crate 的单元测试、10万级规则压测与 10万畸形包 Fuzz 压力测试
cargo test --workspace

# 编译前端类型检查与打包
npm run build

# 构建无头命令行工具（输出位于 target/release/rustdns.exe）
cargo build --release -p rustdns-cli

# 构建桌面 GUI 便携版（输出位于 target/release/rust-dns-tool.exe）
npm run tauri build -- --no-bundle
```

---

## Cargo Workspace 项目结构

```text
rust-dns-tool/
├── Cargo.toml                     # Cargo Workspace 根配置与共享依赖
├── .github/workflows/
│   ├── ci.yml                     # 全工作区测试 + GUI/CLI 构建 CI
│   └── release.yml                # Tag 自动发布（便携版 / 签名 NSIS / CLI / latest.json / SHA256SUMS）
├── fuzz/
│   ├── Cargo.toml                 # cargo-fuzz 独立配置
│   └── fuzz_targets/
│       └── fuzz_dns_parser.rs     # RFC 1035 / Type 65 / 报文改写模糊测试靶点
├── crates/
│   ├── rustdns-core/              # 纯协议(RFC 1035/DoH/DoT/DoQ)、Type 65 改写、10万级规则树、威胁检测、测速与诊断
│   ├── rustdns-win/               # Win32 网卡读写、ETW 进程归因、Catalog 签名验证、Hosts、绕过审计与防火墙防泄漏锁
│   ├── rustdns-proxy/             # 本地 127.0.0.1:53 代理（Speed-Pick、Singleflight、熔断器、SQLite WAL 观测、主动告警）
│   └── rustdns-cli/               # 无头命令行工具（rustdns.exe，覆盖全部核心模块并支持 --json）
├── src-tauri/                     # 薄 IPC 适配层、系统托盘控制台、窗口管理与 tauri-plugin-updater 更新器
└── src/                           # React + TypeScript 现代化前端视图（Framed Sheet 设计系统）
```

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。

</details>

<details>
<summary><strong>English Documentation</strong></summary>

## Overview

**RustDNS** is a modern, high-performance Windows DNS acceleration, process attribution, security governance, and long-term telemetry suite written in Rust (both **Desktop GUI** and **Headless CLI**).

- **Modular 5-Crate Cargo Workspace**: Cleanly split into `rustdns-core` (zero GUI/Win32 coupling), `rustdns-win`, `rustdns-proxy`, `rustdns-cli`, and a thin `src-tauri` IPC shell, plus a `fuzz/` harness for DNS wire protocol hardening.
- **Full DNS Protocol Suite**: Pure-Rust RFC 1035 wire codec + **UDP / TCP / DoH (RFC 8484) / DoT (853) / DoQ (RFC 9250)**, EDNS0 + ECS (RFC 7871), IDN Punycode, PTR auto-reverse, and CDN TCP:443 dispatch checks.
- **Native Windows Networking & Auto-Profile**: Win32 `SetInterfaceDnsSettings`, Safe Apply 15s rollback guard, zero-polling OS network event watcher (`SSID / BSSID / Gateway MAC / DNS Suffix`) with VPN/TUN protection.
- **Built-in Local DNS Proxy (`127.0.0.1:53`) & SmartDNS Acceleration (v3.1)**:
  - Opt-in system-wide DoH/DoT/DoQ bridge with optimistic stale-while-revalidate caching, Hedged Request racing, Port 53 PID conflict diagnostics, and exit/shutdown/crash self-healing.
  - **Speed-Pick Fastest IP Selection**: `/24` & `/48` subnet deduplication + concurrent TCP:443/80 & Win32 `IcmpSendEcho` probing (`FastFirst` & `StrictRace`), dynamic dual-stack RTT preference, RFC 9460 Type 65 `HTTPS` `ipv6hint`/`ech` stripping, Singleflight coalescing, and EWMA + exponential-backoff upstream circuit breaker.
- **ETW Process Attribution & App Profiles (v3.0)**: Real-time `Microsoft-Windows-DNS-Client` ETW (`3006`/`3008`) + Win32 socket fallback, WinVerifyTrust embedded + Windows `.cat` catalog signature verification, icon extraction, and per-app DNS policies.
- **100k-Scale Rule Engine & Local Security (v3.2)**: Reversed-Label Prefix Trie with lock-free `ArcSwap` hot swaps (AdGuard, Hosts, Regex, built-in `geosite:` + pure-Rust V2Ray `geosite.dat` decoder), DNS Rebinding / DGA entropy / tunneling / per-process QPS flood protection, DNS bypass auditor, and auto-cleaning Windows Firewall anti-leak lock.
- **SQLite WAL Telemetry, Proactive Alerting & Fuzzing (v3.3)**: Non-blocking batched SQLite WAL storage (7-day searchable history + 90-day hourly P50/P95/P99 latency curves), cooldown-deduplicated Windows/Webhook/Bark/ServerChan alerts, and `cargo-fuzz` + 100k malformed-packet resilience test.
- **Headless CLI (`rustdns.exe`)**: Script-friendly commands (`adapters`, `presets`, `bench`, `apply`, `reset`, `flush`, `diag`, `hosts`, `proxy`, `apps`, `security`, `telemetry`) with `--json` output.

## Build & Test

```bash
npm install
cargo test --workspace
npm run build
cargo build --release -p rustdns-cli
npm run tauri build -- --no-bundle
```

## License

MIT — see [LICENSE](LICENSE).

</details>
