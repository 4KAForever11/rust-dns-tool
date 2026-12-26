# RustDNS

<div align="center">

**面向 Windows 的现代化高性能 Rust DNS 测速、切换、诊断、Hosts 治理与本地代理工具（GUI + CLI）**

*从 [`dgdns`](https://github.com/4KAForever11/dgdns) 全面重构并演进为模块化 Cargo Workspace：纯 Rust RFC 1035 / DoH / DoT / DoQ 引擎 · Win32 原生接口 · 场景自动切换 · Hosts 分组工作台 · 轻量 127.0.0.1:53 本地代理 · 无头 CLI*

[![Version](https://img.shields.io/badge/version-2.3.0-1b6c80.svg)](CHANGELOG.md)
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
  - 实时流式展示（等宽对齐数字、悬停冻结排序、Min–Avg–Max 区间哑铃图、交互延迟柱状图）。
- **防断网安全切换（Safe Apply）与快照 Diff**：
  - 写入前自动捕获原生配置快照，切换后自动探活基准域名并开启 15 秒确认倒计时，探测失败或超时未确认自动回滚；快照页提供变更前后 Diff 时间线与一键还原。
- **网络环境自动切换（Auto-Profile）**：
  - 零轮询订阅 Win32 网卡 / 路由 / WLAN 变更事件（1.5 秒防抖），按 **SSID / BSSID / 网关 ARP MAC / DNS 后缀 / 网卡名** 优先级自动切换 DNS 或恢复 DHCP，内置 VPN / TUN 活跃自动跳过保护。
- **Hosts 分组治理工作台（v2.1）**：
  - 左侧轨道式分组管理（本地分组 + 远程 ETag 增量订阅 + 经由 `gh-proxy-next` 加速拉取 GitHub Hosts），内置语法高亮编辑器、跨分组优先级冲突检测、原子化安全写入（自动保留 Docker/WSL/用户区段并备份 `hosts.rustdns.orig`）及诊断页接管高亮联动。
- **内置轻量本地 DNS 代理 `127.0.0.1:53`（v2.2）**：
  - 默认关闭、按需一键启动，将 **DoH / DoT / DoQ** 桥接给全系统应用；内置五阶段流水线（静态拦截 + Hosts 覆写 → 乐观内存缓存 Stale-While-Revalidate → 规则/内网 DHCP/国内外分流 → Hedged Request 并发竞速 → 2000 条虚拟滚动实时查询日志）。
  - **三重防断网护栏**：Win32 `GetExtendedUdpTable` / `GetExtendedTcpTable` 53 端口冲突进程诊断、启动后强制自检通过再切网卡、托盘退出 / 关机（`WM_ENDSESSION`）/ 崩溃残留锁（`proxy_active.lock`）一键自愈还原。
- **无头命令行工具 `rustdns`（v2.3）**：
  - 基于共享 Cargo Workspace 的独立 CLI（`rustdns.exe`），完整覆盖测速、切换、诊断、Hosts 与本地代理，支持 `--json` 机器可读输出，便于脚本自动化与 CI 排障。
- **智能路由应用内更新**：
  - 接入 `tauri-plugin-updater` 与静态 `latest.json` 清单，自动识别系统代理与 TUN 虚拟网卡；无代理且为中国大陆 IP 时自动通过 [gh-proxy-next](https://gh-proxy.gdpicp.top/) 加速拉取，并支持便携版 SHA-256 校验与原位原子替换。

---

## 安装与使用

### 方式 1：直接下载绿色单文件（推荐）

前往 [GitHub Releases](https://github.com/4KAForever11/rust-dns-tool/releases) 下载：

- **桌面图形版**：`RustDNS-v2.3.0-windows-x64-portable.exe`（双击即用，依赖 Windows 10/11 自带 WebView2；普通权限即可测速与诊断，修改网卡或 Hosts 时按需提权）
- **命令行 CLI 版**：`rustdns-v2.3.0-windows-x64.exe`（可重命名为 `rustdns.exe` 并加入 `PATH`）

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

# 运行全部 5 个 Crate 的单元测试与集成测试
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
├── crates/
│   ├── rustdns-core/              # 纯协议(RFC 1035/DoH/DoT/DoQ)、测速、诊断、模型、乐观缓存与分流（零 GUI/Win32 耦合）
│   ├── rustdns-win/               # Win32 网卡读写(SetInterfaceDnsSettings)、事件监听、Hosts 工作台、53 端口守卫与单实例
│   ├── rustdns-proxy/             # 轻量 127.0.0.1:53 本地代理引擎（UDP/TCP、Hedged 竞速、2000 条环形日志）
│   └── rustdns-cli/               # 无头命令行工具（rustdns.exe，支持 --json）
├── src-tauri/                     # 薄 IPC 适配层、系统托盘控制台、窗口管理与 tauri-plugin-updater 更新器
└── src/                           # React + TypeScript 现代化前端视图（Framed Sheet 设计系统）
```

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。

</details>

<details>
<summary><strong>English Documentation</strong></summary>

## Overview

**RustDNS** is a modern, high-performance Windows DNS benchmark, switcher, diagnostics, Hosts governance, and local DNS proxy suite written in Rust (both **Desktop GUI** and **Headless CLI**).

- **Modular Cargo Workspace**: Cleanly split into `rustdns-core` (zero GUI/Win32 coupling), `rustdns-win`, `rustdns-proxy`, `rustdns-cli`, and a thin `src-tauri` IPC shell.
- **Full DNS Protocol Suite**: Pure-Rust RFC 1035 wire codec + **UDP / TCP / DoH (RFC 8484) / DoT (853) / DoQ (RFC 9250)**, EDNS0 + ECS (RFC 7871), IDN Punycode, PTR auto-reverse, and CDN TCP:443 dispatch checks.
- **Native Windows Networking & Auto-Profile**: Win32 `SetInterfaceDnsSettings`, Safe Apply 15s rollback guard, zero-polling OS network event watcher (`SSID / BSSID / Gateway MAC / DNS Suffix`) with VPN/TUN protection.
- **Hosts Governance Workbench**: Priority-ordered local & remote ETag-synced Hosts groups, syntax validation, conflict detection, atomic system writes preserving Docker/WSL sections, and live diagnostics takeover alerts.
- **Built-in Lightweight Local DNS Proxy (`127.0.0.1:53`)**: Opt-in system-wide DoH/DoT/DoQ bridge with optimistic stale-while-revalidate caching, Hedged Request racing, AdGuard/regex blocking & routing, virtualized live query log, Port 53 PID conflict diagnostics, and exit/shutdown/crash self-healing.
- **Headless CLI (`rustdns.exe`)**: Script-friendly commands (`adapters`, `presets`, `bench`, `apply`, `reset`, `flush`, `diag`, `hosts`, `proxy`) with `--json` output.
- **Automated Updates & Release Pipeline**: Integrated `tauri-plugin-updater` + static `latest.json` manifest + smart routing (System Proxy / TUN / China IP acceleration via `gh-proxy.gdpicp.top`) + SHA-256 verification.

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
