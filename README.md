# RustDNS

<div align="center">

**面向 Windows 的现代化高性能 Rust DNS 测速、切换与诊断工具**

*从 [`dgdns`](https://github.com/4KAForever11/dgdns) 全面重构：Rust + Tokio 异步内核 · 原生 Win32 网卡读写 · IPv4 / IPv6 / DoH · 现代桌面界面*

[![Version](https://img.shields.io/badge/version-2.0.0-1b6c80.svg)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%2F%2011%20x64-blue.svg)](#安装与使用)
[![Rust](https://img.shields.io/badge/rust-1.80%2B-orange.svg)](#从源码构建)

</div>

---

<details open>
<summary><strong>中文说明</strong></summary>

## 相比原版 `dgdns` 的核心升级

| 维度 | 原版 `dgdns` (Python / Tkinter) | 新版 `RustDNS` (Rust / Tauri 2) |
| --- | --- | --- |
| 定位与预设 | 面向东莞/广东电信，预设写死在源码中 | 面向所有 Windows 用户：内置 40 组国内/海外/全国三大运营商/IPv6/DoH 预设，支持软件内增删与 JSON 导入导出 |
| 协议与测速 | 仅 IPv4，以 TCP:53 建连为主 | 自研纯 Rust RFC 1035 / DoH (RFC 8484) 报文引擎，Tokio 高并发实测真实解析延迟、抖动与丢包率，实时流式刷新 |
| Windows 底层 | 解析 `netsh` 文本输出（受系统语言影响） | 直接调用 Win32 `GetAdaptersAddresses`、注册表 DHCP/静态检测与 `DnsFlushResolverCache`，跨语言零黑窗闪烁 |
| 安全与可逆性 | 覆盖后无历史备份 | 每次写入前自动备份当前网卡 IPv4/IPv6 DNS 配置快照，支持一键回滚与恢复 DHCP |
| 诊断能力 | 无 | 内置多记录（A / AAAA / CNAME / MX / TXT / NS）实时 DNS 查询与多节点劫持对比 |
| 权限体验 | 启动即强制 UAC 弹窗 | 普通权限即可零阻力打开测速与诊断，按需点击「提权重启」获取管理员权限 |
| 界面与效率 | 传统 Tkinter 界面，12.4 MB PyInstaller 包 | 现代化 Framed Sheet 界面，浅色/深色主题、中英双语、离线字体、系统托盘与完整快捷键 |

## 主要功能

- **原生 Windows 网卡识别**：通过 Win32 IP Helper API + 注册表自动枚举以太网、Wi-Fi 及虚拟网卡，准确识别连接状态、MAC、IPv4/IPv6 地址、DHCP/静态模式与当前生效 DNS。
- **异步高并发真实测速**：基于 Rust `tokio` 并发发送真实 DNS 查询报文（UDP / TCP / DoH），实时输出均值延迟、最小/最大延迟、抖动（Jitter）与可用率，支持随时中断与结果持久化缓存。
- **IPv4 / IPv6 / DoH 全面支持**：一键切换国内公共 DNS、海外公共 DNS、全国运营商骨干节点、IPv6 公共 DNS 及 DoH 加密解析；Windows 11 下自动注册原生 DoH 加密模板。
- **自定义预设与配置快照回滚**：应用内可视化管理自定义 DNS 分组，支持 JSON 导入导出；写入前自动保存网卡历史快照，随时一键回滚。
- **DNS 解析诊断与劫持对比**：直接查询指定域名的 `A / AAAA / CNAME / MX / TXT / NS` 记录与 TTL，支持并发对比本机 DNS、阿里 DoH、腾讯 DNSPod 与 Cloudflare DoH 解析结果。
- **系统托盘与快捷键**：可选最小化到托盘，托盘右键一键刷新 DNS 缓存。

## 键盘快捷键

| 快捷键 | 功能 |
| --- | --- |
| `F5` | 开始对当前列表测速 |
| `Ctrl + B` | 一键应用当前列表最优 DNS |
| `Ctrl + Enter` | 应用当前选中的 DNS |
| `Ctrl + R` | 恢复当前网卡为自动获取 (DHCP) |
| `Ctrl + F` | 立即刷新系统 DNS 缓存 |
| `Ctrl + K` | 聚焦快速搜索框 |
| `Ctrl + Shift + R` | 刷新 Windows 网卡列表 |

## 安装与使用

### 方式 1：直接下载绿色单文件 EXE（推荐）

前往 [Releases](https://github.com/4KAForever11/rust-dns-tool/releases) 下载 `RustDNS-v<版本号>-windows-x64-portable.exe`，双击即可运行，无需安装 Python 或其他运行库（依赖 Windows 10/11 系统自带的 WebView2）。

### v2.0 使用说明

- **关于 → 检查更新** 获取 GitHub 最新正式版。自动模式优先走 Windows 系统代理，其次沿用 TUN 的系统路由。两者都未启用时，通过 Cloudflare Trace 或 IPinfo 查询出口地区，CN 使用 [gh-proxy-next](https://gh-proxy.gdpicp.top/)，其他地区或未知地区先直连。也可手动选择 GitHub 或指定 HTTPS 加速站。
- 加速站只负责传输文件。检查和下载时都需要访问 GitHub API 获取官方版本和 SHA-256。发布时使用标签 `v2.0.1` 对应文件名 `RustDNS-v2.0.1-windows-x64-portable.exe` 的格式。安装需要程序目录写权限。
- **自动化** 按网络特征匹配规则，数字较小的优先级先执行。管理员模式可以自动切换，普通模式只提示。选择本地代理需要已运行的 IPv4 DNS 服务，程序会先向 `127.0.0.1:53` 查询 `example.com`，成功才切换 IPv4，IPv6 保持原样。
- Windows 10 Build 19041 起使用原生 DNS 接口。双栈分两次写入，第二次失败会尝试恢复 IPv4。更早的版本保留隐藏的 netsh 兼容路径。

### 方式 2：从源码构建

环境要求：
- Windows 10 / 11 x64
- Rust 工具链（MSVC）与 Node.js 20+

```bash
git clone https://github.com/4KAForever11/rust-dns-tool.git
cd rust-dns-tool
npm install
npm run tauri build -- --no-bundle
```

单文件便携版输出位于 `src-tauri/target/release/rust-dns-tool.exe`。如需生成安装器，运行 `npm run tauri build`。

### 运行测试

```bash
cargo test --manifest-path src-tauri/Cargo.toml --lib
npm run build
```

## 项目结构

```text
rust-dns-tool/
├── src/                      # React + TypeScript 现代化前端视图（Framed Sheet 设计系统）
│   ├── components/           # 测速工作台、延迟对比图、预设与快照、解析诊断、设置页
│   ├── lib/                  # Tauri IPC 桥接与中英双语词典
│   └── styles/               # 浅色/深色 Design Tokens 与布局样式
└── src-tauri/                # 100% Rust 核心引擎与 Tauri 2 桌面宿主
    └── src/
        ├── dns_protocol.rs   # 纯 Rust RFC 1035 DNS 编解码器 + UDP / TCP / DoH (RFC 8484) 客户端
        ├── benchmark.rs      # Tokio 高并发测速引擎（延迟/抖动/丢包统计与取消控制）
        ├── windows_net.rs    # 原生 Win32 GetAdaptersAddresses、注册表模式识别、缓存刷新与 UAC 提权
        ├── presets.rs        # 内置 40 组 DNS 数据库、自定义预设持久化与配置快照存储
        ├── diagnostics.rs    # 多记录查询与多节点劫持对比引擎
        └── lib.rs            # Tauri 命令注册、实时测速事件流与系统托盘
```

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。

</details>

<details>
<summary><strong>English Documentation</strong></summary>

## Overview

**RustDNS** is a modern, high-performance Windows DNS benchmark, switcher, and diagnostics utility written in Rust (rebuilt from [`dgdns`](https://github.com/4KAForever11/dgdns)).

- **Native Windows Networking**: Uses Win32 `GetAdaptersAddresses`, Windows Registry DHCP/Static detection (locale-independent), and native `DnsFlushResolverCache`.
- **Real Protocol Benchmark Engine**: Pure-Rust RFC 1035 wire encoder/decoder + RFC 8484 DoH client powered by Tokio concurrency, measuring real resolution latency, jitter, and packet loss with live streaming progress.
- **IPv4, IPv6 & DoH**: 40 built-in presets across global/domestic/ISP/IPv6/DoH resolvers plus in-app custom preset CRUD and JSON import/export.
- **Safe Switching & Snapshots**: Automatically snapshots adapter DNS before changes for one-click rollback, plus one-click DHCP restore and on-demand UAC elevation.
- **Live DNS Diagnostics**: Built-in `A / AAAA / CNAME / MX / TXT / NS` lookup and multi-resolver consistency comparison.

## Build & Test

```bash
npm install
cargo test --manifest-path src-tauri/Cargo.toml --lib
npm run tauri build -- --no-bundle
```

## License

MIT — see [LICENSE](LICENSE).

</details>
