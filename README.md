<div align="center">

# RustDNS v4.0.0

**Modern High-Performance Windows DNS Hub & Driverless Network Center built with Rust + Tauri 2 + Native Win32 APIs**

**基于 Rust + Tauri 2 + 原生 Win32 API 打造的 Windows 现代化高性能 DNS 测速、代理加速、进程安防与网络中枢**

[English](#-english) · [简体中文](#-简体中文) · [Wiki Documentation / 官方文档](https://github.com/4KAForever11/rust-dns-tool/wiki) · [Download Releases / 下载发行版](https://github.com/4KAForever11/rust-dns-tool/releases) · [Community Templates / 社区模板投稿](./templates/community/README.md)

[![Release](https://img.shields.io/github/v/release/4KAForever11/rust-dns-tool?style=flat-square&color=0f766e)](https://github.com/4KAForever11/rust-dns-tool/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/4KAForever11/rust-dns-tool/ci.yml?style=flat-square&label=CI)](https://github.com/4KAForever11/rust-dns-tool/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](./LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D4?style=flat-square)](https://github.com/4KAForever11/rust-dns-tool/releases)

</div>

---

## 🌐 English

> **[Jump to 简体中文版 →](#-简体中文)**

**RustDNS** evolves beyond a traditional DNS switcher into a **driverless, Rust-native Windows network control center** combining **SmartDNS-grade local acceleration + user-mode WFP App Firewall + built-in WinMTR + behavior anomaly detection + sandboxed Rhai hooks + zero-knowledge E2EE config sync**. It ships both a **Simple / Pro dual-mode desktop GUI** (with instant `中 | EN` bottom-left switcher, defaulting to Chinese) and a **headless CLI (`rustdns.exe`)** with built-in **stdio MCP Server (`rustdns mcp`)**.

### ✨ What's New in v4.0.0

| Area | Capabilities |
| --- | --- |
| **Driverless WFP App Firewall** | User-mode Windows Filtering Platform (`FwpmEngineOpen0`) with `FWPM_SESSION_FLAG_DYNAMIC` (Windows kernel automatically cleans all rules on crash/exit). One-click App Kill Switch, bare-IP blocking, unsigned app alerts, and embedded GeoIP + ASN country/ASN filtering. |
| **Link Tools & Built-in WinMTR** | Pure Rust ICMP route tracing (`IcmpSendEcho2`, zero Npcap driver needed) with per-hop packet loss, min/avg/max/jitter, and ASN attribution; Process-Aware Boost (Game/Focus mode); Bufferbloat grading (A+ to F), ARP spoof detection & Windows network stack tuning. |
| **Threat Intel, Behavior Baseline & MCP** | Zero-privacy-upload local matching against HaGeZi TIF, IPsum, and Spamhaus ASN-DROP; 7–30 day SQLite per-process behavior baseline & drift alerts; built-in stdio **MCP Server (`rustdns mcp`)** exposing live DNS logs, process profiles, DNS comparison, and MTR to AI coding assistants. |
| **Platform Extensions & E2EE Sync** | **Sandboxed Rhai Script Hooks** (`on_request` / `on_response` with 5,000-op DoS cap & zero overhead when off); **Zero-Knowledge E2EE Sync** (`PBKDF2-HMAC-SHA256 210k` + `AES-256-GCM` + Windows DPAPI credentials) over **WebDAV / Git API / S3-compatible (Cloudflare R2, MinIO, AWS S3)**; 3 one-click scenario templates, **sanitized community sharing (`rustdns-share-v1`)**, and a 5-step **Safe Rollback Drill**. |
| **Architecture Restraint & Bilingual UI** | Strict **Simple / Pro dual-mode** isolation; live Win32 **Resource Budget Monitor** (target < 30 MB backend RAM, < 1% idle CPU) with lazy module loading & 1-click working-set trim; instant **`中 \| EN` toggle** in the bottom-left sidebar + Settings; fixed 24h latency chart with inline `P50 / P95 / P99` switcher & hover readout; automated integration regression suite + SLSA Build Provenance. |

### 🚀 Quick Start

1. Download **`RustDNS-v4.0.0-windows-x64-portable.exe`** (desktop GUI) and/or **`rustdns-v4.0.0-windows-x64.exe`** (CLI) from [GitHub Releases](https://github.com/4KAForever11/rust-dns-tool/releases).
2. Double-click to launch. On first start, choose **Simple Mode** (everyday speed test, health check, site doctor, ad filter, 1-click restore) or **Pro Mode** (full DNS proxy, WFP firewall, WinMTR, Rhai hooks, E2EE sync, MCP).
3. Switch interface language anytime via the **`中 | EN`** toggle at the bottom-left of the sidebar or in **Settings → Appearance & Language** (defaults to Chinese).
4. **Permissions**: Benchmarking, diagnostics, health checks, and MTR run cleanly without elevation; modifying adapter DNS, binding port 53, or enabling WFP firewall rules requests UAC admin elevation transparently.

### 🤝 Contributing Community Templates (`rustdns-share-v1`)

RustDNS supports one-click **sanitized configuration sharing** so users can publish reusable setups (e.g., ISP gaming presets, strict privacy filter packs, developer proxy-coexist bundles, or Rhai hook recipes) without leaking private data:

1. In **Pro Mode → Platform (`平台扩展`) → Templates · Share · Drill**, click **Generate Sanitized Share Bundle (`生成脱敏分享包`)**.
2. Review the built-in **Redaction Audit Report** — RustDNS automatically strips all intranet Hosts (`192.168.x`, `10.x`, `*.local`, `*.lan`, etc.), private DNS presets, Wi-Fi SSID / gateway MAC automation rules, local user profile paths, and Webhook / Bark / ServerChan / Sync tokens.
3. Click **Save `.json` (`保存 .json`)** and submit your template in either way:
   - **Pull Request (Recommended)**: Add your `.json` file under [`templates/community/`](./templates/community/README.md) and register it in the table inside [`templates/community/README.md`](./templates/community/README.md).
   - **GitHub Issue**: Open an Issue titled `[Template] <Your Template Name>` and paste or attach the exported `rustdns-share-v1` JSON.
4. Any user can safely import a community template via **Platform → Templates · Share · Drill → Import Community Share Bundle** (RustDNS validates the schema, shows a diff preview, and creates an automatic local restore point before applying).

See full schema & review rules in **[Community Templates Guide](./templates/community/README.md)**.

### 📖 Full Documentation (Bilingual Wiki)

- [Wiki Home / 文档总览](https://github.com/4KAForever11/rust-dns-tool/wiki)
- [Quick Start & Bilingual Modes / 快速上手与双模式](https://github.com/4KAForever11/rust-dns-tool/wiki/Quick-Start)
- [Health Check, Site Doctor, Trace & Auto-Quality / 体检、诊断与解析追踪](https://github.com/4KAForever11/rust-dns-tool/wiki/Health-Doctor-and-Insights)
- [Benchmark, Safe Apply & Rollback / 测速、安全切换与回滚](https://github.com/4KAForever11/rust-dns-tool/wiki/Benchmark-and-Switching)
- [Local DNS Proxy & SpeedPick / 本地代理与最速 IP 优选](https://github.com/4KAForever11/rust-dns-tool/wiki/Local-Proxy-and-SpeedPick)
- [WFP Firewall, Link Tools, Risk & Platform Extensions (v4.0) / 防火墙、链路、风控与平台扩展](https://github.com/4KAForever11/rust-dns-tool/wiki/Platform-Firewall-Links-and-Risk)
- [Proxy Coexistence (Clash Verge / v2rayN / TUN) / 代理共存与分流](https://github.com/4KAForever11/rust-dns-tool/wiki/Proxy-Coexistence-and-Split)
- [CLI & MCP Server Reference / 命令行与 MCP 手册](https://github.com/4KAForever11/rust-dns-tool/wiki/CLI-Reference)
- [Code Signing, Build Provenance & Trust / 代码签名与发布信任](./docs/CODE_SIGNING_AND_TRUST.md)
- [FAQ & Troubleshooting / 常见问题排查](https://github.com/4KAForever11/rust-dns-tool/wiki/FAQ-and-Troubleshooting)

### 🔐 Code signing policy

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org) *(enrollment in progress for upcoming signed releases; all official builds are compiled on GitHub-hosted runners with SHA-256 checksums and SLSA Build Provenance)*.

- **Authors / Committers & Reviewers**: [`@4KAForever11`](https://github.com/4KAForever11)
- **Approvers**: [`@4KAForever11`](https://github.com/4KAForever11) (2FA enforced on GitHub & SignPath)
- **Privacy policy**: This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it. Full details in [`PRIVACY.md`](./PRIVACY.md) · Third-party open-data notices (DB-IP Lite CC BY 4.0) in [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md) · Full policy in [`CODE_SIGNING_POLICY.md`](./CODE_SIGNING_POLICY.md).

### 🛠️ Build & Automated Regression Verification

```powershell
# Frontend dependencies
npm ci

# Run complete verification suite (TS check + Vite build + 106 unit tests + 4 integration regression tests)
.\scripts\verify-regression.ps1

# Build portable Windows GUI EXE (embeds dist/ via Tauri custom-protocol) & CLI EXE
npm run tauri build -- --no-bundle
cargo build --release -p rustdns-cli
```

---

## 🇨🇳 简体中文

> **[返回 English ↑](#-english)**

**RustDNS** 已从纯粹的 Windows DNS 测速切换工具全面进化为 **Rust 原生、免驱动的 Windows 一体化网络中枢**——融合 **SmartDNS 级本地加速代理 + 用户态 WFP 进程防火墙 + 内置 WinMTR 路由追踪 + 行为级主动风控 + Rhai 沙盒脚本钩子 + 零知识端到端加密配置同步**。同时提供 **简洁 / 专业双模式桌面客户端**（默认中文，支持左下角一键 `中 | EN` 切换）与 **无头命令行工具 `rustdns.exe`**（内置 `rustdns mcp` 本地 MCP Server）。

### ✨ v4.0.0 核心特性总览

| 模块 | 核心能力 |
| --- | --- |
| **免驱动 WFP 进程防火墙** | 基于 Windows 用户态 `FwpmEngineOpen0` 与 `FWPM_SESSION_FLAG_DYNAMIC`（程序崩溃或退出时内核自动回收全部规则，绝不断网锁死）；支持单软件一键断网、裸 IP 直连拦截、未签名程序外联告警及内置 GeoIP/ASN 按国家/运营商拦截。 |
| **链路工具与内置 WinMTR** | 纯 Rust 实现 `IcmpSendEcho2` 连续路由追踪（无需 Npcap 驱动），逐跳展示丢包、延迟、抖动与运营商 ASN；支持游戏/专注模式进程联动加速、缓冲膨胀（Bufferbloat A+~F）评级、ARP 网关跳变检测与 Windows 网络栈体检调优。 |
| **威胁情报、行为基线与 MCP** | 零隐私上传本地比对 HaGeZi TIF / IPsum / Spamhaus ASN-DROP；基于 SQLite 7–30 天历史建立进程联网基线并告警异常漂移；内置 `rustdns mcp`（stdio）让 AI 编程助手直接调用本机日志、进程画像、多节点 DNS 对比与 MTR 排障。 |
| **平台扩展与多机加密同步** | **Rhai 沙盒脚本钩子**（代理请求前 `on_request` / 响应后 `on_response`，单次限 5,000 步防死循环，关闭零开销）；**端到端加密配置同步**（`PBKDF2-HMAC-SHA256 210k` + `AES-256-GCM` + 本机 Windows DPAPI 保护凭据），支持 **WebDAV / Git 仓库 / S3 兼容存储（Cloudflare R2 / MinIO / AWS S3）**；内置 3 套新手场景模板、**一键脱敏配置分享（`rustdns-share-v1`）** 与 5 步 **安全回滚演练**。 |
| **架构克制与中英双语体验** | **简洁 / 专业双模式**清晰隔离（专家功能收口在专业模式）；设置页内置基于 Win32 原生 API 的 **资源预算与按需模块监控**（常驻红线 < 30 MB / < 1% CPU，支持一键释放空闲 GeoIP/工作集内存）；**左下角 `中 \| EN` 快捷切换按钮** + 偏好设置语言选项；修复首页 24h 解析延迟曲线并支持内联 `P50 / P95 / P99` 切换与悬停精确读数；新增自动化回归测试套件与发布 Provenance 溯源证明。 |

### 🚀 快速上手

1. 前往 [GitHub Releases](https://github.com/4KAForever11/rust-dns-tool/releases) 下载 **`RustDNS-v4.0.0-windows-x64-portable.exe`**（桌面图形版）或 **`rustdns-v4.0.0-windows-x64.exe`**（命令行版）。
2. 双击运行，首次启动可按需选择 **简洁模式**（测速、体检、网站故障诊断、广告过滤、一键恢复）或 **专业模式**（完整代理、防火墙、WinMTR、Rhai 脚本、加密同步）。
3. 软件默认中文，可随时点击侧边栏左下角 **`中 | EN`** 按钮或在 **偏好设置 → 外观与语言** 中即时切换中英文。
4. 测速、诊断、体检与路由追踪均无需管理员权限；仅修改网卡 DNS、监听 53 端口或下发 WFP 防火墙规则时按需提权。

### 🤝 如何向社区贡献共享模板（`rustdns-share-v1`）

如果您调优出了一套好用的游戏低延迟、隐私去广告、校园网防劫持或开发者分流规则与 Rhai 钩子配置，欢迎分享给社区新手一键套用：

1. 进入 **专业模式 → 平台扩展 → 模板 · 分享 · 演练**，填写标题与简介，点击 **「生成脱敏分享包」**。
2. 核对页面生成的 **脱敏审计报告**：软件已自动剔除所有内网 Hosts（`192.168.x`、`10.x`、`*.local`、`*.lan` 等）、私有内网 DNS 预设、含 Wi-Fi SSID/网关 MAC 的自动化规则、本机用户目录路径及所有 Webhook / Bark / Server酱 / 同步密钥。
3. 点击 **「保存 .json」** 后，任选以下两种方式投稿：
   - **提交 Pull Request（推荐）**：将脱敏后的 `.json` 放入 [`templates/community/`](./templates/community/README.md) 目录，并在 [`templates/community/README.md`](./templates/community/README.md) 索引表中补充一行说明后提交 PR。
   - **提交 GitHub Issue**：新建标题为 `[Template] 模板名称` 的 Issue，粘贴或附上导出的 `rustdns-share-v1` JSON 及适用场景说明。
4. 其他用户在 **平台扩展 → 导入社区配置分享包** 中粘贴 JSON 即可先校验预览，点击导入时会自动创建本地还原点，随时可一键撤销。

完整格式规范与审核清单请见 **[社区模板贡献指南](./templates/community/README.md)**。

### 🔐 代码签名策略（Code signing policy）

免费代码签名由 [SignPath.io](https://signpath.io) 提供，证书由 [SignPath Foundation](https://signpath.org) 签发（正在申请开源签名接入）。完整角色分工、可信构建说明、隐私承诺与第三方开源致谢请见 [`CODE_SIGNING_POLICY.md`](./CODE_SIGNING_POLICY.md)、[`PRIVACY.md`](./PRIVACY.md) 与 [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md)。

### 📄 License

MIT License © [4KAForever11](https://github.com/4KAForever11)
