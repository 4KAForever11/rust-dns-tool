# Quick Start, Dual Modes & Auto-Update / 快速上手、双模式与自动更新

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

### 1. System Requirements & Downloads
- **OS**: Windows 10 / 11 (x64). Build 19041+ uses native Win32 `SetInterfaceDnsSettings`; Windows 11 (Build 22000+) adds native DoH template registration and Mica window backdrop.
- **Portable GUI (Recommended)**: `RustDNS-v4.7.0-windows-x64-portable.exe` — single executable, zero installation, zero kernel drivers, zero Npcap.
- **Headless CLI**: `rustdns-v4.7.0-windows-x64.exe` — zero external dependencies, includes `rustdns mcp` stdio server for AI coding assistants.

```powershell
# Verify SHA-256 against SHA256SUMS.txt on GitHub Releases
Get-FileHash .\RustDNS-v4.7.0-windows-x64-portable.exe -Algorithm SHA256
```

### 2. Simple vs. Pro Dual Modes & Instant Language Toggle
RustDNS enforces **UI Restraint (Gate 2)** so everyday users are never overwhelmed:
- **Simple Mode** (`简洁模式`): Clean daily workspace — Network Home, Speed & Pick, Health Check, Site Doctor 2.0, Ad Filter, Restore DNS, Presets & Snapshots, Settings, and About. Beginners complete speed testing or health checks within 10 seconds.
- **Pro Mode** (`专业模式`): Unlocks the full engineering workbench — Isolated Network Profiles & 5-Tier Benchmark, Smart Quality Analysis 2.0, Fault Timeline & Site Monitor, Local DNS Proxy + Granular Cache Manager + Acrylic Overrides, Filter Health Audit 2.0, ETW App Profiles, WFP App Firewall 2.0, Link Tools / WinMTR Pro (IPv6) / Focus Mode 2.0 / Bufferbloat / SendARP, Threat Intel & Behavior Risk, and Platform Extensions (Rhai Hooks, E2EE Sync, Community Templates).
- **Language Toggle (Default Chinese)**: Switch between **中文** and **EN** anytime via the **`中 | EN`** button at the bottom-left of the sidebar or in **Settings → Appearance & Language**.

![RustDNS v4.7.0 Simple Mode (English) with bottom-left EN/ZH toggle](images/home-simple-en.png)

### 3. 6-Second Startup Auto-Update Modal & Stable / Beta Dual Channels
- **6-Second Background Check + Native Popup**: Six seconds after launch, RustDNS checks for updates without blocking startup or burning GitHub REST API quota (reads static `latest.json` on Stable). When a newer version is found, a bilingual **Update Modal** pops up showing release notes, detected route (System Proxy / TUN / China `gh-proxy.gdpicp.top` mirror / Direct), streaming download + SHA-256 verification bar, and a **1-click "Download & Restart"** button.
- **Full User Control**: Click **Remind Later**, **Skip This Version**, or toggle **Auto-check 6s after startup** in **About & Update**.
- **Stable / Beta Dual Channels**: Switch between **Stable** (official releases) and **Beta** (early previews including prereleases) in **About & Update**. Every update verifies official GitHub SHA-256 before atomic binary replacement and keeps the previous binary intact on error.

![About & Smart Updater v4.7.0 — 6s auto-check toggle, Stable/Beta channels & smart route detection](images/about.png)

### 4. Permissions, Shortcuts & Config Storage
- Read-only actions (benchmarking, diagnostics, health check, Site Doctor 2.0, Fault Timeline, Site Monitor, WinMTR Pro, Bufferbloat, PMTU, ARP guard, read-only WFP audit & rule impact preview, Rhai sandbox dry-run) require **no admin privileges**. Writing DNS, binding port 53, or enforcing WFP block rules requests UAC elevation transparently.
- **Shortcuts**: `F5` Benchmark · `Ctrl+B` Apply Fastest · `Ctrl+F` Flush Cache · `Ctrl+R` Restore DHCP · `Ctrl+K` Command Palette · `Ctrl+Shift+R` Refresh Adapters.
- **Config Directory**: `%APPDATA%\RustDNS\` (shared between GUI and CLI).

---

## 🇨🇳 简体中文

## 1. 运行环境要求

- **操作系统**：Windows 10 (x64) 或 Windows 11 (x64)
  - Windows 10 Build 19041 (2004) 及以上优先使用原生 Win32 `SetInterfaceDnsSettings` 原子写入 DNS；更早版本自动兼容隐藏 `netsh`。
  - Windows 11 (Build 22000+) 自动支持系统级 DoH 模板注册及窗口 Mica 云母材质。
- **零驱动、零 Npcap**：WFP 防火墙运行在用户态动态会话，WinMTR Pro 直接调用 Win32 `IcmpSendEcho2` / `Icmp6SendEcho2`，无需安装任何内核驱动或抓包组件。
- **WebView2 运行时**：Windows 11 与最新 Windows 10 均已内置；精简版系统如缺失可安装微软官方 [WebView2 Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/)。

---

## 2. 下载与完整性核验

前往 [GitHub Releases](https://github.com/4KAForever11/rust-dns-tool/releases) 下载对应资产（务必与 `SHA256SUMS.txt` 核对文件哈希）：

| 文件名 | 适用场景 | 说明 |
| --- | --- | --- |
| `RustDNS-v4.7.0-windows-x64-portable.exe` | **桌面图形用户（推荐）** | 绿色单文件便携版，无需安装，放在任意固定目录（如 `D:\Tools\RustDNS\`）双击即可运行 |
| `rustdns-v4.7.0-windows-x64.exe` | **脚本 / 运维 / AI MCP 用户** | 无头 CLI 版本，建议重命名为 `rustdns.exe` 并加入系统环境变量 `PATH` |

```powershell
# PowerShell 核对 SHA-256 哈希
Get-FileHash .\RustDNS-v4.7.0-windows-x64-portable.exe -Algorithm SHA256
```

---

## 3. 简洁模式 / 专业模式与中英双语切换

RustDNS 严格执行开发规范中的 **「界面克制分级」**：
- **简洁模式（新手 10 秒上手）**：仅保留网络首页、测速优选、一键体检、网站故障诊断 2.0、广告过滤、恢复原始配置、预设快照、偏好设置与关于更新，不被专业级规则、时间轴或防火墙参数淹没。
- **专业模式（开发者与进阶运维工作台）**：完整展开独立网络环境测速档案、长期智能质量分析 2.0、网络故障时间轴与常用网站监测日报、本地代理与精细化缓存管理、Acrylic 本地覆写、规则订阅审计 2.0、ETW 应用画像、WFP 进程防火墙 2.0、无驱动 WinMTR Pro (IPv6) 与专注模式 2.0、Bufferbloat/ARP 守护、威胁行为风控、Rhai 脚本钩子与端到端加密同步。
- **即时中英文切换**：默认简体中文，点击侧边栏左下角 **`中 | EN`** 按钮或在 **偏好设置 → 外观与语言** 中随时无闪烁切换。

---

## 4. 启动 6 秒自动检测更新弹窗与 Stable / Beta 双通道

1. **启动 6 秒后自动静默检查**：打开软件后等待 6 秒在后台发起轻量检测（Stable 通道优先读取静态 `latest.json`，零 GitHub API 配额消耗，不拖慢冷启动速度）。
2. **原生更新弹窗与一键下载重启**：发现新版本自动弹出居中更新提醒，清晰呈现版本号变化、当前自动识别的线路（系统代理 / TUN / 中国大陆 `gh-proxy.gdpicp.top` 加速镜像 / GitHub 直连）、更新日志与 **「下载更新并重启」** 主按钮——流式下载完成后严格校验官方 SHA-256，原子替换并自动重启进入新版本（任何异常均保留旧版）。
3. **自由控制提醒与双通道**：弹窗支持 **「稍后提醒」**、**「跳过此版本」**；在 **关于与更新** 页面可随时开关自动检测，或在 **Stable 正式版 / Beta 预览通道** 间自由切换。

![关于与智能在线更新中心 v4.7.0 — 启动 6 秒自动弹窗开关、Stable/Beta 双通道与智能线路探测](images/about.png)

---

## 5. 权限模型：只读模式 vs 管理员提权

RustDNS 默认以**普通权限**启动，不会在打开瞬间强弹 UAC 窗口：

| 操作类型 | 普通权限（只读模式） | 管理员权限 |
| --- | :---: | :---: |
| 五协议 5 档精准测速、解析诊断、ECS、多节点对比、长期质量观测 | ✅ 可用 | ✅ 可用 |
| 一键网络体检、网站诊断 2.0、故障时间轴、常用网站监测与脱敏报告导出 | ✅ 可用 | ✅ 可用 |
| 无驱动 WinMTR Pro (IPv4/IPv6)、PMTU、Bufferbloat、Win32 SendARP 监测 | ✅ 可用 | ✅ 可用 |
| WFP 进程防火墙只读外联审计（GeoIP/ASN）、**只读规则影响预览**、联网时间轴 | ✅ 可用 | ✅ 可用 |
| 修改网卡 DNS / 恢复 DHCP / 回滚快照 / 写入系统 Hosts | ⚠️ 提示提权 | ✅ 可用 |
| 启动 `127.0.0.1:53` 本地代理、ETW 追踪、WFP 拦截下发与防泄漏严格锁 | ⚠️ 提示提权 | ✅ 可用 |

- 顶部标题栏右侧非管理员时显示低调的 **「只读模式 · 点击提权」** 徽章，点击即可通过标准 UAC 一键提权重启。

![RustDNS v4.7.0 顶部一体化标题栏与独立网络档案测速工作台](images/benchmark.png)

---

## 6. 快捷操作：命令面板、全局快捷键与系统托盘

- **`Ctrl + K` 命令面板**：任意页面呼出，支持模糊搜索 DNS 预设并回车应用，或输入动作命令（如 `刷新缓存`、`恢复 DHCP`、`深色主题`、`链路工具`、`本地代理`、`进程防火墙`）。
- **全局快捷键**：`F5` 测速 · `Ctrl+B` 应用最优 · `Ctrl+Enter` 应用选中 · `Ctrl+R` 恢复 DHCP · `Ctrl+F` 刷新缓存 · `Ctrl+Shift+R` 刷新网卡。
- **系统托盘快捷控制台**：开启「最小化至系统托盘」后支持单实例唤醒，右键托盘即可查看活动网卡与 DoH 状态、一键切换收藏的 5 组常用预设（同步联动 Safe Apply 保留/撤销）、刷新缓存或恢复 DHCP。

---

## 7. 数据与配置文件目录

所有个人配置、网络档案、故障时间轴、专注报告与快照均保存在 `%APPDATA%\RustDNS\`，绿色便携版与 CLI（`rustdns.exe`）共享同一目录，不写入安装注册表：

```text
%APPDATA%\RustDNS\
├── settings.json              # 主题、语言、测速精度、Safe Apply、更新线路/通道/6秒自动检查开关
├── custom_presets.json        # 自定义 DNS 预设
├── snapshots.json             # 最多 30 条网卡 DNS 配置变更快照
├── network_profiles/          # [v4.4.0] 按网络指纹严格隔离的测速与推荐档案 (<id>.json)
├── quality-<id>.json          # [v4.4.0] 按网络隔离的长期智能质量分析 2.0 样本与策略
├── fault_center.db            # [v4.6.0] 按需短连接 SQLite WAL（故障时间轴、常用网站监测、MTR 快照）
├── exports/                   # [v4.6.0] 脱敏故障/日报导出归档（CSV / JSON / 离线 HTML）
├── focus_reports.json         # [v4.7.0] 专注模式 2.0 自动结算结束报告（最多保留 30 条）
├── hosts_groups.json          # Hosts 分组与远程订阅元数据
├── local_proxy.json           # 本地 127.0.0.1:53 代理、缓存预算、优选、规则与告警配置
├── local_rules.txt            # Acrylic 级本地覆写规则（通配符 / 正则 / CNAME / NX）
├── app_policies.json          # 进程级 DNS 策略
├── proxy_active.lock          # 代理运行期防崩溃恢复锁（正常停止自动删除）
├── safe_apply_pending.json    # Safe Apply 15 秒安全切换防崩溃恢复日志
├── hooks.json                 # Rhai 沙盒脚本钩子配置
├── sync_config.json           # E2EE 同步配置（凭据经 Windows DPAPI 保护）
└── telemetry.db               # SQLite WAL 长期观测数据库
```
