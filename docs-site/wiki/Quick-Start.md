# Quick Start & Installation Guide / 快速上手与安装指南

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

### 1. System Requirements
- **OS**: Windows 10 / 11 (x64). Build 19041+ uses native Win32 `SetInterfaceDnsSettings`; Windows 11 (Build 22000+) adds native DoH template registration and Mica window backdrop.
- **Portable GUI**: Single executable (`RustDNS-v4.0.0-windows-x64-portable.exe`), zero installation required.
- **Headless CLI**: `rustdns-v4.0.0-windows-x64.exe` (static, zero dependencies, includes `rustdns mcp` stdio server).

### 2. Simple vs. Pro Dual Modes & Instant Language Switching
- **Simple Mode** (`简洁模式`): Focused everyday views — Network Home, Speed & Pick, Health Check, Site Doctor, Ad Filter, Restore DNS, Presets & Snapshots, Settings, and About.
- **Pro Mode** (`专业模式`): Unlocks DNS Path Trace, Auto-Quality, Local DNS Proxy, ETW App Profiles, WFP App Firewall, Link Tools (WinMTR), Threat & Behavior Risk, Platform Extensions (Rhai Hooks, E2EE Sync, Community Templates), Telemetry, and Auto-Profile.
- **Language Toggle (Default Chinese)**: Switch between **中文** and **EN** anytime via the **`中 | EN`** segmented button at the bottom-left of the sidebar (both Simple and Pro modes) or in **Settings → Appearance & Language**.

![Simple Mode with bottom-left EN/ZH toggle](images/home-simple-en.png)

### 3. Permissions, Shortcuts & Config Storage
- Read-only actions (benchmarking, diagnostics, health check, WinMTR, sandbox dry-run) require **no admin privileges**. Writing DNS, binding port 53, or opening WFP firewall rules prompts for UAC elevation transparently.
- **Shortcuts**: `F5` Benchmark · `Ctrl+B` Apply Fastest · `Ctrl+F` Flush Cache · `Ctrl+R` Restore DHCP · `Ctrl+K` Command Palette.
- **Config Directory**: `%APPDATA%\RustDNS\` (shared between GUI and CLI).

---

## 🇨🇳 简体中文

## 1. 运行环境要求

- **操作系统**：Windows 10 (x64) 或 Windows 11 (x64)
  - Windows 10 Build 19041 (2004) 及以上优先使用原生 Win32 `SetInterfaceDnsSettings` 接口写入 DNS；更早版本自动兼容隐藏 `netsh`。
  - Windows 11 (Build 22000+) 自动支持系统级 DoH 模板注册及窗口 Mica 云母材质。
- **WebView2 运行时**：Windows 11 与最新 Windows 10 均已内置；如精简版系统缺失，可前往微软官网安装 [WebView2 Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/)。
- **CLI 版本**：无任何外部依赖，纯静态链接可执行文件，双击或放入 `PATH` 即可运行。

---

## 2. 下载与安装

前往 [GitHub Releases](https://github.com/4KAForever11/rust-dns-tool/releases) 下载对应资产（可在 `SHA256SUMS.txt` 中核对文件哈希）：

| 文件名 | 适用场景 | 说明 |
| --- | --- | --- |
| `RustDNS-v3.3.0-windows-x64-portable.exe` | **桌面图形用户（推荐）** | 绿色单文件便携版，无需安装，放在任意固定目录（如 `D:\Tools\RustDNS\`）双击即可运行 |
| `rustdns-v3.3.0-windows-x64.exe` | **脚本 / 运维 / 终端用户** | 无头 CLI 版本，建议重命名为 `rustdns.exe` 并加入系统环境变量 `PATH` |

### 核对下载文件完整性（PowerShell）

```powershell
Get-FileHash .\RustDNS-v3.3.0-windows-x64-portable.exe -Algorithm SHA256
```

将输出结果与 Release 页面中的 `SHA256SUMS.txt` 对比一致即可。

---

## 3. 权限模型：只读模式 vs 管理员提权

RustDNS 默认以**普通权限**启动，不会在打开瞬间强弹 UAC 窗口：

| 操作类型 | 普通权限（只读模式） | 管理员权限 |
| --- | :---: | :---: |
| 全协议并发测速（UDP / TCP / DoH / DoT / DoQ） | ✅ 可用 | ✅ 可用 |
| DNS 解析诊断、ECS 模拟、多节点对比、Hosts 冲突预览 | ✅ 可用 | ✅ 可用 |
| 刷新系统 DNS 缓存 (`DnsFlushResolverCache`) | ✅ 可用 | ✅ 可用 |
| SQLite 历史查询、趋势图查看、进程签名检查 | ✅ 可用 | ✅ 可用 |
| 修改网卡 DNS / 恢复 DHCP / 回滚配置快照 | ⚠️ 提示提权 | ✅ 可用 |
| 写入或还原系统 `C:\Windows\System32\drivers\etc\hosts` | ⚠️ 提示提权 | ✅ 可用 |
| 启动本地 `127.0.0.1:53` 代理、ETW 进程追踪、防泄漏防火墙锁 | ⚠️ 提示提权 | ✅ 可用 |

- 顶部标题栏右侧会显示当前权限状态：非管理员时为低调的 **「只读」** 徽章，点击即可通过 UAC 一键提权重启；所有写入类按钮旁也会带有盾牌提示图标。

![RustDNS 顶部一体化标题栏与测速主界面](images/benchmark.png)

---

## 4. 快捷操作：命令面板、键盘快捷键与系统托盘

### `Ctrl + K` 轻量命令面板

在任意页面按下 `Ctrl + K` 打开命令面板，支持模糊搜索与直接回车执行：

- 搜索任意 DNS 预设名称或 IP（如输入 `ali`、`1.1.1.1`、`doq`）直接应用
- 直接输入中文/英文动作命令：如 `刷新缓存`、`恢复 DHCP`、`深色主题`、`跟随系统`、`本地代理`、`安防`、`趋势观测`
- 快速切换当前活动网卡或跳转任意工作台页面

### 全局快捷键

| 快捷键 | 功能 |
| --- | --- |
| `F5` | 开始对当前列表测速 |
| `Ctrl + B` | 一键应用当前测速最快的可达 DNS |
| `Ctrl + Enter` | 应用当前选中的 DNS 行 |
| `Ctrl + R` | 恢复当前网卡为自动获取 DNS (DHCP) |
| `Ctrl + F` | 立即刷新 Windows DNS 缓存 |
| `Ctrl + K` | 打开 / 关闭命令面板 |
| `Ctrl + Shift + R` | 重新枚举 Windows 网卡列表 |

### 系统托盘快捷控制台

在「偏好设置」中开启 **「关闭窗口时最小化至系统托盘」** 后：

- 再次双击 `RustDNS.exe` 会自动唤醒已运行的主窗口（Win32 命名互斥锁单实例保护，不会启动重复进程）。
- 右键托盘图标无需打开主窗口即可：
  - 查看当前活动网卡及生效 DNS / DoH 状态
  - 一键切换你收藏的常用 DNS 预设（在测速页点击星标收藏，最多 5 组）
  - 一键刷新 DNS 缓存或恢复 DHCP

---

## 5. 数据与配置文件存储位置

RustDNS 不修改系统注册表启动项，所有个人配置与本地数据均集中保存在当前用户的 Roaming 配置目录：

```text
%APPDATA%\RustDNS\
├── settings.json            # 主题、语言、测速参数、Safe Apply、更新线路与收藏预设
├── custom_presets.json      # 用户自定义 DNS 预设
├── benchmark_cache.json     # 最近一次测速缓存结果
├── snapshots.json           # 最多 30 条网卡 DNS 配置变更快照
├── network_rules.json       # Auto-Profile 场景自动切换规则
├── automation_logs.json     # 场景自动切换历史日志
├── hosts_groups.json        # Hosts 分组与远程订阅元数据
├── hosts_suspended.json     # 代理共存自动暂停受管 Hosts 时的状态标记（关闭代理恢复后自动清除）
├── hosts.rustdns.orig       # 首次写入系统 Hosts 前自动保留的原始备份
├── local_proxy.json         # 本地 127.0.0.1:53 代理、优选、规则与告警配置
├── app_policies.json        # 进程级 DNS 策略（追踪拦截 / 最速优选 / 专属上游）
├── proxy_active.lock        # 本地代理运行期间的防崩溃恢复锁（正常停止时自动删除）
├── rule_subs\               # 远程规则订阅本地缓存
└── telemetry.db             # SQLite WAL 长期观测数据库（7 天明细 + 90 天小时聚合）
```

> 便携版与 CLI (`rustdns.exe`) 共享同一份 `%APPDATA%\RustDNS\` 目录，你在桌面界面配置好的自定义预设、Hosts 分组和代理设置可以直接被 CLI 复用。

### 在线智能更新中心

![关于与智能在线更新中心](images/about.png)
