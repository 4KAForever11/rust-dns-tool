# Headless CLI (`rustdns`) & Local MCP Server Reference / 命令行与 MCP 完整手册

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

`rustdns.exe` shares the same Rust core crates and `%APPDATA%\RustDNS\` config directory as the desktop GUI, with zero external dependencies and `--json` output on every subcommand.

### Local MCP Server (`rustdns mcp`, v4.0+)
Connect any stdio-compatible AI coding assistant (Claude Desktop, Cursor, Antigravity, etc.) directly to live Windows network telemetry and diagnostics:

```json
{
  "mcpServers": {
    "rustdns": {
      "command": "C:/path/to/rustdns-v4.0.0-windows-x64.exe",
      "args": ["mcp"]
    }
  }
}
```

| MCP Tool | Purpose | Example Arguments |
| --- | --- | --- |
| `query_logs` | Filter recent 5,000 SQLite DNS query records | `{"domain":"github.com","limit":10}` |
| `process_profiles` | Inspect per-process network profiles & paths | `{"process":"chrome.exe","days":14}` |
| `compare_dns` | Multi-resolver A-record comparison | `{"domain":"github.com"}` |
| `mtr` | Pure Rust ICMP hop-by-hop route trace (max 30 hops) | `{"host":"1.1.1.1","max_hops":10}` |

---

## 🇨🇳 简体中文

`rustdns.exe` 是与桌面版共享同一套核心 Rust Crate（`rustdns-core` / `rustdns-win` / `rustdns-proxy`）及配置目录（`%APPDATA%\RustDNS\`）的独立无头命令行工具，零外部依赖，适合 PowerShell 自动化脚本、CI 排障与极客终端使用。

> **全局标志**：任意子命令均支持追加 `--json`，输出结构化 JSON 供 PowerShell `ConvertFrom-Json` 或 `jq` 管道处理。

---

## 1. 子命令总览

| 子命令 | 说明 | 需要管理员权限 |
| --- | --- | :---: |
| `rustdns adapters` | 列出本机全部网络适配器与当前 IPv4/IPv6 DNS、DoH 状态 | 否 |
| `rustdns presets [--group <关键字>]` | 列出内置与自定义 DNS 预设 | 否 |
| `rustdns bench [选项]` | 并发测速（支持场景包、防缓存冷测、CDN TCP:443 探测） | 否 |
| `rustdns apply <目标> [选项]` | 应用预设别名或自定义 IP/DoH 到网卡（自动快照备份） | 是 |
| `rustdns reset [--adapter <名>]` | 恢复指定网卡（或当前主网卡）为 DHCP 自动获取 | 是 |
| `rustdns flush` | 调用 Win32 `DnsFlushResolverCache` 刷新系统 DNS 缓存 | 否 |
| `rustdns diag <域名或IP> [选项]` | DNS 解析查询、ECS 子网模拟与多节点污染对比 | 否 |
| `rustdns hosts <status\|apply\|restore\|sync>` | Hosts 分组状态查看、原子应用、原始还原与远程 ETag 同步 | `apply`/`restore` 需管理员 |
| `rustdns proxy <check\|status\|start\|recover>` | 53 端口占用诊断、前台启动本地代理（Ctrl+C 自动还原）、崩溃锁恢复 | `start`/`recover` 需管理员 |
| `rustdns apps [--pid <PID>]` | 查看进程策略画像，或检查指定 PID 的数字签名与版本元信息 | 否 |
| `rustdns security <audit\|status\|lock>` | 扫描外部 53/853/DoH 绕过进程，管理防泄漏防火墙严格锁 | `lock` 需管理员 |
| `rustdns telemetry [--hours <小时>]` | 查询本地 SQLite WAL 聚合统计（P50 / P95 / P99 分位延迟） | 否 |
| `rustdns coexist <status\|sync\|hosts-suspend\|hosts-resume>` | 检测 Clash Verge / v2rayN / 系统代理 / TUN 环境并同步 Hosts 与分流共存策略 | `hosts-*` / `sync` 改 Hosts 时需管理员 |

---

## 2. 常用预设别名速查表（`apply` / `bench` / `diag` 通用）

| 快捷别名 | 对应预设 | 协议 |
| --- | --- | --- |
| `ali` / `alidns` / `aliyun` | 阿里 AliDNS (`223.5.5.5`) | UDP |
| `dnspod` / `tencent` / `tx` | 腾讯 DNSPod (`119.29.29.29`) | UDP |
| `114` / `114dns` | 114 DNS (`114.114.114.114`) | UDP |
| `baidu` | 百度公共 DNS (`180.76.76.76`) | UDP |
| `cf` / `cloudflare` / `1.1.1.1` | Cloudflare (`1.1.1.1`) | UDP |
| `google` / `gg` / `8.8.8.8` | Google Public DNS (`8.8.8.8`) | UDP |
| `quad9` / `9.9.9.9` | Quad9 (`9.9.9.9`) | UDP |
| `adguard` | AdGuard DNS (`94.140.14.14`) | UDP |
| `doh-ali` / `alidoh` | 阿里 DoH | DoH |
| `doh-dnspod` / `doh-tencent` | 腾讯 DoH | DoH |
| `doh-cf` / `doh-cloudflare` | Cloudflare DoH | DoH |
| `doh-google` | Google DoH | DoH |
| `dot-ali` / `dot-cf` | 阿里 DoT / Cloudflare DoT | DoT |
| `doq-ali` / `doq-adguard` | 阿里 DoQ / AdGuard DoQ | DoQ |

---

## 3. 实用命令示例

### 3.1 测速与切换

```powershell
# 查看所有网卡当前 DNS 与 DoH 状态
rustdns adapters

# 对国内场景并发测速，展示前 10 名
rustdns bench --preset cn --top 10

# 开发者场景 + 随机子域防缓存冷测 + TCP:443 CDN 调度探测
rustdns bench --preset dev --anti-cache --cdn --rounds 4 --timeout 2000

# 单独测试阿里 DoQ 对 github.com 的真实解析表现
rustdns bench --preset doq-ali --domain github.com

# 一键将当前活动主网卡切换为阿里 DoH（需管理员终端）
rustdns apply doh-ali

# 为指定网卡写入自定义双 IP + 严格 DoH 模板
rustdns apply 223.5.5.5 --secondary 223.6.6.6 --adapter "以太网" `
  --doh https://dns.alidns.com/dns-query --strict-doh

# 恢复 DHCP 并刷新缓存
rustdns reset
rustdns flush
```

### 3.2 诊断、Hosts 与代理

```powershell
# 多解析器对比检查域名是否遭劫持/污染
rustdns diag github.com --compare

# 模拟上海移动网段查询 CDN 分省调度结果
rustdns diag www.bilibili.com --type A --server alidns --ecs 221.130.33.0/24

# 查询 HTTPS (Type 65) 记录与 PTR 反向解析
rustdns diag cloudflare.com --type HTTPS
rustdns diag 223.5.5.5 --type PTR

# 同步远程 Hosts 订阅并原子写入系统 Hosts
rustdns hosts sync
rustdns hosts apply
rustdns hosts status

# 检测 53 端口是否冲突并在前台启动本地代理（按 Ctrl+C 自动还原网卡）
rustdns proxy check
rustdns proxy start

# 异常断电后一键恢复残留代理锁
rustdns proxy recover
```

### 3.3 进程签名、安防审计与时序观测

```powershell
# 检查指定 PID 的数字签名（含 Windows .cat Catalog 签名）与路径
rustdns apps --pid $PID

# 审计当前正在绕过本地代理直连外部 53 / 853 / DoH 的进程
rustdns security audit

# 开启 / 关闭 Windows 防火墙防泄漏严格锁
rustdns security lock on
rustdns security status
rustdns security lock off

# 查询过去 72 小时 SQLite WAL P50 / P95 / P99 观测趋势
rustdns telemetry --hours 72

# 查看当前外部代理（Clash Verge / v2rayN / 系统代理 / TUN）共存状态并同步策略
rustdns coexist status
rustdns coexist status --json
rustdns coexist sync
rustdns coexist hosts-suspend
rustdns coexist hosts-resume
```

---

## 4. PowerShell `--json` 自动化脚本示例

### 示例：自动测速并找出国内平均延迟最低的节点

```powershell
$report = rustdns bench --preset cn --cdn --top 5 --json | ConvertFrom-Json
$best = $report.results | Where-Object { $_.avgMs -ne $null } | Select-Object -First 1
Write-Host "最快预设: $($best.presetId) | 平均延迟: $($best.avgMs) ms | CDN TCP: $($best.cdnTcpMs) ms"
```

### 示例：定时审计是否有未签名程序在绕过本地 DNS

```powershell
$findings = rustdns security audit --json | ConvertFrom-Json
$unsigned = $findings | Where-Object { -not $_.signed }
if ($unsigned) {
    Write-Warning "发现 $($unsigned.Count) 个未签名进程正在绕过本地 DNS："
    $unsigned | Format-Table processName, pid, protocol, remoteAddr, remotePort
}
```
