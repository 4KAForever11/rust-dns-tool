# 7-Crate Architecture, Resource Budget & Regression Discipline (v4.3.0) / 7-Crate 架构、资源预算与自动化回归

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

### 1. 7-Crate Modular Cargo Workspace
To prevent feature sprawl and keep every heavy subsystem independently testable and lazily mounted, RustDNS v4.3.0 enforces strict crate boundaries across **7 workspace members**:

- `crates/rustdns-core`: Zero-GUI / zero-Win32 pure Rust DNS wire protocol (RFC 1035 / EDNS0 / ECS / DoH / DoT / DoQ), 5-factor benchmark scoring, 100k+ reversed-label rule trie, threat heuristics, optimistic cache, and shared serializable models.
- `crates/rustdns-win`: Native Win32 IP Helper, `SetInterfaceDnsSettings`, transactional `dns_switch`, ETW DNS client subscriber (`3006/3008/3018/3020`), Authenticode/Catalog process verification, Hosts manager, port guard, and Clash/v2rayN proxy coexistence.
- `crates/rustdns-wfp` *(New independent crate)*: Decoupled user-mode Windows Filtering Platform (`FWPM_SESSION_FLAG_DYNAMIC`) dynamic sessions, complement-range bare-IP filter planner, live TCP owner-PID table reader, and lazy embedded DB-IP Lite GeoIP/ASN lookup.
- `crates/rustdns-netdiag` *(New independent crate)*: Decoupled driverless Win32 `IcmpSendEcho2` WinMTR & binary-search PMTU, process-aware Game/Meeting Focus Mode, Bufferbloat unloaded-vs-loaded engine, and native Win32 `SendARP` LAN gateway MAC jump tracker.
- `crates/rustdns-proxy`: Standalone dual-stack `127.0.0.1:53` proxy engine with lock-free `ArcSwap` hot path, Acrylic wildcard/regex/CNAME/NX local overrides (`local_rules.rs`, `rule_files.rs`), Focus Mode ephemeral overlay (`ArcSwapOption<Boost>`), `SpeedPick`, SQLite WAL telemetry, risk engine, and sandboxed Rhai hooks.
- `crates/rustdns-cli`: Headless CLI (`rustdns.exe`) + built-in stdio **MCP Server** (`rustdns mcp`).
- `src-tauri`: Thin Tauri 2 IPC shell, tray console, `WM_ENDSESSION` shutdown protection, shared lazy GeoIP bridge, 6s startup updater + Stable/Beta dual channels, and Win32 `runtime_budget` monitor.

### 2. Four Engineering Discipline Gates
1. **On-Demand Module Mounting (< 30 MB RAM / < 1% CPU target)**: All 6 optional modules (`wfp-firewall`, `netdiag`, `local-proxy`, `telemetry-db`, `risk-baseline`, `rhai-hooks`) are tracked live in **Settings → Resource Budget**. WFP and WinMTR share one single lazy GeoIP/ASN instance that can be released to **0 MB** when idle (real measured idle memory after cache trim: **10.1 MB private / 3.6 MB working set**).
2. **UI Restraint (Simple vs. Pro)**: Everyday users stay in **Simple Mode**; advanced rule editors, hop tables, WFP sessions, and NIC tuning stay tucked inside **Pro Mode** with collapsible detail panels.
3. **Destructive Self-Healing Verification**: Before every release, automated tests + live `taskkill /F` smoke runs verify that dynamic WFP rules, `proxy_active.lock` crash recovery, Focus Mode overlays, and DNS snapshots restore cleanly with zero network lockouts.
4. **Protocol Fuzzing CI & Dual Update Channels**: `.github/workflows/dns-parser-fuzz.yml` runs scheduled weekly **`cargo-fuzz`** (`fuzz_dns_parser`) alongside 100k deterministic malformed-packet unit tests; updates split cleanly into **Stable / Beta** channels verified by official GitHub SHA-256 checksums.

![Settings v4.3.0 — Real-time Resource Budget Monitor showing 10.1 MB private / 3.6 MB WS & all optional modules unloaded](images/settings.png)

### 3. Build & Verification Commands
```powershell
npm ci
# Full gate: TypeScript check + Vite build + 130 workspace tests + 5 integration regression tests
.\scripts\verify-regression.ps1

# Always build portable GUI via Tauri CLI so custom-protocol embeds dist/ (never bare cargo build)
npm run tauri build -- --no-bundle
cargo build --release -p rustdns-cli
```

---

## 🇨🇳 简体中文

## 1. 七 Crate 解耦 Cargo Workspace 架构（v4.3.0）

为了防止中大型工具演变为难以维护的“缝合怪”，RustDNS v4.3.0 坚持清晰分层的 **7 Crate 模块化架构**，将协议核心、Win32 系统层、WFP 防火墙、无驱动网络诊断、本地代理、无头 CLI 与 Tauri 外壳彻底隔离：

```text
rust-dns-tool/
├── Cargo.toml                         # Workspace 根配置与共享依赖版本锁定（v4.3.0）
├── .github/workflows/
│   ├── ci.yml                         # 全工作区 cargo test + 专项回归 + GUI / CLI 构建验证
│   ├── dns-parser-fuzz.yml            # 每周定时 cargo-fuzz 畸形 DNS 报文模糊测试 CI
│   ├── docs-pages.yml                 # 静态 SEO 双语文档站自动构建与部署
│   └── release.yml                    # Tag 触发自动发布（便携版 / CLI / latest.json / SHA256SUMS / SignPath / Provenance）
├── fuzz/
│   ├── Cargo.toml                     # cargo-fuzz 独立配置
│   └── fuzz_targets/
│       └── fuzz_dns_parser.rs         # RFC 1035 / Type 65 / TTL / IP 改写模糊测试靶点
├── crates/
│   ├── rustdns-core/                  # 零 GUI / 零 Win32 耦合的核心算法与协议库
│   ├── rustdns-win/                   # 原生 Win32 DNS 切换、ETW 订阅、Hosts 治理、代理共存、单实例锁
│   ├── rustdns-wfp/                   # [v4.3 独立] 用户态动态 WFP 防火墙会话、裸 IP 补集规划、离线 GeoIP/ASN
│   ├── rustdns-netdiag/               # [v4.3 独立] Win32 IcmpSendEcho2 无驱动 MTR/PMTU、游戏专注、Bufferbloat、Win32 SendARP
│   ├── rustdns-proxy/                 # 独立 127.0.0.1:53 代理、Acrylic 本地覆写、SpeedPick、SQLite WAL、Rhai 沙盒钩子
│   └── rustdns-cli/                   # 无头 CLI (rustdns.exe) + 本地 stdio MCP Server (rustdns mcp)
├── src-tauri/                         # 薄 Tauri 2 IPC 适配层、共享按需 GeoIP、资源预算监控、双通道更新器
└── src/                               # React 19 + TypeScript + Vite 前端（双模式、中英双语、6 秒启动更新弹窗）
```

---

## 2. 中大型项目四道开发纪律落地情况

| 管控维度 | RustDNS v4.3.0 工程落地 | 实测基线 |
| --- | --- | --- |
| **模块按需挂载** | `wfp-firewall`、`netdiag`、`local-proxy`、`telemetry-db`、`risk-baseline`、`rhai-hooks` 六大模块全部按需加载，MTR 与 WFP 共享同一份可回收 GeoIP/ASN 索引 | 实测空闲私有内存 **`10.1 MB`** / 工作集 **`3.6 MB`**（远低于 `< 30 MB` 红线） |
| **界面克制分级** | 严格划分「简洁模式」与「专业模式」；专业模式中的进程/域名明细与网卡底层调优默认折叠，新手 10 秒上手 | 首页零弹窗干扰，高阶能力收口清晰 |
| **断网自愈回归测试** | 每次发版前运行 `scripts/verify-regression.ps1`（130 项全工作区测试 + 5 项专项回归），并实机对打包 EXE 执行 `taskkill /F` 强杀验证动态 WFP、崩溃锁与宿主 DNS | 零“用完断网”残留，强杀后 100% 自动恢复 |
| **协议与边界加固** | 常规测试内置 10 万畸形包压测 + CI 每周运行 `cargo-fuzz`；更新中心划分 **Stable / Beta** 双通道并接入启动 6 秒自动弹窗与官方 SHA-256 双重校验 | 畸形报文 0 Panic，更新校验防篡改 |

![设置页 v4.3.0 — 实时资源预算与按需模块监控（实测后端内存 10.1 MB / WS 3.6 MB）](images/settings.png)

---

## 3. 本地源码编译与自动化回归

```powershell
# 1. 克隆仓库并安装前端依赖
git clone https://github.com/4KAForever11/rust-dns-tool.git
cd rust-dns-tool
npm ci

# 2. 运行完整验证门禁（TS 检查 + Vite 构建 + 130 项单元测试 + 5 项专项回归）
.\scripts\verify-regression.ps1

# 3. 构建 Release 便携单文件 GUI（必须经由 Tauri CLI 嵌入 dist/，切勿裸跑 cargo build）
npm run tauri build -- --no-bundle

# 4. 构建 Release 无头 CLI (target\release\rustdns.exe)
cargo build --release -p rustdns-cli

# 5. （可选，需要管理员权限）独立运行动态 WFP 崩溃自愈测试
cargo run -p rustdns-wfp --example wfp_recovery
```
