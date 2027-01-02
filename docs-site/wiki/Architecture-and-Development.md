# 7-Crate Architecture, Resource Budget & Regression Discipline (v4.7.0) / 7-Crate 架构、资源预算与自动化回归

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

### 1. 7-Crate Modular Cargo Workspace
To prevent feature sprawl and keep every heavy subsystem independently testable and lazily mounted, RustDNS **v4.7.0** enforces strict crate boundaries across **7 workspace members**:

- `crates/rustdns-core`: Zero-GUI / zero-Win32 pure Rust DNS wire protocol (RFC 1035 / EDNS0 / ECS / DoH / DoT / DoQ), 5-tier precision benchmark & 5-factor scoring, isolated network profile store, 100k+ reversed-label rule trie, granular optimistic cache with selective invalidation, threat heuristics, and shared serializable models.
- `crates/rustdns-win`: Native Win32 IP Helper, `SetInterfaceDnsSettings`, transactional `dns_switch`, ETW DNS client subscriber (`3006/3008/3018/3020`), Authenticode/Catalog process verification (with fast self-PID path), Hosts manager, wildcard `0.0.0.0:53` port guard, and Clash/v2rayN proxy coexistence.
- `crates/rustdns-wfp`: Decoupled user-mode Windows Filtering Platform (`FWPM_SESSION_FLAG_DYNAMIC`) dynamic sessions, complement-range bare-IP filter planner, live TCP owner-PID table reader, and lazy embedded DB-IP Lite GeoIP/ASN lookup.
- `crates/rustdns-netdiag`: Decoupled driverless Win32 `IcmpSendEcho2` (IPv4) & `Icmp6SendEcho2` (IPv6) WinMTR Pro, binary-search PMTU, Focus Mode 2.0 (6 curated presets, 4-stage counters, session end reports), Bufferbloat engine, and native Win32 `SendARP` LAN gateway MAC jump tracker.
- `crates/rustdns-proxy`: Standalone dual-stack `127.0.0.1:53` proxy engine with lock-free `ArcSwap` hot path & concurrent DoH bootstrap `ArcSwap<reqwest::Client>`, Acrylic wildcard/regex/CNAME/NX local overrides, granular Cache Manager, temporary allowlist, Filter Health Audit 2.0 (5-version rollback), Path Trace + 18-site batch tester, Focus Mode ephemeral overlay, `SpeedPick`, SQLite WAL telemetry, risk engine, and sandboxed Rhai hooks.
- `crates/rustdns-cli`: Headless CLI (`rustdns.exe`) + built-in stdio **MCP Server** (`rustdns mcp`).
- `src-tauri`: Thin Tauri 2 IPC shell, `fault_center.rs` (short-lived SQLite WAL Fault Timeline, Common Site Monitor & Redacted Export), `site_probe.rs` (Site Doctor 2.0), `insights.rs` (Smart Quality Analysis 2.0), `firewall.rs` (WFP Firewall 2.0 timed/exit rules, read-only preview, undo & timeline), tray console, `WM_ENDSESSION` shutdown guard, 6s startup updater + Stable/Beta channels, and Win32 `runtime_budget` monitor.

### 2. Four Engineering Discipline Gates (Verified v4.7.0 Scorecard)

| Discipline Gate | Concrete Implementation in v4.7.0 | Verified Measured Baseline |
| --- | --- | --- |
| **Gate 1 · On-Demand Module Mounting** | All **7 heavy modules** (`wfp-firewall`, `netdiag`, `fault-center`, `local-proxy`, `telemetry-db`, `risk-baseline`, `rhai-hooks`) mount strictly on demand and report live state in **Settings → Resource Budget**. WFP and WinMTR share one lazy releasable GeoIP/ASN index; `fault-center` uses short-lived WAL connections with `0` background threads. | Real measured live EXE: **`8.73–9.92 MB` private RAM / `28.81 MB` WS** (`< 30 MB` target), steady idle CPU **`0.62%`** (`< 1%` target) |
| **Gate 2 · UI Restraint** | Strict separation between **Simple Mode** (new users productive in 10 seconds) and **Pro Mode** (deep workbenches with collapsible advanced panels). | Clean uncluttered Simple Mode + structured Pro Mode tabs |
| **Gate 3 · Destructive Self-Healing** | Every release passes `scripts/verify-regression.ps1` (**151 workspace unit tests + 9 integration/self-healing regression tests = 160 passed, 0 failed**) plus live `taskkill /F` kill tests verifying zero stale `proxy_active.lock` / `safe_apply_pending.json`, dynamic WFP kernel cleanup, and intact host NIC DNS. | **160/160 PASS**, `STALE_ACTIVE_LOCK=False`, `STALE_SAFE_PENDING=False`, `DNS_INTACT=True` |
| **Gate 4 · Protocol Fuzzing & Dual Channels** | `rustdns-core` unit tests run **100,000 malformed DNS wire packets (`0` panics)** on every CI run alongside weekly scheduled **`cargo-fuzz`** (`fuzz_dns_parser` in `.github/workflows/dns-parser-fuzz.yml`); updater separates **Stable / Beta** channels with mandatory SHA-256 checksum checks. | **0 panics** across 100k malformed packets + weekly libFuzzer CI + SLSA Provenance |

![Settings v4.7.0 — Real-time Resource Budget Monitor showing all 7 on-demand modules including Fault Center and <30 MB idle RAM](images/settings.png)

### 3. Build & Verification Commands
```powershell
npm ci
# Full gate: TypeScript check + Vite build + 151 workspace unit tests + 9 integration regression tests
.\scripts\verify-regression.ps1

# Always build portable GUI via Tauri CLI so custom-protocol embeds dist/ (never bare cargo build)
npm run tauri build -- --no-bundle
cargo build --release -p rustdns-cli
```

---

## 🇨🇳 简体中文

## 1. 七 Crate 解耦 Cargo Workspace 架构（v4.7.0）

为了防止中大型桌面工具演变为难以维护的“重构火葬场”，RustDNS v4.7.0 坚持清晰分层的 **7 Crate 模块化架构**，将协议核心、Win32 系统层、WFP 防火墙、无驱动网络诊断、本地代理、无头 CLI 与薄 Tauri 外壳彻底隔离：

```text
rust-dns-tool/
├── Cargo.toml                         # Workspace 根配置与共享依赖版本锁定（v4.7.0）
├── .github/
│   ├── ISSUE_TEMPLATE/                # 中英双语结构化 Bug 反馈表单 (bug_report.yml)
│   └── workflows/
│       ├── ci.yml                     # 全工作区 cargo test + 9 项专项回归 + GUI / CLI 构建验证
│       ├── dns-parser-fuzz.yml        # 每周定时 cargo-fuzz 畸形 DNS 报文模糊测试 CI
│       ├── docs-pages.yml             # 静态 SEO 双语文档站自动构建与部署
│       └── release.yml                # Tag 触发自动发布（便携版 / CLI / latest.json / SHA256SUMS / SignPath / Provenance）
├── fuzz/
│   ├── Cargo.toml                     # cargo-fuzz 独立配置
│   └── fuzz_targets/
│       └── fuzz_dns_parser.rs         # RFC 1035 / Type 65 / TTL / IP 改写模糊测试靶点
├── crates/
│   ├── rustdns-core/                  # 零 GUI / 零 Win32 核心协议、5 档精准测速、独立网络档案、规则树与精细缓存
│   ├── rustdns-win/                   # 原生 Win32 DNS 切换、ETW 订阅、Hosts 治理、0.0.0.0:53 冲突检测、代理共存
│   ├── rustdns-wfp/                   # 用户态动态 WFP 防火墙会话、裸 IP 补集规划、离线 GeoIP/ASN
│   ├── rustdns-netdiag/               # Win32 IcmpSendEcho2/Icmp6SendEcho2 双栈 WinMTR Pro、专注模式 2.0、Bufferbloat、SendARP
│   ├── rustdns-proxy/                 # 127.0.0.1:53 代理、并发 DoH 引导、缓存管理、临时放行、订阅审计 2.0、Acrylic 覆写、Rhai 钩子
│   └── rustdns-cli/                   # 无头 CLI (rustdns.exe) + 本地 stdio MCP Server (rustdns mcp)
├── src-tauri/                         # 薄 Tauri 2 IPC 外壳、故障中心 (fault_center.rs)、网站诊断 2.0 (site_probe.rs)、质量 2.0、WFP 2.0、资源预算
└── src/                               # React 19 + TypeScript + Vite 前端（双模式、中英双语、6 秒启动更新弹窗）
```

---

## 2. 中大型项目四道开发纪律（v4.7.0 实测验收表）

| 管控维度 | RustDNS v4.7.0 工程落地 | 实机验证数据 |
| --- | --- | --- |
| **一、模块按需挂载** | `wfp-firewall`、`netdiag`、`fault-center`、`local-proxy`、`telemetry-db`、`risk-baseline`、`rhai-hooks` **7 大模块**全部按需加载并实时汇报于「偏好设置 → 资源预算」；MTR 与 WFP 共享同一份可回收 GeoIP/ASN；故障时间轴与网站监测采用短连接 SQLite WAL（`0` 常驻线程） | 实机便携版后端独占内存 **`8.73–9.92 MB`** / 工作集 **`28.81 MB`**（`< 30 MB` 红线），稳态空闲 CPU **`0.62%`**（`< 1%` 红线） |
| **二、界面克制分级** | 严格区分「简洁模式」（新手 10 秒上手测速/体检/诊断/恢复）与「专业模式」（故障时间轴、缓存管理、规则审计、WFP 2.0、WinMTR Pro 等专业面板与默认折叠明细） | 新手界面清爽零干扰，进阶工作台层次清晰 |
| **三、断网自愈回归测试** | 发版前完整执行 `scripts/verify-regression.ps1`（**151 项工作区单元测试 + 9 项专项回归 = 共 160 项全绿**），并对打包 EXE 执行实机 `taskkill /F` 强制击杀验证动态 WFP、崩溃锁与宿主 DNS | **160/160 PASS**，强杀后 `proxy_active.lock` / `safe_apply_pending.json` 零残留、宿主机 DNS 100% 完好 |
| **四、协议与边界加固** | `rustdns-core` 单测内置 **10 万畸形 DNS 报文压测**（`fuzz_resilience_100k_malformed_wire_packets_zero_panics`），叠加每周定时 `cargo-fuzz` CI；更新中心划分 **Stable / Beta** 双通道并强制核对官方 SHA-256 | 10 万畸形包 **0 Panic**，每周 CI 模糊测试 + SLSA Build Provenance |

![设置页 v4.7.0 实机 — 实时资源预算监控 7 大按需挂载模块（含网络故障时间轴 & 网站监测库，短连接 WAL 0 常驻线程）](images/settings.png)

---

## 3. 本地源码编译与自动化回归

```powershell
# 1. 克隆仓库并安装前端依赖
git clone https://github.com/4KAForever11/rust-dns-tool.git
cd rust-dns-tool
npm ci

# 2. 运行完整验证门禁（TS 检查 + Vite 构建 + 151 项单元测试 + 9 项专项回归）
.\scripts\verify-regression.ps1

# 3. 构建 Release 便携单文件 GUI（必须经由 Tauri CLI 嵌入 dist/，切勿裸跑 cargo build）
npm run tauri build -- --no-bundle

# 4. 构建 Release 无头 CLI (target\release\rustdns.exe)
cargo build --release -p rustdns-cli

# 5. （可选，需要管理员权限）独立运行动态 WFP 崩溃自愈测试
cargo run -p rustdns-wfp --example wfp_recovery
```
