# Architecture, Resource Budget & Regression Suite / 架构设计、资源预算与自动化回归

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

### 1. 5-Crate Cargo Workspace
- `crates/rustdns-core`: Pure Rust DNS wire protocol (RFC 1035 / EDNS0 / ECS / DoH / DoT / DoQ), 5-factor benchmark scoring, lock-free rule trie, threat heuristics, and cache.
- `crates/rustdns-win`: Native Win32 IP Helper, `SetInterfaceDnsSettings`, transactional `dns_switch`, ETW DNS client subscriber, Hosts manager, port guard, pure Rust ICMP `mtr`, and proxy coexistence.
- `crates/rustdns-proxy`: Dual-stack local DNS proxy, `ArcSwap` hot path, `SpeedPick`, SQLite WAL telemetry, behavior risk engine, and sandboxed **Rhai script hooks**.
- `crates/rustdns-cli`: Headless CLI + stdio **MCP Server** (`rustdns mcp`).
- `src-tauri`: Tauri 2 shell, user-mode WFP `firewall`, `links` stack tools, `platform` (E2EE sync / DPAPI / sanitized sharing / rollback drill), and Win32 `runtime_budget` monitor.

### 2. Hard Resource Budget & Automated Regression Suite (v4.0)
- **Resource Budget**: Optional heavy modules (WFP/GeoIP MMDB, Local Proxy, SQLite detail logs, Threat Baseline, Rhai Hooks) stay unloaded at 0 RAM until enabled. **Settings → Resource Budget** displays live Win32 backend memory (target < 30 MB) & CPU (< 1%) with 1-click idle cache trim.
- **One-Click Verification**: Run `.\scripts\verify-regression.ps1` to execute TypeScript/Vite checks, 106 workspace unit tests, and the dedicated `regression_suite` (disconnect/snapshot rollback, Port 53 conflict & crash lock recovery, WFP/GeoIP lazy release, and cold-start budget invariants).
- **Important Build Note**: Always build the portable desktop GUI via `npm run tauri build -- --no-bundle` (embeds `dist/` via Tauri `custom-protocol`), never bare `cargo build --release`.

![Settings — Resource Budget & Language](images/settings.png)

---

## 🇨🇳 简体中文

## 1. 五 Crate Cargo Workspace 架构

RustDNS 采用清晰分层的 Rust Cargo Workspace 设计，将纯协议计算、Windows 原生系统调用、本地代理引擎、无头 CLI 与 Tauri 桌面外壳彻底解耦：

```text
rust-dns-tool/
├── Cargo.toml                         # Workspace 根配置与共享依赖版本锁定
├── .github/workflows/
│   ├── ci.yml                         # 全工作区 cargo test + GUI / CLI 构建验证
│   └── release.yml                    # Tag 触发自动发布（便携版 / NSIS / CLI / latest.json / SHA256SUMS）
├── fuzz/
│   ├── Cargo.toml                     # cargo-fuzz 独立配置
│   └── fuzz_targets/
│       └── fuzz_dns_parser.rs         # RFC 1035 / Type 65 / TTL / IP 改写模糊测试靶点
├── crates/
│   ├── rustdns-core/                  # 零 GUI / 零 Win32 耦合的核心算法与协议库
│   │   └── src/
│   │       ├── dns_protocol.rs        # 纯 Rust RFC 1035 + EDNS0 + ECS + IDN + PTR + UDP/TCP/DoH/DoT/DoQ
│   │       ├── proxy_packet.rs        # 代理报文解析、TTL 递减、NODATA 合成、IP 重排、Type 65 HTTPS 改写
│   │       ├── rule_engine.rs         # 十万级反转标签前缀树 + ArcSwap 无锁热切 + V2Ray geosite.dat 解码
│   │       ├── threat_engine.rs       # Rebinding / DGA 香农熵 / DNS 隧道 / 进程 QPS 限流
│   │       ├── benchmark.rs           # 并发测速引擎、场景包、冷测、DoH 首包/复用拆分、TCP:443 CDN 探测
│   │       ├── diagnostics.rs         # 单节点解析与多节点劫持共识对比
│   │       ├── proxy_cache.rs         # 乐观内存缓存 (Stale-While-Revalidate)
│   │       ├── proxy_router.rs        # 分流规则匹配器
│   │       ├── presets.rs             # 40+ 内置预设目录与 JSON 持久化存储 (AppStore)
│   │       └── models.rs              # 全项目统一序列化数据模型 (camelCase)
│   ├── rustdns-win/                   # 原生 Windows 系统能力封装
│   │   └── src/
│   │       ├── windows_net.rs         # GetAdaptersAddresses / SetInterfaceDnsSettings / DnsFlushResolverCache / DoH 注册表
│   │       ├── etw_dns.rs             # ferrisetw 订阅 Microsoft-Windows-DNS-Client (3006/3008)
│   │       ├── process_info.rs        # 进程路径 / 版本 / 图标 / WinVerifyTrust + .cat Catalog 签名验证
│   │       ├── anti_leak.rs           # 绕过审计 + RustDNS_AntiLeak_* 防火墙出站规则管理
│   │       ├── hosts_manager.rs       # 受管区块合并、语法与冲突检测、ETag 远程同步、原子写入
│   │       ├── net_watcher.rs         # 零轮询 Win32 网卡/路由/WLAN 事件监听与 1.5s 防抖
│   │       ├── port_guard.rs          # 53 端口 PID 冲突检测与 proxy_active.lock 崩溃恢复锁
│   │       ├── proxy_coexist.rs       # 代理客户端识别、RegNotifyChangeKeyValue 零轮询监听与 Hosts/TUN 共存协同
│   │       └── single_instance.rs     # Win32 命名互斥锁与单实例窗口唤醒事件
│   ├── rustdns-proxy/                 # 独立可嵌入的 127.0.0.1:53 本地代理引擎（零 Tauri 耦合）
│   │   └── src/
│   │       ├── lib.rs                 # UDP/TCP 监听、六阶段流水线、环形日志与生命周期治理
│   │       ├── speed_pick.rs          # SmartDNS 最速 IP 优选 (/24 & /48 去重 + TCP:443/80 + Win32 ICMP)
│   │       ├── health.rs              # EWMA 上游健康评分 + 指数退避熔断器 (15s→60s→300s)
│   │       ├── singleflight.rs        # 并发相同查询合并去重
│   │       ├── telemetry_db.rs        # bundled SQLite WAL 异步批量落盘与 P50/P95/P99 分位聚合
│   │       └── alerting.rs            # 冷却防抖主动告警分发（Windows / Webhook / Bark / Server酱）
│   └── rustdns-cli/                   # 无头 CLI (rustdns.exe)，全部 12 个子命令 + --json
├── src-tauri/                         # 薄 Tauri 2 IPC 适配层、托盘控制台、WM_ENDSESSION 关机守护、智能更新器
└── src/                               # React 19 + TypeScript + Vite 前端（Framed Sheet 设计系统、离线 IBM Plex 字体）
```

---

## 2. 本地源码编译与测试

### 环境要求

- Windows 10 / 11 x64
- Rust MSVC 工具链 `1.80+`（需安装 Visual Studio C++ Build Tools）
- Node.js `20+`

### 常用开发命令

```powershell
# 1. 克隆仓库并安装前端依赖
git clone https://github.com/4KAForever11/rust-dns-tool.git
cd rust-dns-tool
npm install

# 2. 运行全部 5 个 Crate 的 70 项单元测试与压力测试
#    （含 10 万条规则微秒压测、10 万畸形包 Fuzz 压测、SQLite WAL 事务与分位测试）
cargo test --workspace

# 3. 前端类型检查与生产构建
npm run build

# 4. 启动 Tauri 桌面端热重载开发模式
npm run tauri dev

# 5. 构建 Release 无头 CLI (target\release\rustdns.exe)
cargo build --release -p rustdns-cli

# 6. 构建 Release 便携单文件 GUI (target\release\rust-dns-tool.exe)
npm run tauri build -- --no-bundle
```

---

## 3. 协议层模糊测试（Fuzzing）

RustDNS 暴露在本地 UDP/TCP 53 端口并直接解析二进制 DNS 报文，因此内置了双重 Fuzz 加固机制：

1. **常规测试集成（无需 Nightly）**：`cargo test --workspace` 会自动运行 `proxy_packet::tests::fuzz_resilience_100k_malformed_wire_packets_zero_panics`，向解码器与报文改写函数喂入 100,000 组确定性畸形字节流（含截断头、压缩指针死循环、超大 RDLENGTH、畸形 Type 65 SvcParams），验证零 Panic。
2. **持续覆盖率引导模糊测试（`cargo-fuzz` + libFuzzer）**：
   ```bash
   cargo install cargo-fuzz
   rustup toolchain install nightly
   cargo +nightly fuzz run fuzz_dns_parser --fuzz-dir fuzz
   ```

---

## 4. 贡献指南

欢迎通过 [Issues](https://github.com/4KAForever11/rust-dns-tool/issues) 提交 Bug 反馈或新特性建议，或直接发起 Pull Request：

- 提交 PR 前请确保 `cargo test --workspace` 全部通过且无编译器警告，`npm run build` 零 TypeScript 错误。
- 若发现解析异常或劫持问题，欢迎使用软件内 **「解析诊断 → 复制脱敏诊断报告」** 附带贴入 Issue，方便快速定位。
