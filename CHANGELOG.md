# Changelog / 更新日志

## [v4.7.0] — 2027-01-02

### 🌐 English Summary — Isolated Network Profiles, 5-Tier Precision Benchmark, Smart Quality 2.0, Granular Cache & Filter Audit 2.0, Fault Analysis Center, WinMTR Pro (IPv6), Focus Mode 2.0, WFP Firewall 2.0 & Proxy Self-Test Hardening

This milestone release consolidates all enhancements developed across the v4.3.1 → v4.7.0 engineering track, strictly verified against the 4-gate discipline (**7 on-demand modules**, `< 30 MB` idle RAM, `< 1%` idle CPU, **160 automated tests**, 100k malformed-packet fuzz resilience, and destructive `taskkill /F` recovery).

- **1. Isolated Per-Network Profiles, 5-Tier Precision Benchmarking & Smart Quality Analysis 2.0** (`crates/rustdns-core/src/{benchmark,scoring,presets}.rs`, `insights.rs`, `BenchmarkView.tsx`, `Insights.tsx`):
  - Strictly isolates benchmark caches by network fingerprint (adapter GUID, Wi-Fi SSID, gateway IP/MAC, DNS suffix, proxy/TUN state) in `%APPDATA%\RustDNS\network_profiles\<id>.json` with honest active egress labels, 24h staleness alerts, read-only browsing of other/legacy profiles, and zero cross-network contamination when switching networks mid-run.
  - Added **5 benchmark precision tiers** (`Quick 3`, `Standard 10`, `Precision 30`, `Deep 100`, `Continuous Monitor`), **P50 / P95 tail latency** (strictly gated on `>= 5` valid samples), outlier counters, **recommendation confidence (`High / Medium / Low`)**, multi-IP `TCP:443` CDN checks (up to 4 IPs), and Developer-mode per-domain reachability scoring.
  - Upgraded **Long-Term Smart Quality Analysis 2.0** to **3–10 candidate DNS resolvers**, `24h / 7d / 30d` windows, 4 time-of-day buckets (`00–06`, `06–12`, `12–18`, `18–24`), evening congestion detection, natural-language advice, and guarded auto-failover with recovery switchback.
- **2. Granular Cache Manager, Log Right-Click Temp Allow & Filter Health Audit 2.0** (`proxy_cache.rs`, `filters.rs`, `trace.rs`, `CacheManager.tsx`, `FilterPanel.tsx`):
  - Added **Cache Manager** inside Local Proxy: fresh/stale/background-refresh/upstream hit breakdowns, negative-cache (`NXDOMAIN`/empty) filter & purge, per-entry refresh/delete, suffix+qtype batch purge, Top-12 hot domains, 30-domain warm-up, configurable entry/memory budget (`256–32768` entries / `1–64 MB`), and **selective cache invalidation** (unrelated config saves keep healthy cache intact).
  - Added **right-click temporary domain allowlist** (`5 / 30 / 60 min` global or `30 min` per-app) with live countdown strip, early revoke, and 1-click re-test in Path Trace.
  - Added **Filter Health Audit 2.0**: per-subscription duplicates, cross-subscription overlaps, actual block contributions, staleness/failure alerts, in-memory **pre-update impact preview** against 18 common sites, **5-version rollback snapshots**, allow/block conflict detection, 0-network 18-site batch tester, and direct **Edit Rule →** jumps from Path Trace.
- **3. Network Fault Analysis Center, Site Doctor 2.0 & Driverless WinMTR Pro (IPv6)** (`fault_center.rs`, `site_probe.rs`, `mtr.rs`, `FaultCenterView.tsx`, `HealthDoctorView.tsx`, `Links.tsx`):
  - Added on-demand **Network Fault Timeline** (short-lived SQLite WAL, `0` background threads, `24h / 7d / 30d`, 8 event categories, time-window incident grouping, honest *"Cause unknown / insufficient evidence"* labeling) + **Common Site Monitor & 24h Quality Daily Report (`A+`–`D`)** + **Pre-Export Sensitive Field Preview & Redaction** (CSV / JSON / standalone offline HTML).
  - Upgraded **Site Doctor 2.0** with multi-source A/AAAA comparison, multi-IP IPv4/IPv6 `TCP:443` reachability (distinguishing missing AAAA vs. unreachable IPv6), independent TLS handshake/cipher/CN/chain depth, HTTP TTFB & redirect chain, optional System Proxy vs. Direct comparison, automatic **Before/After fix re-verification**, and 1-click WinMTR handoff.
  - Upgraded **Driverless WinMTR Pro** with native Win32 **`Icmp6SendEcho2` IPv6 & IPv4+IPv6 dual-stack tracing**, multi-target switching (2–3 targets), round/duration limits, per-hop latency sparklines, route-change counters, **intermediate-hop ICMP rate-limit detection**, SQLite snapshot diffing, and Markdown/CSV/JSON/HTML export.
- **4. Focus Mode 2.0 & WFP App Firewall 2.0** (`focus_mode.rs`, `firewall.rs`, `Links.tsx`, `Firewall.tsx`):
  - **Focus Mode 2.0**: Fixed space-containing process name parsing (`league of legends.exe`); expanded to **6 curated presets** (Steam Gaming, Tencent Gaming, Discord Voice, Tencent Meeting, Zoom Meeting, Live Streaming) + Custom Scene; split live metrics into **4 honest stages** (`Matched → Probed → Selected → Reordered`); added automatic atomic **Session End Reports** (`focus_reports.json`, up to 30 records) and explicit clarification that latency reflects local DNS lookup time.
  - **WFP App Firewall 2.0**: Added **timed outbound blocks (`5 / 30 / 60 min`) & auto-release on process exit** (on-demand timer thread, `0` idle threads); **read-only rule impact preview** without admin privileges; **app-grouped outbound rules** with real WFP enforcement status, batch enable/disable/delete, and **1-click Undo Last Change**; **per-app network history timeline** honestly distinguishing *Confirmed Rule Hit*, *Confirmed DNS Evidence*, and *Missing DNS Evidence*.
- **5. Local Proxy Self-Test, DoH Bootstrap & Wildcard Port-53 Bugfixes** (`crates/rustdns-proxy/src/lib.rs`, `crates/rustdns-core/src/benchmark.rs`, `crates/rustdns-win/src/{port_guard,process_info}.rs`, `src-tauri/src/lib.rs`):
  - Fixed false `"cloudflare.com -> 网络超时"` local proxy self-test failures by raising self-test timeout to `4500ms` (`> 3000ms` upstream timeout), racing `www.baidu.com` / `www.qq.com` / `example.com` concurrently, and surfacing the exact upstream error + protocol-specific hints.
  - Added concurrent **DoH bootstrap resolution** (IPv4-first with direct UDP fallback and `ArcSwap<reqwest::Client>` hot-swap refresh) and automatic System Proxy fallback for overseas DoH primaries during coexistence.
  - Fixed `check_port_availability` to detect Windows `0.0.0.0:53` wildcard listeners (ICS `svchost`, Clash, AdGuard) and added a fast self-PID path in `ProcessCache` skipping synchronous `WinVerifyTrust`/icon extraction on self-test packets.
  - Added bilingual GitHub **Bug Report Issue Form** (`.github/ISSUE_TEMPLATE/bug_report.yml`).

### 🇨🇳 简体中文说明 — 网络环境独立档案、5 档精准测速与长期质量 2.0、缓存与订阅审计 2.0、网络故障分析中心、WinMTR Pro (IPv6)、专注模式 2.0、WFP 进程防火墙 2.0 与代理自检修复

本次正式版完整合入 `v4.3.1` → `v4.7.0` 全阶段演进，严格通过四道工程门槛验收（**7 大模块按需挂载**、空闲后端内存 `< 30 MB` / CPU `< 1%`、**160 项全量自动化测试**、10 万畸形包压测与实机 `taskkill /F` 断网自愈回归）。

- **1. 网络环境独立测速档案、5 档精准测速与长期智能质量分析 2.0**（`benchmark.rs`、`scoring.rs`、`presets.rs`、`insights.rs`、`BenchmarkView.tsx`、`Insights.tsx`）：
  - 按网卡 GUID、Wi-Fi SSID、网关 IP/MAC、DNS 后缀与代理/TUN 状态严格隔离网络档案（`%APPDATA%\RustDNS\network_profiles\<id>.json`），诚实标注实际探测出口、超 24 小时过期提示、只读浏览历史/旧档案，切换网络绝不跨网污染。
  - 新增 **5 档测速精度**（快速 3 轮 / 标准 10 轮 / 精准 30 轮 / 深度 100 轮 / 持续监测）、**P50 / P95 长尾分位数**（严格仅在有效样本 `≥ 5` 轮时计算）、异常峰值统计、**推荐可信度分级（高/中/低）**、最多 4 个 IP 并发 CDN 校验与开发模式分域名可达性评分。
  - **长期智能质量分析 2.0**：支持 **3–10 个候选 DNS**、24 小时 / 7 天 / 30 天多窗口与四时段（凌晨/早晨/白天/晚高峰）分时段健康排名、周期性晚高峰拥堵识别、自然语言建议及带冷却/每日上限/恢复切回保护的安全自动切换。
- **2. 本地代理精细化缓存管理、日志右键临时放行与规则订阅审计 2.0**（`proxy_cache.rs`、`filters.rs`、`trace.rs`、`CacheManager.tsx`、`FilterPanel.tsx`）：
  - 新增 **缓存管理**：细分新鲜命中 / 过期宽限 / 后台主动刷新 / 上游查询，支持仅看与清空负缓存（`NXDOMAIN`/空应答）、单条立即刷新/删除、按后缀+记录类型批量清理、热门 Top 12、30 域名一键预热、条数（`256–32768`）与内存预算（`1–64 MB`）上限及 **选择性缓存失效**（改无关配置零清空健康缓存）。
  - 新增 **日志右键单域名临时放行**（全局 `5 / 30 / 60 分钟` 或仅对该应用 `30 分钟`），支持顶部倒计时条提前撤销与一键跳转解析追踪复测。
  - 新增 **规则订阅健康审计 2.0**：展示重复规则、跨订阅重叠、实际拦截贡献与过期/失败预警；提供更新前内存试编译 **18 个常用站点影响预览**、**最近 5 版本历史回滚**、黑白名单冲突检测、零网络 18 站批量测试及解析追踪 **「前往编辑 →」** 一键直达规则源。
- **3. 网络故障分析中心、网站诊断 2.0 与无驱动 WinMTR Pro (IPv6)**（`fault_center.rs`、`site_probe.rs`、`mtr.rs`、`FaultCenterView.tsx`、`HealthDoctorView.tsx`、`Links.tsx`）：
  - 新增按需挂载的 **网络故障时间轴**（短连接 SQLite WAL、0 常驻线程、`24h / 7d / 30d`、8 大事件分类、时间窗故障归并、证据不足诚实标注「原因未知 / 现有证据无法进一步区分」）、**常用网站质量监测与 24h 质量日报（A+~D）** 以及 **导出前敏感字段扫描与勾选脱敏**（CSV / JSON / 离线 HTML）。
  - 升级 **网站打不开诊断助手 2.0**：独立拆分多源 A/AAAA 对照、多地址 IPv4/IPv6 `TCP:443` 探测（严格区分无 AAAA 与 IPv6 不通）、独立 TLS 握手/证书 CN/链长、HTTP 首字节 TTFB 与重定向链、可选系统代理 vs 直连对比、修复前后自动复测对比与一键跳转 WinMTR。
  - 升级 **无驱动 WinMTR Pro**：原生 Win32 **`Icmp6SendEcho2` 支持 IPv6 与双栈对比**、2–3 目标并发切换、轮次/时长上限、每跳延迟趋势迷你折线图、路由跳变计数、**中间节点 ICMP 应答限速智能提示**、SQLite 快照历史对比与 Markdown / CSV / JSON / 离线 HTML 导出。
- **4. 专注模式 2.0 与 WFP 进程防火墙 2.0**（`focus_mode.rs`、`firewall.rs`、`Links.tsx`、`Firewall.tsx`）：
  - **专注模式 2.0**：修复含空格进程名（如 `league of legends.exe`）被误拆分报错；升级为 **6 大一键预设场景**（Steam 游戏、腾讯游戏、Discord 语音、腾讯会议、Zoom 会议、直播推流）+ 自定义场景；实时统计拆分为 **4 个诚实阶段**（域名匹配 → 发起探测 → 成功优选 → 改变 IP 顺序）；退出或停止自动原子保存 **专注结束报告**（`focus_reports.json`，最多 30 条）。
  - **WFP 进程防火墙 2.0**：新增 **临时禁网 `5 / 30 / 60 分钟` 与进程退出自动解除**（按需轻计时线程，无规则时 0 线程）；普通权限支持 **只读规则影响预览**；出站规则 **按应用分组展示真实 WFP 生效状态**，支持 **批量启用/停用/删除** 与 **一键撤销最近修改**；新增 **应用联网历史时间轴** 并诚实区分「已确认规则命中」「DNS 证据已确认」与「缺少 DNS 证据」。
- **5. 专项修复「应用 DNS → 本地代理自检失败（cloudflare.com -> 网络超时）」**（`rustdns-proxy`、`rustdns-core`、`rustdns-win`、`src-tauri`）：
  - 自检客户端超时由 `2500ms` 提升至 `4500ms`（严格大于 `3000ms` 上游超时），改为并发探测 `www.baidu.com` / `www.qq.com` / `example.com`，并在失败时直接展示真实上游报错与按协议分类的排障建议。
  - 新增 DoH 并发预引导与热切换 `ArcSwap` 防 `127.0.0.1` 自环，海外 DoH 主上游在系统代理共存下支持自动走代理回退。
  - 修正 53 端口检测漏报 Windows `0.0.0.0:53` 通配符监听（ICS / Clash / AdGuard）的盲区，并为本进程 PID 增加快速通道避免自检首包被同步 `WinVerifyTrust` 阻塞。
  - 仓库新增中英双语 **软件使用 Bug 反馈模板**（`.github/ISSUE_TEMPLATE/bug_report.yml`）。

---

## [v4.3.0] — 2027-01-01

### 🌐 English Summary — Acrylic Local Rules, Independent `rustdns-wfp` & `rustdns-netdiag` Crates, Game/Meeting Focus Mode, 6s Startup Auto-Update Modal & Stable/Beta Channels

- **1. Acrylic-Grade Local DNS Overrides (`crates/rustdns-proxy/src/local_rules.rs`, `LocalRules.tsx`)**:
  - Added full wildcard (`127.0.0.1 *.test`, `::1 *.dev.local`), regex (`NX /^ads?\.example\.org$/`), and `CNAME` rewrite rules with strict precedence (**Exact > Wildcard > Regex > System Hosts > Upstream**).
  - Lock-free `ArcSwap` hot reload (instant apply without restarting the proxy), live rule draft preview tester, and one-click drag-and-drop **`AcrylicHosts.txt` importer**.
- **2. Independent User-Mode WFP Firewall Crate (`crates/rustdns-wfp`, `firewall.rs`, `Firewall.tsx`, `AppsView.tsx`)**:
  - Decoupled Windows Filtering Platform & offline GeoIP/ASN into its own independent crate (`crates/rustdns-wfp`) enforcing **`FWPM_SESSION_FLAG_DYNAMIC`** so Windows kernel auto-revokes all rules on exit or crash (verified by `examples/wfp_recovery.rs`).
  - Added embedded GeoIP/ASN outbound audit synced into **App Profiles**, single-app **Kill Switch**, complement-range **bare-IP outbound blocking**, and **unsigned new-app outbound alerts**.
- **3. Independent Driverless Network Diagnostics Crate (`crates/rustdns-netdiag`, `links.rs`, `Links.tsx`, `ProxyView.tsx`)**:
  - **Driverless WinMTR & Binary-Search PMTU**: Pure Rust Win32 `IcmpSendEcho2` continuous traceroute (zero Npcap) sharing Firewall's single lazy releasable GeoIP/ASN cache (eliminating permanent MMDB memory leaks), Markdown report copy, and **right-click / slow-row 1-click MTR launch** directly from Local Proxy live logs; DF-bit PMTU probe now binary-searches exact path MTU on `IP_PACKET_TOO_BIG` (e.g., PPPoE `1492 B`).
  - **Process-Aware Game & Meeting Focus Mode**: Curated one-click **Competitive Gaming** and **Video Meeting Focus** presets; automatically activates `StrictRace` fastest-IP selection and **suppresses background OS/driver updater & telemetry domains** (intranet and whitelisted game/meeting domains are always immune) with live Accelerated / Suppressed / Deferred counters; 100% auto-reverts on process exit or shutdown.
  - **Bufferbloat & Native Win32 `SendARP` Gateway Guard**: Unloaded-vs-loaded latency inflation test (`A+`–`F`, P50/P95, throughput Mbps, cancellable) and native Win32 `SendARP` LAN gateway MAC jump detector with jump history and explicit **Trust New MAC** baseline pinning.
- **4. 6-Second Startup Auto-Update Popup & Stable/Beta Dual Channels (`UpdateModal.tsx`, `AboutView.tsx`, `updater.rs`)**:
  - Launches a lightweight background update check **6 seconds after app startup** (configurable toggle in About); when a newer version is available, displays a bilingual update modal with release notes, smart route detection (System Proxy / TUN / China `gh-proxy.gdpicp.top` mirror / Direct), streaming download + SHA-256 verification bar, and a **1-click "Download & Restart"** button (plus Skip Version & Remind Later).
  - Added **Stable / Beta dual update channel** selector with semver prerelease filtering and unit tests.
- **5. Engineering Discipline, Resource Budget & Fuzzing CI**:
  - Registered `netdiag` as a tracked on-demand module in Settings → **Resource Budget** (measured cold/idle **10.1 MB private / 3.6 MB WS** after trim, well under the `< 30 MB` redline).
  - Added scheduled weekly **`cargo-fuzz` DNS packet parser CI** (`.github/workflows/dns-parser-fuzz.yml`).
  - Expanded workspace verification to **130 automated tests + 5 integration & crash self-healing regression tests** (`scripts/verify-regression.ps1`).

### 🇨🇳 简体中文说明 — Acrylic 本地覆写、独立 `rustdns-wfp` / `rustdns-netdiag` 双 Crate、游戏专注压制、启动 6 秒自动更新弹窗与双通道

- **1. Acrylic 级本地 DNS 覆写**（`local_rules.rs`、`LocalRules.tsx`）：支持通配符（`127.0.0.1 *.test`、`::1 *.dev.local`）、正则拦截（`NX /^ads?\.example\.org$/`）与 `CNAME` 重写，严格按「精确 > 通配符 > 正则 > 系统 Hosts > 上游」匹配；支持 `ArcSwap` 无锁热加载、草稿即时测试与 **`AcrylicHosts.txt` 一键/拖拽导入**。
- **2. 独立 WFP 用户态进程防火墙 Crate**（`crates/rustdns-wfp`、`Firewall.tsx`、`AppsView.tsx`）：与代理彻底解耦，强制 `FWPM_SESSION_FLAG_DYNAMIC`（崩溃/强杀内核秒级回收规则，附带独立崩溃自愈验证程序 `wfp_recovery.rs`）；提供只读 GeoIP/ASN 外联审计（联动「应用画像」）、单进程一键断网、未走 DNS 的裸 IP 出站拦截及未签名新程序联网提示。
- **3. 独立无驱动链路诊断 Crate**（`crates/rustdns-netdiag`、`Links.tsx`、`ProxyView.tsx`）：
  - **纯 Rust 无驱动 WinMTR 与二分法 PMTU**：基于 Win32 `IcmpSendEcho2` 免 Npcap 实时逐跳追踪，复用防火墙单一可回收 GeoIP/ASN 索引消除内存常驻泄漏；支持一键复制 Markdown 报告及在本地代理实时日志**右键慢域名 / 点击行内「追踪」**一键跳转；PMTU 遇分片要求自动二分定位实际有效 MTU（如 PPPoE `1492 B`）。
  - **进程感知游戏 / 会议专注模式**：内置「竞技游戏加速」「视频会议专注」一键预设，检测到目标进程自动切 `StrictRace` 最速 IP 优选并**瞬时压制系统/驱动后台更新与遥测域名**（白名单与内网永久豁免），实时展示加速/压制/延后计数，进程退出自动无痕还原。
  - **Bufferbloat 与 Win32 `SendARP` 网关守护**：空载 vs 满载延迟膨胀（`A+`~`F`、P50/P95、下行 Mbps、可随时取消）与原生 `SendARP` 网关 MAC 跳变监测（含历史记录与「确认并信任新 MAC」基线锁定）。
- **4. 启动 6 秒自动检测更新弹窗与 Stable/Beta 双通道**（`UpdateModal.tsx`、`AboutView.tsx`、`updater.rs`）：打开软件 **6 秒后自动静默检测新版本**（可在「关于与更新」随时开关），发现更新自动弹窗展示更新说明、智能下载线路（系统代理 / TUN / `gh-proxy.gdpicp.top` 加速站 / GitHub 直连）、官方 SHA-256 校验进度条以及一键 **「下载更新并重启」** 按钮（支持跳过此版本与稍后提醒）；新增 **Stable 正式版 / Beta 预览通道** 切换。
- **5. 工程规范与回归加固**：将 `netdiag` 接入设置页实时资源预算监控（释放空闲缓存后实测私有内存 `10.1 MB` / 工作集 `3.6 MB`）；新增每周定时 **`cargo-fuzz` 畸形 DNS 报文模糊测试 CI**；全工作区通过 **130 项单元测试 + 5 项断网/自愈回归测试** 及实机 `taskkill /F` 破坏性恢复验证。

---

## [v4.0.0] — 2026-12-30

### 🌐 English Summary — Driverless Windows Network Hub, WFP App Firewall, WinMTR, Behavior Risk, Rhai Hooks, E2EE Sync & Bilingual UX

- **1. Driverless User-Mode WFP App Firewall & GeoIP/ASN Filtering** (`firewall.rs`, `Firewall.tsx`):
  - Built on native Windows Filtering Platform (`FwpmEngineOpen0` + `FWPM_SESSION_FLAG_DYNAMIC`) — zero kernel driver required, and Windows automatically cleans up all temporary filters on crash/exit to eliminate permanent disconnect lockouts.
  - Supports one-click App Kill Switch, bare-IP blocking, unsigned process alerts, and embedded GeoIP + ASN country/ASN blocking.
- **2. Link Acceleration, Built-in WinMTR & Windows Network Stack Tuning** (`links.rs`, `mtr.rs`, `Links.tsx`):
  - Pure Rust ICMP continuous route tracer (`IcmpSendEcho2`, zero Npcap driver) with per-hop packet loss, min/avg/max/jitter, and ASN operator labels.
  - Process-Aware Boost (Game/Focus mode) auto-activating `StrictRace` and deferring background bandwidth hogs while gaming/in meetings.
  - Bufferbloat grading (A+ to F), ARP gateway spoof monitoring, and snapshot-backed Windows network stack diagnostics.
- **3. Threat Intelligence, Process Behavior Baseline & Local MCP Server** (`risk.rs`, `mcp.rs`, `Risk.tsx`):
  - Zero-privacy-upload local matching against HaGeZi TIF Mini, IPsum 5, and Spamhaus ASN-DROP with automatic 8h sync and optional admin auto-blocking.
  - 7–30 day SQLite per-process behavior baselines detecting sudden new countries/ASNs/ports and burst drift anomalies.
  - Built-in local stdio **MCP Server (`rustdns mcp`)** exposing `query_logs`, `process_profiles`, `compare_dns`, and `mtr` for AI coding assistants.
- **4. Platform Extensions & Multi-Device Collaboration** (`hooks.rs`, `platform.rs`, `Platform.tsx`):
  - **Sandboxed Rhai Script Hooks**: Pre-request (`on_request`) and post-response (`on_response`) hooks with 5,000-op DoS protection, dry-run sandbox tester, built-in examples, async Webhook push, and zero hot-path overhead (`ArcSwapOption`) when disabled.
  - **Zero-Knowledge E2EE Config Sync**: Gzip + `PBKDF2-HMAC-SHA256 (210,000 iters)` + `AES-256-GCM` sync over **WebDAV**, **Git Contents API (GitHub/Gitea)**, and **S3-Compatible Storage (pure Rust AWS SigV4 for Cloudflare R2/MinIO/S3)**; local credentials protected via **Windows DPAPI**; pre-apply diff preview & automatic local restore points.
  - **Sanitized Community Template Sharing & Safe Rollback Drill**: One-click `rustdns-share-v1` export with automated redaction of intranet Hosts/IPs, Wi-Fi SSID/MAC rules, and secrets + redaction audit report; 3 built-in templates (Gaming Low-Latency, Privacy Ad-Block, Developer Turbo); 5-step non-destructive Safe Rollback Drill; community template catalog in `templates/community/`.
- **5. Architecture Restraint, Bilingual UI & Chart Polish** (`runtime_budget.rs`, `regression_suite.rs`, `Home.tsx`, `Sidebar.tsx`, `SettingsView.tsx`):
  - Instant **`中 | EN` bottom-left language toggle** (Simple & Pro sidebar) + live Settings language selector (default Simplified Chinese); bilingual English-first README, Wiki, and GitHub Pages docs site.
  - Fixed Home **24h Resolution Latency** chart (3 aligned Y-axis ticks, undistorted round markers, translucent area gradient, inline `P50 / P95 / P99` toggle, hover crosshair & exact readout bar).
  - Live Win32 **Resource Budget & On-Demand Module Monitor** in Settings (< 30 MB RAM / < 1% CPU redlines) with idle GeoIP/risk cache release & working-set trim.
  - Dedicated integration regression suite (`src-tauri/tests/regression_suite.rs`), one-click `scripts/verify-regression.ps1`, CI regression gate, Authenticode signing hooks & SLSA Build Provenance.

### 🇨🇳 简体中文说明 — 免驱动 Windows 一体化网络中枢、WFP 防火墙、WinMTR、行为风控、Rhai 脚本与加密同步

- **1. 免驱动用户态 WFP 进程防火墙与 GeoIP/ASN 拦截**（`firewall.rs`、`Firewall.tsx`）：基于 `FWPM_SESSION_FLAG_DYNAMIC` 动态会话（崩溃内核自动清规则），支持单软件断网、裸 IP 拦截、未签名外联提示与按国家/ASN 可视化拦截。
- **2. 链路工具、内置 WinMTR 与 Windows 网络栈体检**（`links.rs`、`mtr.rs`、`Links.tsx`）：纯 Rust `IcmpSendEcho2` 免驱动连续路由追踪 + ASN 标注；游戏/专注模式进程联动加速；缓冲膨胀（Bufferbloat A+~F）测试、ARP 欺骗监测与网络栈调优。
- **3. 开源威胁情报、进程行为基线与本地 MCP Server**（`risk.rs`、`mcp.rs`、`Risk.tsx`）：零隐私上传本地比对 HaGeZi TIF / IPsum / Spamhaus ASN-DROP；7–30 天 SQLite 进程画像与异常漂移告警；内置 `rustdns mcp`（stdio）向 AI 助手暴露日志、画像、DNS 对比与 MTR 工具。
- **4. 平台扩展与多机协同**（`hooks.rs`、`platform.rs`、`Platform.tsx`）：Rhai 请求前/响应后沙盒脚本钩子（5,000 步防死循环、关闭零开销、微秒级试运行）；WebDAV / Git / S3（纯 Rust AWS SigV4）零知识 AES-256-GCM 端到端加密同步 + Windows DPAPI 本机凭据加密；一键脱敏分享包（`rustdns-share-v1`）、三大场景模板、社区模板投稿指引（`templates/community/`）与 5 步安全回滚演练。
- **5. 架构克制、双语体验与首页图表修复**（`runtime_budget.rs`、`regression_suite.rs`、`Home.tsx`、`Sidebar.tsx`、`SettingsView.tsx`）：新增侧边栏左下角 **`中 | EN` 快捷切换按钮** 与设置页即时语言切换（默认中文）；修复首页 24h 解析延迟曲线（3 档纵轴刻度、无畸变圆点、面积渐变、内联 `P50 / P95 / P99` 切换与悬停精确读数）；设置页新增 Win32 实时资源预算监控与一键释放空闲内存；补齐自动化集成回归套件（110 项测试）、发布 Provenance 溯源证明与双语文档站。

---

## [v3.6.0] — 2026-12-28

### 网络首页、双模式界面、体检排障中心、解析追踪、智能优选与广告过滤治理全面上线

- **网络首页与简洁 / 专业双模式 + 启动更新检查**（`Home.tsx`、`Sidebar.tsx`、`TitleBar.tsx`、`updater.rs`）：
  - 新增首次启动配置向导，支持选择 **简洁模式**（聚焦测速、体检、网站诊断、广告过滤与恢复）或 **专业模式**（展示解析追踪、分流规则、ETW 画像等全部高级能力）及首选网卡，并可在顶栏随时一键切换。
  - 新增「网络首页」总览看板，一屏掌握当前网卡 DNS、健康状态、代理共存与快捷操作。
  - 新增启动后台静默更新检查（`startup_version`），发现新版本自动在导航栏提示。
- **一键网络体检中心 & 网站打不开诊断助手**（`health_doctor.rs`、`HealthDoctorView.tsx`）：
  - **一键网络体检**：并发检测网络连接、DNS 解析、DNS 响应速度、IPv6 连通性、HTTPS 连接、Hosts 文件、系统代理、DNS 缓存、本地代理服务共 9 项指标，输出 0–100 健康分并生成可勾选、可预览改动、支持一键撤销回滚的修复方案。
  - **网站打不开诊断助手**：输入域名/网址自动完成 Hosts/规则检查 → 本机与多上游 DNS 对比 → IPv4/IPv6 连接 → TCP/TLS 握手 → HTTP 响应 → 代理与分流状态分析，输出通俗结论与一键修复按钮。
- **DNS 解析路径可视化 & 规则模拟器**（`trace.rs`、`insights.rs`、`Insights.tsx`）：
  - 新增「解析追踪」页，支持 **实测查询** 与 **规则模拟器**（可指定应用进程策略并粘贴临时草稿规则），逐步可视化展示每一步匹配规则、来源、执行结果与毫秒耗时。
- **智能 DNS 自动优选**（`insights.rs`、`Insights.tsx`）：
  - 按网卡/网络指纹独立存储质量档案（`quality-<id>.json`），支持低频后台定时探测主/备 DNS 延迟历史、切换冷却时间与收益阈值，提供 **手动模式 / 智能推荐 / 全自动模式** 三档策略（加密 DNS 或代理锁定时自动避让明文探测）。
- **广告过滤与规则管理增强**（`filters.rs`、`FilterPanel.tsx`、`SecurityView.tsx`）：
  - 规则订阅升级为「下载 → 合法性校验 → 试编译防规则数骤降 → 备份旧版 → 原子替换」安全更新管线，记录每次更新的增删差异并支持一键恢复上一版本。
  - 新增拦截域名 Top 15 与按应用拦截排行榜、查看单域名命中规则来源、一键放行误拦域名、临时暂停过滤（5 分钟 / 30 分钟 / 60 分钟 / 立即恢复）、订阅定时更新周期设置与基于历史查询回放的新规则影响模拟器。

## [v3.5.0] — 2026-12-28

### 核心架构与体验全面升级（6 大模块重构）

- **1. 重构 DNS 智能推荐算法（5 维综合评分 + 5 种推荐模式）**：
  - 彻底取代单一平均延迟排序，先自动剔除不可达、丢包率 ≥ 25%、疑似污染/保留 IP、延迟 > 800ms 及隐私模式非加密节点，再按 **DNS 延迟 (25%) + 成功率 (30%) + CDN 质量 (25%) + 抖动 (10%) + 历史稳定性 EMA (10%)** 计算 0–100 综合分。
  - 新增 **综合最佳 / 游戏模式 / 视频模式 / 开发模式 / 隐私模式** 五档推荐模式并自动联动测速场景域名包，支持按综合评分排序与悬停 5 维得分拆解。
- **2. 完善 DNS 切换与断网恢复机制（Rust 后端驱动 Safe Apply）**：
  - 15 秒确认倒计时与自动回滚迁至 Rust 后端 `SafeApplyManager` 托管，切换前写入 `safe_apply_pending.json` 崩溃恢复日志（异常崩溃/强杀后下次启动自动按绑定快照还原，退出/关机未确认同步回滚）。
  - 强制绑定本次操作与目标网卡快照；从本地 53 端口代理切换至外部 DNS 时保持旧代理热备，仅在校验通过并确认保留后再释放，回滚时无缝恢复。
  - 升级 **三级分级连通性校验**（Tier 1 目标 DNS 直连 ≥ 2/3 通过 + Tier 2 Windows 系统实际 IPv4/IPv6 解析 + Tier 3 `TCP:443` HTTPS 真实建连），并统一 GUI / 托盘 / CLI / 自动规则切换与回滚引擎（`rustdns-win::dns_switch`）。
- **3. 统一 DoH / DoT / DoQ / TCP 实际应用逻辑与首页生效状态展示**：
  - 新增 `apply_preset_smart`：UDP 直写系统 DNS，DoH 优先 Windows 11 原生（Win10 自动走本地代理），DoT / DoQ / TCP 自动配置并启动或热切换本地 53 端口代理，保证测速协议与实际生效协议一致。
  - 首页网卡状态条实时展示实际生效协议、代理上游、加密状态锁与熔断降级备援告警。
- **4. 本地 DNS 代理热路径与缓存性能优化**：
  - 采用无锁 `ArcSwap<ProxyHotSnapshot>` 管理热路径配置、预设与预解析上游，消除每次查询的锁竞争与完整克隆。
  - 缓存支持按网络/路由策略命名空间隔离、代际防污染写入（`insert_checked` 丢弃切换前在途旧响应）、热点域名 ≥ 80% TTL 提前后台预刷新、上游异常自适应延长宽限期（最高 4x），并为 IP 优选新增全局 `Semaphore(24)` 并发限流与性能基准测试。
- **5. 提高应用联网画像准确性**：
  - 区分实测 DNS 查询与 ETW/系统代理观测事件，移除 `0.5ms` / `0.2ms` 固定占位延迟，未实测数据不再污染平均延迟。
  - 新增归因可信度徽章（高/中/低可信）、首次访问新域名 `NEW` 标记与单应用联网时间线视图。
- **6. 历史统计增量直方图与隐私保护治理**：
  - 采用 25 桶固定对数直方图 `LatencyHistogram` 增量合并统计整小时 P50 / P95 / P99，告别每次刷盘扫描 4000 条明细排序。
  - 新增 **完整记录 / 仅保存小时统计 / 完全关闭** 三种模式、自定义保留天数、域名脱敏存储（`***.example.com`）、按应用排除、数据库容量上限淘汰、一键清除近 24h / 全部历史与 CSV / JSON 导出。

## [v3.4.3] — 2026-12-28

### 修复：切换 DNS 后偶发网页加载慢、短暂打不开需等待刷新才恢复的问题

- **消除 Windows `Dnscache` 切换过渡期负缓存残留 (`flush_dns_cache_with_settle`)**：Windows `SetInterfaceDnsSettings` 写入新 DNS 后，`Dnscache` 服务存在约 100–350ms 的异步重载窗口；旧版本仅在写入瞬间刷新一次缓存，过渡期内浏览器发起的请求容易被系统写入长达 60 秒的负缓存（`ERR_NAME_NOT_RESOLVED`），导致需等待后刷新才恢复。现新增合并式二次/三次延迟静默清理（`+350ms` / `+900ms`，不阻塞界面），自动清除过渡期负缓存。
- **修复本地 53 端口代理上游切换与分流偶发 `SERVFAIL`**：
  - 切换本地代理上游或分流策略时，同步清空 `speed_pick` 旧 CDN IP 缓存、重置上游熔断器（`health.reset()`）与代理 DoH 连接池，并触发系统缓存延迟清理，消除新上游未即时生效或被旧熔断状态拦截的问题。
  - **UDP 快速重试与非竞速备援**：UDP 上游首次 1.1 秒超时自动触发一次即时重试，避免单次丢包干等 3 秒返回 `SERVFAIL`；即使关闭 Hedged 竞速，主上游失败也会立即无感切至备用上游。
  - **海外分流 DoH 自动降级兜底**：在 Clash Verge / v2rayN 系统代理模式下，若海外 DoH 经代理握手偶发重置或超时，自动降级至主/副上游解析，不再直接向浏览器返回 `SERVFAIL`。
- **修复本地代理运行中直接切换网卡 DNS 的状态冲突**：在测速页/托盘直接应用新 DNS 或恢复 DHCP 时，自动平滑脱离已绑定的本地 53 端口代理会话并清理锁文件，防止与新 DNS 互相覆盖；同时修复 Windows 10 切换 DoH 预设时 `DNS_INTERFACE_SETTINGS3` 报错未平滑降级至 V1 的边界问题。

## [v3.4.2] — 2026-12-27

### 修复：Windows 系统托盘提醒事件残留蓝色 `ⓘ` 幽灵图标

- **彻底根治提醒图标在托盘溢出区堆积不消失的问题 (`windows_net::notify_automation`)**：原实现每次弹出系统提醒都随机生成 `uID` 并添加 `IDI_INFORMATION`（蓝色 `ⓘ`）托盘图标，软件退出/提权重启/热更新或短时间连续触发时 `NIM_DELETE` 无法执行，导致托盘溢出区残留多个蓝色 `ⓘ` 幽灵图标。现改为 **单一固定 `uID` (`0x5244_4E53`) 复用 + 应用自有图标 + 5 秒序号校验自动注销**，并在应用退出（`RunEvent::Exit` / 托盘退出 / 提权重启 / 热更新重启 / Windows 关机 `WM_ENDSESSION`）时全部同步注销。
- **修复代理共存与安全告警重复弹窗**：在网络事件监听循环中增加 `last_notified_coexist_msg` 去重，避免未发生状态变化时反复弹出相同提示；在 `AlertDispatcher` 中新增按告警类型 15 秒原生态通知节流（历史记录与 Webhook 仍完整保留）。

### 代码全面体检与稳定性修复

- **修复前端事件监听异步卸载竞态 (`src/App.tsx`)**：为所有 `listen()` 异步订阅增加 `disposed` 保护，防止组件重新挂载或热更新时产生重复事件回调与重复 Toast。
- **全工作区 5 个 Crate 通过 `cargo clippy --workspace --all-targets` 零警告**：清理全部 40+ 项 Clippy 诊断（显式 `transmute` 类型标注、安全 C 字符串字面量、`as_chunks` / `div_ceil` / `is_multiple_of`、`Default` 与 `is_empty` 实现、去除多余 `PathBuf` 堆分配）。

## [v3.4.1] — 2026-12-27

### 修复：应用联网画像高命中率与即时识别（Steam / Edge / Chrome）

- **修复 ETW 捕获大量事件但归因命中为 0 的核心竞态缺陷**：Windows `Microsoft-Windows-DNS-Client` ETW 缓冲区约 1 秒刷盘导致事件常晚于 `127.0.0.1:53` UDP 到达，原滑动窗口丢弃了绝大多数应用事件。现将 ETW 订阅扩展至事件 `3006 / 3008 / 3018 / 3020`（覆盖 Windows `Dnscache` 缓存命中），滑动窗口扩展至 8 秒，并新增 **ETW 直通画像回调与延迟回填**：既能事后升级最近未归因/`svchost.exe` 日志，也能在查询被 Windows 缓存接管时直接即时记录应用与域名（Steam、Edge、Chrome 打开即出现）。
- **新增 IPv6 `[::1]:53` 双栈本地代理与 `AF_INET6` 端口归因**：开启本地代理时同步监听 `[::1]:53`（UDP/TCP），对具备可路由 IPv6 的网卡一并接管 IPv6 DNS，防止浏览器与游戏客户端经由运营商 IPv6 DNS 绕过代理。
- **新增系统代理连接发现器（2.5 秒轻量巡检）**：在 Clash Verge (`127.0.0.1:7897`) / v2rayN (`127.0.0.1:10809`) 系统代理模式下，主动识别将 HTTPS 流量直接交由系统代理转发的 Chrome / Edge / Electron 进程，在「应用画像」中标注 `经系统代理` 并自动推送实时刷新（无需手动点击刷新按钮）。

### 修复：Windows 10 / 混合双栈快照回滚 IPv6 失败并导致 IPv4 未回滚的问题

- **根治 `SetInterfaceDnsSettings` IPv6 回滚报错 (`Win32 87`)**：修复回滚 IPv6 栈时误传 `DNS_SETTING_DOMAIN` / `DNS_SETTING_SEARCHLIST` 标志及未过滤 Windows 伪站点本地地址 `fec0:0:0:ffff::1~3` 导致内核拒绝的问题。
- **移除「IPv6 失败反撤销 IPv4」缺陷并补齐 `netsh` 自动兜底**：IPv4 与 IPv6 分别独立回滚，原生 Win32 接口失败时自动回退至 `netsh` 通道，并在未启用 IPv6 的网卡上优雅跳过；彻底杜绝“IPv6 回滚报错且把原本已恢复的 IPv4 又改回坏配置”的问题。

## [v3.4.0] — 2026-12-27

### 外部代理共存与国内外智能分流（Clash Verge / v2rayN / Mihomo / Sing-box / TUN）

- **零轮询代理环境感知引擎 (`rustdns-win::proxy_coexist`)**：
  - 新增 Win32 `RegNotifyChangeKeyValue` 零轮询监听 `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`（`ProxyEnable` / `ProxyServer` / `AutoConfigURL`），在 Clash Verge / v2rayN 切换系统代理开关后 1.5 秒内即时响应。
  - 通过 Win32 ToolHelp32 自动识别运行中的 **Clash Verge / Mihomo / v2rayN / Xray / v2ray / Sing-box / NekoBox / FlClash / Hiddify** 进程与完整路径。
- **代理开启自动暂停受管 Hosts 恢复默认，关闭后自动还原**：
  - 检测到系统代理（HTTP/SOCKS/PAC）或 TUN 虚拟网卡开启时，自动清空系统 Hosts 中 RustDNS 受管区块并刷新缓存（完整保留 Docker Desktop / WSL 原生段与所有分组勾选状态），同时在本地 53 代理中跳过 Hosts 覆写；关闭代理/TUN 后自动无感还原。
  - 在「Hosts 管理」页展示代理暂停横幅并支持一键手动恢复/暂停。
- **系统代理模式自动国内外 DNS 分流 + 海外 DoH 经系统代理防污染转发**：
  - 将内置国内分流词库由 30 条大幅扩充至 **150+ 高频国内站点/CDN/云厂商/高校/银行/游戏域名** 与 `.cn`/`.中国`；默认海外分流上游升级为 **Cloudflare DoH (`builtin-doh-cf`)**。
  - 拆分为直连 `no_proxy()` DoH 客户端（国内上游强制直连防绕路）与系统代理隧道 DoH 客户端（海外 DoH 自动经由检测到的 Clash Verge / v2rayN 系统代理转发，零超时零污染）。
- **TUN 模式自动退让、防泄漏自动白名单与 Fake-IP 兼容**：
  - 检测到 TUN 虚拟网卡活跃时自动安全退让停止本地 53 端口代理（关闭 TUN 后自动恢复），杜绝端口冲突与 DNS 环路。
  - 开启 Windows 防火墙防泄漏严格锁时自动放行检测到的代理客户端/内核进程路径；在 DNS 绕过审计中友好标注已知代理内核。
  - DNS Rebinding 防护与 SmartDNS 最速 IP 优选 (`Speed-Pick`) 原生豁免 Clash / Mihomo / Sing-box Fake-IP (`198.18.0.0/15`)，零误杀零无效探测。
- **前端面板与 CLI 扩展**：
  - 在「场景自动切」页新增 **「外部代理共存与智能分流」** 交互控制面板，并在「本地代理」页实时显示分流/经代理/TUN 退让状态。
  - 新增 CLI `rustdns coexist status|sync|hosts-suspend|hosts-resume`（支持 `--json`）。

## [v3.3.0] — 2026-12-26

### SQLite WAL 长期时序观测

- 在 `rustdns-proxy` 引入基于 `rusqlite`（bundled WAL 模式）的非阻塞异步批量写入引擎：通过 `mpsc` 通道缓冲，每 2 秒或满 200 条记录以单事务批量落盘，完全不阻塞 DNS 转发热路径。
- 采用两级留存表结构：`query_events`（滚动保留 7 天，建有时间戳/域名/进程/动作索引）与 `hourly_metrics`（保留 90 天，计算真实 P50 / P95 / P99 分位延迟、缓存命中、拦截次数、威胁事件与最速优选节省耗时）。
- 前端新增「趋势观测（`TelemetryView`）」工作台：提供可交互的 SVG P50/P95/P99 延迟分位曲线、24h / 72h / 7d 周期切换、7 天 SQLite 历史条件检索，并新增 CLI `rustdns telemetry [--hours 24] [--json]`。

### 主动告警推送引擎

- 新增 `alerting.rs` 主动告警分发器，支持按 `(kind, key)` 冷却时间防抖，避免网络抖动引发告警风暴。
- 支持多渠道联动：Windows 系统托盘气球与应用内 Toast 通知、Webhook JSON POST（兼容飞书 / 钉钉 / 企业微信 / Discord / Slack）、Bark 与 Server酱，并提供「发送测试告警」与推送回执历史面板。

### 协议层模糊测试加固

- 新增官方 `cargo-fuzz` 工程（`fuzz/Cargo.toml` 与 `fuzz/fuzz_targets/fuzz_dns_parser.rs`），覆盖 RFC 1035 解码、查询报文解析、TTL 改写、IP 顺序重排、Type 65 `HTTPS` 改写与 NODATA 合成。
- 新增确定性 100,000 畸形报文压力测试 `fuzz_resilience_100k_malformed_wire_packets_zero_panics`，纳入 `cargo test --workspace` 持续验证零 Panic。

## [v3.2.0] — 2026-12-26

### 十万级规则引擎与无锁热切换

- 新增 `rustdns-core::rule_engine`：基于反转标签前缀树（Reversed-Label Prefix Trie）与 `ArcSwap` 原子切换，兼容 AdGuard (`||domain^` / `@@||allow^` / `$important`)、Hosts、`/regex/`、内置 `geosite:` 及纯 Rust V2Ray `geosite.dat` Protobuf 解析，100,000 条规则微秒级匹配且支持在线订阅热更新。

### 本地威胁检测与 DNS 防泄漏严格锁

- 新增 `rustdns-core::threat_engine`：实时拦截公网域名的 DNS Rebinding 攻击，基于香农熵（`> 3.8`）识别 DGA 突发、超长子域 DNS 隧道及单进程 QPS 洪泛限流。
- 新增 `rustdns-win::anti_leak`：扫描绕过本地代理直连外部 `53` / `853` / 已知 `DoH:443` 的进程；提供一键开启 Windows 防火墙出站防泄漏严格锁（`RustDNS_AntiLeak_*`），停止代理、托盘退出或系统关机时自动完整清理。
- 新增前端「安防引擎（`SecurityView`）」与 CLI `rustdns security audit|status|lock`。

## [v3.1.0] — 2026-12-26

### SmartDNS 级最速 IP 优选与智能双栈

- 新增 `rustdns-proxy::speed_pick`：对多 A/AAAA 响应按 `/24` 与 `/48` 网段去重后并发执行 TCP:443/80 与 Win32 `IcmpSendEcho` 测速，支持 `FastFirst` 与 `StrictRace` 双策略。
- 新增动态双栈 RTT 优选与 RFC 9460 Type 65 (`HTTPS`) 记录改写：可按域名规则压制劣质 AAAA 并同步移除 `HTTPS` 记录中的 `ipv6hint` / `ech` 字段。
- 新增 `singleflight.rs` 并发同查询合并与 `health.rs` 上游 EWMA 健康评分 + 指数退避熔断器（`15s → 60s → 300s`），并补齐 Windows `.cat` Catalog 数字签名验证。

## [v3.0.0] — 2026-12-26

### Windows ETW 进程级 DNS 归因与应用画像

- 新增 `rustdns-win::etw_dns`（基于 `ferrisetw` 订阅 `Microsoft-Windows-DNS-Client` 事件 `3006`/`3008` + 1.5s 滑动窗口）与 Socket 五元组双重进程溯源。
- 新增 `rustdns-win::process_info`：按 `(pid, creation_time)` 缓存进程路径、产品/厂商信息、`WinVerifyTrust` 签名状态与提取图标 Base64 PNG。
- 新增前端「应用画像（`AppsView`）」与 CLI `rustdns apps`，并在本地代理实时查询日志中增加进程列与右键快捷治理菜单。

## [v2.3.0] — 2026-12-26

### 架构演进：Cargo Workspace 五 Crate 拆分

- 将后端拆分为清晰的多 Crate Workspace：`rustdns-core`（纯协议/测速/诊断/缓存/分流，零 GUI 与 Win32 耦合）、`rustdns-win`（Win32 网卡读写、OS 事件监听、Hosts、端口守护与单实例）、`rustdns-proxy`（127.0.0.1:53 本地代理引擎，与 Tauri 完全解耦）、`rustdns-cli`（独立无头命令行工具）与薄 IPC 适配层 `src-tauri`。
- 全部 5 个 Crate 共 47 项单元测试与集成测试统一纳入 `cargo test --workspace`。

### 无头命令行工具 `rustdns` (CLI)

- 新增独立单文件 CLI `rustdns-v2.3.0-windows-x64.exe`，直接复用 `rustdns-core` / `rustdns-win` / `rustdns-proxy`，所有查询类子命令均支持 `--json` 输出。
- 支持 `adapters`、`presets`、`bench`（场景包 / 防缓存 / CDN 443 探测）、`apply`（支持 `alidns` / `dnspod` / `cloudflare` / `google` 等别名与自定义 IP/DoH）、`reset`、`flush`、`diag`（含 `--compare` 与 `--ecs`）、`hosts`、`proxy` 子命令。

### 自动更新与自动化发布管道

- 接入 Tauri 官方 `tauri-plugin-updater` 插件，支持静态 `latest.json` 更新清单解析与动态端点调度，国内环境优先经由 [gh-proxy-next](https://gh-proxy.gdpicp.top/) 拉取并保留 GitHub 官方源及便携版 SHA-256 原子替换回落。
- 新增 `.github/workflows/release.yml` 并升级 `ci.yml`：推送 `v*` 标签自动测试全工作区并发布 GUI 便携版、签名 NSIS 安装包（配置签名密钥时）、CLI 二进制、`latest.json` 与 `SHA256SUMS.txt`。

## [v2.2.0] — 2026-12-26

### 内置轻量本地 DNS 代理 (`127.0.0.1:53`)

- 默认关闭、按需启用，在本地监听 UDP + TCP `127.0.0.1:53`，将 DoH / DoT / DoQ 上游桥接给全系统应用。
- 实现五阶段处理流水线：静态拦截（`0.0.0.0` / `NXDOMAIN`）+ Hosts 覆写 → 乐观内存缓存（动态扣减 TTL + Stale-While-Revalidate 后台去重刷新）→ 规则 / 内网 DHCP / 国内外分流 → Hedged Request 并发竞速（默认 40ms）→ 2000 条环形缓冲与 180ms 节流推送。
- 前端新增「本地代理」工作台，使用 `@tanstack/react-virtual` 渲染虚拟滚动实时查询日志，支持关键词与状态筛选、暂停滚动及每行一键「屏蔽」与「分流」，配置修改实时热更新。
- 强制三重防断网护栏：Win32 `GetExtendedUdpTable` / `GetExtendedTcpTable` 53 端口占用与常见代理进程识别、切换网卡前强制自检、托盘退出 / `RunEvent::Exit` / Win32 关机消息（`WM_QUERYENDSESSION` / `WM_ENDSESSION`）自动还原与崩溃锁（`proxy_active.lock`）启动恢复横幅。

## [v2.1.0] — 2026-12-26

### Hosts 分组治理工作台

- 新增「Hosts 管理」工作台，采用左侧分组轨道 + 右侧带行号与实时语法高亮编辑器，支持本地分组与远程订阅分组（ETag / If-Modified-Since 增量更新，GitHub 地址自动经由 `gh-proxy-next` 加速拉取）。
- 支持分组优先级上下排序、跨分组重复域名冲突检测与赢家高亮，并在「解析诊断」页面自动联动提示本机 Hosts 接管状态与一键跳转对应分组。
- 原子化安全写入系统 `hosts`：仅更新受管区块（`# >>> RustDNS Managed Start/End`），完整保留 Docker Desktop / WSL 等第三方区段；首次写入前自动备份原始文件 `hosts.rustdns.orig`，支持一键还原并自动处理只读属性与杀软占用重试。

## [v2.0.0] — 2026-12-26

### 网络自动切换

- 支持按 Wi-Fi 名称、接入点 BSSID、网关 MAC、DNS 后缀或网卡名称匹配规则，自动应用 DNS 预设或恢复 DHCP。
- 网络变动后等待 1.5 秒再匹配，减少重复切换。可在 VPN 或 TUN 活跃时跳过规则，普通权限下仅提示。
- 支持使用已有的本地 DNS 代理。确认 `127.0.0.1:53` 能解析域名后才切换 IPv4。

### DNS 配置与诊断

- Windows 10 版本 2004 及以上优先使用原生接口写入 DNS。双栈配置中 IPv6 写入失败时，程序会尝试恢复原 IPv4 配置。
- 支持 DoT、DoQ 测速，以及中文域名查询、PTR 反查和 ECS 子网模拟。

### 关于与在线更新

- 新增「关于」页面，可查看版本、访问仓库、反馈问题和检查更新。
- 自动模式优先使用系统代理或沿用 TUN 路由。两者均未启用时，通过 Cloudflare 或 IPinfo 判断出口地区。中国大陆 IP 默认使用 [gh-proxy-next](https://gh-proxy.gdpicp.top/)，也可手动选择 GitHub 或指定 HTTPS 加速站。
- 下载后和安装前均核对 GitHub 官方 SHA-256，支持原位替换并重启。使用加速站时仍需访问 GitHub API 获取版本和校验信息。

## [v1.0.0] — 2026-12-26

### Highlights
- Complete rewrite of `dgdns` from Python/Tkinter into a high-performance **Rust + Tauri 2** Windows desktop utility.
- Pure-Rust **RFC 1035** DNS wire protocol encoder/decoder (supporting `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, compression pointers, loop protection, and TXID validation) plus **UDP**, **TCP**, and **DoH (RFC 8484)** async clients.
- Native Win32 network adapter inspection via `GetAdaptersAddresses`, OS-locale-independent DHCP/static detection via Windows Registry, native `DnsFlushResolverCache`, Windows 11 DoH template support, and on-demand UAC elevation.
- High-concurrency Tokio benchmark engine with real-time progress streaming, cancellation, latency/jitter/loss statistics, and persistent result caching.
- Expanded 40-resolver built-in catalog (domestic public, global public, nationwide ISP backbones, IPv6 public, DoH) plus custom preset management, JSON import/export, and automatic pre-change DNS snapshots with one-click rollback.
- Built-in DNS Lookup & multi-resolver hijack comparison tool.
- Modern Framed Sheet UI with offline bundled IBM Plex fonts, light/dark themes, bilingual Chinese/English support, system tray integration, and keyboard shortcuts.
