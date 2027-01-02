# WFP Firewall 2.0, Focus Mode 2.0, WinMTR Pro & Platform Extensions (v4.7.0) / 防火墙 2.0、专注模式 2.0、WinMTR Pro 与平台扩展

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

> Every capability on this page lives cleanly inside **Pro Mode** (`专业模式`) and strictly obeys RustDNS's **on-demand mounting discipline (Gate 1)**: disabled modules allocate **0 RAM**, spawn **0 background threads**, and register **0 OS hooks**.

### 1. Independent Driverless WFP App Firewall 2.0 (`crates/rustdns-wfp`, `firewall.rs`)
Decoupled from the DNS proxy in its own Cargo crate with **zero kernel drivers**:
- **Hard Safety Redline (`FWPM_SESSION_FLAG_DYNAMIC`)**: Opens every filter session via Win32 `FwpmEngineOpen0` with `FWPM_SESSION_FLAG_DYNAMIC`. On exit, crash, or `taskkill /F`, Windows kernel revokes all temporary filters within milliseconds — **eliminating permanent offline lockouts** (independently verified by `crates/rustdns-wfp/examples/wfp_recovery.rs`).
- **Timed Outbound Blocks & Auto-Release on Process Exit (v4.7.0)**: Pick **Temporary Block `5 / 30 / 60 min`** or **Auto-Release When Process Exits** from the rule bar or any live TCP connection row. A lightweight expiry timer thread starts strictly on demand and exits immediately when no timed/exit rules remain (`0` idle threads).
- **Read-Only Rule Impact Preview Without Admin (v4.7.0)**: Even in non-elevated Read-Only Observation Mode, click **Read-Only Preview** (or **Preview** on any connection row) to inspect exact WFP prefix count, live active TCP connections for that app, and affected endpoint samples before elevating or committing.
- **App-Grouped Rules, Batch Controls & 1-Click Undo (v4.7.0)**: Groups outbound rules by executable showing real WFP enforcement status and expiry countdowns; supports multi-select **Batch Enable / Disable / Delete** plus **Undo Last Change**.
- **Per-App Network Timeline & Honest Evidence Levels (v4.7.0)**: Click **Timeline** on any app or rule to inspect its enforced rules, live TCP connections, and recent local DNS records. Explicitly distinguishes **Confirmed Rule Hit**, **Confirmed DNS Evidence**, and **Missing DNS Evidence** (never mislabeling missing DNS evidence as confirmed bypass), and clearly notes Windows TCP table snapshot limits for ultra-short TCP flows and stateless UDP traffic.
- **Offline GeoIP + ASN Audit, Kill Switch & Bare-IP Blocking**: Embedded DB-IP Lite (`country.mmdb.gz` + `asn.mmdb.gz`, CC BY 4.0) synced into **App Profiles**, single-app `*` Kill Switch, up to 4,096 prefixes per country/ASN rule, bare-IP complement-range blocking, and unsigned new-app first-connect prompts.

![WFP App Firewall 2.0 (v4.7.0) — Read-only GeoIP/ASN audit, timed/exit rule selector, read-only preview & honest DNS evidence labels](images/firewall.png)

### 2. Focus Mode 2.0 & Driverless WinMTR Pro (`crates/rustdns-netdiag`, `links.rs`)
Engineered inside the independent zero-driver `rustdns-netdiag` crate under **Pro Mode → Link Tools (`链路工具`)**:

#### A. Process-Aware Game & Meeting Focus Mode 2.0 (v4.7.0)
- **6 Curated Presets + Custom Scene**: One-click **Steam Gaming**, **Tencent Gaming** (properly handling spaced `.exe` names such as `league of legends.exe`), **Discord Voice**, **Tencent Meeting**, **Zoom Meeting**, and **Live Streaming** (OBS / Bilibili Live / Douyu / Huya), plus collapsible **Custom Scene** editing.
- **4-Stage Honest Effectiveness Counters**: When armed with Local Proxy running, real-time counters strictly break down:
  1. **Domain Matched** (queries hitting accelerated domains)
  2. **Probed** (queries actually triggering multi-IP latency probes)
  3. **Selected** (queries yielding a valid fastest-IP ranking)
  4. **IP Order Changed** (queries where returned IP ordering actually changed)
  - Also tracks focus duration, background queries deferred, telemetry/updater domains suppressed, and local DNS latency delta — explicitly clarifying that latency reflects **local DNS resolution time** (measure in-game or voice RTT via WinMTR or in-game HUD).
- **Automatic Session End Reports & Zero-Residue Auto-Revert**: Policies live strictly in an ephemeral lock-free `ArcSwapOption<Boost>` overlay. On process exit, manual stop, or app shutdown, RustDNS atomically settles and appends a **Session End Report** (`%APPDATA%\RustDNS\focus_reports.json`, keeping up to 30 reports) and restores normal routing 100%.

![Focus Mode 2.0 (v4.7.0) — 6 independent presets, telemetry suppression toggle, 4-stage counters & automatic session end reports](images/links-focus.png)

#### B. Driverless WinMTR Pro — IPv4 / IPv6 Dual-Stack & ICMP Rate-Limit Hints (v4.6.0)
- **Pure Rust Win32 `IcmpSendEcho2` (IPv4) & `Icmp6SendEcho2` (IPv6)**: Zero Npcap, zero kernel drivers; supports **IPv4**, **IPv6**, or **IPv4 + IPv6 Dual-Stack Comparison**, multi-target comma-separated tracing (2–3 targets), and continuous / `5, 10, 20` round / `30s` time limits.
- **Per-Hop Sparklines, Route Changes & ICMP Rate-Limit Detection**: Shares Firewall's single lazy releasable GeoIP/ASN database to label Country + `ASxxxx`; renders mini latency trend sparklines and route-change counters per hop; intelligently tags intermediate hops showing loss while downstream hops and the destination remain healthy (`<= 5%` loss) with **`ICMP Rate-Limit`** so you don't mistake router control-plane throttling for real packet loss.
- **SQLite Snapshot Diff & Multi-Format Export**: Save traces to `fault_center.db` and compare historical snapshots (highlighting changed hop IPs and `±ms` latency deltas); export directly to **Markdown, CSV, JSON, or standalone HTML**. Also launchable in 1 click from Local Proxy live logs or Site Doctor 2.0.

![Driverless WinMTR Pro (v4.7.0) — Live Win32 IcmpSendEcho2 hops, AS4134 labels, per-hop sparklines & intelligent ICMP rate-limit detection](images/links-mtr.png)

#### C. Network Stack Health: Bufferbloat, Native Win32 `SendARP` Guard & Binary-Search PMTU
- **Bufferbloat Test**: Compares unloaded baseline TCP RTT against 4 concurrent downlink streams (Aliyun CN mirror or Cloudflare Global), outputting Grade `A+`–`F`, Idle/Loaded Median & P95, inflation `+ms`, and Mbps with instant cancellation.
- **Native Win32 `SendARP` Gateway MAC Jump Monitor**: Polls every 10s only when enabled (`0` PowerShell processes), logs jump history, and provides explicit **Confirm & Trust New MAC**.
- **Binary-Search PMTU & Snapshot NIC Tuning**: DF-bit IPv4 probes binary-search exact path MTU on `IP_PACKET_TOO_BIG` (e.g., PPPoE `1492 B`); collapsible NIC tuning snapshots `%APPDATA%\RustDNS\adapter-<GUID>.json` before any admin write.

![Network Stack Health v4.7.0 — Bufferbloat, Win32 SendARP Gateway Guard & binary-search PMTU discovery](images/links-health.png)

### 3. Threat Intelligence, Behavior Baseline & Local MCP (`威胁与行为`)
- Zero-privacy-upload local matching against HaGeZi TIF Mini, IPsum 5, and Spamhaus ASN-DROP (8h auto-sync, optional admin auto-blocking).
- 7–30 day SQLite per-process behavior baselines flagging sudden new countries, ASNs, ports, or query bursts.
- Built-in local stdio **MCP Server (`rustdns mcp`)** exposing `query_logs`, `process_profiles`, `compare_dns`, and `mtr` for AI coding assistants.

### 4. Platform Extensions (`平台扩展`): Rhai Hooks, E2EE Sync & Community Templates
![Platform Extensions — Sandboxed Rhai Hooks, Zero-Knowledge E2EE Sync & Community Templates](images/platform.png)

- **Sandboxed Rhai Script Hooks**: Pre-request (`on_request(ctx)`) and post-response (`on_response(ctx)`) hooks with 5,000-op DoS breaker, zero hot-path overhead (`ArcSwapOption`) when disabled, starter recipes, and microsecond dry-run tester.
- **Zero-Knowledge E2EE Config Sync**: `gzip` → `PBKDF2-HMAC-SHA256 (210,000 iters)` → `AES-256-GCM` over **WebDAV**, **Git Contents API (GitHub/Gitea)**, and **S3-Compatible Storage (Cloudflare R2 / AWS S3 / MinIO)** with **Windows DPAPI** credential protection, diff preview, and local restore points.
- **Sanitized Community Templates (`rustdns-share-v1`) & 5-Step Safe Rollback Drill**: Auto-strips intranet Hosts, private presets, Wi-Fi SSID/MAC, and all tokens with a Redaction Audit Report. Submit via PR to [`templates/community/`](https://github.com/4KAForever11/rust-dns-tool/tree/main/templates/community) or a `[Template]` Issue.

---

## 🇨🇳 简体中文

> 本页全部能力均收口在 **专业模式** 中，并严格遵守 **模块按需挂载红线**：未开启时 0 内存占用、0 后台线程、不挂任何系统钩子。

---

## 1. 独立用户态 WFP 进程防火墙 2.0（`crates/rustdns-wfp`，v4.7.0 全面升级）

![WFP 进程防火墙 2.0（v4.7.0 实机）— 只读观察模式、离线 GeoIP/ASN、限时/退出解除下拉、只读影响预览与诚实 DNS 证据标注](images/firewall.png)

### 1.1 硬安全红线：`FWPM_SESSION_FLAG_DYNAMIC` 绝不断网锁死
- 独立于 DNS 代理的纯用户态 Windows Filtering Platform Crate，**零内核驱动**。
- 强制开启 **`FWPM_SESSION_FLAG_DYNAMIC`** 动态会话：只要 RustDNS 退出、崩溃或被 `taskkill /F` 强杀，Windows 内核会在毫秒级自动回收全部拦截规则（配套独立崩溃自愈测试程序 `crates/rustdns-wfp/examples/wfp_recovery.rs`）。

### 1.2 v4.7.0 四大体验升级
1. **临时禁网与进程退出自动解除**：
   - 在顶部规则栏或任意外联行的 **「限制 / 选入」** 下拉框中，支持一键选择 **临时禁网 `5 分钟 / 30 分钟 / 60 分钟`** 或 **进程退出后自动解除**，适合临时禁止某软件后台上传或偷跑更新。
   - 后台轻量到期监测线程**仅在存在此类规则时按需启动**，规则到期或清空后立即退出（日常 0 常驻线程）。
2. **只读观察模式下的规则影响范围预览（免管理员权限）**：
   - 无需 UAC 提权、不改动任何 WFP 状态，点击 **「只读预览影响」** 或外联行旁的 **「预览」**，即可提前查看该规则将展开的 WFP 网段数、目标程序当前活跃 TCP 连接数与将受影响的端点样本，确认无误再提权下发。
3. **按应用分组展示 + 批量操作 + 一键撤销**：
   - 出站规则按可执行文件自动分组，直观展示每条规则的 **真实 WFP 生效状态** 与限时倒计时。
   - 支持勾选多条规则执行 **批量启用 / 批量停用 / 批量删除**；任意误操作均可通过右上角 **「撤销最近修改」** 一键回退。
4. **应用联网历史时间轴与诚实证据分级**：
   - 点击任意软件或规则旁的 **「时间轴」**，即可串联查看其生效规则、实时 TCP 外联与近期本地 DNS 解析记录。
   - **严格区分三类证据状态**：**「已确认规则命中」**、**「DNS 证据已确认」** 与 **「缺少 DNS 证据」**（绝不把“未匹配到代理 DNS 记录”草率误判为“确认绕过”）；界面并明确提示 TCP 连接表轮询对极短连接与无状态 UDP 流量的观测局限。

### 1.3 三层核心防御
- **只读 GeoIP + ASN 外联审计**：内置离线 DB-IP Lite（`country.mmdb.gz` + `asn.mmdb.gz`），同步接入 [应用画像](Process-Attribution-and-Apps)。
- **单进程一键断网 & 裸 IP 直连拦截**：支持整程序阻断（`*`）、按 IP / 国家代码 / `AS` 号阻断（单条上限 4,096 网段），以及仅放行回环与近 10 分钟经本地代理解析 IP 的 **裸 IP 补集拦截**。
- **未签名新程序外联提醒**：发现未签名程序发起外联时支持「仅本次放行」「始终允许」或「拦截」。

---

## 2. 独立无驱动链路工作台（`crates/rustdns-netdiag`）

所有能力收口在 **专业模式 → 链路工具** 的三个标签页中：

### 2.1 进程感知游戏 / 会议专注模式 2.0（v4.7.0 升级）

![专注模式 2.0（v4.7.0 实机）— 6 大独立场景预设、后台更新/遥测压制与默认折叠明细](images/links-focus.png)

- **6 大一键预设场景 + 自定义场景**（已完整修复含空格进程名如 `league of legends.exe` 的识别）：
  - **Steam 游戏模式**（8 进程）、**腾讯游戏模式**（8 进程）、**Discord 语音模式**（3 进程）、**腾讯会议模式**（4 进程）、**Zoom 会议模式**（3 进程）、**直播推流模式**（OBS/B 站/斗鱼/虎牙，5 进程），另保留默认折叠的 **自定义场景**。
- **4 阶段诚实实效统计**：开启监听并配合本地代理工作后，实时面板拆分为 4 个透明指标：
  1. **域名匹配**（命中加速域名的查询数）
  2. **发起探测**（实际触发多 IP 延迟探测的次数）
  3. **成功优选**（获得有效最速 IP 排序的次数）
  4. **改变 IP 顺序**（实际调整了返回 IP 顺序的次数）
  - 同步统计专注持续时长、后台查询延后数、12 个系统更新/遥测域名压制数（游戏白名单与内网永久豁免）及本机 DNS 平均延迟变化，并诚实注明 *“延迟仅统计本机 DNS 解析耗时，游戏或语音服务器真实 RTT 请以 WinMTR 或游戏内显示为准”*。
- **会话结束报告 & 无痕自动还原**：策略驻留无锁 `ArcSwapOption<Boost>` 内存叠加层，不改写持久化配置；目标进程退出、手动停止或软件退出时，先自动结算并原子保存 **专注模式结束报告**（`%APPDATA%\RustDNS\focus_reports.json`，最多保留 30 条）再 100% 恢复原策略。

### 2.2 纯 Rust 无驱动路由追踪 Pro — WinMTR IPv4 / IPv6（v4.6.0 升级）

![无驱动 WinMTR Pro（v4.7.0 实机）— Win32 IcmpSendEcho2 逐跳追踪、AS4134 运营商、每跳延迟折线图与中间节点 ICMP 限速智能识别](images/links-mtr.png)

- **双栈无驱动引擎**：直接调用 Win32 **`IcmpSendEcho2`（IPv4）** 与 **`Icmp6SendEcho2`（IPv6）**，**零 Npcap、零内核驱动**；协议下拉支持 **IPv4 / IPv6 / IPv4+IPv6 双栈对比**，支持逗号输入 2–3 个目标并发追踪并快速切换，可选持续追踪、`5 / 10 / 20` 轮或 `限时 30 秒`。
- **共享 GeoIP/ASN、每跳迷你折线图与中间跳 ICMP 限速识别**：
  - 复用防火墙同一份可释放 GeoIP/ASN 索引（杜绝内存双份常驻），每跳渲染 **延迟趋势迷你折线图** 与路由跳变计数。
  - **智能排除误判**：当中间路由器出现丢包或超时，但下游与终点保持稳定低丢包（`≤ 5%`）时，顶部智能分析栏与对应跳数自动标注 **`ICMP限速`**，避免把控制平面限速误判为真实业务丢包。
- **SQLite 快照历史对比 & 四格式导出**：点击 **「保存快照」** 落盘至 `fault_center.db`，点击 **「历史路由对比」** 直观比对不同时间段的跳数 IP 变更与 `±ms` 延迟变化；支持一键导出 **Markdown / CSV / JSON / 离线 HTML**。亦可在本地代理日志或 [网站诊断 2.0](Fault-Center-and-Monitoring) 一键带入域名发起追踪。

### 2.3 网络栈体检与守护：Bufferbloat、Win32 `SendARP` 与二分法 PMTU

![网络栈体检与守护 v4.7.0 实机 — Bufferbloat、Win32 SendARP 网关基线守护与二分法 PMTU](images/links-health.png)

- **Bufferbloat 缓冲膨胀测试**：对比空载基准与 4 路并发下行满载延迟，输出 `A+`～`F` 评级、中位/P95 延迟膨胀值与下行 Mbps，支持随时取消。
- **原生 Win32 `SendARP` 网关 MAC 跳变守护**：开启后每 10 秒直接调用 `SendARP`（零 PowerShell，关闭即停），发现网关 MAC 变化持续告警并记录跳变历史，支持 **「确认并信任新 MAC」**。
- **二分法 PMTU 与快照式网卡调优**：发送 DF 位探测包并在 `IP_PACKET_TOO_BIG` 时自动二分定位精确有效 MTU（如 PPPoE `1492 B`）；底层网卡调优项默认折叠，修改前自动落盘 `adapter-<GUID>.json` 快照支持一键还原。

---

## 3. 开源威胁情报、进程行为基线与本地 MCP（`威胁与行为`）
- 零隐私上传本地比对 HaGeZi TIF Mini / IPsum 5 / Spamhaus ASN-DROP（8 小时自动更新，支持按需提权自动拦截）。
- 基于 SQLite 7–30 天历史建立每进程联网画像，自动识别陌生国家、陌生 ASN、新端口与查询突发漂移。
- 内置 `rustdns mcp`（stdio）让本地 AI 编程助手直接调用本机实时日志、进程画像、多节点 DNS 对比与 MTR 排障。

---

## 4. 平台扩展与多机协同（`平台扩展`）
- **Rhai 沙盒脚本钩子**：请求前 `on_request(ctx)` 与响应后 `on_response(ctx)` 钩子，硬限 5,000 步防死循环，关闭时热路径零开销，内置示例脚本与微秒级试运行。
- **零知识端到端加密同步**：本地 Gzip + `PBKDF2-HMAC-SHA256 (210,000 次)` + `AES-256-GCM` 同步至 **WebDAV / Git（GitHub/Gitea API）/ S3 兼容存储（Cloudflare R2 / MinIO / S3）**；本机凭据经 **Windows DPAPI** 保护，拉取前可预览差异并自动创建本地还原点。
- **一键脱敏社区模板投稿（`rustdns-share-v1`）与 5 步安全回滚演练**：点击「生成脱敏分享包」自动剔除内网 Hosts、私有预设、Wi-Fi SSID/MAC 与所有密钥并输出脱敏审计报告；欢迎通过 PR 提交至 [`templates/community/`](https://github.com/4KAForever11/rust-dns-tool/tree/main/templates/community) 或新建 `[Template]` Issue 投稿。
