# WFP Firewall, Driverless WinMTR, Focus Mode, Risk & Platform Extensions (v4.3.0) / 防火墙、无驱动 MTR、专注模式、风控与平台扩展

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

> All modules on this page live inside **Pro Mode** (`专业模式`) and strictly follow RustDNS's **on-demand mounting discipline**: disabled modules allocate **0 RAM**, spawn **0 background threads**, and register **0 OS hooks**.

### 1. Independent Driverless WFP App Firewall (`crates/rustdns-wfp`)
Refactored in v4.3.0 into a completely decoupled workspace crate (`crates/rustdns-wfp`) with zero coupling to the DNS proxy:
- **Hard Safety Redline (`FWPM_SESSION_FLAG_DYNAMIC`)**: Opens every filter session via Win32 `FwpmEngineOpen0` with `FWPM_SESSION_FLAG_DYNAMIC`. If RustDNS exits, crashes, or is force-killed (`taskkill /F`), the Windows kernel automatically revokes every filter within milliseconds — **eliminating permanent disconnect lockouts** (independently verified by `crates/rustdns-wfp/examples/wfp_recovery.rs`).
- **Step 1 — Read-Only GeoIP + ASN Outbound Audit**: Works even without admin privileges or running the local DNS proxy. Uses embedded offline DB-IP Lite (`country.mmdb.gz` + `asn.mmdb.gz`, CC BY 4.0) to display every active TCP endpoint's **Country + ASN + Operator**, synced directly into **App Profiles**.
- **Step 2 — Single-App Kill Switch & Bare-IP Blocking**: Block all outbound IPv4/IPv6 for any executable (`*`), block by specific IP / 2-letter Country code / `ASxxxx` (up to 4,096 prefixes per atomic transaction), or enable **Bare-IP Blocking** (complement-range dynamic session that only allows loopback + IPs recently resolved via Local Proxy for that executable).
- **Step 3 — Unsigned New-App First-Connect Prompts**: Flags unsigned executables making outbound connections and lets you Allow Once, Always Allow, or Block via WFP.

![WFP App Firewall v4.3.0 — Read-only GeoIP/ASN outbound audit, dynamic rules & DB-IP attribution](images/firewall.png)

### 2. Independent Driverless Network Diagnostics (`crates/rustdns-netdiag`)
Extracted in v4.3.0 into a dedicated zero-driver workspace crate (`crates/rustdns-netdiag`) covering three major capabilities inside **Pro Mode → Link Tools (`链路工具`)**:

#### A. Pure Rust Driverless WinMTR (`IcmpSendEcho2`) & Binary-Search PMTU
- Uses Win32 `IcmpSendEcho2` with incrementing TTLs (`1..=30`, parallel 4-hop batches) — **zero Npcap, zero kernel drivers**.
- Shares Firewall's single lazy releasable GeoIP/ASN database (no duplicate or permanent MMDB allocation in RAM) to annotate every hop with **Country ISO badge + `ASxxxx` ISP organization**.
- Displays per-hop Sent, color-coded Loss %, Min, Avg (with relative micro-bar), Max, and Jitter; resets hop stats cleanly on route changes; exports full **Markdown MTR reports** with 1 click.
- **Live Log Integration**: Right-click any slow domain (or click the inline **Trace** button on `>100ms` rows) in **Local Proxy → Live Query Log** to jump directly into WinMTR for that domain or resolved IPv4.
- **Binary-Search PMTU Discovery**: Sends DF-bit IPv4 ICMP probes (`32B` → `1472B` → `1252B`); if a router replies `IP_PACKET_TOO_BIG (11009)`, automatically binary-searches the exact effective path MTU (e.g., PPPoE `1492 B`) without altering NIC settings.

![Driverless WinMTR v4.3.0 — Live Win32 IcmpSendEcho2 hops, ASN/Country labels & micro-bars](images/links-mtr.png)

#### B. Process-Aware Game & Video Meeting Focus Mode
- Ships curated one-click presets: **Competitive Gaming** (Valorant, CS2, Dota 2, LoL, Apex, PUBG, Overwatch, Genshin, Star Rail, etc.) and **Video Meeting Focus** (Tencent Meeting, Zoom, Teams, Feishu/Lark, DingTalk, Discord, OBS), plus full **Custom Scene** editing (collapsed by default to keep the UI clean).
- When a whitelisted `.exe` is detected (polled every 2s only while armed; 0 threads when off) and Local Proxy is running:
  - Switches whitelisted domains into **`StrictRace`** fastest-IP racing and selects the lowest-jitter zero-loss upstream from benchmark history.
  - **Automatically suppresses background OS/driver updater & telemetry domains** (`download.windowsupdate.com`, `telemetry.microsoft.com`, `telemetry.nvidia.com`, `update.googleapis.com`, etc.) with fast local blocking (intranet and whitelisted game/meeting domains are permanently immune) and gently defers background updater processes (`tiworker.exe`, `onedrive.exe`, etc.) by 250 ms.
  - Displays live **StrictRace Hits**, **Telemetry Suppressed**, and **Background Deferred** counters.
  - **100% Zero-Residue Auto-Revert**: Stored purely in a lock-free ephemeral `ArcSwapOption<Boost>` overlay — exiting the game/meeting or closing RustDNS instantly restores normal behavior without rewriting saved configs.

![Game & Meeting Focus Mode v4.3.0 — One-click presets, telemetry suppression toggle & zero-residue overlay](images/links-focus.png)

#### C. Network Stack Health: Bufferbloat, Native Win32 `SendARP` Guard & NIC Tuning
- **Bufferbloat Test (Unloaded vs. Loaded)**: Compares unloaded baseline TCP latency against 4 concurrent downlink streams (Domestic Aliyun Mirror or Global Cloudflare, up to ~64 MiB), reporting **Grade `A+`–`F`**, **Idle/Loaded Median & P95**, **Inflation delta (`+ms`)**, and **Downlink Mbps**, with instant cancellation.
- **LAN ARP Gateway MAC Jump Monitor**: On-demand native Win32 **`SendARP`** probe every 10 seconds (zero PowerShell). Persistently alerts on gateway MAC changes, records timestamped jump history, and provides an explicit **Confirm & Trust New MAC** button (plus Reset Baseline).
- **NIC Low-Level Stack Inspection & Snapshot Tuning**: Collapsible expert panel checking IPv4 equal-metric default route conflicts, NIC MTU, Energy Efficient Ethernet (EEE), and Interrupt Moderation; automatically writes `%APPDATA%\RustDNS\adapter-<GUID>.json` snapshot before any admin change and supports 1-click restore.

![Network Stack Health v4.3.0 — Bufferbloat, Win32 SendARP Gateway Guard & live 1492 B PMTU detection](images/links-health.png)

### 3. Threat Intelligence, Behavior Baseline & Local MCP (`威胁与行为`)
- Zero-privacy-upload local matching against HaGeZi TIF Mini, IPsum 5, and Spamhaus ASN-DROP (8h auto-sync, optional admin auto-blocking).
- 7–30 day SQLite per-process behavior baselines flagging sudden new countries, ASNs, ports, or query bursts.
- Built-in local stdio **MCP Server (`rustdns mcp`)** exposing `query_logs`, `process_profiles`, `compare_dns`, and `mtr` for AI coding assistants.

### 4. Platform Extensions (`平台扩展`): Rhai Hooks, E2EE Sync & Community Templates
![Platform Extensions — Sandboxed Rhai Hooks, Zero-Knowledge E2EE Sync & Community Templates](images/platform.png)

- **Sandboxed Rhai Script Hooks**: Pre-request (`on_request(ctx)`) and post-response (`on_response(ctx)`) hooks with 5,000-op DoS breaker, zero hot-path overhead (`ArcSwapOption`) when disabled, 3 starter recipes, and a microsecond Sandbox Dry-Run tester.
- **Zero-Knowledge E2EE Config Sync**: `gzip` → `PBKDF2-HMAC-SHA256 (210,000 iters)` → `AES-256-GCM` over **WebDAV**, **Git Contents API (GitHub/Gitea)**, and **S3-Compatible Storage (Cloudflare R2 / AWS S3 / MinIO)** with **Windows DPAPI** local credential protection, diff previews, and automatic local restore points.
- **Sanitized Community Template Sharing (`rustdns-share-v1`) & 5-Step Safe Rollback Drill**: Automatically strips intranet Hosts, private presets, Wi-Fi SSID/MAC rules, and all Webhook/Bark/Sync tokens with a full Redaction Audit Report. Submit templates via PR to [`templates/community/`](https://github.com/4KAForever11/rust-dns-tool/tree/main/templates/community) or via a `[Template]` GitHub Issue.

---

## 🇨🇳 简体中文

> 本页全部能力均收口在 **专业模式** 中，并严格执行 **按需加载与资源预算红线**：未开启时 0 内存占用、0 后台线程、不挂任何系统钩子。

### 1. 独立用户态 WFP 进程防火墙（`crates/rustdns-wfp`）

v4.3.0 将进程防火墙完全抽离为独立 Crate（`crates/rustdns-wfp`），与 DNS 代理零耦合：

![WFP 进程防火墙 v4.3.0 实机演示 — 只读 GeoIP/ASN 外联审计、动态出站规则与 DB-IP 本地库](images/firewall.png)

- **核心安全红线（`FWPM_SESSION_FLAG_DYNAMIC`）**：调用 `FwpmEngineOpen0` 强制开启系统级动态会话。一旦 RustDNS 退出、崩溃或被 `taskkill /F` 强杀，Windows 内核会瞬间自动撤销全部防火墙规则，**绝不出现锁死用户断网的恶性事故**（配套独立崩溃自愈验证程序 `crates/rustdns-wfp/examples/wfp_recovery.rs`）。
- **第一层 · 只读外联审计（无需管理员权限）**：基于内置离线 DB-IP Lite 库（`country.mmdb.gz` + `asn.mmdb.gz`）实时展示每个活动进程外联 TCP 端点的 **国家 + ASN + 运营商**，并同步接入「应用画像」页面。
- **第二层 · 单进程一键断网与裸 IP 出站拦截**：支持按单个 `.exe` 路径全阻断（`*`）、按单个 IP / 两位国家代码 / `AS` 编号原子阻断（单条上限 4,096 网段防内核压力），以及 **裸 IP 直连拦截**（基于补集网段仅放行回环与近 10 分钟经本地代理解析过的目标 IP，封堵绕过 DNS 硬连裸 IP 的软件）。
- **第三层 · 未签名新程序首次外联弹窗提醒**：发现未签名程序发起外联时右下角温和提醒，支持「仅本次放行」「始终允许」或「提权后拦截」。

---

### 2. 独立无驱动链路诊断引擎（`crates/rustdns-netdiag`）

v4.3.0 新建独立 Crate `crates/rustdns-netdiag`，所有能力集中在 **专业模式 → 链路工具** 的三个标签页中：

#### A. 纯 Rust 无驱动实时路由追踪（WinMTR）与二分法 PMTU
- 利用 Win32 `IcmpSendEcho2` 循环递增 TTL（`1..=30`，4 跳并行批次），**零内核驱动、免安装 Npcap**。
- 与防火墙**共享同一份按需离线 GeoIP/ASN 索引**（杜绝内存双份驻留，可在「偏好设置 → 释放空闲缓存」一键回收），逐跳标注国家代码与 `ASxxxx` 运营商。
- 表格严格采用等宽数字（`tabular-nums`），展示发送包数、语义色丢包率、最小/平均（带相对延迟微进度条）/最差延迟与抖动，路由跳变自动重置该跳统计，并支持 **一键复制 Markdown 路由追踪报告**。
- **实时日志无缝联动**：在「本地代理 → 实时查询日志」中，对任意查询（或 `>100ms` 慢查询行）**点击「追踪」按钮或右键选择「一键路由追踪 (MTR)」**，即可自动跳入本页对该域名或解析出的 IPv4 发起逐跳诊断。

![纯 Rust 无驱动 WinMTR v4.3.0 实机演示 — 实时 Win32 IcmpSendEcho2 逐跳丢包、抖动与 AS4134 运营商标注](images/links-mtr.png)

#### B. 进程感知的游戏 / 视频会议专注模式
- **一键预设、新手友好**：内置 **「竞技游戏加速」**（Valorant、CS2、Dota 2、LoL、Apex、PUBG、守望先锋、三角洲、永劫无间、原神、星铁等 11 款常见客户端）与 **「视频会议专注」**（腾讯会议、Zoom、Teams、飞书、钉钉、Discord、OBS 等 9 款客户端），以及可自由编辑的 **「自定义场景」**（高级进程/域名列表默认折叠，界面清爽不拥挤）。
- **开启监听后的自动联动**（每 2 秒检查一次进程，未开启时 0 后台线程）：
  1. 检测到白名单 `.exe` 启动且本地代理运行中时，自动对加速域名开启 **`StrictRace` 最速 IP 优选**，并按测速历史自动挑选零丢包、低抖动+低延迟最优上游；
  2. **自动压制后台更新器与遥测域名**：勾选后在专注期即时屏蔽 Windows Update、NVIDIA 遥测、Google Update、Edge 更新等后台域名（游戏白名单与内网域名永久豁免），同时对后台更新进程（`tiworker.exe`、`onedrive.exe` 等）施加 250 ms 温柔限让；
  3. 顶部状态栏实时反馈 **优选加速命中 / 遥测更新压制 / 后台延后** 三项无锁计数器；
  4. **无痕自动还原**：策略完全驻留无锁内存叠加层（`ArcSwapOption<Boost>`），不修改用户持久化配置，游戏或会议退出（或关闭 RustDNS）后立即 100% 恢复原状。

![进程感知游戏与会议专注模式 v4.3.0 实机演示 — 一键场景预设、遥测压制开关与折叠明细](images/links-focus.png)

#### C. 网络栈体检与守护：Bufferbloat、Win32 `SendARP` 网关监测、PMTU 与网卡调优
- **Bufferbloat 缓冲膨胀测试（空载 vs 满载）**：支持「国内节点 · 阿里云镜像」与「海外节点 · Cloudflare」，对比空载基准与 4 路并发下行满载下的中位 / P95 延迟增幅，输出 **`A+`～`F` 评级**、膨胀毫秒数与实测下行 Mbps，并支持随时点击 **「取消测试」**。
- **局域网 ARP 网关 MAC 跳变监测**：开启后每 10 秒直接调用原生 Win32 **`SendARP`** 核验默认网关 MAC（不拉起 PowerShell，关闭即停 0 开销）；发生跳变时持续告警并留存带时间戳的跳变历史，确认更换路由器后可点击 **「确认并信任新 MAC」** 更新基线。
- **路径 MTU（PMTU）与黑洞检测**：发送 DF 禁止分片 IPv4 探测包，若上游返回需分片（`11009`）自动二分定位精确有效 MTU（如实测宽带 PPPoE `MTU ≈ 1492 B`）；仅探测不改动本机网卡。
- **网卡底层栈体检与调优**（默认折叠防干扰）：检测等价默认路由冲突、网卡 MTU、节能以太网（EEE）与中断调节，调优前自动落盘 `%APPDATA%\RustDNS\adapter-<GUID>.json` 快照，随时一键还原。

![网络栈体检与守护 v4.3.0 实机演示 — Bufferbloat、Win32 SendARP 网关基线一致与实测 PPPoE 1492 B PMTU](images/links-health.png)

---

### 3. 开源威胁情报、进程行为基线与本地 MCP（`威胁与行为`）
- 零隐私上传本地比对 HaGeZi TIF Mini / IPsum 5 / Spamhaus ASN-DROP（8 小时自动更新，支持按需提权自动拦截）。
- 基于 SQLite 7–30 天历史建立每进程联网画像，自动识别陌生国家、陌生 ASN、新端口与查询突发漂移。
- 内置 `rustdns mcp`（stdio）让本地 AI 编程助手直接调用本机实时日志、进程画像、多节点 DNS 对比与 MTR 排障。

---

### 4. 平台扩展与多机协同（`平台扩展`）
- **Rhai 沙盒脚本钩子**：请求前 `on_request(ctx)` 与响应后 `on_response(ctx)` 钩子，硬限制 5,000 步防死循环，关闭时热路径零开销，内置 3 套示例脚本与微秒级沙盒试运行。
- **零知识端到端加密同步**：本地 Gzip + `PBKDF2-HMAC-SHA256 (210,000 次)` + `AES-256-GCM` 加密同步至 **WebDAV / Git（GitHub/Gitea API）/ S3 兼容存储（Cloudflare R2 / MinIO / S3）**；本机凭据经 **Windows DPAPI** 保护，拉取前可预览差异并自动创建本地还原点。
- **一键脱敏社区模板投稿（`rustdns-share-v1`）与 5 步安全回滚演练**：点击「生成脱敏分享包」自动剔除内网 Hosts、私有预设、Wi-Fi SSID/MAC 与所有密钥并输出脱敏审计报告；支持 PR 提交至 [`templates/community/`](https://github.com/4KAForever11/rust-dns-tool/tree/main/templates/community) 或新建 `[Template]` Issue 投稿。
