# WFP Firewall, Link Tools, Behavior Risk & Platform Extensions (v4.0.0) / 防火墙、链路、风控与平台扩展

[English](#-english) · [简体中文](#-简体中文)

![Platform Extensions — Rhai Hooks, E2EE Sync & Templates](images/platform.png)

---

## 🌐 English

> All modules below live inside **Pro Mode** (`专业模式`) and follow RustDNS's strict **lazy-loading resource budget**: disabled modules consume **0 RAM** and register **0 OS hooks**.

### 1. Driverless User-Mode WFP App Firewall (`进程防火墙`)
- Uses native Windows Filtering Platform (`FwpmEngineOpen0`) with **`FWPM_SESSION_FLAG_DYNAMIC`** — no kernel driver or EV cert required, and if RustDNS exits or crashes, the Windows kernel automatically deletes all temporary filters so your network is never locked out.
- **Capabilities**: One-click App Kill Switch, bare-IP connection blocking, unsigned executable outbound alerts, and embedded GeoIP + ASN country/operator blocking.
- **Memory Discipline**: Embedded `country.mmdb.gz` and `asn.mmdb.gz` stay compressed until you scan or add a region/ASN rule, and can be freed anytime via **Settings → Trim Idle Cache** when no rules are active.

### 2. Link Tools, Built-in WinMTR & Network Stack Tuning (`链路工具`)
- **Pure Rust WinMTR**: Uses Win32 `IcmpSendEcho2` with incremental TTL (zero Npcap driver), displaying per-hop packet loss, min/avg/max/jitter, and ISP ASN labels. Right-click any slow query in Local Proxy to launch MTR directly.
- **Process-Aware Boost**: Auto-detects gaming or meeting processes to switch whitelisted domains to `StrictRace` fastest-IP racing and gently defer background updaters; automatically restores on exit.
- **Network Stack Health**: Bufferbloat load test (A+ to F rating), gateway ARP spoof monitoring, and snapshot-backed Windows NIC/stack tuning.

### 3. Threat Intelligence, Behavior Baseline & Local MCP (`威胁与行为`)
- **Zero-Privacy-Upload Feeds**: Periodically syncs public HaGeZi TIF Mini, IPsum 5, and Spamhaus ASN-DROP lists and matches queries/connections strictly locally.
- **Behavior Drift Baseline**: Builds 7–30 day per-process connection/query baselines in local SQLite and flags sudden new countries, ASNs, ports, or query bursts.
- **Local MCP Server (`rustdns mcp`)**: Exposes `query_logs`, `process_profiles`, `compare_dns`, and `mtr` over stdio so AI coding tools can diagnose live Windows network issues directly.

### 4. Platform Extensions (`平台扩展`)

#### A. Sandboxed Rhai Script Hooks
- Expose safe `on_request(ctx)` (pre-query) and `on_response(ctx)` (post-query) hooks in the local DNS proxy pipeline.
- **Safety Caps**: No filesystem/network/process APIs; 5,000-op execution limit kills infinite loops in microseconds; zero hot-path overhead (`ArcSwapOption`) when disabled.
- **Built-in Helpers**: `domain_matches(domain, pattern)`, `hour_in_range(hour, start, end)`, `in_time_range(start, end)`, `has_ip_prefix(ips, prefix)`.
- Includes 3 one-click starter scripts (Night-time DoH routing, Dev 600s TTL extender, Async Webhook alert with 30s dedup) + live **Sandbox Dry-Run** tester.

#### B. Zero-Knowledge End-to-End Encrypted Config Sync
- Syncs custom presets, Hosts groups, Wi-Fi auto-switch rules, app policies, filter rules/subscriptions, Rhai hooks, and portable settings across multiple Windows PCs.
- **Cryptography**: `gzip` → `PBKDF2-HMAC-SHA256 (210,000 iterations)` → `AES-256-GCM` with random 16-byte salt & 12-byte nonce (`rustdns-e2ee-v1`). Remote servers only ever see ciphertext.
- **Supported Backends**:
  - **WebDAV**: Nutstore (坚果云), Nextcloud, Alist, Synology.
  - **Git Repository**: GitHub / Gitea REST Contents API (no local `git` required).
  - **S3-Compatible**: Pure Rust AWS SigV4 supporting Cloudflare R2, AWS S3, MinIO, Aliyun OSS.
- **Local Credential Protection**: Passphrases, passwords, PATs, and S3 secret keys are encrypted at rest with **Windows DPAPI** bound to your Windows user account. Every pull shows a diff preview and creates an automatic local restore point before applying.

#### C. Built-in Templates, Sanitized Sharing & How to Contribute Community Templates
- **3 One-Click Starter Templates**: Gaming Low-Latency (`StrictRace`), Privacy Ad-Block (DoH + ZeroIp + domain masking), and Developer Turbo (geo-split + proxy coexist + optional dev TTL hook).
- **Safe Rollback Drill**: One-click 5-step non-destructive verification testing snapshot round-trip, AES-256-GCM tamper rejection, Rhai DoS breaker, sanitization leak check, and adapter rollback readiness.
- **How to Contribute a Community Template (`rustdns-share-v1`)**:
  1. Go to **Pro Mode → Platform → Templates · Share · Drill → Export Sanitized Share Bundle**.
  2. Fill in a clear title/description and click **Generate Sanitized Share Bundle**.
  3. Verify the **Redaction Audit Report** (intranet Hosts `192.168.x`/`10.x`/`*.local`, private presets, Wi-Fi SSID/MAC rules, and all Webhook/Bark/ServerChan/Sync secrets are automatically stripped).
  4. Save `.json` and submit via **Pull Request** to [`templates/community/`](https://github.com/4KAForever11/rust-dns-tool/tree/main/templates/community) (add a row to `templates/community/README.md`) OR open a **GitHub Issue** titled `[Template] <Name>` with the JSON attached.

---

## 🇨🇳 简体中文

> 以下全部能力均收口在 **专业模式** 中，并严格遵守 **按需加载与资源预算红线**：未开启时 0 内存占用、不挂系统钩子。

### 1. 免驱动用户态 WFP 进程防火墙（`进程防火墙`）
- 基于 Windows 用户态 Filtering Platform（`FwpmEngineOpen0`）并启用 **`FWPM_SESSION_FLAG_DYNAMIC`**，无需内核驱动与 EV 证书；一旦程序退出或异常崩溃，Windows 内核自动清理全部临时规则，杜绝永久断网锁死。
- 支持单软件一键断网、裸 IP 直连拦截、未签名程序首次外联提醒，以及内置 GeoIP/ASN 按国家或运营商拦截。

### 2. 链路工具、内置 WinMTR 与网络栈体检（`链路工具`）
- **免驱动内置 WinMTR**：基于 `IcmpSendEcho2` 实现逐跳丢包、最小/均值/最差延迟与抖动统计，并自动标注每跳运营商 ASN（支持在本地代理实时日志中右键域名一键发起路由追踪）。
- **游戏 / 专注模式联动**：检测指定游戏或会议进程启动后自动切换 `StrictRace` 最速 IP 优选并压制后台更新器，退出后自动恢复。
- **网络栈体检**：缓冲膨胀（Bufferbloat A+~F）测速评级、局域网网关 ARP 欺骗监测与带快照保护的网络栈诊断。

### 3. 开源威胁情报、进程行为基线与本地 MCP（`威胁与行为`）
- 零隐私上传本地比对 HaGeZi TIF Mini / IPsum 5 / Spamhaus ASN-DROP；按 7–30 天 SQLite 历史建立每进程画像并告警陌生国家/ASN/端口或突发流量漂移。
- 内置 `rustdns mcp`（stdio）让本地 AI 编程助手直接查询实时日志、进程画像、多节点 DNS 对比与 MTR。

### 4. 平台扩展与多机协同（`平台扩展`）
- **Rhai 沙盒脚本钩子**：支持代理请求前 `on_request(ctx)`（分流、拦截、NODATA、重定向 IP、按时段切上游）与响应后 `on_response(ctx)`（动态改写 TTL、二次拦截、异步推送 Webhook）；5,000 步硬上限防死循环，关闭时热路径零开销，自带微秒级沙盒试运行面板。
- **零知识端到端加密同步**：本地 Gzip + `PBKDF2-HMAC-SHA256 (210,000 次)` + `AES-256-GCM` 加密上传，支持 **WebDAV / Git 仓库（GitHub/Gitea API）/ S3 兼容存储（Cloudflare R2 / MinIO / S3）**；本机凭据使用 **Windows DPAPI** 保护；拉取前可预览差异并自动创建本地还原点。
- **内置模板、安全回滚演练与社区模板投稿方式**：
  1. 进入 **专业模式 → 平台扩展 → 模板 · 分享 · 演练**，填写标题和简介后点击 **「生成脱敏分享包」**。
  2. 核对 **脱敏审计报告**（确认内网 Hosts、私有预设、Wi-Fi SSID/MAC 规则及所有 Webhook/Bark/Server酱/同步密钥已全部剔除）。
  3. 点击 **「保存 .json」** 后，可通过 **Pull Request** 提交到仓库 [`templates/community/`](https://github.com/4KAForever11/rust-dns-tool/tree/main/templates/community) 目录（并在 `templates/community/README.md` 索引表中登记），或新建标题为 `[Template] 模板名称` 的 **GitHub Issue** 附上 JSON。
  4. 其他用户只需在「导入社区配置分享包」中粘贴 JSON，经校验预览即可一键套用（套用前自动留存本地备份，随时一键还原）。
