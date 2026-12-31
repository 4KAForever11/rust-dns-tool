# Privacy Policy / 隐私政策

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

> **This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.**

### 1. Zero Telemetry & Zero Cloud Accounts
- RustDNS collects **no analytics, no usage telemetry, no crash reports, and no advertising identifiers**.
- All DNS query logs, process profiles, SQLite telemetry histograms, Hosts groups, and Rhai scripts stay strictly on your local Windows machine (`%APPDATA%\RustDNS\`).
- Users can set local SQLite logging to **Stats-Only** or **Disabled**, enable domain masking (`***.example.com`), exclude processes, or purge local history at any time.

### 2. User-Initiated & Optional Network Connections
RustDNS initiates outbound network traffic **only** to perform networking tasks explicitly configured or triggered by the user:

| Feature | Trigger | Destination | Data Sent |
| --- | --- | --- | --- |
| **DNS Benchmark & Diagnostics** | User clicks Benchmark / Lookup / Compare / Health Check / Site Doctor | User-selected DNS resolvers (e.g., AliDNS, DNSPod, Cloudflare, Google, Quad9, custom IPs) | Standard DNS queries for configured test domains |
| **Local DNS Proxy** | Opt-in (disabled by default) | User-selected primary/secondary/global DNS upstreams | Standard DNS queries originating from the user's machine |
| **Built-in WinMTR / Stack Test** | User-initiated in Pro Mode | User-specified target host/IP | Standard ICMP echo / HTTP bandwidth test packets |
| **Update Check** | Background check on startup (read-only metadata) or manual click in About | GitHub Releases API (`api.github.com` / `github.com`) or user-configured mirror (`gh-proxy.gdpicp.top` when auto-selected in CN) | Standard HTTP GET for version manifest only; no personal identifiers |
| **Threat Intel & Ad-Filter Lists** | Opt-in (disabled by default; user enables Monitoring or syncs subscriptions) | Public open-source blocklists (HaGeZi, IPsum, Spamhaus ASN-DROP, or user-added URLs) | Standard HTTP GET to download public lists; **zero domains/IPs/process names are ever uploaded** |
| **E2EE Config Sync** | Opt-in (user explicitly configures backend & clicks Push/Pull) | User's own WebDAV / Git repository / S3-compatible bucket | Locally `gzip` + `PBKDF2-HMAC-SHA256` + `AES-256-GCM` encrypted ciphertext only |
| **Active Alerts & Rhai Webhooks** | Opt-in (user enters personal Webhook / Bark / ServerChan URL) | User-specified endpoint | Alert/event message configured by the user |

### 3. Third-Party Services & Components
When you choose to query public DNS providers, sync against GitHub/WebDAV/S3, or fetch public filter lists, those third-party endpoints can observe your network's source IP address per their respective privacy policies:
- GitHub Privacy Statement: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement
- Cloudflare Privacy Policy (1.1.1.1): https://www.cloudflare.com/privacypolicy/
- DB-IP (Offline bundled Lite MMDB — zero network calls made to DB-IP at runtime): https://db-ip.com/privacy/

---

## 🇨🇳 简体中文

> **除非用户或安装/操作者明确请求，本程序不会向任何其他网络系统传输任何信息。**

### 1. 零遥测、零账号、数据本地留存
- RustDNS **不收集任何使用统计、不上传崩溃日志、不含广告 SDK、无需云端账号**。
- 所有 DNS 查询日志、进程画像、SQLite 统计库、Hosts 分组与 Rhai 脚本均严格保存在您的 Windows 本机（`%APPDATA%\RustDNS\`），并可在软件内随时切换为「仅统计 / 完全关闭」、开启域名脱敏或一键清空。

### 2. 仅在用户主动操作或显式启用时发起的网络连接
- **测速 / 诊断 / 体检 / 代理转发**：仅向您选择或配置的 DNS 上游发送标准 DNS 报文。
- **版本更新检查**：向 GitHub Releases（或自动选择的国内加速镜像 `gh-proxy.gdpicp.top`）发起只读版本清单 GET 请求，不携带任何设备或个人身份信息。
- **威胁情报与广告规则订阅（默认关闭）**：仅下载公开列表并在本机离线比对，**绝不上传您的域名、IP 或进程列表**。
- **端到端加密同步（默认关闭）**：仅向您自行配置的 WebDAV / Git 仓库 / S3 存储上传经本地 `PBKDF2 + AES-256-GCM` 加密的密文；本机凭据经 Windows DPAPI 保护。
- **主动告警与 Rhai Webhook（默认关闭）**：仅在您填写个人接收地址后推送您配置的通知内容。
