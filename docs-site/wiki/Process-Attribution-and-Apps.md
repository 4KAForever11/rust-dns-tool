# ETW Process Attribution & App Profiles / ETW 进程级 DNS 归因与应用画像

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

- **Dual-Path Attribution**: Combines Windows ETW (`Microsoft-Windows-DNS-Client` events `3006/3008/3018/3020`) with Win32 UDP/TCP socket table correlation and Authenticode signature inspection to identify the exact originating executable (Chrome, Edge, Steam, VS Code, etc.) instead of generic `svchost.exe`.
- **Accurate Separation & Reliability**: Separates measured local proxy queries from observed ETW/system-proxy events (no synthetic placeholder latency), displays High/Medium/Low attribution confidence badges, marks newly observed domains with `NEW`, and provides a per-app network timeline.
- **Per-App Policies**: Toggle ad/tracker blocking, prefer fastest-IP SpeedPick, whitelist from Anti-Leak strict lock, or assign a dedicated upstream resolver per executable.
- **Live GeoIP + ASN Outbound Audit (New in v4.3.0)**: Integrates read-only TCP endpoint telemetry directly from `crates/rustdns-wfp`, displaying each process's active external IP, Country, and `ASxxxx` operator without requiring admin elevation or the local DNS proxy.

---

## 🇨🇳 简体中文

传统本地 DNS 代理只能看到 `127.0.0.1:<随机端口>` 发来的查询，或者只能通过 UDP Socket 表看到代理转发层 `svchost.exe`（Windows DNS Client 服务），无法分辨究竟是 `chrome.exe`、`Code.exe` 还是某个静默后台更新程序在请求域名。

RustDNS 引入了 **Windows ETW + Socket 双重进程溯源引擎** 与 **数字签名画像系统**，让你在桌面端清晰掌控每一个应用的 DNS 活动。

![ETW 进程级 DNS 归因与应用画像工作台](images/apps.png)

---

## 1. 三重溯源工作原理（v3.4.1 全面增强）

1. **主通道 — Windows ETW (`Microsoft-Windows-DNS-Client`) 直通归因 + 延迟回填**
   - 当以管理员身份启动本地 DNS 代理时，RustDNS 通过原生 Win32 ETW 订阅 `Microsoft-Windows-DNS-Client` 提供程序（GUID `1c95126e-7eea-49a9-a3fe-a378b03ddb4d`）的事件 `3006`（查询发起）、`3008`（查询完成）、`3018`（Windows `Dnscache` 缓存命中）与 `3020`（查询响应）。
   - 在 `8 秒` 滑动窗口关联 `127.0.0.1:53` / `[::1]:53` 代理日志的同时，支持 **ETW 直通应用画像** 与 **延迟回填**：即便 Windows ETW 缓冲区晚于 UDP 报文刷盘，或者查询由 Windows `Dnscache` 本地缓存直接应答，Steam / Edge / Chrome 等应用也会即时被记录到「应用画像」并自动推送刷新 UI。
2. **双栈 Socket 归因通道 (`AF_INET` + `AF_INET6`)**
   - 本地代理同时监听 IPv4 (`127.0.0.1:53`) 与 IPv6 (`[::1]:53`)，通过 `GetExtendedUdpTable` / `GetExtendedTcpTable`（同时支持 IPv4 与 IPv6 表）即时识别绕过 `Dnscache` 直接连向本地代理的进程。
3. **系统代理连接发现通道（适配 Clash Verge / v2rayN）**
   - 在开启系统代理（如 `127.0.0.1:7897`）时，Chrome / Edge 等浏览器会把 HTTPS 域名直接交给代理端口解析；RustDNS 每 2.5 秒轻量巡检连向本机系统代理端口的活跃进程，标注为 **`经系统代理`**，确保浏览器打开即可被画像识别。

---

## 2. 进程画像与数字签名校验

RustDNS 按 `(PID, 进程创建时间)` 缓存每个识别到的应用元信息（彻底避免 PID 复用串号）：

- **程序名称、产品名称与厂商**：调用 `QueryFullProcessImageNameW` 与 `GetFileVersionInfoW` 提取。
- **真实数字签名验证**：先使用 `WinVerifyTrust` 验证内嵌 Authenticode 签名；对于 Windows 系统原生二进制文件（如 `powershell.exe`、`svchost.exe`，签名存放在系统 `.cat` 目录文件中），自动回退调用 `CryptCATAdmin*` + `WTD_CHOICE_CATALOG` 验证，准确识别 `Microsoft Windows` 官方签名与未签名第三方程序。
- **程序图标提取**：通过 `ExtractIconExW` 自动提取高清晰度图标展示在「应用画像」列表中。
- **GeoIP / ASN 外联端点审计联动（v4.3.0 新增）**：无需启动本地代理或管理员提权，开启 [进程防火墙](Platform-Firewall-Links-and-Risk) 的只读审计后，在「应用画像」页即可直接查看各程序当前连接的远程 IP、国家代码与 `ASxxxx` 运营商归属，一键识别隐藏裸 IP 外联。

![独立 WFP 进程防火墙与离线 GeoIP/ASN 外联审计](images/firewall.png)

---

## 3. 使用示例：为不同应用定制专属 DNS 策略

打开左侧 **「应用画像」** 页面（需先开启本地 DNS 代理产生实时记录），在左侧列表点击任意程序即可在右侧面板配置专属策略（点击保存立即热生效）：

| 场景示例 | 推荐策略配置 | 效果 |
| --- | --- | --- |
| **浏览器 (`chrome.exe` / `msedge.exe`)** | ✅ 开启追踪器拦截 · ✅ 优先最速 IP 优选 | 过滤网页广告追踪域名，并加速视频/图片 CDN 节点选择 |
| **开发工具 (`Code.exe` / `git.exe`)** | 专属上游选择 `Cloudflare DoH` 或 `阿里 DoQ` | 开发环境域名（GitHub / npm / PyPI）走纯净加密上游，不影响其他软件 |
| **Steam / 游戏客户端 (`steamwebhelper.exe`)** | ✅ 开启最速 IP 优选 · 配合代理 `StrictRace` | 下载服与商店自动优选低延迟 CDN 节点 |
| **代理内核 / 虚拟机 (`mihomo.exe` / `wslhost.exe`)** | ✅ 允许防泄漏锁直连白名单 (`allowDirectBypass`) | 开启 [防泄漏严格锁](Security-and-Rule-Engine) 时自动为其放行出站，避免自身代理断网 |
| **未知未签名更新器 (`helper_updater.exe`)** | 查看右侧 Top 域名表 → 一键屏蔽异常上报域名 | 精准定位未签名程序的遥测与外联行为 |

---

## 4. 命令行快速检查任意进程签名

无需启动代理，也可通过 CLI 随时对本机任意 PID 做签名与路径核验：

```powershell
# 查看当前 PowerShell 进程画像（含 Catalog 签名验证）
rustdns apps --pid $PID

# 输出 JSON 供脚本审计
rustdns apps --pid 12345 --json
```
