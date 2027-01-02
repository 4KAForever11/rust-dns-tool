# Fault Analysis Center, Site Doctor 2.0 & Redacted Reports / 网络故障分析中心、网站诊断 2.0 与脱敏日报

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

Introduced in **v4.6.0** and unified under **Pro Mode → Health & Faults (`体检与排障`)**, the Network Fault Analysis Center gives you end-to-end root-cause diagnostics while staying **100% on demand** (short-lived SQLite WAL connections to `%APPDATA%\RustDNS\fault_center.db`, **0 background polling threads**, **0 RAM when idle**).

### 1. Site Doctor 2.0 & Automatic Before/After Fix Comparison
- **Multi-Source A & AAAA Resolution Matrix**: Compares Windows system DNS, selected NIC DNS, Local Proxy (`127.0.0.1:53`), and public UDP / DoH resolvers side by side. Intranet domains automatically skip explicit public对照 resolvers while keeping system and local proxy paths honest.
- **Multi-IP Dual-Stack `TCP:443` Probing**: Concurrently tests up to 3 resolved targets per address family, strictly distinguishing **"No AAAA record"** from **"IPv6 unreachable / timed out"**.
- **Independent TLS Handshake & HTTP TTFB Inspection**: On the first reachable socket, inspects TLS version (`TLSv1.2` / `TLSv1.3`), cipher suite, leaf certificate `CN`, certificate chain depth, HTTP status code, **First-Byte TTFB (ms)**, and redirect chain.
- **Optional System Proxy vs. Direct Comparison**: Toggle *"Compare System Proxy vs. Direct Path"* to immediately see whether a site fails on direct ISP egress but succeeds through Clash Verge / v2rayN.
- **Before/After Re-Test & WinMTR Handoff**: Running any one-click fix automatically re-runs the exact diagnosis to render a Before/After comparison card (with 1-click Undo for reversible DNS changes), or click **Trace Route in WinMTR** to pass the domain directly into [Driverless WinMTR Pro](Platform-Firewall-Links-and-Risk).

![Site Doctor 2.0 (v4.7.0) — TLSv1.2 cipher/CN, HTTP 200 TTFB 5.2 ms, dual-stack reachability & multi-source DNS comparison](images/site-doctor.png)

### 2. Network Fault Timeline (Short-Lived SQLite WAL)
- Automatically records structured events whenever you switch DNS, roll back snapshots, run Health Check, run Site Doctor 2.0, monitor ARP gateway changes, or run Common Site Monitor.
- Filter across **`24h / 7d / 30d`** and **8 event categories**, with automatic time-window incident grouping (incident count, total anomaly span in seconds, recovery status).
- **Honest Attribution Rule**: When concurrent gateway/alternate-resolver/MTR evidence is absent, RustDNS explicitly labels incidents **"Cause unknown / insufficient evidence to narrow further"** instead of guessing.

![Network Fault Timeline v4.7.0 — Incident grouping, honest insufficient-evidence attribution & Redacted Export](images/fault-timeline.png)

### 3. Common Site Monitor, 24h Quality Daily Report & Sensitive Field Redaction
- **On-Demand Common Site Monitor**: Zero background polling threads. Click **Check All Enabled Sites Now** to concurrently test built-in or custom websites (Baidu, Bilibili, GitHub, Cloudflare, Steam, etc.) for availability %, average DNS ms, average HTTP TTFB ms, and latest status code; failures automatically feed into the Fault Timeline.
- **24h Network Quality Daily Report**: Synthesizes site availability, incident span, and proxy metrics into an **`A+` to `D`** daily grade.
- **Pre-Export Sensitive Field Preview & Redaction**: Before exporting reports (**CSV / JSON / standalone offline HTML**, archived under `%APPDATA%\RustDNS\exports\`), RustDNS scans the payload and displays every detected **domain, IP address, Wi-Fi SSID, and local executable path** so you can selectively redact sensitive fields before sharing in GitHub Issues or support chats.

![Common Site Monitor & 24h Quality Daily Report v4.7.0 — Live availability %, DNS/TTFB averages & Grade B daily summary](images/site-monitor.png)

---

## 🇨🇳 简体中文

> 本中心于 **v4.6.0** 推出，严格遵守 **模块按需挂载** 红线：使用独立的短连接 SQLite WAL 数据库（`%APPDATA%\RustDNS\fault_center.db`），**0 常驻后台轮询线程**，未主动打开或触发检测时不占内存与 CPU；简洁模式保持清爽，仅保留「一键体检」与「网站故障诊断」，完整 4 标签工作台收口于 **专业模式 → 体检与排障**。

---

## 1. 网站打不开诊断助手 2.0（独立拆解 DNS / TCP / TLS / HTTP / 代理对照）

![网站打不开诊断助手 2.0（v4.7.0 实机）— 独立 TLSv1.2 证书/加密套件、HTTP 200 TTFB 5.2 ms、双栈探测与多源 DNS 解析路径](images/site-doctor.png)

进入 **体检与排障 → 网站诊断 2.0**（简洁模式入口为 **「网站故障诊断」**），输入任意域名或完整 URL（内置 `github.com`、`store.steampowered.com`、`www.bilibili.com`、`registry.npmjs.org`、`www.google.com` 快捷芯片），即可获得逐层拆解的精准诊断：

| 诊断层级 | 具体探测内容 | 解决什么排障痛点 |
| --- | --- | --- |
| **1. Hosts 与本地规则检查** | 检查系统受管 Hosts、Acrylic 本地覆写与广告过滤规则是否命中 | 一眼发现被过期 Hosts 或误拦规则接管 |
| **2. 多源 A / AAAA 分源对比** | 同步对比 **Windows 系统、当前网卡 DNS、本地代理、公共 UDP、公共 DoH** 的 A 与 AAAA 记录 | 快速识别本机 DNS 劫持/污染/配置失效；内网域名自动跳过显式公共对照 |
| **3. 多地址双栈 `TCP:443` 探测** | IPv4 与 IPv6 每族最多并发测试 3 个解析地址 | **严格区分「无 AAAA 记录」与「有 AAAA 但 IPv6 不通」**，杜绝误判 |
| **4. 独立 TLS 证书与握手** | 在首条连通连接上展示 TLS 协议版本（`TLSv1.2`/`1.3`）、握手耗时、叶子证书 `CN`、证书链长与加密套件 | 识别 SNI 阻断、中间人假证书或 TLS 重置 |
| **5. 独立 HTTP 首字节 TTFB 与重定向链** | 输出真实 HTTP 状态码（如 `200`/`403`/`5xx`）、首字节 TTFB 耗时（ms）与完整重定向跳转链 | 区分「网络不通」与「网站返回 403/地区限制」 |
| **6. 可选：系统代理 vs 直连对照** | 勾选 **「同时对比系统代理与直连路径」** | 直观对比同一网站走本机直连与走 Clash/v2rayN 系统代理的差异 |
| **7. 修复前后自动复测 & MTR 联动** | 执行一键修复后自动按原条件复测生成 **修复前后对比卡**（支持一键撤销）；链路异常可直接点击 **「前往 WinMTR 追踪路由」** 自动带入目标域名 | 形成“定位 → 修复 → 验证 → 路由深查”完整闭环 |

---

## 2. 网络故障时间轴（按需 SQLite WAL + 诚实未知原则）

![网络故障时间轴 v4.7.0 实机 — 时间窗自动归并、诚实「证据不足」标注、事件明细与脱敏报告导出](images/fault-timeline.png)

切换到 **专业模式 → 体检与排障 → 故障时间轴**：
- **自动沉淀 8 大类事件**：每当你执行 DNS 切换、快照回滚、一键体检、网站诊断 2.0、ARP 网关监测、常用网站监测或代理状态变更时，均自动记录至本地 `fault_center.db`。
- **多时间窗与分类筛选**：支持切换 **`最近 24 小时 / 7 天 / 30 天`** 及按 8 大事件分类精准筛选。
- **故障片段自动归并与诚实归因**：
  - 自动把连续发生的异常按时间窗口归并成独立故障片段，统计 **累计异常跨度（秒）** 与恢复状态。
  - **绝不胡乱猜测**：若缺少同步的网关连通性、备用解析器或链路追踪对照证据，卡片明确标注 **「可能原因：原因未知 / 现有证据无法进一步区分」** 与 **「诊断可信度：低（证据不足）」**，让你知道下一步需要补哪项排查，而不是被误导。

---

## 3. 常用网站质量监测与 24h 网络质量日报（A+ ~ D）

![常用网站质量监测与 24h 网络质量日报 v4.7.0 实机 — 按需并发探测可用率、DNS 均值、TTFB 均值与每日评级](images/site-monitor.png)

切换到 **专业模式 → 体检与排障 → 监测与日报**：
- **零后台常驻、纯按需触发**：平时不占用任何后台线程与流量；需要验收当前网络质量时点击 **「立即检测全部启用站点」**，并发测出各站点的 **可用率、DNS 解析均值（ms）、HTTPS 首字节 TTFB 均值（ms）与最新 HTTP 状态**。
- **自由维护站点清单**：内置百度、哔哩哔哩、GitHub、Cloudflare、Steam 商店等常用站点，支持随时勾选启用/停用或添加自定义业务域名/网址；检测失败记录自动写入故障时间轴。
- **24 小时网络质量日报评级（`A+` ~ `D`）**：综合常用网站可用率、故障片段跨度、本地代理延迟与缓存命中率，直观给出今日网络质量等级与一句话健康结论。

---

## 4. 导出前敏感字段扫描与可视化脱敏报告

在 **「故障时间轴」** 或 **「监测与日报」** 右上角点击 **「脱敏导出报告」**，即可生成适合发群或提交 [GitHub Bug 反馈](https://github.com/4KAForever11/rust-dns-tool/issues/new?template=bug_report.yml) 的专业排查报告：

1. **导出前自动扫描敏感信息**：弹窗先扫描待导出内容中出现的所有 **域名、IP 地址、Wi-Fi SSID、本地进程路径** 并逐类列出数量与样本。
2. **自由勾选脱敏规则**：按需勾选需要打码/脱敏的敏感字段（如隐藏内网 IP、隐藏公司内网域名、隐藏本机用户名路径等）以及包含模块（故障时间轴 / 网站监测 / 日报摘要）。
3. **三格式离线导出与本地归档**：支持一键导出为 **CSV、JSON 或自带样式的独立离线 HTML 报告**，并自动归档至 `%APPDATA%\RustDNS\exports\` 方便随时打开或分享。

---

## 相关文档

- [一键体检、解析追踪与长期质量分析 2.0](Health-Doctor-and-Insights)
- [WFP 防火墙 2.0、专注模式 2.0、WinMTR Pro 与平台扩展](Platform-Firewall-Links-and-Risk)
- [精准测速、独立网络档案与安全回滚](Benchmark-and-Switching)
