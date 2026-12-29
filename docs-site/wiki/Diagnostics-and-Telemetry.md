# DNS Diagnostics, SQLite Telemetry & Active Alerts / 解析诊断、SQLite 观测与主动告警

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

- **Pro DNS Diagnostics**: Supports `A / AAAA / CNAME / MX / TXT / NS / PTR / SOA / SRV / CAA / HTTPS`, EDNS0 + RFC 7871 **ECS (EDNS Client Subnet)** regional CDN probing, Unicode IDN Punycode conversion, multi-resolver hijack consensus comparison, and one-click sanitized Markdown diagnostic report export.
- **Incremental SQLite WAL Telemetry**: Fixed 25-bucket logarithmic `LatencyHistogram` computes exact hourly `P50 / P95 / P99` in O(1) without sorting raw events. Supports **Full / Stats-Only / Disabled** privacy modes, domain masking (`***.example.com`), per-app exclusion, range purge, and CSV/JSON export.
- **Active Alerts**: Cooldown-deduplicated notifications via Windows Toast, Webhook, Bark, and ServerChan.

---

## 🇨🇳 简体中文

## 一、专业 DNS 解析诊断（Diagnostics）

进入左侧 **「解析诊断」** 页面，无需安装 `dig` 或 WSL 即可完成深度协议排查：

![DNS 解析诊断、ECS 子网模拟与多节点劫持对比](images/diagnostics.png)

### 1. 支持的全部查询能力

- **11 种主流记录类型**：`A`、`AAAA`、`CNAME`、`MX`、`TXT`、`NS`、`SOA`、`PTR`、`SRV`、`CAA`、`HTTPS`（Type 65）
- **5 种传输协议**：`UDP`（自动带 EDNS0 OPT，遇到 `TC=1` 截断自动切 TCP 重试）、`TCP`、`DoH`、`DoT`、`DoQ`
- **中文国际化域名 (IDN)**：直接输入中文域名自动转 Punycode（`xn--...`）发起查询
- **IP 反查 (PTR)**：记录类型选 `PTR` 时直接输入 IPv4 / IPv6（如 `223.5.5.5`），自动转换为 `5.5.5.223.in-addr.arpa` 进行反向解析
- **易读 TTL 展示**：自动将原始秒数格式化为 `300s (5m)` 等人类可读格式

### 2. 使用示例：EDNS Client Subnet (ECS) 排查 CDN 分省调度

想验证同一个域名在不同省份运营商用户眼里会被调度到哪个 CDN 节点？

1. 域名输入 `www.bilibili.com`，记录类型选 `A`，服务器选支持 ECS 的解析器（如 `阿里 AliDNS`、`腾讯 DNSPod` 或 `Google Public DNS`）。
2. 在 **ECS 子网模拟（RFC 7871）** 输入框中填入目标网段（例如广东电信 `113.108.0.0/24` 或上海移动 `221.130.33.0/24`）。
3. 点击 **「执行查询」** 即可直观对比不同地区运营商获取到的 CDN 节点 IP。

### 3. 多解析器劫持对比与一键脱敏排障报告

点击 **「多节点对比」** 会同时向 **本机当前 DNS**、**阿里 DoH**、**腾讯 DoH** 和 **Cloudflare DoH** 并发查询同一域名：
- **共识高亮**：自动聚类返回的 IP 集合——与加密上游一致的节点显示中性绿标；若本机 DNS 返回不同网段或明显污染 IP，直接以琥珀/红色边框高亮警示。
- **一键复制脱敏 Markdown 报告**：点击工具栏的 **「复制脱敏诊断报告」**，自动隐藏本机内网 IP 与 MAC 地址并生成结构化 Markdown，可直接粘贴到微信群、论坛或 GitHub Issue 请求协助排查。

---

## 二、SQLite WAL 长期时序观测（Telemetry）

进入左侧 **「趋势观测」** 页面，查看本地代理持续沉淀的长期性能数据。

![SQLite WAL 趋势观测：P50 / P95 / P99 分位延迟曲线、7 天历史检索与主动告警](images/telemetry.png)

### 1. 存储与性能设计

- 底层使用内嵌 **SQLite WAL（Write-Ahead Logging）** 数据库，保存在 `%APPDATA%\RustDNS\telemetry.db`。
- 代理转发热路径仅向有界内存 `mpsc` 通道投递事件，后台独立写入线程每 **2 秒** 或累计 **200 条** 在单事务内批量落盘，**对 DNS 响应延迟零阻塞**。
- **两级滚动留存**：
  - `query_events` 明细表：自动保留最近 **7 天**，建有时间戳、域名、进程、动作联合索引。
  - `hourly_metrics` 小时聚合表：自动保留 **90 天**，按小时精准计算真实 **P50 / P95 / P99 分位延迟**、查询总量、缓存命中、拦截次数、威胁事件及最速优选节省耗时。

### 2. 三大观测子页面

1. **P50 / P95 / P99 延迟趋势**：顶部可切换 **24 小时 / 72 小时 / 7 天** 时间跨度；鼠标悬停在交互式 SVG 曲线上可查看每个小时桶的详细分位数据与优选省时，下方附小时级明细表。
2. **7 天历史检索**：支持按 **域名关键字**（如 `github.com`）、**进程名**（如 `chrome.exe`）、**处理动作**（`proxy` / `cache` / `stale_cache` / `block` / `hosts` / `error`）与 **慢查询阈值（如 `≥ 100 ms`）** 组合筛选历史查询。
3. **CLI 随时查看**：无需打开 GUI，在终端运行 `rustdns telemetry --hours 24` 或 `--json` 即可拉取指标。

---

## 三、主动告警推送配置示例

在 **「趋势观测 → 主动告警配置」** 中，你可以让 RustDNS 在拦截 DNS Rebinding 攻击、发现 DGA 突发/DNS 隧道、或上游 DNS 连续失败触发熔断时主动通知你。

### 1. 防风暴冷却机制

- 同一 `(告警类型, 目标键)` 在冷却窗口内（默认 `180 秒`，可调 `10 ~ 86400 秒`）只会推送一次，避免网络短暂抖动导致消息轰炸。

### 2. 多渠道配置填写示例

| 推送渠道 | 配置填法示例 | 说明 |
| --- | --- | --- |
| **Windows 系统通知** | 勾选「Windows 系统通知 / 托盘提醒」 | 同时触发右下角应用内红色 Toast 与 Windows 托盘气球提醒 |
| **Webhook JSON** | `https://open.feishu.cn/open-apis/bot/v2/hook/xxxx`<br>`https://oapi.dingtalk.com/robot/send?access_token=xxxx`<br>`https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxxx`<br>`https://discord.com/api/webhooks/xxxx/yyyy` | 发送标准 JSON POST，字段同时兼容飞书 / 钉钉 / 企业微信 / Discord / Slack / 自定义接收端（包含 `title`、`body`、`text`、`content`、`msg_type`） |
| **Bark (iOS)** | `https://api.day.app/你的DeviceKey` | 自动以 `/{title}/{body}` 格式推送到 iPhone / iPad |
| **Server酱 (微信)** | `SCTxxxxxxxxxxxxxxxx` | 仅填写 SendKey，自动请求 `https://sctapi.ftqq.com/<SendKey>.send` |

配置完成后点击 **「保存告警配置」**，再点击 **「发送测试告警」**，右侧「告警推送记录」会实时展示每个通道的送达状态与错误信息。
