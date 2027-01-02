# Health Check, Path Trace & Smart Quality Analysis 2.0 / 一键体检、解析追踪与长期质量分析 2.0

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

- **Network Home & Dual Mode**: At-a-glance status card (Active Adapter, Active DNS, Protocol, Health Score), 24-hour resolution latency curve (`P50 / P95 / P99`), per-network recommended DNS, recent alerts, and proxy coexistence summary.
- **One-Click 9-Item Network Health Check**: Concurrently checks adapter link, system DNS, DNS speed, IPv6 reachability, HTTPS `TCP:443`, Hosts conflicts, system proxy/TUN, DNS cache, and local proxy lock in ~2 seconds, producing a `0–100` score with previewable, reversible one-click fixes and automatic post-fix re-verification. (For Site Doctor 2.0, Fault Timeline, and 24h Site Monitor, see [Fault Analysis Center & Site Doctor 2.0](Fault-Center-and-Monitoring).)
- **DNS Path Trace, Rule Simulator, 18-Site Batch Tester & Direct Rule Jumps (v4.5.0)**:
  - **Live Query Trace**: Inspects every stage a query passes through (`App Policy → Security Check → Rhai Hook → Focus Mode → Filter Rule → Acrylic Local Override → System Hosts → Cache / Upstream`) with millisecond timings and **`Edit Rule →`** jump buttons that open the exact matching configuration panel.
  - **Rule Simulator & Zero-Network 18-Site Batch Tester**: Safely dry-run draft rules against specific apps or batch-test 18 built-in common CN/global/developer websites with zero external network requests.
- **Long-Term Smart Quality Analysis 2.0 (v4.4.0)**:
  - Expands per-network monitoring (`quality-<id>.json`) from 2 resolvers to **3–10 candidate DNS servers** (auto-migrating legacy 2-DNS configs), with quick-add chips for major public DNS providers and 1-click primary selection.
  - Evaluates **`24h / 7d / 30d` windows** across **4 time-of-day buckets** (`00–06 Late Night`, `06–12 Morning`, `12–18 Daytime`, `18–24 Evening Peak`), computing health score rankings, success rate, estimated outage minutes, and P50/P95 tail latency (`>= 5` sample gate), plus automatic evening congestion detection and natural-language recommendations.
  - **Guarded Auto-Switch**: Defaults to *Smart Recommend* (never alters NIC automatically). Opting into *Auto Switch* enforces minimum success rate, max latency ceiling, consecutive degradation streak, switch cooldown, daily switch cap, automatic switchback when the original primary recovers, and a full Before/After switch log.

![DNS Path Trace v4.7.0 — Multi-stage timing breakdown with direct Edit Rule jump buttons](images/trace.png)

![Smart Quality Analysis 2.0 (v4.7.0) — 3–10 candidate DNS rankings, 4 time-of-day buckets & guarded auto-switch](images/insights.png)

---

## 🇨🇳 简体中文

## 1. 一键网络体检中心（9 项全链路并发检测）

![一键网络体检中心（9 项全链路并发检测）](images/health.png)

进入左侧 **「体检与排障 → 一键网络体检」**（简洁模式入口为 **「网络体检」**），点击 **「开始体检」**，约 2 秒内并发完成 9 项检测并输出 **0–100 健康分**：

| 检测项目 | 检测内容 | 异常时的典型原因 |
| --- | --- | --- |
| **网络连接** | 活动网卡连接状态与 IPv4/IPv6 地址 | 网线松动、Wi-Fi 断开或未获取到 IP |
| **DNS 解析** | Windows 系统解析器对基准域名的实际解析 | 网卡 DNS 不可达或本地代理异常退出 |
| **DNS 响应速度** | 对当前主 DNS 直连探活耗时 | `≤ 45ms` 正常、`45–120ms` 较慢、`> 120ms` 异常 |
| **IPv6 连通性** | 检测公网 IPv6 与 `TCP:443` 是否真实可达 | 运营商下发不通的 IPv6 导致网页卡顿 2–5 秒 |
| **HTTPS 连接** | 目标 IP 的 `TCP:443` 真实握手检测 | 防火墙阻断、代理端口异常或出口故障 |
| **Hosts 文件** | 检查受管 Hosts 语法与跨分组冲突数 | 多个启用分组对同一域名配置了不同 IP |
| **系统代理** | 识别 Clash Verge / v2rayN 系统代理与 TUN 状态 | 开启代理但受管 Hosts 尚未同步暂停 |
| **DNS 缓存** | Windows `Dnscache` 与本地代理缓存状态 | 存在过期或失败负缓存记录 |
| **本地代理服务** | `127.0.0.1:53` 运行状态与 `proxy_active.lock` 检查 | 上次异常崩溃遗留代理锁 |

### 预览改动、执行后自动复检与一键撤销
1. 勾选希望执行的修复项（如「刷新系统 DNS 缓存」「启用智能双栈优选」「同步代理共存策略」「安全切换高速公共 DNS」）。
2. 点击 **「预览改动」** 先查看每项修复将执行的底层操作。
3. 点击 **「执行所选修复」** 后，v4.6.0+ 会自动按原条件复测并展示 **修复前后对比卡片**；凡改动网卡 DNS 的操作均会自动创建配置快照，支持 **「撤销 DNS 改动」** 一键还原。

> 关于 **网站诊断 2.0（TLS 证书/TTFB/代理对照）**、**网络故障时间轴**、**常用网站监测与 24h 日报** 以及 **脱敏报告导出**，请参阅专门文档：[网络故障分析中心、网站诊断 2.0 与脱敏日报](Fault-Center-and-Monitoring)。

---

## 2. DNS 解析路径追踪、规则模拟器与一键跳规则（v4.5.0 升级）

![DNS 解析路径追踪 v4.7.0 — 实测查询、7 阶段毫秒耗时与「前往编辑 →」直达规则](images/trace.png)

在专业模式下打开 **「解析追踪」**，顶部提供三个清晰模式：

### 2.1 实测查询（真实路径 + 规则推演）
输入域名与记录类型（`A` / `AAAA`），点击 **「开始追踪」**：
- **实测结果**：优先使用本地代理，系统代理/TUN 或网卡直查失败时公网域名自动对比阿里/Google DoH，展示最终解析协议、毫秒耗时、`RCODE` 与 IP。
- **7 阶段代理规则推演**：按真实执行顺序逐一列出 `① 应用策略 → ② 安全检查 → ③ Rhai 脚本 → ④ 专注模式 → ⑤ 域名过滤 → ⑥ Acrylic 本地覆写 → ⑦ 系统 Hosts → 缓存与上游分流`，每步附带精确耗时（毫秒）。
- **「前往编辑 →」直达规则源（v4.5.0 新增）**：点击任意阶段或命中结果旁的 **「前往编辑 →」**，直接跳至对应的本地覆写、Hosts、屏蔽规则、分流、缓存、应用策略或专注模式页面，免去手动翻找。

### 2.2 规则模拟器与 18 站批量规则测试（零网络请求）
- **规则模拟器**：在正式改规则前指定目标进程（如 `chrome.exe`）并粘贴草稿规则（如 `||ads.example.com^` 或 `@@||api.example.com^`），即时预演命中结果，不影响线上流量（推演阶段不执行脚本与在线探测，保证纯粹与安全）。
- **批量测试常用站（v4.5.0 新增）**：内置 18 个常用国内 / 国际 / 开发者网站（也支持自定义输入），零网络请求一次性批量验证当前屏蔽/放行/覆写规则是否造成误拦，并支持对任意命中项一键跳转编辑。

---

## 3. 长期智能质量分析 2.0（v4.4.0 升级）

![长期智能质量分析 2.0（v4.7.0）— 3–10 候选 DNS 池、24h/7d/30d 四时段质量排名与安全切换边界](images/insights.png)

在专业模式下打开 **「智能优选」**，RustDNS 按当前**网络指纹**独立维护长期质量档案（`quality-<id>.json`），彻底告别“测一次用一年”的盲选：

### 3.1 核心升级特性
1. **3–10 个候选 DNS 池**：自动兼容并迁移旧版主备 2 DNS 配置；支持一键点击底部常用快捷按钮（阿里 `223.5.5.5`、腾讯 `119.29.29.29`、百度、字节、114、Cloudflare `1.1.1.1`、Google `8.8.8.8`）或输入任意自定义 IPv4 DNS，点击任意候选胶囊即可设为默认主 DNS。
2. **24 小时 / 7 天 / 30 天多窗口 + 四时段分析**：
   - 表格按健康分排名展示每个候选 DNS 的 **综合健康分、成功率、估算故障时长、均值 / P50 / P95**（同样严格遵守有效样本 `≥ 5` 才计算 P95 的诚实门控）。
   - 拆分 **`凌晨 00-06`、`早晨 06-12`、`白天 12-18`、`晚高峰 18-24`** 四个时段延迟均值，自动识别晚高峰周期性拥堵，在顶部生成通俗的自然语言建议摘要。
3. **三档运行策略与安全切换边界**：

| 运行策略 | 行为说明 | 安全保护机制 |
| --- | --- | --- |
| **手动观察** | 仅在用户点击「立即探测全部候选」时记录采样 | 绝不修改网卡 DNS |
| **智能推荐（默认）** | 后台低频定时观测候选池，发现显著更优节点时给出推荐摘要 | 仅推荐不自动改动网卡 |
| **自动切换** | 当主 DNS 连续劣化且候选节点显著更稳时自动安全切换 | 受 **最低成功率、最大延迟上限、连续劣化次数、切换冷却、每日自动切换上限** 与 **原主 DNS 恢复后逐步切回** 多重护栏保护，并完整记录每次切换前后延迟对比 |

> **加密避让原则**：当系统启用了加密 DNS（DoH）或处于代理锁定状态时，后台质量巡检会自动避让明文 UDP 探测，绝不悄悄绕过加密链路。

---

## 相关文档

- [网络故障分析中心、网站诊断 2.0 与脱敏日报](Fault-Center-and-Monitoring)
- [精准测速、独立网络档案与安全回滚](Benchmark-and-Switching)
- [十万级规则订阅审计 2.0 与防泄漏锁](Security-and-Rule-Engine)
