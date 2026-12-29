# Health Check, Site Doctor, Path Trace & Auto-Quality / 一键体检、网站诊断、解析追踪与智能优选

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

- **Network Home & Dual Mode**: At-a-glance status card (Active Adapter, Active DNS, Protocol, Health Score), 24-hour resolution latency chart with inline `P50 / P95 / P99` switcher & hover readout, recommended DNS, recent alerts, and proxy coexistence summary.
- **One-Click Network Health Check** (`体检与排障`): Runs 9 concurrent end-to-end checks in ~2 seconds (adapter link, system DNS, DNS latency, IPv6 reachability, HTTPS TCP:443, Hosts conflicts, system proxy/TUN, DNS cache, local proxy lock) and generates a 0–100 score with previewable, reversible one-click fixes.
- **Site Doctor** (`网站打不开诊断助手`): Enter any domain or URL to execute a 7-step diagnosis (Hosts/ad-filter check → multi-resolver hijack comparison → IPv4 vs. IPv6 TCP:443 → TLS handshake → HTTP status → proxy/geo-split check → plain-language verdict & action).
- **DNS Path Trace & Rule Simulator** (`解析追踪`): Inspect every stage a query passes through (App Policy → Filter Rule with exact source line → Hosts → Smart Dual-Stack → Cache → Upstream) or test draft rules against a specific process without touching live traffic.
- **Per-Network Auto-Quality** (`智能优选`): Learns per-network quality profiles (`quality-<id>.json`) across Manual, Smart Recommend, and Full Auto modes, automatically yielding plain UDP probes when encrypted DNS or proxy locks are active.

---

## 🇨🇳 简体中文

> 适用版本：RustDNS v3.6.0 及以上。本页涵盖网络首页、简洁/专业双模式、一键网络体检中心、网站打不开诊断助手、DNS 解析路径追踪与规则模拟器，以及智能 DNS 自动优选。

---

## 1. 网络首页与简洁 / 专业双模式

首次启动 RustDNS v3.6.0 时，会弹出简洁的**首次配置向导**，引导选择界面模式与首选网卡（不会修改任何系统 DNS 配置）：

| 模式 | 适用人群 | 展示的功能入口 |
| --- | --- | --- |
| **简洁模式** | 普通日常用户 | 网络首页、测速与切换、一键体检、网站打不开诊断、广告过滤、一键恢复与偏好设置 |
| **专业模式** | 开发者 / 进阶运维 | 全部工具，包括解析追踪、规则模拟器、智能优选、ETW 应用画像、Hosts 工作台、本地代理、安防引擎与趋势观测 |

- 随时可在顶部标题栏或「偏好设置」中自由切换简洁 / 专业模式，所有底层数据与配置完全互通。
- **启动自动更新检查**：软件启动后会在后台静默检测最新发行版（自动走直连、系统代理或 `gh-proxy-next` 镜像），发现新版时在左侧「关于与更新」显示提醒角标。

![网络首页与简洁/专业双模式（v3.6.0）](images/home.png)

---

## 2. 一键网络体检中心

![一键网络体检中心（9 项全链路并发检测）](images/health.png)

进入左侧 **「体检与排障 → 一键网络体检」**，点击 **「开始体检」**，约 2 秒内并发完成 9 项全链路检测并输出 **0–100 健康分**：

| 检测项目 | 检测内容 | 异常时的典型原因 |
| --- | --- | --- |
| **网络连接** | 活动网卡连接状态与 IPv4/IPv6 地址 | 网线松动、Wi-Fi 断开或未获取到 IP |
| **DNS 解析** | Windows 系统解析器对基准域名的实际解析 | 网卡 DNS 不可达或本地代理异常退出 |
| **DNS 响应速度** | 对当前主 DNS 直连探活耗时 | ≤ 45ms 正常、45–120ms 较慢、> 120ms 异常 |
| **IPv6 连通性** | 检测是否分配公网 IPv6 及 `TCP:443` 是否可达 | 运营商下发了不通的 IPv6 导致网页卡顿 2–5 秒 |
| **HTTPS 连接** | 目标 IP 的 `TCP:443` 真实握手检测 | 防火墙阻断、代理端口异常或出口故障 |
| **Hosts 文件** | 检查受管 Hosts 语法与跨分组冲突数 | 多个启用分组对同一域名配置了不同 IP |
| **系统代理** | 识别 Clash Verge / v2rayN 系统代理与 TUN 状态 | 开启代理但受管 Hosts 尚未同步暂停 |
| **DNS 缓存** | Windows `Dnscache` 与本地代理乐观缓存命中状态 | 存在过期或失败负缓存记录 |
| **本地代理服务** | `127.0.0.1:53` 运行状态与 `proxy_active.lock` 检查 | 上次异常崩溃遗留代理锁 |

### 可选修复、改动预览与撤销
体检完成后，软件会按检测结果自动生成**可勾选修复列表**：
1. 勾选希望执行的修复项（例如「刷新系统 DNS 缓存」「启用智能双栈优选」「同步代理共存策略」「安全切换高速公共 DNS」）。
2. 点击 **「预览改动」** 可提前查看每一项将要执行的底层操作。
3. 点击 **「执行所选修复」** 一键完成修复并自动复检；凡涉及修改网卡 DNS 的操作均会自动创建配置快照，结果栏提供 **「撤销 DNS 改动」** 按钮一键还原。

---

## 3. 网站打不开诊断助手

![网站打不开诊断助手（7 步全链路排查）](images/site-doctor.png)

当某个特定网站（如 `github.com`、`store.steampowered.com`、`registry.npmjs.org`）打不开或加载很慢时，切换到 **「体检与排障 → 网站打不开诊断助手」**，输入域名或完整网址即可自动执行 7 步全链路诊断：

1. **检查 Hosts 与本地规则**：排查是否被系统 Hosts 过期 IP 接管，或被广告过滤规则误拦截。
2. **对比系统 DNS 与多个加密上游**：对比本机 DNS 与阿里 / 腾讯 / Cloudflare DoH 的返回结果，识别 DNS 污染、保留地址或本机 DNS 故障。
3. **并发检查 IPv4 与 IPv6 连接**：分别测试 IPv4 与 IPv6 的 `TCP:443` 建连耗时，精准发现「IPv4 正常但 IPv6 超时」的典型卡顿元凶。
4. **检查 TCP 与 TLS 握手**：测试真实 HTTPS TLS 握手耗时，定位 SNI 干扰或连接重置。
5. **检查 HTTP 响应状态码**：区分网络不通与目标站点返回 `403 / 5xx`。
6. **分析代理与分流状态**：结合 Clash Verge / v2rayN 系统代理与国内外分流规则判断海外站点是否缺少代理出口。
7. **通俗结论与一键修复**：以自然语言展示最终结论（例如「发现 IPv6 连接异常：IPv4 正常但 IPv6 连续超时」），并直接附带一键启用智能双栈优选、前往安防放行或刷新缓存按钮。

---

## 4. DNS 解析路径可视化与规则模拟器

![DNS 解析路径追踪与规则模拟器](images/trace.png)

在专业模式下打开 **「解析追踪」**，可彻底看清任何一个域名为何被解析到某个 IP 或被拦截：

- **实测查询**：输入域名与记录类型（`A` / `AAAA`），实时追踪并按顺序展示每一步耗时（毫秒）、命中来源与执行结果：
  `应用策略 → 域名过滤规则（精确到具体命中的规则行与订阅来源）→ Hosts 接管 → 智能双栈 / drop_aaaa → 内存缓存 → 国内外分流与上游解析`。
- **规则模拟器**：在正式修改过滤规则前，切换至「规则模拟器」，可选定特定应用进程（如 `chrome.exe`）并粘贴多行临时草稿规则（如 `||ads.example.com^` 或 `@@||api.example.com^`），即时预演生效后的完整路径，不影响真实网络。

---

## 5. 智能 DNS 自动优选

在专业模式下打开 **「智能优选」**，RustDNS 会按当前**网络指纹（Wi-Fi / 网卡）**分别建立独立的质量档案（`quality-<id>.json`），让家庭宽带、公司内网与手机热点各自学习最优 DNS：

| 运行模式 | 行为说明 |
| --- | --- |
| **手动模式** | 仅记录用户手动点击探测时的主/备 DNS 延迟历史，不主动切换 |
| **智能推荐** | 后台低频定时对比主/备 DNS，当备用节点连续达标且延迟收益超过设定阈值时弹出提醒 |
| **全自动模式** | 在满足连续达标次数、收益阈值且不在冷却期内时自动安全切换，网络恢复后重新评估原主 DNS |

> **安全避让**：当检测到已启用加密 DNS（DoH）或处于代理锁定状态时，后台质量巡检会自动跳过明文 UDP 探测，避免绕过加密链路。

---

## 相关文档

- [测速工作台、安全切换与快照回滚](Benchmark-and-Switching)
- [十万级规则引擎、广告过滤治理与安防锁](Security-and-Rule-Engine)
- [代理共存与国内外分流指南](Proxy-Coexistence-and-Split)
