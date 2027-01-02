# 100k+ Filter Audit 2.0, Rule Engine & Anti-Leak Lock / 十万级规则订阅审计 2.0 与防泄漏锁

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

- **Lock-Free Reversed-Label Trie**: Compiles 100,000+ AdGuard, Hosts, Regex, and `geosite:` rules into an `ArcSwap` trie for microsecond lookups and zero-downtime hot swaps.
- **Filter Subscription Health Audit 2.0 (v4.5.0)**:
  - **Health & Contribution Telemetry**: Reports per-subscription duplicate count, cross-subscription overlap count, actual live block contribution count, and staleness (`> 7 days`) or sync failure alerts.
  - **In-Memory Pre-Update Impact Preview**: Before applying an updated subscription, trial-compiles it in memory and tests against 18 built-in common websites to warn you of potential false positives before going live.
  - **5-Version Timestamped Rollback**: Keeps the last 5 update snapshots per subscription so you can restore any prior version from a dropdown.
  - **Allow/Block Conflict Detector & Zero-Network 18-Site Batch Tester**: Lists domains matched by both blocklists and `@@` allow rules along with their final effective action, and provides an instant 0-network 18-site batch check with 1-click jumps to edit the matching rule.
  - **Global Temp Pause & Quick Allow**: Pause filtering for `5 / 30 / 60 min`, inspect Top-15 blocked domains & per-app block rankings, or click `Temp Allow 5m` / `Allow` on any false positive.
- **Local Threat Heuristics**: Zero-cloud detection for DNS Rebinding, high-entropy DGA NXDOMAIN bursts, DNS tunneling, and per-process QPS flood throttling.
- **DNS Bypass Audit & Anti-Leak Strict Lock**: Scans processes connecting directly to external port 53/853 or public DoH IPs, and optionally deploys Windows Defender `RustDNS_AntiLeak_*` rules (auto-cleaned on stop, exit, or Windows shutdown).

![Security & Filter Subscription Audit 2.0 (v4.7.0) — 319k lock-free rules, Top-15 blocks, temp pause & 18-site batch rule tester](images/security.png)

---

## 🇨🇳 简体中文

RustDNS 在左侧 **「安防引擎」** 页面集成了三层本地网络安防与过滤治理能力：**十万级无锁规则引擎与订阅健康审计 2.0**、**零云端本地威胁启发式检测**，以及 **DNS 绕过审计与防泄漏严格锁**。

![安防与规则订阅健康审计 2.0（v4.7.0 实机）— 319,263 条无锁规则树、全局临时暂停、Top 15 拦截榜与零网络 18 站批量测试](images/security.png)

---

## 1. 规则订阅健康审计 2.0 与广告过滤治理（v4.5.0 升级）

切换到 **「安防引擎 → 十万级规则订阅」**（简洁模式入口为 **「广告过滤」**），彻底解决订阅规则越加越乱、更新误杀常用站点的痛点：

### 1.1 安全订阅管线与更新前影响预览
1. **更新影响预览（v4.5.0 新增）**：在正式应用远程订阅更新前，点击 **「预览更新影响」**，引擎会先在内存中试编译新版规则并自动对照 **18 个内置常用网站**，提前预警是否会新增误拦截，确认无误再落盘生效。
2. **原子安全替换**：拉取远程订阅严格执行 **下载 → 合法性校验（拒绝 HTML 报错页/二进制/空表）→ 试编译防规则数骤降 → 备份旧版 → `ArcSwap` 无锁原子替换**，异常时自动保留旧版不中断解析。
3. **最近 5 版本历史回滚（v4.5.0 新增）**：每次更新自动留存最近 **5 个带时间戳的历史快照**，下拉框任选一版即可秒级回滚。

### 1.2 订阅健康审计指标与排误拦工具
- **健康审计四维度**：直观展示每条订阅的 **重复规则数**、**跨订阅重叠数**、**实际拦截贡献次数** 与 **长期未更新（`> 7 天`）/ 同步失败预警**，方便清理冗余或失效规则源。
- **黑白名单冲突检测**：自动列出同时存在于屏蔽规则/订阅与 `@@` 白名单中的域名，并明确标注当前最终生效动作（放行或 `$important` 强制拦截）。
- **零网络 18 站批量测试**：留空点击 **「批量检测常用网站」** 立即离网检测 18 个常用国内/国际/开发站（或填入逗号分隔自定义域名），命中任意规则均可一键跳转编辑源头。
- **拦截排行、全局临时暂停 & 临时放行**：展示 **拦截域名 Top 15** 与 **应用拦截量 Top 15**；每条域名均可一键查规则 **「来源」**、点击 **「暂放 5m」** 或 **「放行」**；顶部提供 **全局临时暂停 `5 / 30 / 60 分钟`** 与 **历史查询影响模拟器**。

---

## 2. 十万级无锁规则引擎语法全解

底层采用 **反转标签前缀树（Reversed-Label Prefix Trie）**，即使加载 **300,000+ 条规则**，单次查询匹配仍在微秒级完成：

| 语法类型 | 示例 | 含义与优先级 |
| --- | --- | --- |
| **AdGuard 拦截** | `\|\|doubleclick.net^` | 拦截 `doubleclick.net` 及全部子域名 |
| **AdGuard 放行白名单** | `@@\|\|safe.doubleclick.net^` | 放行指定域名（优先级高于普通拦截） |
| **AdGuard 强制修饰符** | `\|\|bad.example.com^$important` / `@@\|\|ok.example.com^$important` | 最高优先级强制拦截或强制放行 |
| **通配符后缀 / 精确域名** | `*.adservice.google.com` / `metrics.vendor.com` | 匹配子域或精确域名 |
| **标准 Hosts 格式** | `0.0.0.0 ads.example.com` 或 `127.0.0.1 track.example.com` | 直接导入常见去广告 Hosts 列表 |
| **正则表达式** | `/^ad\d+\.example\.com$/` | 正则匹配（支持尾部附加 `$important`） |
| **内置 GeoSite 标签 / `geosite.dat`** | `geosite:category-ads-all`、`geosite:cn`、`geosite:private` | 支持内置精选标签与纯 Rust V2Ray `geosite.dat` 解析 |

预置两条高质量可选规则源（默认关闭，国内环境可经内置加速站同步）：
- **AdGuard DNS Filter**：`https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt`
- **anti-AD 中文广告过滤规则**：`https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/anti-ad-adguard.txt`

---

## 3. 本地威胁启发式引擎（零云端、`< 0.05ms` 开销）

| 防护模块 | 检测原理 | 触发后的处理 |
| --- | --- | --- |
| **DNS Rebinding 攻击防护** | 公网域名解析出私网（`10/8`、`172.16/12`、`192.168/16`、`100.64/10`）、回环、链路本地或 IPv6 ULA 地址时触发；自动豁免 `.local`/`.lan`/`.corp`/`.internal`/`.home.arpa`/`.test` 等内网后缀 | 立即返回 `REFUSED` 拦截并记录安全事件、触发主动告警 |
| **恶意软件 DGA 突发识别** | 对非 `xn--` 且长度 `≥ 10` 的子域计算香农信息熵；单进程短时间连续产生高熵（`> 3.8`）`NXDOMAIN` 突发时触发 | 标记疑似 C2 域生成算法并告警 |
| **DNS 隧道检测** | 识别单标签 `> 50` 字符或总长 `> 120` 字符（伴随 `TXT`/`NULL`/`CNAME`）的数据外泄隧道特征 | 记录安全事件并告警 |
| **单进程 QPS 洪泛限流** | 默认每进程限制 `80 QPS`（可调整或设为 `0` 关闭） | 防止异常死循环进程打爆本地缓存或上游配额 |

---

## 4. DNS 绕过审计 & 防泄漏严格锁

- **只读绕过审计（无需提权）**：点击 **「扫描 DNS 绕过」**（或 `rustdns security audit`），扫描 Windows 实时 Socket 表，精准定位直接连接外部 `TCP/UDP 53`、`TCP 853 (DoT)` 以及已知公共 DoH IP `443` 的进程与签名。
- **防泄漏严格锁（管理员权限）**：部署统一前缀 `RustDNS_AntiLeak_` 的 Windows Defender 出站防火墙规则，自动放行 RustDNS 自身、`127.0.0.1:53` 与代理共存/应用白名单进程（如 Clash Verge / Mihomo / v2rayN / WSL），阻断其他软件偷连外网 53/853。停止代理、退出软件或系统关机均自动 100% 清理规则。

---

## 相关文档

- [本地代理、精细化缓存与 Acrylic 本地覆写](Local-Proxy-and-SpeedPick)
- [一键体检、解析追踪与长期质量分析 2.0](Health-Doctor-and-Insights)
- [WFP 防火墙 2.0、专注模式 2.0、WinMTR Pro 与平台扩展](Platform-Firewall-Links-and-Risk)
