# 100k+ Rule Engine, Ad-Filter Governance & Anti-Leak Lock / 十万级规则引擎、防泄漏锁与威胁检测

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

- **Lock-Free Reversed-Label Trie**: Compiles 100,000+ AdGuard, Hosts, Regex, and `geosite:` rules into an `ArcSwap` trie for microsecond lookups.
- **Safe Atomic Filter Governance**: Subscription updates validate syntax, trial-compile to guard against empty/corrupted upstream drops, back up the prior ruleset, and swap atomically with 1-click rollback. Includes Top-15 blocked domains, per-app block leaderboard, rule source lookup, temporary pause (5–60 min), and historical replay impact simulation.
- **Local Threat Heuristics**: Zero-cloud detection for DNS Rebinding, high-entropy DGA NXDOMAIN bursts, DNS tunneling, and per-process QPS flood throttling.
- **DNS Bypass Audit & Anti-Leak Strict Lock**: Scans processes connecting directly to external port 53/853 or public DoH IPs, and optionally installs Windows Firewall `RustDNS_AntiLeak_*` rules (automatically cleaned up on stop, exit, or Windows shutdown). For user-mode WFP per-app blocking, see [WFP Firewall & Platform Extensions](Platform-Firewall-Links-and-Risk).

---

## 🇨🇳 简体中文

RustDNS 在左侧 **「安防引擎」** 页面集成了三层本地网络安防能力：十万级无锁规则引擎、零云端本地威胁启发式检测、以及 DNS 绕过审计与 Windows 防火墙防泄漏严格锁。

![安防引擎：十万级规则树、DNS 绕过审计与 Windows 防火墙防泄漏严格锁](images/security.png)

---

## 1. 十万级规则引擎（反转前缀树 + `ArcSwap` 无锁热切换）

底层采用 **反转标签前缀树（Reversed-Label Prefix Trie）**，以 `.` 为界从顶级域倒序索引，即使加载 **100,000+ 条规则**，单次查询匹配仍在微秒级完成；订阅更新或编辑规则时在后台线程编译新树，通过 `ArcSwap` 原子指针交换，**整个更新过程零停顿、不中断任何正在进行的 DNS 解析**。

### 1.1 支持的规则语法全示例

| 语法类型 | 示例 | 含义与优先级 |
| --- | --- | --- |
| **AdGuard 拦截** | `\|\|doubleclick.net^` | 拦截 `doubleclick.net` 及全部子域名 |
| **AdGuard 放行白名单** | `@@\|\|safe.doubleclick.net^` | 放行指定域名（优先级高于普通拦截规则） |
| **AdGuard 强制修饰符** | `\|\|bad.example.com^$important` / `@@\|\|ok.example.com^$important` | 最高优先级强制拦截或强制放行 |
| **通配符后缀** | `*.adservice.google.com` | 匹配自身及所有子域名 |
| **精确域名** | `metrics.vendor.com` | 仅精确匹配该域名 |
| **标准 Hosts 格式** | `0.0.0.0 ads.example.com` 或 `127.0.0.1 track.example.com` | 直接导入常见去广告 Hosts 列表 |
| **正则表达式** | `/^ad\d+\.example\.com$/` | 正则匹配（支持尾部附加 `$important`） |
| **内置 GeoSite 标签** | `geosite:category-ads-all`、`geosite:cn`、`geosite:private` | 使用内置精选分类标签快速拦截或分流 |
| **V2Ray `geosite.dat`** | 引擎原生内置纯 Rust Protobuf 解码器 | 可直接解析标准 V2Ray `geosite.dat` 二进制数据包 |

### 1.2 在线规则订阅示例

在「安防引擎 → 规则订阅」中已预置两条主流高质量规则源（默认关闭，可按需勾选并点击 **「立即同步」**；GitHub 地址在国内环境下可自动通过内置加速站拉取）：

- **AdGuard DNS Filter**：`https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt`
- **anti-AD 中文广告过滤规则**：`https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/anti-ad-adguard.txt`

你也可以在顶部输入框粘贴任意自定义的 AdGuard / Hosts 规则 URL 添加新订阅。

---

## 2. 本地威胁启发式引擎（零云端依赖）

运行在代理转发路径上，额外耗时 `< 0.05ms`，不上传任何用户查询隐私：

| 防护模块 | 检测原理 | 触发后的处理 |
| --- | --- | --- |
| **DNS Rebinding 攻击防护** | 公网域名解析出私网（`10/8`、`172.16/12`、`192.168/16`、`100.64/10`）、回环（`127/8`、`::1`）、链路本地（`169.254/16`、`fe80::/10`）或 IPv6 ULA（`fc00::/7`）地址时触发；自动豁免 `.local` / `.lan` / `.corp` / `.internal` / `.home.arpa` / `.test` 等内网后缀及单标签主机名 | 立即返回 `REFUSED` 拦截并记录高危安全事件、触发主动告警 |
| **恶意软件 DGA 突发识别** | 对长度 ≥ 10 且非 `xn--` Punycode 的最左子域标签计算 **香农信息熵**；当某进程短时间内连续产生大量高熵（`> 3.8`）且返回 `NXDOMAIN` 的域名时触发 | 标记疑似僵尸网络 / 恶意软件 C2 域生成算法并告警 |
| **DNS 隧道检测** | 识别单标签超长（`> 50` 字符）或域名总长超长（`> 120` 字符），特别是伴随 `TXT` / `NULL` / `CNAME` 记录的数据外泄隧道特征 | 记录安全事件并触发主动告警 |
| **单进程 QPS 洪泛限流** | 默认每进程限制 `80 QPS`（可自定义调整或设为 `0` 关闭） | 防止异常死循环软件打爆本地缓存或上游配额 |

---

## 3. DNS 绕过审计 & 防泄漏严格锁

即使系统网卡已经指向 `127.0.0.1:53`，部分软件（例如硬编码 `8.8.8.8:53` 的游戏客户端、或内置私有 DoH `1.1.1.1:443` 的浏览器）仍会绕过本机 DNS 代理。

### 3.1 只读绕过审计（零副作用）

在「安防引擎」点击 **「立即扫描绕过」**（或运行 `rustdns security audit`）：
- 扫描 Windows 实时 Socket 表，精准揪出直接访问外部 `TCP/UDP 53`、`TCP 853 (DoT)` 以及已知公共 DoH IP `443`（Cloudflare / Google / Quad9 / AliDNS / DNSPod / AdGuard / NextDNS）的进程名、PID、数字签名与目标地址。

### 3.2 防泄漏严格锁（Windows 防火墙出站规则）

开启 **「防泄漏严格锁」**（需管理员权限且建议先启动本地代理）后，RustDNS 会自动部署一组带有统一前缀 `RustDNS_AntiLeak_` 的 Windows Defender 防火墙出站规则：

1. `RustDNS_AntiLeak_Allow_Self` — 放行 RustDNS 自身进程出站（以便代理访问 DoH/DoT/DoQ 上游）
2. `RustDNS_AntiLeak_Allow_Local53_UDP/TCP` — 放行所有程序访问本地 `127.0.0.1:53`
3. `RustDNS_AntiLeak_Allow_App_*` — 自动放行你在「应用画像」中勾选了 **「允许防泄漏锁直连白名单」** 的进程（如 Clash / Mihomo / Sing-box / WSL）
4. `RustDNS_AntiLeak_Block_Ext53_UDP/TCP` & `RustDNS_AntiLeak_Block_Ext853_TCP` — 拦截其他所有进程直连外部 `53` 与 `853` 端口

> **安全退出保证**：无论你是手动关闭严格锁、停止本地代理、点击托盘退出，还是正常关闭 Windows 系统，RustDNS 都会**自动彻底清理全部 `RustDNS_AntiLeak_*` 防火墙规则**，绝不留下断网隐患。应急手动清理命令见 [FAQ：防泄漏锁残留如何清理](FAQ-and-Troubleshooting#4-开启防泄漏严格锁后代理工具断网或防火墙规则残留怎么办)。


---

## 5. 广告过滤与规则管理增强（v3.6.0+）

在「安防引擎」的**广告过滤治理面板**中，v3.6.0 新增了面向日常排误拦与订阅安全更新的一整套工具：

- **安全订阅更新管线**：每次拉取远程订阅都严格执行 **下载 → 合法性校验（拒绝 HTML 错误页/二进制/空表）→ 试编译并检测规则数骤降 → 备份旧版 → 原子替换**；若新规则异常则自动保留旧版并记录报错。
- **更新差异对比与一键回滚**：展示每次订阅更新的新增/移除规则数量及示例条目，随时支持一键恢复上一版本。
- **临时暂停过滤**：支持一键暂停广告过滤 **5 分钟 / 30 分钟 / 60 分钟** 或立即恢复，临时排查网页功能异常时无需手动改规则。
- **广告拦截排行榜与精准排误拦**：展示拦截域名 Top 15 与按应用拦截排行；支持查询任意域名的具体命中规则行与订阅来源，并提供一键放行误拦域名及其子域名。
- **历史查询影响模拟**：正式写入新过滤规则前，可输入草稿规则回放最近的历史 DNS 查询，提前统计「新增拦截数 / 解除拦截数」与命中示例。
