# Local DNS Proxy & SmartDNS-Grade Acceleration / 本地 DNS 代理与 SmartDNS 级加速

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

- **Dual-Stack Local Proxy (`127.0.0.1:53` + `[::1]:53`)**: Opt-in (off by default, 0 RAM/port usage when stopped). Unlocks system-wide DoT/DoQ encryption, hedged dual-upstream racing, Singleflight query coalescing, and EWMA circuit breakers.
- **Lock-Free Hot Path & Optimistic Cache**: Uses `ArcSwap<ProxyHotSnapshot>` for zero-lock reads, cache namespace isolation across route/proxy switches, background prefetch at ≥80% TTL, and adaptive stale grace during upstream outages.
- **SmartDNS Fastest-IP Selection (`SpeedPick`)**: Probes candidate A/AAAA IPs concurrently (bounded by global `Semaphore(24)`) in **FastFirst** (zero first-packet wait) or **StrictRace** (returns top 2 fastest IPs within budget), plus dynamic IPv4-over-slow-IPv6 preference and HTTPS `ipv6hint` stripping.
- **Pre/Post Rhai Script Hooks (v4.0)**: Optional sandboxed hooks run directly inside the proxy pipeline with zero overhead when disabled — see [Platform Extensions](Platform-Firewall-Links-and-Risk).

---

## 🇨🇳 简体中文

Windows 原生网卡只支持明文 UDP/53 与部分 Windows 11 DoH，无法原生使用 **DoT (TLS:853)**、**DoQ (QUIC:853)**、最速 IP 优选或广告域名拦截。

RustDNS 内置了轻量高性能的 **本地 DNS 代理 (`127.0.0.1:53`)**（**默认关闭、按需一键开启**），开启后自动把当前选中网卡指向 `127.0.0.1`，解锁全系统加密协议桥接、SmartDNS 级加速、进程级归因与本地安防。

![本地 DNS 代理工作台：127.0.0.1:53 实时查询日志、国内外分流徽章与 SmartDNS 优选统计](images/proxy.png)

---

## 1. 快速启动与三重防断网护栏

1. 以管理员身份运行 RustDNS，进入左侧 **「本地代理」** 页面。
2. 在配置区选择主上游（默认 **阿里 AliDNS DoQ**）与备选上游（默认 **阿里 AliDNS DoT**）。
3. 点击 **「检测 53 端口」** 确认无冲突后，点击 **「启动本地代理」**。

### 内置三重防断网保护

1. **端口冲突精确诊断**：启动前通过 Win32 `GetExtendedUdpTable` / `GetExtendedTcpTable` 扫描 `53` 端口，若被 Clash、Mihomo、Sing-box、AdGuard 或 Windows ICS (`svchost.exe`) 占用，直接报出进程名与 PID，拒绝盲目接管。
2. **先自检、后切网卡**：`127.0.0.1:53` 监听成功后，会先向自身发起真实解析探测，**确认代理通路完全健康后**才切换网卡 DNS。
3. **退出 / 关机 / 崩溃自动自愈**：
   - 启动时写入快照与锁文件 `%APPDATA%\RustDNS\proxy_active.lock`。
   - 手动停止代理、托盘退出、甚至 Windows 关机/注销（捕获 `WM_QUERYENDSESSION` / `WM_ENDSESSION`）均会同步自动还原原网卡 DNS 并清理防泄漏防火墙规则。
   - 若遭遇强杀进程或意外断电，下次打开 RustDNS 顶部会自动弹出 **「一键恢复原网卡 DNS」** 红色提示条（或在 CLI 执行 `rustdns proxy recover`）。

---

## 2. 六阶段高性能转发流水线

每一条进入 `127.0.0.1:53` 的 DNS 请求都会依次经过低延迟 Rust 异步流水线：

1. **ETW / Socket 进程溯源 & 威胁限流**：识别发起进程，执行按进程 QPS 洪泛保护与进程专属策略。
2. **规则拦截 & Hosts 覆写**：微秒级匹配十万级反转前缀树（支持返回 `0.0.0.0` 或 `NXDOMAIN`）以及 Hosts 工作台启用分组的本机映射。
3. **乐观内存缓存（Stale-While-Revalidate）**：
   - 未过期命中直接返回（`< 0.2ms`）并动态扣减真实剩余 TTL。
   - 已过期但在宽限期（默认 `3600s`）内时**先秒回旧缓存**，同时后台去重异步刷新，做到“零等待体感”。
4. **Singleflight 并发合并**：同一毫秒内浏览器/多进程并发查询相同域名时，合并为单次上游请求并共享结果。
5. **智能分流 + Hedged Request 竞速 + 自适应熔断**：
   - 支持按规则将内网后缀（如 `*.corp.local`）自动回落给**原网卡 DHCP 上游**，确保公司内网/路由器域名不断联。
   - 开启 **Hedged 并发竞速**（默认延迟 `40ms`）：若主上游 40ms 未返回，立刻向备选上游发出竞速请求，先到者胜出。
   - **上游 EWMA 健康评分与熔断器**：实时统计各上游 EWMA 延迟与成功率；连续失败 3 次自动触发指数退避熔断（`15s → 60s → 300s`），冷却后半开探测自愈。
6. **SmartDNS 最速 IP 优选 + 智能双栈 & Type 65 改写**：将经过真实握手测速排序后的最快 IP 返回给客户端，并将记录异步批量写入实时日志与 SQLite。

---

## 3. SmartDNS 级最速 IP 优选（Speed-Pick）

当上游针对某个 CDN 域名返回多个 IP（如 6~8 个 A/AAAA 地址）时，客户端默认只会盲连第一个。开启 **最速 IP 优选** 后：

- **网段去重**：按 IPv4 `/24` 与 IPv6 `/48` 去重选取代表节点（默认最多 `6` 个候选），大幅减少探针连接数。
- **零载荷快速探活**：并发执行 `TCP:443 / 80` 握手测速（收到 SYN-ACK 立即断开，不发送任何业务字节）；若目标未开放 443/80，可选回退调用 Win32 `IcmpSendEcho` 测 RTT。

### 两种运行模式对比与推荐用法

| 模式 | 工作方式 | 适用场景 |
| --- | --- | --- |
| **`FastFirst`（默认推荐）** | 首次请求**零额外等待**直接返回上游结果，后台并发测速后将最快 IP 顺序写入优选缓存（默认 TTL `300s`），后续请求立即受益 | 日常网页浏览、综合桌面使用，兼顾首包秒开与持续加速 |
| **`StrictRace`（严格竞速）** | 首次请求即在预算时间（默认 `150ms`）内并发竞速，**当场只返回实测最快的 Top 1~2 个 IP** | 对下载/联机节点质量极度敏感的域名（如 Steam、GitHub、游戏 CDN） |

> **混合最佳实践**：全局保持 `FastFirst`，并在 **「严格竞速名单 (`strictDomains`)」** 中保留或添加高价值域名（内置默认已包含 `*.steampowered.com`、`*.steamcontent.com`、`*.github.com`、`*.githubusercontent.com`），即可实现日常零延迟 + 关键服务首包必选最速节点！

---

## 4. 智能双栈与 RFC 9460 Type 65 (`HTTPS`) 改写

在部分运营商或校园网下，IPv6 出口绕路严重，导致浏览器优先尝试 AAAA 连接卡顿数秒。

1. **动态双栈 RTT 优选**：引擎自动对比同一域名的 IPv4 与 IPv6 真实握手 RTT；当 IPv6 探测失败或比 IPv4 慢超过阈值（默认 `30ms`）时，自动对 AAAA 返回干净的 `NOERROR + NODATA`，引导应用秒切 IPv4。
2. **按域名禁用 IPv6 (`dropAaaaRules`)**：可在代理日志中右键任意域名选择 **「禁用 IPv6 (Drop AAAA)」**，或手动加入规则。
3. **RFC 9460 Type 65 (`HTTPS`) 报文改写**：现代 Chrome / Edge / Firefox 会查询 `HTTPS (Type 65)` 记录并直接读取其中的 `ipv6hint` 连接 IPv6，绕过普通的 AAAA 屏蔽。开启 **「剥离 Type 65 `ipv6hint`」**（可选同时剥离 `ech`）后，RustDNS 会在二进制层面精准剔除对应 SvcParam 同时完整保留 `alpn`、`ipv4hint` 等正常字段，彻底根治浏览器 IPv6 绕路卡顿。

---

## 5. 实时查询日志与高频右键操作

本地代理页使用虚拟滚动渲染最近 **2,000 条**实时解析记录，支持按关键字、处理动作（`proxy` / `cache` / `stale_cache` / `block` / `hosts` / `error`）过滤及暂停滚动。

**右键点击任意一条日志**即可直接执行：
- 屏蔽该域名（即时写入规则树热生效） / 放行该域名
- 禁用该域名 IPv6（同步清理 Type 65 `ipv6hint`）
- 将该域名与当前 IP 一键添加到 Hosts 本地分组
- 查看发起进程的详细画像与策略（跳转 [应用画像](Process-Attribution-and-Apps)）
- 复制域名或解析出的 IP
