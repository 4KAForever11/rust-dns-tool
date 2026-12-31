# Local DNS Proxy, SmartDNS SpeedPick & Acrylic Local Rules / 本地 DNS 代理、优选与 Acrylic 本地覆写

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

- **Dual-Stack Local Proxy (`127.0.0.1:53` + `[::1]:53`)**: Opt-in (off by default, 0 RAM/port usage when stopped). Unlocks system-wide DoT/DoQ encryption, hedged dual-upstream racing, Singleflight query coalescing, and EWMA circuit breakers.
- **Acrylic-Grade Local DNS Overrides (New in v4.3.0)**: Solves Windows Hosts' lack of wildcard support without legacy Acrylic service restarts:
  - Supports **wildcards** (`127.0.0.1 *.local`, `127.0.0.1 *.test`, `::1 *.dev.local`), **regular expressions** (`127.0.0.1 /^api-\d+\.dev\.test$/`), **`CNAME` rewrites** (`CNAME api.test app.test`), and **`NX` blocks** (`NX /^ads?\.example\.org$/`).
  - Strict deterministic precedence: **Exact Rule > Wildcard Rule > Regex Rule > System Hosts > Upstream Forward**.
  - Lock-free `ArcSwap` hot reload (instant apply, zero restart), built-in draft query preview tester, and one-click drag-and-drop **`AcrylicHosts.txt` importer**.
- **SmartDNS Fastest-IP Selection (`SpeedPick`)**: Probes candidate A/AAAA IPs concurrently (bounded by global `Semaphore(24)`) in **FastFirst** or **StrictRace** mode, plus dynamic IPv4-over-slow-IPv6 preference and RFC 9460 Type 65 `ipv6hint` stripping.
- **One-Click Slow-Domain WinMTR (New in v4.3.0)**: Right-click any query (or click the inline **Trace** button on slow `>100ms` queries) in the live log to launch driverless `IcmpSendEcho2` route tracing for the domain or any resolved IPv4 address.
- **Pre/Post Rhai Script Hooks**: Optional sandboxed hooks run directly inside the proxy pipeline with zero overhead when disabled — see [Platform Extensions](Platform-Firewall-Links-and-Risk).

![Acrylic Local DNS Overrides — Wildcard, Regex, CNAME, NX & AcrylicHosts.txt Import](images/local-rules.png)

---

## 🇨🇳 简体中文

Windows 原生网卡只支持明文 UDP/53 与部分 Windows 11 DoH，无法原生使用 **DoT (TLS:853)**、**DoQ (QUIC:853)**、泛域名本地覆写、最速 IP 优选或广告域名拦截。

RustDNS 内置了轻量高性能的 **本地 DNS 代理 (`127.0.0.1:53`)**（**默认关闭、按需一键开启**），开启后自动把当前选中网卡指向 `127.0.0.1`，解锁全系统加密协议桥接、Acrylic 级本地覆写、SmartDNS 级加速、进程级归因与本地安防。

![本地 DNS 代理工作台：127.0.0.1:53 实时查询日志、国内外分流徽章与 SmartDNS 优选统计](images/proxy.png)

---

## 1. Acrylic 级本地 DNS 覆写与 `AcrylicHosts.txt` 迁移（v4.3.0 新增）

Windows 原生 `hosts` 文件不支持泛域名（如 `*.local`、`*.test`），传统 Acrylic DNS Proxy 较为老旧且修改配置后常需手动重启服务。RustDNS 在 **「本地代理 → 本地覆写」** 中完整实现了现代化的无锁热加载本地覆写层：

![Acrylic 级本地 DNS 覆写：通配符、正则、CNAME、NX 拦截、草稿试测与 AcrylicHosts.txt 导入](images/local-rules.png)

### 支持的规则语法

| 规则类型 | 示例写法 | 说明 |
| --- | --- | --- |
| **精确 / 泛域名 IPv4** | `127.0.0.1 *.test` | 将所有 `*.test` 解析到 `127.0.0.1` |
| **精确 / 泛域名 IPv6** | `::1 *.dev.local` | 将所有 `*.dev.local` 的 AAAA 解析到 `::1` |
| **正则表达式匹配** | `127.0.0.1 /^svc-[0-9]+\.local$/` | 使用 `/` 包裹正则，灵活匹配微服务命名规则 |
| **`CNAME` 别名重写** | `CNAME api.test app.test` | 返回 CNAME 指向目标域名，并可联动本地 Hosts/规则继续解析 |
| **`NX` 直接拦截** | `NX /^ads?\.example\.org$/` | 直接返回 `NXDOMAIN` 拦截（日志中标为 `block` 并注明命中规则） |

### 严格匹配优先级与热加载

1. **确定性优先级**：**精确规则 > 泛域名通配符 > 正则规则 > 标准系统 Hosts > 上游转发**（安全威胁检查仍优先于本地覆写执行，防止恶意劫持）。
2. **零重启 `ArcSwap` 热更新**：点击 **「保存并应用」** 后通过无锁 `ArcSwap` 指针原子替换，毫秒级生效，无需重启本地代理服务，也不改动系统 `C:\Windows\System32\drivers\etc\hosts`。
3. **草稿即时预览测试**：在底部输入框填入域名与记录类型（如 `api.test` / `A`）点击 **「测试草稿」**，保存前即可直观看到最终命中的规则类型、来源行号与解析结果。
4. **老用户无缝迁移（导入 `AcrylicHosts.txt`）**：直接点击 **「导入 AcrylicHosts.txt」** 或把旧的 `.txt` 规则文件拖入编辑框，RustDNS 会自动转换兼容语法并报告无法识别的注释或保留行。

---

## 2. 快速启动与三重防断网护栏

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

## 3. 六阶段高性能转发流水线

每一条进入 `127.0.0.1:53` 的 DNS 请求都会依次经过低延迟 Rust 异步流水线：

1. **ETW / Socket 进程溯源、专注模式叠加层 & 威胁限流**：识别发起进程，执行按进程 QPS 洪泛保护与进程专属策略；若游戏/会议专注模式已激活，瞬时压制后台更新器/遥测域名（游戏白名单与内网永久豁免）。
2. **规则拦截、Acrylic 本地覆写 & Hosts 覆写**：微秒级匹配十万级反转前缀树、Acrylic 泛域名/正则/CNAME 覆写以及 Hosts 工作台启用分组的本机映射。
3. **乐观内存缓存（Stale-While-Revalidate）**：未过期命中直接返回（`< 0.2ms`）并动态扣减剩余 TTL；已过期但在宽限期（默认 `3600s`）内先秒回旧缓存并后台异步刷新。
4. **Singleflight 并发合并**：同一毫秒内浏览器/多进程并发查询相同域名时合并为单次上游请求并共享结果。
5. **智能分流 + Hedged Request 竞速 + 自适应熔断**：支持内网后缀回落原 DHCP 上游、40ms 并发竞速以及 EWMA 上游熔断自愈（`15s → 60s → 300s`）。
6. **SmartDNS 最速 IP 优选 + 智能双栈 & Type 65 改写**：返回经过真实握手测速排序的最快 IP，并异步批量写入实时日志与 SQLite。

---

## 4. SmartDNS 级最速 IP 优选（Speed-Pick）

当上游针对某个 CDN 域名返回多个 IP 时，RustDNS 按 IPv4 `/24` 与 IPv6 `/48` 去重选取代表节点（默认最多 `6` 个候选），并发执行零载荷 `TCP:443 / 80` 握手探活（可选回退 Win32 ICMP）：

| 模式 | 工作方式 | 适用场景 |
| --- | --- | --- |
| **`FastFirst`（默认推荐）** | 首次请求**零额外等待**直接返回上游结果，后台并发测速后将最快 IP 顺序写入优选缓存（默认 TTL `300s`） | 日常网页浏览、综合桌面使用 |
| **`StrictRace`（严格竞速）** | 首次请求即在预算时间（默认 `150ms`）内并发竞速，**当场只返回实测最快的 Top 1~2 个 IP** | Steam、GitHub、竞技游戏服务器（或通过游戏专注模式自动激活） |

---

## 5. 智能双栈与 RFC 9460 Type 65 (`HTTPS`) 改写

- **动态双栈 RTT 优选**：IPv6 探测失败或比 IPv4 慢超过阈值（默认 `30ms`）时，自动对 AAAA 返回干净的 `NOERROR + NODATA`，引导应用秒切 IPv4。
- **RFC 9460 Type 65 (`HTTPS`) 报文改写**：在二进制层面精准剥离 `ipv6hint`（可选 `ech`），同时保留 `alpn` 与 `ipv4hint`，彻底解决 Chrome / Edge 绕过普通 AAAA 屏蔽导致的 IPv6 卡顿。

---

## 6. 实时查询日志与右键慢域名一键路由追踪

本地代理页使用虚拟滚动渲染最近 **2,000 条**实时解析记录，支持按关键字、处理动作（`proxy` / `cache` / `stale_cache` / `block` / `hosts` / `error`）以及 **「慢查询 >100ms」** 一键筛选。

- **慢查询行内快捷追踪**：延迟超过 `100ms` 的慢查询会在操作列直接出现 **「追踪」** 快捷按钮，一键跳入 [无驱动 WinMTR](Platform-Firewall-Links-and-Risk) 分析逐跳丢包与延迟瓶颈。
- **右键任意一条日志**可执行：
  - **一键路由追踪 (MTR)**（支持追踪查询域名，或直接追踪解析出的任意 IPv4 地址）
  - 屏蔽 / 放行该域名（即时热生效）
  - 仅对该域名禁用 IPv6 (`drop_aaaa`) 或指定上游分流
  - 查看发起进程画像 / 添加到本地 Hosts / 在 VirusTotal 查信誉
