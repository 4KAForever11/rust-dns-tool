# Local DNS Proxy, Cache Manager & Acrylic Local Rules / 本地代理、精细化缓存与 Acrylic 本地覆写

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

- **Dual-Stack Local Proxy (`127.0.0.1:53` + `[::1]:53`)**: Opt-in (off by default, 0 RAM/port usage when stopped). Unlocks system-wide DoT/DoQ encryption, hedged dual-upstream racing, Singleflight query coalescing, and EWMA circuit breakers.
- **v4.7.0 Hardened Startup & Hot-Swap Reliability**:
  - **Concurrent DoH Bootstrap & Loop Prevention**: Pre-resolves configured DoH hostnames concurrently (IPv4-first with direct UDP fallback via `223.5.5.5` / `119.29.29.29` / `1.1.1.1`) before switching NIC DNS to `127.0.0.1`, and atomically swaps `ArcSwap<reqwest::Client>` on live upstream changes without ever looping back onto `127.0.0.1`.
  - **Wildcard `0.0.0.0:53` Port Guard & `4500ms` Concurrent Self-Test**: Detects Windows wildcard `0.0.0.0:53` port stealers (ICS `svchost`, Clash, AdGuard) before touching NIC DNS, runs a `4500ms` concurrent multi-domain self-test (`www.baidu.com`, `www.qq.com`, `example.com`), and surfaces exact upstream errors + protocol hints instead of generic timeouts.
- **Granular Cache Manager & Selective Invalidation (v4.5.0)**: Inspect fresh hits vs. stale grace hits vs. background refreshes vs. upstream queries; filter & purge negative cache (`NXDOMAIN`/empty); refresh or delete individual entries; batch-purge by domain suffix + qtype; warm up up to 30 domains; tune entry count (`256–32768`) & memory budget (`1–64 MB`); save unrelated settings with **zero healthy-cache flush**.
- **Log Right-Click Temporary Domain Allowlist (v4.5.0)**: Right-click any entry in live logs to temporarily allow a domain for `5 / 30 / 60 min` globally (or `30 min` scoped strictly to that app process), with a live countdown bar, early revoke, and 1-click re-test in Path Trace.
- **Acrylic-Grade Local DNS Overrides**: Wildcards (`127.0.0.1 *.test`, `::1 *.dev.local`), regex (`NX /^ads?\.example\.org$/`), `CNAME` rewrites, deterministic precedence (**Exact > Wildcard > Regex > System Hosts > Upstream**), lock-free `ArcSwap` hot reload, draft tester, and drag-and-drop **`AcrylicHosts.txt` importer**.
- **SmartDNS Fastest-IP Selection (`SpeedPick`) & 1-Click Slow-Domain WinMTR**: Concurrent TCP:443/80 probing (`FastFirst` or `StrictRace`), dynamic dual-stack preference, RFC 9460 Type 65 `ipv6hint` stripping, and 1-click slow-row MTR launch.

![Local Proxy Cache Manager v4.7.0 — Fresh/stale/negative cache telemetry, 30-domain warm-up, suffix purge & memory budget](images/cache-manager.png)

---

## 🇨🇳 简体中文

Windows 原生网卡只支持明文 UDP/53 与部分 Windows 11 DoH，无法原生使用 **DoT (TLS:853)**、**DoQ (QUIC:853)**、泛域名本地覆写、精细化缓存管理、最速 IP 优选或广告域名拦截。

RustDNS 内置了轻量高性能的 **本地 DNS 代理 (`127.0.0.1:53`)**（**默认关闭、按需一键开启**），开启后自动把当前选中网卡指向 `127.0.0.1`，解锁全系统加密协议桥接、精细化缓存治理、Acrylic 本地覆写、SmartDNS 优选与进程归因。

![本地 DNS 代理工作台 v4.7.0：127.0.0.1:53 实时查询日志、国内外分流徽章与 SmartDNS 优选统计](images/proxy.png)

---

## 1. 精细化缓存管理与选择性失效（v4.5.0 新增）

切换到 **「本地代理 → 缓存管理」**，不再把缓存当成黑盒，所有状态一目了然且可控：

![本地代理缓存管理 v4.7.0 实机 — 命中细分、负缓存管理、热门域名预热、按后缀批量清理与内存预算](images/cache-manager.png)

- **四维度命中率细分**：清晰拆分 **新鲜命中**、**过期宽限应答（Stale-While-Revalidate）**、**后台主动刷新** 与 **实际穿透上游查询**，轻松评估本地代理提速效果。
- **明细表与负缓存治理**：展示域名、记录类型、解析结果、剩余 TTL、命中次数与来源上游；支持一键筛选 **「仅看负缓存（`NXDOMAIN` / 空应答）」** 与 **「清理全部负缓存」**，瞬间解除域名刚上线时的误缓存打不开问题。
- **单条刷新 / 删除 & 按条件批量清理**：每条记录均支持 **单条立即刷新**（向上游重新解析覆盖）与 **单条删除**；也可输入域名后缀（如 `github.com`）+ 记录类型（如 `AAAA`）精准批量清理。
- **热门域名 Top 12 & 一键缓存预热**：高频域名自动汇聚展示；支持填入最多 **30 个常用域名**（每行或逗号分隔，并发限流 6）一键预热写入缓存。
- **自定义容量与内存预算 + 选择性缓存失效**：
  - 自由设定 **最大缓存条数（`256–32768`）** 与 **内存预算上限（`1–64 MB`）**。
  - **选择性缓存失效**：修改缓存预算、告警、隐私等无关设置点击 **「保存预算（不清空缓存）」** 时，**100% 保留健康缓存**；仅修改屏蔽/分流/`drop_aaaa` 规则时只精准失效受影响的域名或 IPv6/HTTPS 条目，并递增 `epoch` 防止切换前在途旧响应回写污染。

---

## 2. 实时查询日志、右键临时放行与慢域名追踪（v4.5.0 升级）

本地代理实时日志采用虚拟滚动渲染最近 **2,000 条**解析记录，支持按关键字、处理动作（`proxy` / `cache` / `stale_cache` / `block` / `hosts` / `error`）及 **「慢查询 >100ms」** 一键筛选：

- **右键单域名临时放行（v4.5.0 新增）**：排障遇到某网站疑似被广告规则误拦时，无需手动改订阅，直接右键该日志即可选择：
  - **临时放行 `5 分钟 / 30 分钟 / 60 分钟`（全局生效）**
  - 当记录包含进程归因时，还可选择 **「仅对该应用临时放行 30 分钟」**（只放行当前软件，其他程序继续拦截）
  - 日志顶部实时展示生效中的临时放行倒计时条，支持 **提前撤销** 或点击 **「复测」** 一键跳至 [解析追踪](Health-Doctor-and-Insights) 验证放行效果；规则模拟器与真实转发实时同步。
- **慢查询一键 WinMTR 路由追踪**：延迟 `> 100ms` 的慢查询在操作列直接出现 **「追踪」** 按钮（右键任意日志同样支持），一键跳入 [无驱动 WinMTR Pro](Platform-Firewall-Links-and-Risk) 追踪该域名或解析出的 IPv4 地址。

---

## 3. Acrylic 级本地 DNS 覆写与 `AcrylicHosts.txt` 导入

Windows 原生 `hosts` 不支持泛域名，RustDNS 在 **「本地代理 → 本地覆写」** 提供了现代化的无锁热加载本地覆写层：

![Acrylic 级本地 DNS 覆写 v4.7.0：通配符、正则、CNAME、NX 拦截、草稿试测与 AcrylicHosts.txt 导入](images/local-rules.png)

| 规则类型 | 示例写法 | 说明 |
| --- | --- | --- |
| **精确 / 泛域名 IPv4** | `127.0.0.1 *.test` | 将所有 `*.test` 解析到 `127.0.0.1` |
| **精确 / 泛域名 IPv6** | `::1 *.dev.local` | 将所有 `*.dev.local` 的 AAAA 解析到 `::1` |
| **正则表达式匹配** | `127.0.0.1 /^svc-[0-9]+\.local$/` | 使用 `/` 包裹正则，灵活匹配微服务命名 |
| **`CNAME` 别名重写** | `CNAME api.test app.test` | 返回 CNAME 指向目标域名，并联动本地规则继续解析 |
| **`NX` 直接拦截** | `NX /^ads?\.example\.org$/` | 直接返回 `NXDOMAIN` 拦截并在日志注明命中规则 |

- **确定性优先级**：**精确规则 > 泛域名通配符 > 正则规则 > 标准系统 Hosts > 上游转发**（安全威胁检测仍优先执行）。
- **零重启 `ArcSwap` 热更新 & 草稿试测 & `AcrylicHosts.txt` 一键拖入**：毫秒级生效、不改动系统 `hosts` 文件，支持保存前试测与老用户一键迁移。

---

## 4. 启动自检、DoH 预引导与四重防断网护栏（v4.7.0 加固）

1. **53 端口通配符冲突精准检测（v4.7.0 修复）**：通过 Win32 `GetExtendedUdpTable` / `GetExtendedTcpTable` 始终扫描 53 端口占用，即使 `127.0.0.1:53` 可绑定也能抓出监听在 `0.0.0.0:53` 上的冲突程序（Clash / Mihomo / AdGuard / Windows ICS `svchost.exe`），拒绝静默丢包。
2. **DoH 并发预引导与热切换防回环（v4.7.0 新增）**：切换网卡至 `127.0.0.1` 前并发预解析主/备/海外 DoH 域名 IP（IPv4 优先，系统 DNS 失效时直连 UDP 引导）；代理运行中热切换上游时后台通过直接 UDP 引导刷新 `ArcSwap<reqwest::Client>`，彻底消除 `127.0.0.1` 自环死锁；海外 DoH 主上游在开启系统代理共存时自动走系统代理回退。
3. **先自检、后切网卡（v4.7.0 加固）**：监听 `127.0.0.1:53` 后发起 `4500ms` 并发多域名自检（`www.baidu.com` / `www.qq.com` / `example.com`，严格大于 `3000ms` 上游超时，并跳过本进程同步签名校验阻塞）；若失败则**绝不修改网卡**，直接展示真实上游报错与协议排障建议。
4. **退出 / 关机 / 崩溃自动自愈**：写入 `%APPDATA%\RustDNS\proxy_active.lock`；停止代理、托盘退出、Windows 关机（`WM_QUERYENDSESSION`/`WM_ENDSESSION`）自动还原原网卡 DNS；遭遇断电或强杀后下次启动顶部弹出红色 **「一键恢复原网卡 DNS」** 条（或执行 `rustdns proxy recover`）。

---

## 5. SmartDNS 最速 IP 优选与智能双栈（Type 65 改写）

- **最速 IP 优选（`SpeedPick`）**：按 IPv4 `/24` 与 IPv6 `/48` 去重取代表节点（并发受全局 `Semaphore(24)` 限流），支持 **`FastFirst`（日常零等待后台优选）** 与 **`StrictRace`（游戏/专注模式当场竞速只返回最快 IP）**。
- **动态双栈与 RFC 9460 Type 65 (`HTTPS`) 改写**：IPv6 不通或显著慢于 IPv4 时返回干净 `NOERROR + NODATA`，并在二进制层精准剥离 Type 65 中的 `ipv6hint`（保留 `alpn` 与 `ipv4hint`），根治 Chrome / Edge IPv6 卡顿。
