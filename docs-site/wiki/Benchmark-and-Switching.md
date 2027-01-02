# Precision Benchmark, Isolated Network Profiles & Safe Rollback / 精准测速、独立网络档案与安全回滚

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

- **Strictly Isolated Per-Network Profiles (v4.4.0)**: Every distinct network environment (hashed by adapter GUID, Wi-Fi SSID, gateway IP/MAC, DNS suffix, and active System Proxy / TUN status) stores its own benchmark history under `%APPDATA%\RustDNS\network_profiles\<id>.json`. Displays honest active probe egress (`System Default Route` / `System Proxy Active` / `TUN Active`), warns when results are older than 24h, lets you inspect/delete legacy or other saved profiles read-only, and routes late in-flight results back to the starting network so switching networks mid-test never causes cross-network contamination.
- **5 Benchmark Precision Tiers & Tail Latency Statistics (v4.4.0)**: Choose between **Quick (3 rounds)**, **Standard (10 rounds)**, **Precision (30 rounds, concurrency ≤ 8)**, **Deep (100 rounds, concurrency ≤ 4, cancellable)**, and **Continuous Monitor (`30s / 60s / 3m / 5m`)**. Reports both **Overall Best** and **Lowest Latency**, **P50 / P95 tail latency** (strictly gated on `>= 5` valid samples to prevent misleading small-sample P95s), outlier spike counts, **Recommendation Confidence (`High / Medium / Low`)**, and **multi-IP CDN `TCP:443` verification** (up to 4 resolved IPs concurrently).
- **5-Factor Scoring & 5 Recommendation Modes**: Ranks resolvers on a 0–100 scale combining DNS latency, reachability, CDN quality, jitter, and historical EMA stability across **Balanced, Gaming, Video, Developer (with per-domain GitHub/npm/Docker reachability checks), and Privacy** modes. Unmeasured CDN fields are never falsely rewarded, and failed probes explicitly penalize score.
- **Unified Smart Apply & Rust-Owned 15s Safe Apply**: Writes UDP directly to Windows, registers Windows 11 native DoH templates when supported, and bridges DoT/DoQ/TCP via the local `127.0.0.1:53` proxy (with v4.7.0 concurrent DoH bootstrap and `4500ms` multi-domain self-test hardening). Snapshots adapter DNS before switching and auto-rolls back on 3-tier probe failure, 15-second timeout, exit, or crash recovery (`safe_apply_pending.json`).

![RustDNS v4.7.0 Benchmark Workbench — Isolated network profile bar, 5 precision tiers & Top 8 real latency comparison](images/benchmark.png)

---

## 🇨🇳 简体中文

## 1. 五协议真实 DNS 测速引擎

RustDNS 测速**不是简单的 ICMP Ping**，而是使用纯 Rust 异步引擎直接构造并发送真实 DNS 报文，测量完整查询往返耗时（RTT）：

| 协议 | 端口 / 方式 | 适用说明 |
| --- | --- | --- |
| **UDP** | `53` (RFC 1035 + EDNS0) | 传统低延迟明文解析；收到 `TC=1` 截断标志自动切 TCP 重试 |
| **TCP** | `53` | 排查 UDP 丢包或长 TXT/HTTPS 响应 |
| **DoH** | `HTTPS` (RFC 8484) | 加密解析防劫持；自动拆分 **首包建连耗时（TCP+TLS）** 与 **HTTP/2 复用稳态耗时** |
| **DoT** | `853` (RFC 7858 / TLS) | TLS 加密传输；点击应用自动桥接 [本地代理](Local-Proxy-and-SpeedPick) |
| **DoQ** | `853` (RFC 9250 / QUIC) | 基于 QUIC 的零队头阻塞加密 DNS；点击应用自动桥接 [本地代理](Local-Proxy-and-SpeedPick) |

---

## 2. 网络环境独立测速档案（v4.4.0 新增）

家庭宽带、公司内网、手机热点与开启 TUN/系统代理后的网络环境差异极大。RustDNS v4.4.0 起彻底取消全局混存，改为按网络指纹严格隔离：

- **独立指纹维度**：网卡 GUID + Wi-Fi SSID + 网关 IP/MAC + DNS 后缀 + 系统代理/TUN 运行态，单独落盘于 `%APPDATA%\RustDNS\network_profiles\<id>.json`。
- **测速页顶部网络档案条**：
  - 展示当前网络名称（如 `以太网 (系统代理)`）、诚实的**实际探测出口**（`系统默认路由` / `系统代理活跃（按系统路由探测）` / `TUN 隧道活跃`）、IPv4/IPv6 双栈状态与最近测速时间。
  - 若当前档案超过 **24 小时** 未更新，会主动提示 **「超过 24 小时 · 建议复测」**。
  - 右上角下拉框支持**只读浏览或清理**其他已保存网络档案以及旧版本历史数据（`legacy-unscoped`）。
- **严格防跨网污染**：若测速进行途中切换了 Wi-Fi 或开关了代理，迟到结果仅归档回发起测速时的原网络档案，绝不污染当前新网络；[专注模式 2.0](Platform-Firewall-Links-and-Risk) 的自动选优上游也只采信当前网络 24 小时内的新鲜档案。

---

## 3. 五档测速精度、分位数与多 IP CDN 校验（v4.4.0 升级）

![DNS 测速工作台 v4.7.0：网络独立档案条、五档精度按钮、Top 8 实测延迟柱状图与区间哑铃图](images/benchmark.png)

### 3.1 五档测速精度选择

| 精度档位 | 采样轮数 | 并发与防过载控制 | 适用场景 |
| --- | --- | --- | --- |
| **快速 · 3 轮** | 3 轮/节点 | 默认高并发 | 日常快速初筛可用 DNS |
| **标准 · 10 轮** | 10 轮/节点 | 标准并发，自动解锁 P95 长尾分位 | 推荐默认深度对比 |
| **精准 · 30 轮** | 30 轮/节点 | 自动限流并发 `≤ 8` 防止路由器/运营商限速 | 排查晚高峰抖动与长尾毛刺 |
| **深度 · 100 轮** | 100 轮/节点 | 自动限流并发 `≤ 4`，支持随时取消 | 专业压测稳定性与异常峰值 |
| **持续监测** | 按 `30s / 60s / 3m / 5m` 定时轮询 | 轻量低频采样 | 观察连续数十分钟的线路波动 |

### 3.2 统计诚实度与防“假快”机制

1. **区分「综合最佳」与「最低延迟」**：顶部摘要明确区分 5 维综合评分最高者与纯延迟最低者，避免把高丢包或 CDN 调度极差的“假快 DNS”错推为第一名。
2. **P50 / P95 长尾分位数门控与异常峰值**：严格限定仅当有效样本 **`≥ 5` 轮** 时才展示 P95（不足 5 轮明确标注「样本不足」），同时统计延迟突发异常峰值次数。
3. **推荐可信度分级**：结合有效样本轮数、是否勾选多 IP CDN 校验与波动程度，对推荐结果标注 **高可信 / 中可信 / 低可信** 及具体原因。
4. **多 IP CDN 真实建连校验（`TCP:443`）**：开启后对上游返回的最多 **4 个候选 IP** 并发执行真实 `TCP:443` 握手测试，未检测的 CDN 项不计入权重，探测失败会扣减得分；点击任意行打开右侧详情抽屉即可查看可达 IP 数、中位耗时与逐 IP 明细。
5. **五档推荐模式联动场景域名包**：
   - **综合最佳 / 游戏模式 / 视频模式 / 开发模式 / 隐私模式**（隐私模式自动过滤明文 UDP 节点；开发模式采用独立权重并校验 GitHub / npm / Docker 等开发服务分域名可达性）。
   - 配合 **「防缓存冷测」**（自动附加随机子域前缀），测出上游递归服务器的真实解析能力而非内存缓存。

---

## 4. Safe Apply 防断网安全切换与代理自检加固

在「偏好设置」中默认开启 **Safe Apply 安全确认模式**（由 Rust 后端 `SafeApplyManager` 托管，并落盘 `safe_apply_pending.json` 防止崩溃断网）：

1. **统一智能应用 (`apply_preset_smart`)**：
   - `UDP` 直写 Windows 网卡 DNS（若此前残留静态 IPv6 DNS 而新预设为纯 IPv4，自动清理 IPv6 回 DHCP 防止 AAAA 走旧上游）。
   - `DoH` 在 Windows 11 上优先注册系统原生 DoH 模板（支持「允许回退明文 `udpfallback=yes`」或「严格加密 `udpfallback=no`」），Windows 10 自动走本地代理桥接。
   - `DoT / DoQ / TCP` 自动通过本地 `127.0.0.1:53` 代理桥接或热切换生效，保证实际生效协议与测速结果一致。
   - **v4.7.0 代理自检与引导加固**：应用 DoH/DoT/DoQ 触发本地代理前，并发预解析 DoH 域名 IP（IPv4 优先，无系统 DNS 依赖且热切换不自环），海外 DoH 主上游自动适配系统代理回退；本地代理自检采用 `4500ms` 并发多域名竞速探活（严格大于 `3000ms` 上游超时），并在失败时直出真实上游报错与协议排障建议，绝不盲改网卡。
2. **三级连通性校验 + 15 秒倒计时自动回滚**：
   - 写入新 DNS 并执行合并式静默延迟清缓存（`flush_dns_cache_with_settle`，消除 Windows `Dnscache` 切换过渡期负缓存）后，立刻执行 Tier 1 目标 DNS 直连 + Tier 2 Windows 系统实际解析 + Tier 3 `TCP:443` 建连校验。
   - 校验通过后进入 **15 秒确认倒计时**（托盘同步提供「保留 / 撤销」）；校验失败、15 秒未确认或程序意外崩溃强杀，系统 100% 自动按绑定快照还原原网卡配置（如原为本地代理则热备保持直至确认后再释放）。

---

## 5. 自定义预设、JSON 导入导出与快照 Diff 回滚

进入左侧 **「预设与快照」** 页面：

![自定义 DNS 预设与配置快照 Diff 回滚界面](images/presets.png)

- **JSON 批量导入导出**：支持自定义 UDP / TCP / DoH / DoT / DoQ 预设批量导入，详情抽屉可完整查看 IPv6 地址、DoH 模板与备注。
- **快照 Diff 时间线**：每次通过 GUI、托盘、自动规则或 CLI 修改 DNS 前自动保留最近 **30 条**快照（完整记录 IPv4 模式/地址、IPv6 模式/地址与 Windows 11 DoH 状态），以 `变更前 → 变更后` Diff 样式清晰呈现，支持精确还原「IPv4 静态 + IPv6 DHCP」混合模式。

---

## 相关文档

- [一键体检、解析追踪与长期质量分析 2.0](Health-Doctor-and-Insights)
- [网络故障分析中心、网站诊断 2.0 与脱敏日报](Fault-Center-and-Monitoring)
- [本地代理、精细化缓存与 Acrylic 本地覆写](Local-Proxy-and-SpeedPick)
- [常见问题：应用 DNS 提示本地代理自检失败怎么办](FAQ-and-Troubleshooting)
