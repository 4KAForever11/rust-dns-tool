# Benchmark Workbench, Safe Apply & Snapshot Rollback / 测速工作台、安全切换与快照回滚

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

- **Real Protocol Benchmarking**: Sends authentic DNS wire queries over **UDP/53, TCP/53, DoH (RFC 8484), DoT (TLS:853), and DoQ (QUIC:853)** across scenario packs (Domestic CN, GitHub/Dev, Steam/Gaming, Streaming, Anti-Pollution), with optional anti-cache random subdomains and real `TCP:443` CDN edge reachability checks.
- **5-Factor Scoring & 5 Recommendation Modes**: Ranks resolvers on a 0–100 scale combining DNS latency (25%), reachability (30%), CDN quality (25%), jitter (10%), and historical EMA stability (10%) across **Balanced, Gaming, Video, Developer, and Privacy** modes.
- **Unified Smart Apply (`apply_preset_smart`)**: Writes UDP directly to Windows, registers Windows 11 native DoH templates when supported, and seamlessly bridges DoT / DoQ / TCP through the local `127.0.0.1:53` proxy so applied protocols always match benchmarked ones.
- **Rust-Owned Safe Apply & Crash Recovery**: Automatically snapshots adapter DNS (including native Win32 `DNS_INTERFACE_SETTINGS3` backup) before switching, runs 3-tier connectivity verification during a 15-second confirmation countdown, and auto-rolls back on failure, timeout, exit, or crash recovery (`safe_apply_pending.json`).

---

## 🇨🇳 简体中文

## 1. 全协议真实 DNS 测速引擎

RustDNS 测速**不是简单的 ICMP Ping**，而是使用纯 Rust 异步引擎直接构造并发送真实的 DNS 报文，测量完整的查询解析往返耗时（RTT）：

| 协议 | 端口 / 方式 | 适用说明 |
| --- | --- | --- |
| **UDP** | `53` (RFC 1035 + EDNS0) | 传统低延迟明文解析；收到 `TC=1` 截断标志时自动切 TCP 重试 |
| **TCP** | `53` | 适合排查 UDP 丢包或长 TXT/HTTPS 记录 |
| **DoH** | `HTTPS` (RFC 8484) | 加密解析防劫持；自动拆分 **首包建连耗时（TCP+TLS）** 与 **HTTP/2 复用稳态耗时** |
| **DoT** | `853` (RFC 7858 / TLS) | TLS 加密传输，测速与诊断原生支持；系统级应用需配合 [本地代理](Local-Proxy-and-SpeedPick) |
| **DoQ** | `853` (RFC 9250 / QUIC) | 基于 QUIC 的零队头阻塞加密 DNS；系统级应用需配合 [本地代理](Local-Proxy-and-SpeedPick) |

---

## 2. 场景化测速与防“假快”技巧

在测速页顶部可按实际使用场景切换测速配置：

### 2.1 内置多场景域名包

- **日常国内 (`cn`)**：面向微信、B 站、百度、电商等国内主流站点 CDN 调度
- **GitHub 与开发者 (`dev`)**：针对 GitHub、npm、PyPI、Docker Hub 等研发域名
- **Steam 与游戏 (`gaming`)**：针对 Steam 商店、下载节点与游戏联机平台
- **流媒体 (`streaming`)**：针对视频与流媒体平台解析节点
- **防污染探测 (`pollution`)**：检测是否存在内网/保留/典型污染 IP 返回（异常结果会被标注疑似污染警告）
- **自定义域名 (`custom`)**：输入你关心的任意业务域名（支持中文 IDN 域名）

### 2.2 两个强烈推荐的高阶开关

1. **随机子域防缓存（冷测模式）**
   - 勾选后会自动附加随机子域前缀发起探测，避免只测到递归服务器本地内存缓存，更真实地反映上游的递归解析能力。
2. **CDN 调度质量校验（TCP:443 真实建连）**
   - 很多公共 DNS 虽然回复 DNS 报文只要 3ms，但把你调度到了跨省或海外慢节点。
   - 开启该选项后，RustDNS 会对解析出来的目标 IP 并发做一次真实的 `TCP:443` 握手测速，并直观展示 **DNS 耗时 + CDN 建连耗时**，帮你挑出“**解析快且调度准**”的真正好 DNS。

---

## 3. 读懂测速工作台微可视化

- **等宽对齐与悬停冻结**：所有延迟、抖动与可用性数字启用 `tabular-nums` 防跳动；测速进行中或鼠标悬停列表时冻结重排，防止点击某一行时突然跳走。
- **当前最优 DNS 胶囊**：页面顶部实时钉住当前最快节点，按 `Ctrl + B` 即可一键应用。
- **区间哑铃图（Min – Avg – Max）**：一条微缩水平线段标示最小到最大波动区间，圆点位置代表平均值——线段越短代表线路越稳、抖动越小。
- **Top 8–12 交互对比柱状图**：显示协议标签（UDP / DoH / DoT / DoQ），悬停展示详细统计与解析 IP，点击任意柱子可直接定位或应用该预设。
- **使用中标识**：当前选中网卡正在生效的 DNS 会在列表中以左侧高亮竖条与 **「使用中」** 徽章标记。

![DNS 测速工作台：当前最优胶囊、交互对比柱状图与区间哑铃图](images/benchmark.png)

---

## 4. Safe Apply 防断网安全切换

在「偏好设置」中默认开启 **Safe Apply 安全确认模式**：

1. 点击应用任意 DNS 预设或自定义 DNS 前，RustDNS 自动为当前网卡创建完整快照（记录 IPv4 模式/地址、IPv6 模式/地址、Windows 11 DoH 开关与模板 URL）。
2. 写入新 DNS 并自动刷新系统缓存。
3. **立刻触发基准连通性探活**（并发探测多个基准域名），同时页面底部弹出 **15 秒确认倒计时条**：
   - 若探活全部失败（例如校园网/企业网拦截 443 导致严格 DoH 断网），**自动立即回滚**到切换前快照。
   - 若探活成功，点击 **「保留当前配置」** 结束确认；若 15 秒内未操作，也会自动回滚确保不会锁死远程桌面或断网。

### Windows 11 DoH 严格加密 vs 允许回退明文

- **允许回退明文（默认推荐）**：注册 DoH 模板时使用 `udpfallback=yes`，当网络临时屏蔽 443 端口时自动降级明文解析不断网。
- **严格加密**：使用 `udpfallback=no`，强制仅允许加密通信。建议在开启 Safe Apply 的前提下测试启用；如遇断网问题可参考 [FAQ：切换 DoH 后断网怎么办](FAQ-and-Troubleshooting#2-切换-doh-后断网或网页打不开怎么办)。

> 应用纯 IPv4 预设时，如果该网卡之前遗留了静态 IPv6 DNS，RustDNS 会自动将 IPv6 清理回 DHCP，防止 AAAA 记录继续走旧上游造成解析不一致。

---

## 5. 自定义预设、JSON 导入导出与快照 Diff 回滚

进入左侧 **「预设与快照」** 页面：

![自定义 DNS 预设与配置快照 Diff 回滚界面](images/presets.png)

### 5.1 自定义预设 JSON 导入示例

你可以点击 **「导入 JSON」** 批量导入团队或个人维护的 DNS 列表：

```json
[
  {
    "id": "custom-office-dns",
    "group": "自定义",
    "name": "公司研发内网 DNS",
    "primary": "10.10.0.53",
    "secondary": "223.5.5.5",
    "ipv6Primary": null,
    "ipv6Secondary": null,
    "dohUrl": null,
    "tlsServerName": null,
    "protocol": "udp",
    "note": "优先解析内部 Git 与测试服",
    "isBuiltin": false,
    "tags": ["内网", "办公"]
  },
  {
    "id": "custom-nextdns-doq",
    "group": "自定义",
    "name": "我的 NextDNS (DoQ)",
    "primary": "45.90.28.0",
    "secondary": "45.90.30.0",
    "ipv6Primary": null,
    "ipv6Secondary": null,
    "dohUrl": "https://dns.nextdns.io/abcdef",
    "tlsServerName": "abcdef.dns.nextdns.io",
    "protocol": "doq",
    "note": "个人 NextDNS 配置",
    "isBuiltin": false,
    "tags": ["DoQ", "隐私"]
  }
]
```

### 5.2 快照 Diff 时间线与一键还原

- 每次通过 GUI、托盘、自动规则或 CLI 修改 DNS 前，系统最多保留最近 **30 条**配置快照（亦支持手动点击「立即备份当前网卡」）。
- 快照列表以 **变更前后 Diff 样式** 清晰展示（例如 `DHCP → 223.5.5.5, 223.6.6.6`）与相对时间，点击 **「一键回滚」** 可精确还原包含 **IPv4 静态 + IPv6 DHCP 混合模式** 及 **DoH 状态** 在内的完整配置。
