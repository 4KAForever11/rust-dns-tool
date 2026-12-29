# Hosts Group Workbench & Network Auto-Profile / Hosts 分组工作台与网络场景自动切换

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

- **Managed Hosts Workbench**: Organize local dev and remote ETag-subscribed Hosts groups with priority ordering, live syntax validation, cross-group conflict detection, and safe merge that strictly preserves native Windows/Docker/WSL sections outside `# >>> RustDNS Managed Start >>>`.
- **Network Auto-Profile**: Event-driven Win32 network watcher (1.5s debounce) automatically switches DNS presets or restores DHCP based on Wi-Fi SSID, BSSID, gateway MAC, or DNS suffix (e.g., Home / Office / Campus / Hotspot), with automatic pause when system proxy/TUN coexistence requires it.

---

## 🇨🇳 简体中文

## 一、Hosts 分组治理工作台

在左侧进入 **「Hosts 管理」**，可以像专业 Hosts 工具一样管理多套开发、测试与社区加速映射，同时享受与 RustDNS 本地代理和诊断工具的原生联动。

![Hosts 分组工作台：左侧轨道管理、跨分组冲突检测与语法高亮编辑器](images/hosts.png)

### 1. 安全受管区块（绝不破坏 Docker / WSL 与原内容）

RustDNS 写入 `C:\Windows\System32\drivers\etc\hosts` 时，**只更新专用起止标记之间的受管内容**：

```text
# >>> RustDNS Managed Start (Do not edit manually) >>>
# [Group: Local Dev (本地开发)]
127.0.0.1 api.local.test
# <<< RustDNS Managed End <<<
```

- 标记之外的系统原始内容（例如 `# Added by Docker Desktop`、`host.docker.internal`、WSL 写入项或你手动保留的条目）会被**原封不动保留**。
- **首次写入前**会自动将系统原始文件备份至 `%APPDATA%\RustDNS\hosts.rustdns.orig`（及同目录旁路备份），任何时候点击 **「还原原始 Hosts」** 即可一键复原。
- 写入时自动处理 `hosts` 文件的只读属性，并在被杀毒软件短暂锁定时自动重试。

### 2. 本地分组与远程 ETag 订阅实战

#### 示例 A：多环境开发切换（Local Dev / Staging）
1. 点击左侧轨道底部 **「新建本地分组」**，分别创建 `Local Dev`（优先级 `10`）与 `Staging 预发`（优先级 `20`）。
2. 在右侧带行号与语法高亮的编辑器中输入映射：
   ```text
   # 本地联调微服务
   127.0.0.1 api.local.test
   127.0.0.1 admin.local.test
   ::1       ipv6.local.test
   ```
3. 编辑器会实时标红格式错误（如无效 IP 或缺少域名）。
4. 当两个同时启用的分组都定义了 `api.local.test` 时，顶部会自动弹出 **域名冲突卡片**，明确标出优先级更高的赢家 IP，点击即可一键跳转到对应分组调整顺序或停用其中一个。
5. 点击右上角 **「应用到系统 Hosts」**（或启用本地代理的「Hosts 覆写」实时生效）即可完成切换。

#### 示例 B：GitHub520 远程加速订阅
- 内置预置分组 `GitHub520 加速订阅`（`https://raw.hellogithub.com/hosts`，默认 12 小时增量检查）。
- 支持 HTTP `ETag` 与 `If-Modified-Since` 增量更新（未变更返回 `304 Not Modified` 零流量）；如果订阅地址位于 GitHub，国内网络下会自动借助内置 `gh-proxy-next` 加速站拉取。

#### 示例 C：与「解析诊断」页联动
- 在「解析诊断」页查询任何域名时，如果该域名正被本机 Hosts（托管分组或未托管系统段）接管，结果顶部会醒目提示 **「已被本机 Hosts 接管 -> IP（来源分组）」**，并提供一键跳转按钮直达该分组编辑，彻底告别“明明 DNS 解析对了却访问到旧 IP”的排查噩梦。

---

## 二、网络场景自动切换（Auto-Profile）

进入左侧 **「场景自动切」** 页面，RustDNS 通过 Win32 原生事件回调（零轮询、零额外 CPU 占用）监听网卡状态、默认路由与 Wi-Fi 连接变化，经过 **1.5 秒防抖合并** 后自动按优先级匹配规则并执行动作。

![网络环境指纹感知、规则自动切换与代理共存协同面板](images/automation.png)

### 1. 支持的五种环境指纹（Matcher）

| 指纹类型 | 适用场景 | 获取技巧 |
| --- | --- | --- |
| **`ssid`（Wi-Fi 名称）** | 区分家里 Wi-Fi、公司 Wi-Fi、手机热点 | 页面顶部实时卡片直接显示当前连接 SSID，点击即可复制/一键填入 |
| **`bssid`（路由器无线 MAC）** | 多个地点 Wi-Fi 同名时精确区分具体路由器 | 适合连锁门店或同名校园网 |
| **`gatewayMac`（默认网关 ARP MAC）** | **有线以太网精准识别（最推荐）** | 即使插网线没有 Wi-Fi 名称，也能精确分辨家里光猫还是公司交换机 |
| **`dnsSuffix`（内网 DNS 后缀）** | 识别企业 AD 域或公司 DHCP 下发的内网后缀（如 `corp.internal`） | 命中即自动恢复 DHCP，防止连不上公司内网OA/Git |
| **`adapterName`（网卡名称）** | 针对特定物理网卡或 USB 网卡生效 | 如 `以太网`、`WLAN` |

### 2. 三个高频实用规则配置示例

1. **公司内网自动恢复 DHCP（优先级 `10`，最高）**
   - 匹配条件：`dnsSuffix` = `corp.internal`（或 `ssid` = `Company-5G`）
   - 执行动作：`恢复 DHCP (resetDhcp)`
   - VPN 保护：✅ 勾选「检测到 VPN / TUN 活跃时跳过」
2. **家里有线宽带自动启用加密 DoH（优先级 `20`）**
   - 匹配条件：`gatewayMac` = `8C-53-C3-91-04-B2`（填入页面上方读出的当前网关 MAC）
   - 执行动作：`应用预设` → `阿里 DoH`（或 `腾讯 DoH`）
   - VPN 保护：✅ 勾选「检测到 VPN / TUN 活跃时跳过」
3. **家里 / 宿舍自动接入本地代理（优先级 `30`）**
   - 匹配条件：`ssid` = `MyHome-WiFi`
   - 执行动作：`启用本地代理 (enableLocalProxy)`（系统会先验证 `127.0.0.1:53` 可解析后再切换 IPv4）

> **智能防冲突与代理共存（v3.4.0+）**：当检测到 Clash Verge / Mihomo / v2rayN / Sing-box 等系统代理或 TUN 虚拟网卡开启时（已自动排除 WSL / VMware / Hyper-V 虚拟交换机），RustDNS 默认会**自动暂停受管 Hosts 恢复默认**（关闭代理后自动还原），并在系统代理或 TUN 活跃时自动避让 Auto-Profile 规则。完整配置说明详见 [代理共存与国内外分流指南](Proxy-Coexistence-and-Split)。
