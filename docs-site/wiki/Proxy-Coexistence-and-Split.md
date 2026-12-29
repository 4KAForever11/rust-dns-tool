# Proxy Coexistence & Smart Geo-Split (Clash Verge / v2rayN / TUN) / 代理共存与国内外分流指南

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

Designed for Windows users running **Clash Verge (Rev), Mihomo, v2rayN, Xray, Sing-box, NekoBox, FlClash, or Hiddify** alongside RustDNS:

- **Automatic Proxy & TUN Awareness**: Detects Windows system HTTP/SOCKS proxy, PAC scripts, and active TUN virtual adapters in real time.
- **Auto-Suspend Managed Hosts**: When system proxy or TUN is enabled, RustDNS automatically suspends its managed Hosts block (preserving Docker/WSL entries) to prevent stale IP conflicts, and restores it cleanly when the proxy turns off.
- **Smart Geo-Split & Global DoH via Proxy**: Domestic domains resolve directly via low-latency Chinese DNS; international domains route encrypted DoH queries through your system proxy to prevent DNS pollution.
- **TUN Auto-Yield & Anti-Leak Whitelist**: Automatically yields the local port-53 proxy if TUN takes over, and auto-whitelists detected proxy cores under Anti-Leak strict lock.

---

## 🇨🇳 简体中文

从 **v3.4.0** 起，RustDNS 内置了完整的 **外部代理共存与智能分流引擎**，专为同时使用 **Clash Verge (Rev)**、**Mihomo (Clash Meta)**、**v2rayN**、**Xray / v2ray**、**Sing-box**、**NekoBox**、**FlClash** 或 **Hiddify** 的 Windows 用户打造。

---

## 1. 先厘清职责边界：DNS 层分流 vs 全流量代理

- **RustDNS 负责 DNS 层**：负责域名解析加速、国内外 DNS 分流、广告与威胁拦截、进程级 DNS 归因、Hosts 治理与防断网守护。
- **Clash Verge / v2rayN 负责 TCP / UDP 流量层**：负责翻墙隧道建立与规则代理转发。

两者协同工作时，最容易出现 5 类经典冲突：**Hosts 抢先解析破坏代理路由**、**海外 DoH 在国内被阻断超时**、**TUN 模式与 53 端口冲突**、**防泄漏防火墙锁误拦代理内核**、以及 **Fake-IP (`198.18.0.0/15`) 被误判为重绑定攻击**。RustDNS v3.4.0 已默认将这 5 大痛点全部自动化解决！

---

## 2. 零轮询实时感知机制

RustDNS 结合三种 Win32 原生通道零轮询感知代理环境（0% 空闲 CPU）：

1. **系统代理 / PAC 注册表监听**：通过 Win32 `RegNotifyChangeKeyValue` 实时监听 `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`（`ProxyEnable` / `ProxyServer` / `AutoConfigURL`），在 Clash Verge / v2rayN 中切换「系统代理」开关后 **1.5 秒内即刻响应**。
2. **TUN 虚拟网卡监听**：通过 `NotifyIpInterfaceChange` / `NotifyRouteChange2` 实时识别活跃的 TUN/VPN 隧道网卡（自动排除 WSL / VMware / Hyper-V 避免误判）。
3. **代理客户端进程自动识别**：通过 Win32 `CreateToolhelp32Snapshot` 自动识别本机正在运行的代理客户端与内核（如 `clash-verge.exe`、`verge-mihomo.exe`、`mihomo.exe`、`v2rayN.exe`、`xray.exe`、`v2ray.exe`、`sing-box.exe`、`nekobox.exe`、`FlClashCore.exe`、`Hiddify.exe`）及其完整可执行路径。

---

## 3. 五大核心共存适配能力（默认开启，可自由定制）

在桌面端 **「场景自动切 → 外部代理共存与智能分流」** 面板中可实时查看状态并独立控制每个开关：

![外部代理共存与智能分流控制面板（Clash Verge / v2rayN / TUN 自动识别）](images/automation.png)

### 3.1 代理开启自动暂停受管 Hosts 恢复默认，关闭后自动还原

- **触发时机**：检测到系统代理（HTTP / SOCKS / PAC）或 TUN 虚拟网卡开启。
- **自动行为**：
  1. 自动清除 `C:\Windows\System32\drivers\etc\hosts` 中 `# >>> RustDNS Managed Start ... End <<<` 受管区块并刷新系统 DNS 缓存，**完整保留 Docker Desktop / WSL 及你的非托管原生条目**。
  2. 本地 53 端口代理同时自动跳过内存中的 Hosts 覆写，避免 `GitHub520` 等加速 Hosts 干扰 Clash Verge / v2rayN 分流或 Fake-IP。
  3. 你的分组启用勾选与编辑内容全部保留，在 **「Hosts 管理」** 页顶部会有醒目横幅提示当前处于代理暂停态（随时可点击「强制立即恢复」）。
  4. **关闭代理与 TUN 后**：自动检测并无感还原之前启用的所有 Hosts 分组。

![Hosts 工作台代理暂停横幅：自动恢复默认并保留 Docker/WSL 原生段](images/hosts.png)

### 3.2 系统代理模式下自动激活国内外 DNS 智能分流 + 海外 DoH 经代理转发

当你只开启 **Clash Verge / v2rayN 的「系统代理」模式**（未开 TUN）并运行 RustDNS 本地代理 (`127.0.0.1:53`) 时：

- **国内域名 + 内网域名**：自动匹配内置 **150+ 高频国内站点/CDN/云厂商/高校/银行/音视频/游戏域名** 与 `.cn` / `.中国` 后缀，**强制直连 (`no_proxy`)** 走国内主/备加密上游（如阿里 DoQ / 腾讯 DoT），保持最低国内延迟与精准本地 CDN 调度，绝不绕代理。
- **海外域名**：自动路由至海外加密上游（默认 **Cloudflare DoH** `https://cloudflare-dns.com/dns-query`），并且自动**经由检测到的系统代理**（如 Clash Verge `http://127.0.0.1:7897` 或 v2rayN `http://127.0.0.1:10809`）发起 DoH 请求——**彻底解决海外 DoH 在国内超时或被污染的问题**！

### 3.3 TUN 模式下自动退让本地 53 端口代理（零冲突防环路）

当你在 **Clash Verge** 或 **v2rayN** 中开启 **TUN 模式** 时，代理内核会接管全系统 L3/L4 流量与虚拟网卡 DNS（包括完整的国内外全流量分流）：

- 若 RustDNS 本地 `127.0.0.1:53` 代理正在运行，引擎会**自动安全停止本地代理**、还原物理网卡 DNS 并清理防泄漏规则，记录退让状态。
- 当你关闭 Clash Verge / v2rayN 的 TUN 模式后，确认 53 端口空闲即**自动无缝恢复 RustDNS 本地代理**。

### 3.4 防泄漏严格锁自动放行 Clash Verge / v2rayN / Sing-box

开启 **Windows 防火墙防泄漏严格锁 (`RustDNS_AntiLeak_*`)** 时：

- RustDNS 自动将检测到的所有运行中代理客户端与内核（如 `verge-mihomo.exe`、`xray.exe`、`sing-box.exe`）完整路径加入 `RustDNS_AntiLeak_Allow_App_*` 出站放行白名单，**不再需要手动逐个去「应用画像」勾选白名单**，避免开启防泄漏锁后代理断网。
- 在 **「安防引擎 → DNS 绕过审计」** 中，这些进程也会被友好标注为 `已知代理内核 (Clash Verge / Mihomo)`，不再产生误导性警告。

### 3.5 原生兼容 Fake-IP (`198.18.0.0/15`)

Clash Verge / Mihomo / Sing-box 的 TUN Fake-IP 模式会返回 RFC 2544 网段 `198.18.0.0/15`：

- **DNS Rebinding 防护**：自动豁免 `198.18.0.0/15`，不会把正常的 Fake-IP 误杀为重绑定攻击。
- **SmartDNS 最速 IP 优选 (`Speed-Pick`)**：自动跳过 `198.18.0.0/15`，不浪费任何无效 TCP:443 / ICMP 探针。

---

## 4. Clash Verge 与 v2rayN 推荐搭配方案

| 使用模式 | 推荐配置 | 工作效果 |
| --- | --- | --- |
| **Clash Verge / v2rayN「系统代理」模式**（最推荐日常搭配） | 保持 RustDNS 代理共存 7 个开关全默认开启；可按需开启 RustDNS `127.0.0.1:53` 本地代理 | 浏览器等走系统代理的应用由 Clash/v2rayN 分流；Steam/游戏/终端等不走系统代理的应用由 RustDNS 提供 **国内直连最优 CDN + 海外经代理无污染 DoH + 广告过滤**；Hosts 自动暂停零冲突 |
| **Clash Verge / v2rayN「TUN 模式」** | 保持默认开启「TUN 激活自动退让」与「自动暂停受管 Hosts」 | TUN 开启时全流量与 DNS 交给代理内核，RustDNS 自动退让并清空托管 Hosts 避免干扰 Fake-IP；关闭 TUN 后 RustDNS 自动恢复本地代理与 Hosts |
| **不使用代理时（纯直连）** | 无需任何操作 | 关闭 Clash Verge / v2rayN 代理后，1.5 秒内自动恢复受管 Hosts（如 Local Dev / GitHub520）与直连加密 DNS |

---

## 5. CLI 快捷命令

```powershell
# 查看当前识别到的系统代理、TUN 网卡、代理客户端、Hosts 暂停状态与分流状态
rustdns coexist status
rustdns coexist status --json

# 立即同步执行一次共存策略（自动暂停/恢复 Hosts 等）
rustdns coexist sync

# 手动暂停 / 恢复受管 Hosts（不影响分组勾选，保留 Docker/WSL 原生段）
rustdns coexist hosts-suspend
rustdns coexist hosts-resume
```
