# FAQ & Troubleshooting / 常见问题与排障手册

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

### Quick Fixes for the Most Common Issues
1. **Port 53 Occupied**: Check the conflicting PID/process shown by RustDNS (often Clash/Mihomo DNS listener, AdGuard, or Windows ICS `SharedAccess`), stop the conflicting DNS listener, or let RustDNS auto-yield in TUN mode.
2. **No Internet After Switching DNS / Crash**: Click **Home → One-Click Restore** (or the crash-recovery banner at the top of the app) to roll back the pre-switch snapshot; Safe Apply also auto-rolls back after 15 seconds if connectivity probes fail.
3. **WFP Firewall Rules After Exit/Crash**: Every WFP rule uses `FWPM_SESSION_FLAG_DYNAMIC`; Windows automatically removes all temporary filters the moment RustDNS exits or crashes.
4. **Windows SmartScreen Warning**: Official releases include SHA-256 checksums (`SHA256SUMS.txt`) and verifiable GitHub Actions SLSA Build Provenance (`gh attestation verify`). See [Code Signing & Trust](https://github.com/4KAForever11/rust-dns-tool/blob/main/docs/CODE_SIGNING_AND_TRUST.md).
5. **Switching Language**: Click **`中 | EN`** at the bottom-left of the sidebar or change **Settings → Appearance & Language**.

---

## 🇨🇳 简体中文

以下整理了在真实 Windows 环境下使用 RustDNS 时最常遇到的问题与一步到位的解决方案。

---

## 1. 启动本地代理时提示「53 端口被占用」怎么办？

本地 DNS 代理必须监听 `127.0.0.1:53`（UDP/TCP）。在「本地代理」页点击 **「检测 53 端口」**（或运行 `rustdns proxy check`）可精确看到占用进程与 PID，按进程类型处理：

- **Clash / Mihomo / Clash Verge / Sing-box / NekoBox / v2rayN**
  - 这些代理软件开启了 TUN 模式或 `dns.listen: 0.0.0.0:53`。
  - **解决方法（v3.4.0+ 已自动适配）**：
    - **TUN 模式**：RustDNS v3.4.0 默认开启 **「TUN 模式自动退让」**，检测到 TUN 虚拟网卡开启时会自动安全暂停 53 端口代理并暂停受管 Hosts，关闭 TUN 后自动恢复，详见 [代理共存与国内外分流指南](Proxy-Coexistence-and-Split)。
    - **系统代理模式**：只需关闭代理软件自身的 53 端口 DNS 监听，即可与 RustDNS `127.0.0.1:53` 本地代理共存——RustDNS 会自动启用国内外 DNS 分流（国内直连低延迟 + 海外 DoH 经由你的系统代理防污染转发）并自动暂停受管 Hosts！
- **AdGuard for Windows / SmartDNS / MosDNS / Acrylic**
  - 关闭对应软件的本地 DNS 监听服务后再启动 RustDNS 代理。
- **`svchost.exe`（Windows Internet 连接共享 ICS / `SharedAccess`）**
  - 开启 Windows 移动热点或网卡共享时，系统 `SharedAccess` 服务会占用 53 端口。
  - **解决方法**：关闭 Windows 移动热点，或在管理员 PowerShell 中运行 `Stop-Service SharedAccess` 后重新检测。

---

## 2. 切换 DoH 后断网或网页打不开怎么办？

常见原因：部分校园网、公司内网防火墙会拦截外部 `443` 端口的非 HTTP 流量或特定海外 DoH 域名（如 `1.1.1.1` / `dns.google`），且开启了 **DoH 严格加密（禁止回退明文）**。

- **预防方案**：
  1. 在「偏好设置」中保持开启 **「Safe Apply 安全切换（15 秒探活自动回滚）」**；切换后如果探活失败，系统会自动回滚到切换前配置。
  2. 保持开启 **「DoH 允许回退明文 (`udpfallback=yes`)」**，网络环境受限时可自动平滑降级。
- **应急恢复**：
  - 按 `Ctrl + R` 一键恢复 DHCP，或在 **「预设与快照」** 中点击最近一次快照的 **「一键回滚」**。
  - 若软件无法打开，在管理员 PowerShell 中执行：
    ```powershell
    rustdns reset
    ```
    或使用 Windows 原生命令：
    ```powershell
    netsh interface ipv4 set dnsservers name="以太网" source=dhcp
    ipconfig /flushdns
    ```

---

## 3. 本地代理运行期间断电或被强杀进程，重启电脑后无法上网怎么办？

本地代理运行时会将当前网卡 DNS 指向 `127.0.0.1` 并创建锁文件 `%APPDATA%\RustDNS\proxy_active.lock`。正常停止、托盘退出或 Windows 关机都会自动还原；但如果遭遇直接断电或任务管理器强杀：

- **方法 1（推荐）**：重新打开 RustDNS，主界面顶部会自动出现红色自愈横幅 **「检测到上次本地代理异常退出」**，点击 **「一键恢复原网卡 DNS」** 即可秒速恢复原配置。
- **方法 2（命令行）**：在管理员终端运行：
  ```powershell
  rustdns proxy recover
  ```
- **方法 3（手动）**：按 `Ctrl + R` 或在 Windows 网络设置中将网卡 IPv4 DNS 改回「自动 (DHCP)」。

---

## 4. 开启防泄漏严格锁后，代理工具断网或防火墙规则残留怎么办？

- **问题 A：开启防泄漏严格锁后，Clash Verge / Mihomo / v2rayN / Sing-box / WSL 无法联网**
  - 原因：防泄漏锁拦截了除白名单外所有进程对外部 `53` / `853` 端口的直连。
  - **解决**：v3.4.0+ 已默认开启 **「防泄漏严格锁自动放行代理客户端」**，会自动为正在运行的 Clash Verge / Mihomo / v2rayN / Xray / Sing-box 加入 `RustDNS_AntiLeak_Allow_App_*` 白名单。若你在开启严格锁**之后**才启动代理客户端，或在用自定义冷门内核，可重新开关一次严格锁，或在「应用画像」中手动勾选该进程的 **「允许防泄漏锁直连白名单 (`allowDirectBypass`)」**。
- **问题 B：异常退出导致怀疑防火墙规则残留**
  - 所有防泄漏规则都带有唯一前缀 `RustDNS_AntiLeak_`，绝不会误伤你自己的其他防火墙策略。
  - **一键清理**：在「安防引擎」关闭严格锁，或在管理员 PowerShell 中运行：
    ```powershell
    rustdns security lock off
    ```
    或者使用 Windows 原生 PowerShell 彻底清除：
    ```powershell
    Get-NetFirewallRule -DisplayName "RustDNS_AntiLeak_*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    ```

---

## 5. ETW 进程归因没数据、只显示 `svchost.exe`，或浏览器请求未出现在代理日志里？

1. **ETW 未激活（需管理员权限）**：Windows 订阅 `Microsoft-Windows-DNS-Client` ETW 会话必须拥有管理员权限。请确认顶部标题栏显示绿色 **「管理员」** 徽章后再启动本地代理。
2. **浏览器内置“安全 DNS (DoH)”绕过了系统 53 端口**：
   - Chrome / Edge / Firefox 默认可能开启了自带的“使用安全 DNS”，会直接向 `8.8.8.8:443` 或 `1.1.1.1:443` 发请求，不走 `127.0.0.1:53`（你可以在「安防引擎 → 绕过审计」里看到类似 `chrome.exe -> DoH:443` 的提示）。
   - **解决**：在浏览器设置中搜索 **「安全 DNS」**，将其改为 **「使用当前服务提供商 / 系统默认」**（或关闭内置自定义 DoH），浏览器流量就会全部进入 RustDNS 本地代理并统一享受 DoQ/DoT、最速优选与广告过滤。
3. **少量请求仍显示为 `svchost.exe` 或 `Socket` 归因**：部分系统服务本身由 `svchost.exe` 发起（如 Windows Update / 时间同步），属于正常现象。

---

## 6. 为什么修改网卡或 Hosts 会提示「需要管理员权限」？

修改 Windows 网卡 DNS（`SetInterfaceDnsSettings`）、写入 `C:\Windows\System32\drivers\etc\hosts`、监听特权端口 `53`、开启系统 ETW 追踪以及添加 Windows Defender 防火墙规则均属于 Windows 内核/系统级受保护操作。

为了减少日常打扰，RustDNS 默认以普通权限启动（测速、诊断、查历史、刷缓存均可免费自由使用），仅在你点击写入/启动类操作或点击顶部 **「只读 · 提权」** 徽章时通过标准 UAC 提权。

---

## 7. Windows Defender SmartScreen 蓝屏拦截，或写入 Hosts 提示文件被占用？

- **SmartScreen「Windows 已保护你的电脑」**：开源个人便携版 EXE 目前未购买昂贵的商业 EV 代码签名证书，首次运行可能出现 SmartScreen 提示。可在确认 [Releases](https://github.com/4KAForever11/rust-dns-tool/releases) 页面的 `SHA256SUMS.txt` 哈希完全一致后，点击 **「更多信息 → 仍要运行」**，或选择自行从源码编译。
- **写入 Hosts 提示拒绝访问 / 文件占用**：
  - 360 安全卫士、火绒、腾讯电脑管家等安全软件常会开启 **「Hosts 文件防篡改保护」**。
  - RustDNS 已内置自动解除只读属性与重试机制；若仍报错，请在安全软件的“系统防护 / 文件保护”中将 `RustDNS.exe` 加入信任白名单或临时放行 `hosts` 修改。

---

## 8. 软件内自动更新慢、连不上 GitHub，或想更换加速站怎么办？

打开左侧 **「关于与更新」** 页面：
- **自动检测弹窗（v4.3.0 新增）**：打开软件 **6 秒后**自动静默检查新版本；有更新时直接弹窗展示更新日志、智能线路与一键 **「下载更新并重启」** 按钮（可在「关于与更新」随时开关或跳过特定版本）。
- **Stable / Beta 双通道**：默认订阅 **Stable 正式版**；核心用户可在「关于与更新」切换为 **Beta 预览通道** 提前体验测试版。
- **自动选择模式（默认推荐）**：
  1. 检测到系统代理（如 `127.0.0.1:7897`）或 TUN 虚拟网卡时，自动走代理直连 GitHub 下载。
  2. 无代理且出口 IP 识别为中国大陆（`CN`）时，自动经由内置加速站 [gh-proxy-next](https://gh-proxy.gdpicp.top/) 拉取更新包。
  3. 无论走哪条线路，下载完成后与原位替换重启前**均会核对 GitHub 官方发布的 SHA-256**，防止镜像篡改。
- **自定义加速站**：你也可以在「关于与更新」中手动填入任意兼容 `gh-proxy` 协议的 HTTPS 加速站地址并切换为 **「指定加速站」** 模式。

![关于与智能在线更新中心 v4.3.0：6 秒自动弹窗开关、Stable/Beta 双通道与智能代理/加速站识别](images/about.png)

---

## 9. 如何彻底卸载并清理全部数据？

RustDNS 为绿色便携版，未写入安装目录或开机注册表：

1. 若本地代理正在运行，先点击 **「停止代理」**（或恢复网卡为 DHCP，关闭防泄漏严格锁）。
2. 如需还原系统原始 Hosts，在「Hosts 管理」中点击 **「还原原始 Hosts」**（或运行 `rustdns hosts restore`）。
3. 退出 RustDNS，删除 `RustDNS-*.exe` / `rustdns-*.exe`。
4. 删除配置与观测数据目录 `%APPDATA%\RustDNS\` 即可完全清除，无任何残留。
