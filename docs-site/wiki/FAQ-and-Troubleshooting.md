# FAQ & Troubleshooting / 常见问题与排障手册

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

### Quick Fixes for the Most Common Issues
1. **Local Proxy Self-Test Failed on Apply (`网络超时` / Timeout)**: Fixed systematically in **v4.7.0** (4500ms concurrent multi-domain probe, concurrent DoH bootstrap with hot-swap loop prevention, System Proxy fallback for overseas DoH primaries, and Windows `0.0.0.0:53` wildcard port-stealer detection). If it still fails, read the exact upstream error shown — check whether your ISP/campus network blocks UDP/TCP `853` (DoQ/DoT) or overseas DoH, or whether Clash/AdGuard/Windows Mobile Hotspot is occupying port `53`.
2. **Port 53 Occupied**: Check the conflicting PID/process reported by RustDNS (including wildcard `0.0.0.0:53` listeners like Clash/Mihomo DNS, AdGuard, or Windows ICS `SharedAccess`), stop the conflicting DNS listener, or let RustDNS auto-yield in TUN mode.
3. **No Internet After Switching DNS / Crash**: Click **Home → One-Click Restore** (or the crash-recovery banner at the top of the app) to roll back the pre-switch snapshot; Safe Apply also auto-rolls back after 15 seconds if 3-tier probes fail.
4. **WFP Firewall Rules After Exit/Crash**: Every WFP rule uses `FWPM_SESSION_FLAG_DYNAMIC`; Windows automatically removes all temporary filters the moment RustDNS exits or crashes.
5. **Windows SmartScreen Warning**: Official releases include SHA-256 checksums (`SHA256SUMS.txt`) and verifiable GitHub Actions SLSA Build Provenance (`gh attestation verify`).
6. **Need to Report a Bug?** Use our structured bilingual **[Bug Report Issue Form](https://github.com/4KAForever11/rust-dns-tool/issues/new?template=bug_report.yml)** (and attach a redacted report exported from **Fault Timeline → Redacted Export**).

---

## 🇨🇳 简体中文

以下整理了在真实 Windows 环境下使用 RustDNS 时最常遇到的问题与一步到位的解决方案。如果仍未解决，欢迎使用仓库内置的结构化 **[软件使用 Bug 反馈模板](https://github.com/4KAForever11/rust-dns-tool/issues/new?template=bug_report.yml)** 提交详情。

---

## 1. 点「应用 DNS」提示「本地代理自检失败（未修改网卡）：网络超时」怎么办？

当你在测速页应用 **DoQ / DoT / TCP** 或在 Windows 10 上应用 **DoH** 时，RustDNS 会自动启动本地 `127.0.0.1:53` 代理并在切换网卡前执行自检以防断网。

> **v4.7.0 已彻底修复旧版多项诱因**：将自检客户端超时由 `2500ms` 提升至 `4500ms`（严格大于 `3000ms` 上游超时）、改为并发多域名探活（不再被 `cloudflare.com` 单点覆盖真实报错）、新增 DoH 并发预引导与热切换防 `127.0.0.1` 自环、为海外 DoH 主上游自动接入系统代理回退、补齐 Windows `0.0.0.0:53` 通配符端口占用检测，并跳过本进程同步 `WinVerifyTrust` 签名阻塞。

若在 **v4.7.0+** 中依然触发自检中止，报错文本已直接给出**真实上游名称与具体原因**，请按提示对症处理：

| 报错特征 / 选择的协议 | 常见原因 | 一步解决 |
| --- | --- | --- |
| **选择了 DoQ (`UDP 853`) 或 DoT (`TCP 853`)** | 部分运营商、校园网或企业防火墙会拦截 853 端口的 UDP/TCP 流量 | 改选国内 **DoH（`HTTPS 443`）** 或 **UDP/53**（如阿里 `223.5.5.5` / 腾讯 `119.29.29.29`） |
| **选择了海外 DoH（如 Cloudflare / Google / Quad9）** | 国内直连海外 DoH 易被限速或阻断 | 开启 Clash Verge / v2rayN 系统代理让 RustDNS 自动走代理回退，或改选国内 DoH（阿里 / 腾讯 / 360） |
| **提示 `53 端口被占用`（含 `0.0.0.0:53`）** | Clash/Mihomo DNS、AdGuard、Windows 移动热点（`SharedAccess`）静默占用了通配符 53 端口 | 关闭冲突软件的 53 端口 DNS 监听，或开启「TUN 模式自动退让」 |
| **任何协议均提示回环超时** | 本机第三方安全软件（火绒 / 360 / 卡巴斯基等）拦截了 `127.0.0.1:53` 回环通信 | 将 `RustDNS.exe` 加入安全软件防火墙信任白名单 |

---

## 2. 启动本地代理时提示「53 端口被占用」怎么办？

本地 DNS 代理必须监听 `127.0.0.1:53`（UDP/TCP）。在「本地代理」页点击 **「检测 53 端口」**（或运行 `rustdns proxy check`）可精确看到占用进程与 PID（v4.7.0 起同时覆盖 `0.0.0.0:53` 通配符监听）：

- **Clash / Mihomo / Clash Verge / Sing-box / NekoBox / v2rayN**
  - **TUN 模式**：保持开启 **「TUN 模式自动退让」**，检测到 TUN 虚拟网卡开启时 RustDNS 会自动安全暂停 53 端口代理与受管 Hosts，关闭 TUN 后自动恢复，详见 [代理共存与国内外分流指南](Proxy-Coexistence-and-Split)。
  - **系统代理模式**：只需关闭代理软件自身的 53 端口 DNS 监听，即可与 RustDNS `127.0.0.1:53` 共存（国内直连 + 海外 DoH 经系统代理防污染分流）。
- **AdGuard for Windows / SmartDNS / MosDNS / Acrylic**：关闭对应软件的本地 53 端口监听服务后重试。
- **`svchost.exe`（Windows Internet 连接共享 ICS / `SharedAccess`）**：关闭 Windows 移动热点，或在管理员 PowerShell 运行 `Stop-Service SharedAccess` 后重新检测。

---

## 3. 切换 DoH 后断网或网页打不开怎么办？

常见原因：部分校园网、公司内网防火墙会拦截外部 `443` 端口的非 HTTP 流量或特定海外 DoH 域名，且开启了 **DoH 严格加密（禁止回退明文）**。

- **预防方案**：
  1. 保持开启 **「Safe Apply 安全切换（15 秒三级探活自动回滚）」**。
  2. 保持开启 **「DoH 允许回退明文 (`udpfallback=yes`)」**。
- **应急恢复**：
  - 按 `Ctrl + R` 一键恢复 DHCP，或在 **「预设与快照」** 中点击最近一次快照的 **「一键回滚」**。
  - 若软件无法打开，在管理员 PowerShell 中执行 `rustdns reset` 或：
    ```powershell
    netsh interface ipv4 set dnsservers name="以太网" source=dhcp
    ipconfig /flushdns
    ```

---

## 4. 本地代理运行期间断电或被强杀进程，重启后无法上网怎么办？

本地代理运行时会将当前网卡 DNS 指向 `127.0.0.1` 并写入 `%APPDATA%\RustDNS\proxy_active.lock`。正常停止、托盘退出或 Windows 关机均会自动还原；若遭遇强杀或断电：

- **方法 1（推荐）**：重新打开 RustDNS，主界面顶部会自动出现红色自愈横幅 **「检测到上次本地代理异常退出」**，点击 **「一键恢复原网卡 DNS」** 秒速还原。
- **方法 2（命令行）**：管理员终端运行 `rustdns proxy recover`。
- **方法 3（手动）**：按 `Ctrl + R` 或在 Windows 网络设置中将网卡 IPv4 DNS 改回「自动 (DHCP)」。

---

## 5. 开启防泄漏严格锁或 WFP 防火墙后断网/规则残留怎么办？

- **WFP 进程防火墙 2.0 规则**：全部基于 `FWPM_SESSION_FLAG_DYNAMIC` 动态会话，关闭 RustDNS 或强制结束进程后 Windows 内核自动秒清所有规则，**零残留**；误拦应用可在「进程防火墙」点击 **「撤销最近修改」** 或使用「临时禁网 5/30/60 分钟」先行试探。
- **防泄漏严格锁（Windows Defender 防火墙）**：已默认自动放行 Clash Verge / Mihomo / v2rayN / Xray / Sing-box；若需应急手动清理全部防泄漏规则，管理员 PowerShell 运行：
  ```powershell
  rustdns security lock off
  # 或原生命令：
  Get-NetFirewallRule -DisplayName "RustDNS_AntiLeak_*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  ```

---

## 6. ETW 进程归因没数据，或浏览器请求未出现在代理日志里？

1. **ETW 需要管理员权限**：确认顶部标题栏显示绿色 **「管理员」** 徽章后再启动本地代理。
2. **浏览器内置“安全 DNS (DoH)”绕过了本地 53 端口**：在 Chrome / Edge / Firefox 设置中搜索 **「安全 DNS」**，改为 **「使用当前服务提供商 / 系统默认」**，浏览器请求就会全部进入 RustDNS 本地代理。
3. **WFP 防火墙里看到「缺少 DNS 证据」**：这仅表示当前活动 TCP 连接未匹配到最近本地代理 DNS 记录（例如本地代理未启动、浏览器直连 DoH 或连接建立早于代理启动），**并不等同于确认绕过**。

---

## 7. Windows Defender SmartScreen 拦截，或写入 Hosts 提示文件被占用？

- **SmartScreen 蓝屏提示**：开源便携版正在申请 SignPath Foundation 免费代码签名；首次运行前请先核对 GitHub Releases 页面的 `SHA256SUMS.txt` 或 SLSA Build Provenance，确认无误后点击 **「更多信息 → 仍要运行」**。
- **Hosts 写入被安全软件拦截**：360 / 火绒 / 腾讯电脑管家常开启 Hosts 防篡改，请将 `RustDNS.exe` 加入信任白名单或临时放行。

---

## 8. 软件内自动更新慢、连不上 GitHub，或想更换加速站怎么办？

打开左侧 **「关于与更新」** 页面：
- **启动 6 秒自动弹窗**：打开软件 6 秒后自动静默检测（Stable 通道直读静态 `latest.json`，零 API 配额消耗）；发现新版弹窗提供一键 **「下载更新并重启」**，并支持随时开关或跳过该版本。
- **Stable / Beta 双通道**：默认订阅正式版，可在「关于与更新」自由切换预览通道。
- **自动智能选路**：有系统代理/TUN 时自动经代理直连 GitHub；无代理且识别为中国大陆 IP 时自动走 [gh-proxy-next](https://gh-proxy.gdpicp.top/) 加速站，下载后强制核对 GitHub 官方 SHA-256 防篡改；也支持手动填入自定义加速站地址。

![关于与智能在线更新中心 v4.7.0：6 秒自动弹窗开关、Stable/Beta 双通道与智能代理/加速站识别](images/about.png)

---

## 9. 如何彻底卸载并清理全部数据？

RustDNS 为绿色便携版，不写入安装目录或开机注册表：
1. 若本地代理或防泄漏锁正在运行，先停止代理并关闭防泄漏锁；如需还原原始系统 Hosts，在「Hosts 管理」点击 **「还原原始 Hosts」**（或运行 `rustdns hosts restore`）。
2. 退出 RustDNS，删除 `RustDNS-*.exe` / `rustdns-*.exe`。
3. 删除数据目录 `%APPDATA%\RustDNS\` 即可完全清除，无任何残留。
