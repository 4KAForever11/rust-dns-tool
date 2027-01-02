<div align="center">

# RustDNS

基于 **Rust + Tauri 2 + 原生 Win32 API** 打造的 Windows 免驱动高性能 DNS 中枢、本地代理、故障分析中心、WFP 进程防火墙与链路加速工作台。

<img src="src-tauri/icons/128x128.png" alt="RustDNS" width="20" align="absmiddle">&nbsp; **简体中文** | [English](README_EN.md)

<a href="https://github.com/4KAForever11/rust-dns-tool/releases/latest"><img alt="最新版本" src="https://img.shields.io/github/v/release/4KAForever11/rust-dns-tool?style=flat-square&color=0f766e"></a> <a href="https://github.com/4KAForever11/rust-dns-tool/actions"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/4KAForever11/rust-dns-tool/ci.yml?style=flat-square&label=CI"></a> <a href="https://github.com/4KAForever11/rust-dns-tool/actions/workflows/dns-parser-fuzz.yml"><img alt="DNS Fuzz" src="https://img.shields.io/github/actions/workflow/status/4KAForever11/rust-dns-tool/dns-parser-fuzz.yml?style=flat-square&label=DNS%20Fuzz"></a> <a href="./LICENSE"><img alt="MIT 许可证" src="https://img.shields.io/badge/License-MIT-blue?style=flat-square"></a> <a href="https://github.com/4KAForever11/rust-dns-tool/releases/latest"><img alt="支持平台" src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D4?style=flat-square"></a>

[在线双语文档站](https://4kaforever11.github.io/rust-dns-tool/) · [GitHub Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki) · [后续更新公告与讨论](https://github.com/4KAForever11/rust-dns-tool/discussions/1) · [Bug 反馈模板](https://github.com/4KAForever11/rust-dns-tool/issues/new?template=bug_report.yml) · [下载发行版](https://github.com/4KAForever11/rust-dns-tool/releases/latest)

</div>

![RustDNS v4.7.0 测速工作台 — 独立网络环境档案、5 档精准测速与 Top 8 实测延迟对比](docs-site/images/benchmark.png)

---

## 目录

| 快速开始 | 核心能力与界面 | 文档、社区与构建 |
| :--- | :--- | :--- |
| [下载](#下载)<br />[它是什么](#它是什么)<br />[快速上手与权限说明](#快速上手与权限说明) | [核心能力一览](#核心能力一览)<br />[实机界面展示](#实机界面展示)<br />[后续版本路线图与讨论](#后续版本路线图与讨论) | [社区配置模板贡献](#社区配置模板贡献rustdns-share-v1)<br />[完整文档导航](#完整文档导航文档站--github-wiki)<br />[代码签名与隐私策略](#代码签名与隐私策略)<br />[源码构建与自动化回归](#源码构建与自动化回归验证) |

---

## 下载

<div align="center">

<a href="https://github.com/4KAForever11/rust-dns-tool/releases/latest"><img alt="Latest Release" src="https://img.shields.io/github/v/release/4KAForever11/rust-dns-tool?sort=semver&label=release&color=0f766e&style=for-the-badge"></a> <a href="https://github.com/4KAForever11/rust-dns-tool/releases/latest"><img alt="Windows x64 Portable" src="https://img.shields.io/badge/Windows%20x64-Portable%20EXE-0078D4?style=for-the-badge"></a> <a href="https://github.com/4KAForever11/rust-dns-tool/discussions/1"><img alt="Roadmap Discussions" src="https://img.shields.io/badge/Roadmap-Discussions-6e5494?style=for-the-badge"></a>

</div>

| 发行产物 | 说明 | 获取方式 |
| :--- | :--- | :--- |
| **桌面便携版 GUI** | `RustDNS-v<version>-windows-x64-portable.exe`，单文件免安装、零内核驱动、免 Npcap | [前往 Releases 下载](https://github.com/4KAForever11/rust-dns-tool/releases/latest) |
| **无头命令行 CLI + MCP** | `rustdns-v<version>-windows-x64.exe`，适合脚本自动化与本地 stdio MCP 诊断服务 | [前往 Releases 下载](https://github.com/4KAForever11/rust-dns-tool/releases/latest) |
| **校验文件与溯源** | 每个发行版均附带官方 `SHA-256` 校验值与 GitHub Actions SLSA Build Provenance | [查看校验清单](https://github.com/4KAForever11/rust-dns-tool/releases/latest) |

> 版本号由上方徽章自动读取最新 Release。软件内置 **启动 6 秒自动检测更新弹窗**（支持中国大陆自动加速站 `gh-proxy.gdpicp.top`、系统代理 / TUN 智能选路、官方 SHA-256 核对、**Stable / Beta 双通道** 以及一键下载重启替换）。

---

## 它是什么

**RustDNS** 是一款严格遵循中大型项目四道开发纪律（**7 个解耦 Cargo Crate**、**7 大重模块按需挂载**、零内核驱动、实测空载后端内存 `< 30 MB`、空闲 CPU `< 1%`）的 Windows 10/11 一体化 DNS 与网络治理桌面工具。

| 如果你想… | 推荐入口 |
| :--- | :--- |
| **快速测速优选、9 项体检、网站诊断 2.0 或一键恢复网络** | 启动后选择 **简洁模式**（默认简体中文，左下角 `中 \| EN` 可随时无闪烁切换） |
| **管理家庭/公司独立网络档案、5 档精准测速与 30 天质量分析** | 切换 **专业模式 → 测速与切换 & 智能优选**，自动防跨网污染 |
| **开启 SmartDNS 加速、精细化缓存管理、订阅审计 2.0 与 Acrylic 覆写** | 切换 **专业模式 → 本地代理 & 安防引擎**，支持通配符/正则、日志右键临时放行与 5 版本回滚 |
| **排查断网时间轴、无驱动 IPv6 WinMTR Pro、6 场景专注模式或限时防火墙** | 切换 **专业模式 → 体检与排障 / 链路工具 / 进程防火墙**，全部免驱动、按需挂载 |
| **与 Clash Verge / v2rayN / Mihomo 共存或命令行集成** | 启用 **代理共存自适应**（自动暂停 Hosts 并国内外分流）或运行 `rustdns.exe` CLI / MCP |

---

## 核心能力一览

| 分类 | 核心能力说明 |
| :--- | :--- |
| **五协议精准测速、独立网络档案与长期质量 2.0**（`rustdns-core`, `insights.rs`） | 原生支持 `UDP / TCP / DoH / DoT / DoQ` **5 档测速精度**（3 / 10 / 30 / 100 轮与持续监测）、P50/P95 分位数（`≥5` 有效样本门控）、多 IP CDN `TCP:443` 校验、推荐可信度分级与 **按网卡/SSID/网关/代理严格隔离的网络档案**；**长期智能质量分析 2.0** 支持 3–10 候选 DNS、24h/7d/30d 四时段分析与带恢复切回的安全自动切换；15 秒 Safe Apply 断网自动回滚。 |
| **本地代理、精细化缓存与规则订阅审计 2.0**（`rustdns-proxy`） | 双栈 `127.0.0.1:53` 本地代理内置 **并发 DoH 预引导与热切换防回环**、SmartDNS 最速 IP 优选、**Acrylic 泛域名/正则/CNAME/NX 覆写**与 `AcrylicHosts.txt` 导入；**缓存管理**支持新鲜/宽限/后台刷新/负缓存细分、单条刷新、后缀批量清理、30 域名预热、内存预算与选择性失效；日志右键支持全局/单应用 **临时放行（5/30/60 分钟）**；**规则订阅审计 2.0** 提供重叠统计、更新前 18 站影响预览、5 版本回滚与解析追踪一键直达编辑。 |
| **网络故障分析中心、网站诊断 2.0 与无驱动 WinMTR Pro**（`fault_center.rs`, `site_probe.rs`, `rustdns-netdiag`） | 按需短连接 SQLite WAL **网络故障时间轴**（8 大分类自动归并、证据不足诚实标注）、**常用网站监测与 24h 质量日报（A+~D）** 及 **导出前敏感字段扫描勾选脱敏**（CSV/JSON/离线 HTML）；**网站诊断 2.0** 拆分多源 A/AAAA、双栈多 IP TCP 443、独立 TLS 证书/CN/链长、HTTP TTFB、代理 vs 直连对照及修复前后自动复测；**WinMTR Pro** 原生 Win32 `IcmpSendEcho2` & `Icmp6SendEcho2` 支持 IPv4/IPv6 双栈对比、每跳折线图、**中间跳 ICMP 限速识别**与 SQLite 历史快照对比。 |
| **专注模式 2.0 与独立 WFP 进程防火墙 2.0**（`rustdns-netdiag`, `rustdns-wfp`） | **专注模式 2.0** 提供 **6 大预设场景**（Steam 游戏、腾讯游戏、Discord 语音、腾讯会议、Zoom 会议、直播推流）+ 自定义场景、**4 阶段实效统计**（匹配→探测→优选→改序）与自动落盘 **会话结束报告**；**WFP 进程防火墙 2.0** 强制 `FWPM_SESSION_FLAG_DYNAMIC`（崩溃秒清规则），新增 **临时禁网 5/30/60 分钟与进程退出自动解除**、普通权限 **只读影响预览**、**按应用分组批量操作与一键撤销**、离线 GeoIP/ASN 审计与诚实区分证据级别的 **应用联网历史时间轴**。 |
| **平台扩展、智能更新与工程可靠性** | 支持沙盒 **Rhai 脚本钩子**、零知识 **E2EE 多机加密同步**（WebDAV / Git / S3 + Windows DPAPI）、**脱敏社区模板（`rustdns-share-v1`）**、**启动 6 秒自动更新弹窗与 Stable/Beta 双通道** 以及无头 CLI / stdio MCP Server；**7 大重模块按需挂载**（实测空闲内存 `8.7–9.9 MB` 私有 / `28.8 MB` WS，CPU `0.62%`），通过 **160 项全量自动化测试（151 单元 + 9 专项回归）**、10 万畸形包压测、`cargo-fuzz` CI 与实机 `taskkill /F` 强杀自愈验证。 |

---

## 实机界面展示（v4.7.0 实拍）

| 网站打不开诊断 2.0（TLS 证书 · TTFB · 多源 A/AAAA） | 无驱动 WinMTR Pro（IPv4/IPv6 · 折线 · ICMP 限速识别） |
| :---: | :---: |
| ![网站诊断 2.0](docs-site/images/site-doctor.png) | ![无驱动 WinMTR Pro](docs-site/images/links-mtr.png) |
| **专注模式 2.0（6 大独立场景 · 4 阶段统计 · 结束报告）** | **WFP 进程防火墙 2.0（限时/退出解除 · 只读预览 · GeoIP/ASN）** |
| ![专注模式 2.0](docs-site/images/links-focus.png) | ![WFP 进程防火墙 2.0](docs-site/images/firewall.png) |
| **网络故障时间轴 & 常用网站质量日报（脱敏导出）** | **精细化缓存管理 & 解析追踪一键跳规则** |
| ![网络故障时间轴](docs-site/images/fault-timeline.png) | ![本地代理缓存管理](docs-site/images/cache-manager.png) |

---

## 快速上手与权限说明

1. 从 [GitHub Releases](https://github.com/4KAForever11/rust-dns-tool/releases/latest) 下载便携版桌面程序 **`RustDNS-v4.7.0-windows-x64-portable.exe`** 和/或命令行工具 **`rustdns-v4.7.0-windows-x64.exe`**。
2. 双击即可运行，无需安装、无需驱动、免 Npcap。首次启动可选择 **简洁模式**（日常测速、9 项体检、网站诊断 2.0、广告过滤、一键恢复）或 **专业模式**（网络独立档案、长期质量分析 2.0、缓存管理、故障时间轴、WinMTR Pro、专注模式 2.0、WFP 防火墙 2.0、Rhai 脚本、加密同步）。
3. 界面默认简体中文，可随时通过左下角 **`中 | EN`** 按钮或在 **偏好设置 → 外观与语言** 中切换中英文。
4. **权限说明**：DNS 测速、解析诊断、一键体检、网站诊断 2.0、故障时间轴、无驱动 WinMTR Pro、PMTU、Bufferbloat、ARP 监测与 WFP 只读外联审计/影响预览均**无需管理员权限**；仅修改网卡 DNS、监听本地 53 端口或下发 WFP 拦截规则时会透明请求 UAC 提权。

---

## 后续版本路线图与讨论

项目面向 **`v5.0.0`** 的演进讨论与社区建议持续更新于仓库讨论区，欢迎查阅与留言反馈：

- 📢 **[阅读完整更新公告与演进路线图（Discussions #1）](https://github.com/4KAForever11/rust-dns-tool/discussions/1)**
- 🐛 **[提交软件使用 Bug 反馈（结构化中英双语模板）](https://github.com/4KAForever11/rust-dns-tool/issues/new?template=bug_report.yml)**
- 💡 功能许愿与使用交流：[GitHub Discussions](https://github.com/4KAForever11/rust-dns-tool/discussions)

---

## 社区配置模板贡献（`rustdns-share-v1`）

1. 打开 **专业模式 → 平台扩展 → 模板 · 分享 · 演练**，点击 **「生成脱敏分享包」**。
2. 核对自动生成的 **脱敏审计报告**（内网 Hosts、私有 DNS 预设、Wi-Fi SSID/MAC 规则以及所有 Webhook/Bark/同步密钥均会自动剔除）。
3. 保存 `.json` 文件后，参考 [**社区模板贡献指南**](./templates/community/README.md) 通过 Pull Request 提交至 `templates/community/`，或新建标题为 `[Template] 模板名称` 的 Issue 附上内容即可。

---

## 完整文档导航（文档站 & GitHub Wiki 1:1 同步）

[在线中英双语文档站](https://4kaforever11.github.io/rust-dns-tool/) 与 [GitHub Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki) 保持 1:1 同步，按 **5 大分类 · 15 篇详尽指南** 组织：

| 分类 | 文档页面 |
| :--- | :--- |
| **1. 入门与双模式** | [文档总览](https://4kaforever11.github.io/rust-dns-tool/docs/Home/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki)） · [快速上手、双模式与自动更新](https://4kaforever11.github.io/rust-dns-tool/docs/Quick-Start/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Quick-Start)） |
| **2. 测速优选、质量与故障分析** | [精准测速、独立网络档案与安全回滚](https://4kaforever11.github.io/rust-dns-tool/docs/Benchmark-and-Switching/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Benchmark-and-Switching)） · [一键体检、解析追踪与长期质量分析 2.0](https://4kaforever11.github.io/rust-dns-tool/docs/Health-Doctor-and-Insights/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Health-Doctor-and-Insights)） · [网络故障分析中心、网站诊断 2.0 与脱敏日报](https://4kaforever11.github.io/rust-dns-tool/docs/Fault-Center-and-Monitoring/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Fault-Center-and-Monitoring)） |
| **3. 本地代理、缓存与规则治理** | [本地代理、精细化缓存与 Acrylic 本地覆写](https://4kaforever11.github.io/rust-dns-tool/docs/Local-Proxy-and-SpeedPick/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Local-Proxy-and-SpeedPick)） · [十万级规则订阅审计 2.0 与防泄漏锁](https://4kaforever11.github.io/rust-dns-tool/docs/Security-and-Rule-Engine/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Security-and-Rule-Engine)） · [代理共存（Clash Verge / v2rayN / TUN）与分流](https://4kaforever11.github.io/rust-dns-tool/docs/Proxy-Coexistence-and-Split/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Proxy-Coexistence-and-Split)） · [Hosts 工作台与场景自动切](https://4kaforever11.github.io/rust-dns-tool/docs/Hosts-and-AutoProfile/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Hosts-and-AutoProfile)） |
| **4. 防火墙、专注模式与链路扩展** | [WFP 防火墙 2.0、专注模式 2.0、WinMTR Pro 与平台扩展](https://4kaforever11.github.io/rust-dns-tool/docs/Platform-Firewall-Links-and-Risk/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Platform-Firewall-Links-and-Risk)） · [ETW 进程归因与 GeoIP/ASN 外联审计](https://4kaforever11.github.io/rust-dns-tool/docs/Process-Attribution-and-Apps/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Process-Attribution-and-Apps)） · [协议诊断、SQLite 观测与告警](https://4kaforever11.github.io/rust-dns-tool/docs/Diagnostics-and-Telemetry/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Diagnostics-and-Telemetry)） |
| **5. 命令行、排障与工程规范** | [命令行 CLI 与本地 MCP 手册](https://4kaforever11.github.io/rust-dns-tool/docs/CLI-Reference/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/CLI-Reference)） · [常见问题与排障手册](https://4kaforever11.github.io/rust-dns-tool/docs/FAQ-and-Troubleshooting/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/FAQ-and-Troubleshooting)） · [7-Crate 架构、资源预算与自动化回归](https://4kaforever11.github.io/rust-dns-tool/docs/Architecture-and-Development/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Architecture-and-Development)） |

---

## 代码签名与隐私策略

免费开源代码签名由 [SignPath.io](https://signpath.io) 提供，签名证书由 [SignPath Foundation](https://signpath.org) 签发 *（开源签名计划申请审批中；所有正式版均由 GitHub 托管 Runner 公开构建，并附带 SHA-256 校验值与 SLSA Build Provenance 溯源证明）*。

- **作者 / 提交者与审查者**：[`@4KAForever11`](https://github.com/4KAForever11)
- **签名审批者**：[`@4KAForever11`](https://github.com/4KAForever11)（GitHub 与 SignPath 均已强制启用 2FA）
- **隐私承诺**：除非用户或安装/操作者明确请求，本程序不会向任何其他网络系统传输任何信息。详情请参阅 [`PRIVACY.md`](./PRIVACY.md)、[`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md)（含 DB-IP Lite CC BY 4.0 归属说明）与 [`CODE_SIGNING_POLICY.md`](./CODE_SIGNING_POLICY.md)。

---

## 源码构建与自动化回归验证

```powershell
# 安装前端依赖
npm ci

# 运行全量自动化验证流水线（TS 类型检查 + Vite 构建 + 151 项工作区单元测试 + 9 项断网回滚/WFP/资源预算回归测试）
.\scripts\verify-regression.ps1

# 打包 Windows 便携版 GUI EXE（通过 Tauri custom-protocol 内嵌 dist/）与无头 CLI EXE
npm run tauri build -- --no-bundle
cargo build --release -p rustdns-cli
```
