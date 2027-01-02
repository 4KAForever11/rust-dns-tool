<div align="center">

# RustDNS

基于 **Rust + Tauri 2 + 原生 Win32 API** 打造的 Windows 免驱动高性能 DNS 中枢、本地代理、WFP 进程防火墙与链路加速工作台。

<img src="src-tauri/icons/128x128.png" alt="RustDNS" width="20" align="absmiddle">&nbsp; **简体中文** | [English](README_EN.md)

<a href="https://github.com/4KAForever11/rust-dns-tool/releases/latest"><img alt="最新版本" src="https://img.shields.io/github/v/release/4KAForever11/rust-dns-tool?style=flat-square&color=0f766e"></a> <a href="https://github.com/4KAForever11/rust-dns-tool/actions"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/4KAForever11/rust-dns-tool/ci.yml?style=flat-square&label=CI"></a> <a href="https://github.com/4KAForever11/rust-dns-tool/actions/workflows/dns-parser-fuzz.yml"><img alt="DNS Fuzz" src="https://img.shields.io/github/actions/workflow/status/4KAForever11/rust-dns-tool/dns-parser-fuzz.yml?style=flat-square&label=DNS%20Fuzz"></a> <a href="./LICENSE"><img alt="MIT 许可证" src="https://img.shields.io/badge/License-MIT-blue?style=flat-square"></a> <a href="https://github.com/4KAForever11/rust-dns-tool/releases/latest"><img alt="支持平台" src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D4?style=flat-square"></a>

[在线双语文档站](https://4kaforever11.github.io/rust-dns-tool/) · [GitHub Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki) · [后续更新公告与讨论](https://github.com/4KAForever11/rust-dns-tool/discussions/1) · [下载发行版](https://github.com/4KAForever11/rust-dns-tool/releases/latest) · [社区模板](./templates/community/README.md)

</div>

![RustDNS 专业模式网络首页与 24 小时延迟趋势](docs-site/images/home.png)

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

> 版本号由上方徽章自动读取最新 Release。软件内置 **启动 6 秒自动检测更新弹窗**（支持中国大陆自动加速站 `gh-proxy.gdpicp.top`、系统代理 / TUN 智能选路、官方 SHA-256 核对以及一键下载重启替换）。

---

## 它是什么

**RustDNS** 是一款严格遵循模块化工程规范（**7 个解耦 Cargo Crate**、零内核驱动、重能力按需挂载、实测空载后端内存 `< 30 MB`）的 Windows 10/11 一体化 DNS 与网络治理桌面工具。

| 如果你想… | 推荐入口 |
| :--- | :--- |
| **快速测速优选、一键体检、网站排障或恢复网络** | 启动后选择 **简洁模式**（默认简体中文，左下角 `中 \| EN` 可随时切换） |
| **开启 SmartDNS 加速、去广告、Acrylic 泛域名覆写** | 切换 **专业模式 → 本地代理 & 本地覆写**，支持通配符/正则与无锁热加载 |
| **审计外联进程、单进程断网、无驱动 WinMTR 或游戏加速** | 切换 **专业模式 → 进程防火墙 / 链路工作台**，全部免驱动、按需启动 |
| **与 Clash Verge / v2rayN / Mihomo 共存或命令行集成** | 启用 **代理共存自适应**（自动暂停 Hosts 并国内外分流）或运行 `rustdns.exe` CLI / MCP |

---

## 核心能力一览

| 模块 | 详细能力说明 |
| :--- | :--- |
| **五协议 DNS 测速、安全切换与 Acrylic 本地覆写**（`crates/rustdns-core`, `crates/rustdns-proxy`） | 原生支持 `UDP / TCP / DoH / DoT / DoQ` 五协议测速、防缓存冷测、CDN `TCP:443` 校验、15 秒 Safe Apply 断网自动回滚；内置本地 53 端口代理支持最速 IP 优选、十万级规则无锁热切换、通配符（`127.0.0.1 *.test`、`::1 *.dev.local`）、正则（`NX /^ads?\.example\.org$/`）与 `CNAME` 覆写，以及一键拖入 **`AcrylicHosts.txt`**。 |
| **独立 WFP 进程防火墙**（`crates/rustdns-wfp`） | 解耦的用户态 Windows Filtering Platform 引擎，强制启用 **`FWPM_SESSION_FLAG_DYNAMIC`**——程序退出或崩溃时 Windows 内核瞬间自动清除全部拦截规则，杜绝断网锁死。内置离线 **GeoIP + ASN 外联只读审计**（同步展示于应用画像）、单应用一键断网、绕过 DNS 的 **裸 IP 出站拦截** 与 **未签名新程序联网提醒**。 |
| **独立无驱动链路诊断与专注模式**（`crates/rustdns-netdiag`） | 纯 Rust Win32 **`IcmpSendEcho2` WinMTR**（免 Npcap），支持逐跳丢包/抖动、共享按需 GeoIP/ASN 标注、Markdown 报告导出与代理日志一键右键追踪；**进程感知游戏 / 会议专注模式**（内置竞技游戏与视频会议预设，命中白名单进程即刻开启 `StrictRace` 最速优选并压制后台更新/遥测域名，退出进程无痕还原）；**Bufferbloat** 空载 vs 满载延迟膨胀测试（`A+`～`F`）、**DF 位 PMTU 探测** 与 **Win32 `SendARP` 网关 MAC 跳变守护**。 |
| **启动 6 秒自动更新与智能选路**（`UpdateModal.tsx`, `updater.rs`） | 启动软件 **6 秒后静默检查更新**（可在「关于与更新」随时开关，Stable 通道读取静态 `latest.json` 零 API 配额消耗）；发现新版本自动弹出提醒窗口，展示更新说明、当前路由（系统代理 / TUN / `gh-proxy.gdpicp.top` 加速镜像 / GitHub 直连）、SHA-256 核对进度与 **一键「下载更新并重启」**，并支持 **Stable / Beta 双通道**。 |
| **平台扩展与工程可靠性** | 支持沙盒 **Rhai 脚本钩子**、零知识 **端到端加密（E2EE）多机同步**（WebDAV / Git / S3 + Windows DPAPI）、**脱敏配置模板分享与安全演练**、**无头 CLI 与 stdio MCP Server**；全部重模块按需挂载（实测空载私有内存 `~10–11 MB`），配备 **130+ 项全工作区测试、断网回滚与强杀自愈回归测试** 以及每周定时 `cargo-fuzz` DNS 报文模糊测试 CI。 |

---

## 实机界面展示

| 无驱动 WinMTR + 实时 ASN（`IcmpSendEcho2`） | 游戏与会议专注模式（`StrictRace` + 后台压制） |
| :---: | :---: |
| ![无驱动 WinMTR](docs-site/images/links-mtr.png) | ![游戏与会议专注模式](docs-site/images/links-focus.png) |
| **WFP 用户态进程防火墙与 GeoIP/ASN 外联审计** | **Acrylic 通配符 / 正则本地 DNS 覆写** |
| ![WFP 进程防火墙](docs-site/images/firewall.png) | ![Acrylic 本地覆写规则](docs-site/images/local-rules.png) |
| **网络栈体检（Bufferbloat · SendARP · PMTU）** | **智能更新中心（6 秒弹窗 · 双通道 · 代理/镜像）** |
| ![网络栈体检与 ARP 守护](docs-site/images/links-health.png) | ![关于与智能更新](docs-site/images/about.png) |

---

## 快速上手与权限说明

1. 从 [GitHub Releases](https://github.com/4KAForever11/rust-dns-tool/releases/latest) 下载便携版桌面程序 **`RustDNS-v4.3.0-windows-x64-portable.exe`** 和/或命令行工具 **`rustdns-v4.3.0-windows-x64.exe`**。
2. 双击即可运行，无需安装、无需驱动、免 Npcap。首次启动可选择 **简洁模式**（日常测速、9 项健康体检、网站诊断、广告过滤、一键恢复）或 **专业模式**（本地代理、Acrylic 覆写、WFP 防火墙、WinMTR 与专注模式、行为风控、Rhai 脚本、加密同步）。
3. 界面默认简体中文，可随时通过左下角 **`中 | EN`** 按钮或在 **偏好设置 → 外观与语言** 中切换中英文。
4. **权限说明**：DNS 测速、解析诊断、健康体检、无驱动 WinMTR、PMTU、Bufferbloat、ARP 监测与 WFP 只读外联审计均**无需管理员权限**；仅修改网卡 DNS、监听本地 53 端口或下发 WFP 拦截规则时会透明请求 UAC 提权。

---

## 后续版本路线图与讨论

项目后续的 **`v4.4.0`（网络环境独立档案、5 档精准测速、长期智能质量分析 2.0）→ `v5.0.0`** 完整迭代公告已发布至仓库讨论区，欢迎查阅与留言建议：

- 📢 **[阅读完整更新公告与 v4.4.0 → v5.0.0 开发路线图（Discussions #1）](https://github.com/4KAForever11/rust-dns-tool/discussions/1)**
- 💡 功能许愿与使用交流：[GitHub Discussions](https://github.com/4KAForever11/rust-dns-tool/discussions) · Bug 反馈：[GitHub Issues](https://github.com/4KAForever11/rust-dns-tool/issues)

---

## 社区配置模板贡献（`rustdns-share-v1`）

1. 打开 **专业模式 → 平台扩展 → 模板 · 分享 · 演练**，点击 **「生成脱敏分享包」**。
2. 核对自动生成的 **脱敏审计报告**（内网 Hosts、私有 DNS 预设、Wi-Fi SSID/MAC 规则以及所有 Webhook/Bark/同步密钥均会自动剔除）。
3. 保存 `.json` 文件后，参考 [**社区模板贡献指南**](./templates/community/README.md) 通过 Pull Request 提交至 `templates/community/`，或新建标题为 `[Template] 模板名称` 的 Issue 附上内容即可。

---

## 完整文档导航（文档站 & GitHub Wiki）

[在线中英双语文档站](https://4kaforever11.github.io/rust-dns-tool/) 与 [GitHub Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki) 保持 1:1 同步更新：

- [文档总览](https://4kaforever11.github.io/rust-dns-tool/docs/Home/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki)）
- [快速上手、双模式与自动更新](https://4kaforever11.github.io/rust-dns-tool/docs/Quick-Start/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Quick-Start)）
- [本地 DNS 代理、最速优选与 Acrylic 本地覆写](https://4kaforever11.github.io/rust-dns-tool/docs/Local-Proxy-and-SpeedPick/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Local-Proxy-and-SpeedPick)）
- [WFP 进程防火墙、无驱动 WinMTR、专注模式、Bufferbloat 与平台扩展](https://4kaforever11.github.io/rust-dns-tool/docs/Platform-Firewall-Links-and-Risk/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Platform-Firewall-Links-and-Risk)）
- [五协议测速、安全切换与快照回滚](https://4kaforever11.github.io/rust-dns-tool/docs/Benchmark-and-Switching/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Benchmark-and-Switching)）
- [代理共存（Clash Verge / v2rayN / TUN）与国内外分流](https://4kaforever11.github.io/rust-dns-tool/docs/Proxy-Coexistence-and-Split/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Proxy-Coexistence-and-Split)）
- [ETW 进程归因与 GeoIP/ASN 外联审计](https://4kaforever11.github.io/rust-dns-tool/docs/Process-Attribution-and-Apps/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Process-Attribution-and-Apps)）
- [命令行 CLI 与本地 MCP 服务手册](https://4kaforever11.github.io/rust-dns-tool/docs/CLI-Reference/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/CLI-Reference)）
- [7-Crate 架构、资源预算与自动化回归套件](https://4kaforever11.github.io/rust-dns-tool/docs/Architecture-and-Development/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/Architecture-and-Development)）
- [常见问题与排障指南](https://4kaforever11.github.io/rust-dns-tool/docs/FAQ-and-Troubleshooting/)（[Wiki](https://github.com/4KAForever11/rust-dns-tool/wiki/FAQ-and-Troubleshooting)）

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

# 运行全量自动化验证流水线（TS 类型检查 + Vite 构建 + 工作区全量单元测试 + 断网回滚/WFP/资源预算回归测试）
.\scripts\verify-regression.ps1

# 打包 Windows 便携版 GUI EXE（通过 Tauri custom-protocol 内嵌 dist/）与无头 CLI EXE
npm run tauri build -- --no-bundle
cargo build --release -p rustdns-cli
```
