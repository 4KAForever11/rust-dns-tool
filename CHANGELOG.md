# 更新日志

## [v2.3.0] — 2026-12-26

### 架构演进：Cargo Workspace 五 Crate 拆分

- 将后端拆分为清晰的多 Crate Workspace：`rustdns-core`（纯协议/测速/诊断/缓存/分流，零 GUI 与 Win32 耦合）、`rustdns-win`（Win32 网卡读写、OS 事件监听、Hosts、端口守护与单实例）、`rustdns-proxy`（127.0.0.1:53 本地代理引擎，与 Tauri 完全解耦）、`rustdns-cli`（独立无头命令行工具）与薄 IPC 适配层 `src-tauri`。
- 全部 5 个 Crate 共 47 项单元测试与集成测试统一纳入 `cargo test --workspace`。

### 无头命令行工具 `rustdns` (CLI)

- 新增独立单文件 CLI `rustdns-v2.3.0-windows-x64.exe`，直接复用 `rustdns-core` / `rustdns-win` / `rustdns-proxy`，所有查询类子命令均支持 `--json` 输出。
- 支持 `adapters`、`presets`、`bench`（场景包 / 防缓存 / CDN 443 探测）、`apply`（支持 `alidns` / `dnspod` / `cloudflare` / `google` 等别名与自定义 IP/DoH）、`reset`、`flush`、`diag`（含 `--compare` 与 `--ecs`）、`hosts`、`proxy` 子命令。

### 自动更新与自动化发布管道

- 接入 Tauri 官方 `tauri-plugin-updater` 插件，支持静态 `latest.json` 更新清单解析与动态端点调度，国内环境优先经由 [gh-proxy-next](https://gh-proxy.gdpicp.top/) 拉取并保留 GitHub 官方源及便携版 SHA-256 原子替换回落。
- 新增 `.github/workflows/release.yml` 并升级 `ci.yml`：推送 `v*` 标签自动测试全工作区并发布 GUI 便携版、签名 NSIS 安装包（配置签名密钥时）、CLI 二进制、`latest.json` 与 `SHA256SUMS.txt`。

## [v2.2.0] — 2026-12-26

### 内置轻量本地 DNS 代理 (`127.0.0.1:53`)

- 默认关闭、按需启用，在本地监听 UDP + TCP `127.0.0.1:53`，将 DoH / DoT / DoQ 上游桥接给全系统应用。
- 实现五阶段处理流水线：静态拦截（`0.0.0.0` / `NXDOMAIN`）+ Hosts 覆写 → 乐观内存缓存（动态扣减 TTL + Stale-While-Revalidate 后台去重刷新）→ 规则 / 内网 DHCP / 国内外分流 → Hedged Request 并发竞速（默认 40ms）→ 2000 条环形缓冲与 180ms 节流推送。
- 前端新增「本地代理」工作台，使用 `@tanstack/react-virtual` 渲染虚拟滚动实时查询日志，支持关键词与状态筛选、暂停滚动及每行一键「屏蔽」与「分流」，配置修改实时热更新。
- 强制三重防断网护栏：Win32 `GetExtendedUdpTable` / `GetExtendedTcpTable` 53 端口占用与常见代理进程识别、切换网卡前强制自检、托盘退出 / `RunEvent::Exit` / Win32 关机消息（`WM_QUERYENDSESSION` / `WM_ENDSESSION`）自动还原与崩溃锁（`proxy_active.lock`）启动恢复横幅。

## [v2.1.0] — 2026-12-26

### Hosts 分组治理工作台

- 新增「Hosts 管理」工作台，采用左侧分组轨道 + 右侧带行号与实时语法高亮编辑器，支持本地分组与远程订阅分组（ETag / If-Modified-Since 增量更新，GitHub 地址自动经由 `gh-proxy-next` 加速拉取）。
- 支持分组优先级上下排序、跨分组重复域名冲突检测与赢家高亮，并在「解析诊断」页面自动联动提示本机 Hosts 接管状态与一键跳转对应分组。
- 原子化安全写入系统 `hosts`：仅更新受管区块（`# >>> RustDNS Managed Start/End`），完整保留 Docker Desktop / WSL 等第三方区段；首次写入前自动备份原始文件 `hosts.rustdns.orig`，支持一键还原并自动处理只读属性与杀软占用重试。

## [v2.0.0] — 2026-12-26

### 网络自动切换

- 支持按 Wi-Fi 名称、接入点 BSSID、网关 MAC、DNS 后缀或网卡名称匹配规则，自动应用 DNS 预设或恢复 DHCP。
- 网络变动后等待 1.5 秒再匹配，减少重复切换。可在 VPN 或 TUN 活跃时跳过规则，普通权限下仅提示。
- 支持使用已有的本地 DNS 代理。确认 `127.0.0.1:53` 能解析域名后才切换 IPv4。

### DNS 配置与诊断

- Windows 10 版本 2004 及以上优先使用原生接口写入 DNS。双栈配置中 IPv6 写入失败时，程序会尝试恢复原 IPv4 配置。
- 支持 DoT、DoQ 测速，以及中文域名查询、PTR 反查和 ECS 子网模拟。

### 关于与在线更新

- 新增「关于」页面，可查看版本、访问仓库、反馈问题和检查更新。
- 自动模式优先使用系统代理或沿用 TUN 路由。两者均未启用时，通过 Cloudflare 或 IPinfo 判断出口地区。中国大陆 IP 默认使用 [gh-proxy-next](https://gh-proxy.gdpicp.top/)，也可手动选择 GitHub 或指定 HTTPS 加速站。
- 下载后和安装前均核对 GitHub 官方 SHA-256，支持原位替换并重启。使用加速站时仍需访问 GitHub API 获取版本和校验信息。

## [v1.0.0] — 2026-12-26

### Highlights
- Complete rewrite of `dgdns` from Python/Tkinter into a high-performance **Rust + Tauri 2** Windows desktop utility.
- Pure-Rust **RFC 1035** DNS wire protocol encoder/decoder (supporting `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, compression pointers, loop protection, and TXID validation) plus **UDP**, **TCP**, and **DoH (RFC 8484)** async clients.
- Native Win32 network adapter inspection via `GetAdaptersAddresses`, OS-locale-independent DHCP/static detection via Windows Registry, native `DnsFlushResolverCache`, Windows 11 DoH template support, and on-demand UAC elevation.
- High-concurrency Tokio benchmark engine with real-time progress streaming, cancellation, latency/jitter/loss statistics, and persistent result caching.
- Expanded 40-resolver built-in catalog (domestic public, global public, nationwide ISP backbones, IPv6 public, DoH) plus custom preset management, JSON import/export, and automatic pre-change DNS snapshots with one-click rollback.
- Built-in DNS Lookup & multi-resolver hijack comparison tool.
- Modern Framed Sheet UI with offline bundled IBM Plex fonts, light/dark themes, bilingual Chinese/English support, system tray integration, and keyboard shortcuts.
