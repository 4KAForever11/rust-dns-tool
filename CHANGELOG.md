# 更新日志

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
