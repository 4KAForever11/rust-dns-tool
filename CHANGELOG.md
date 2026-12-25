# Changelog

All notable changes to **RustDNS** (`rust-dns-tool`).

---

## [v1.0.0] — 2026-12-26

### Highlights
- Complete rewrite of `dgdns` from Python/Tkinter into a high-performance **Rust + Tauri 2** Windows desktop utility.
- Pure-Rust **RFC 1035** DNS wire protocol encoder/decoder (supporting `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, compression pointers, loop protection, and TXID validation) plus **UDP**, **TCP**, and **DoH (RFC 8484)** async clients.
- Native Win32 network adapter inspection via `GetAdaptersAddresses`, OS-locale-independent DHCP/static detection via Windows Registry, native `DnsFlushResolverCache`, Windows 11 DoH template support, and on-demand UAC elevation.
- High-concurrency Tokio benchmark engine with real-time progress streaming, cancellation, latency/jitter/loss statistics, and persistent result caching.
- Expanded 40-resolver built-in catalog (domestic public, global public, nationwide ISP backbones, IPv6 public, DoH) plus custom preset management, JSON import/export, and automatic pre-change DNS snapshots with one-click rollback.
- Built-in DNS Lookup & multi-resolver hijack comparison tool.
- Modern Framed Sheet UI with offline bundled IBM Plex fonts, light/dark themes, bilingual Chinese/English support, system tray integration, and keyboard shortcuts.
