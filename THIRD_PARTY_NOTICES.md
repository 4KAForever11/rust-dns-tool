# Third-Party Open-Source Notices / 第三方开源组件与数据致谢

RustDNS is licensed under the **MIT License** ([`LICENSE`](./LICENSE)) and contains **zero proprietary or closed-source code**. All bundled data, fonts, and libraries are open source or openly licensed:

## 1. Embedded Offline IP Geolocation & ASN Databases
- **DB-IP IP to Country Lite (`src-tauri/geo/country.mmdb.gz`)** & **DB-IP IP to ASN Lite (`src-tauri/geo/asn.mmdb.gz`)**
  - Source: [DB-IP.com](https://db-ip.com/)
  - License: **Creative Commons Attribution 4.0 International License (CC BY 4.0)** — https://creativecommons.org/licenses/by/4.0/
  - Attribution: *IP Geolocation by DB-IP* (https://db-ip.com)
  - Note: Used strictly offline in memory (lazy-loaded on demand) for local WFP App Firewall & WinMTR ASN display. Zero network requests are sent to DB-IP at runtime.

## 2. Bundled Fonts
- **IBM Plex Sans** & **IBM Plex Mono** (`@fontsource/ibm-plex-sans`, `@fontsource/ibm-plex-mono`)
  - License: **SIL Open Font License 1.1 (OFL-1.1)**

## 3. Core Open-Source Libraries
- **Rust Ecosystem**: Tauri 2 (MIT / Apache-2.0), Tokio (MIT), Reqwest (MIT / Apache-2.0), Rustls & Ring (MIT / ISC / Apache-2.0), Quinn (MIT / Apache-2.0), Rhai (MIT / Apache-2.0), Rusqlite / SQLite (MIT / Public Domain), MaxMindDB (ISC), FerrisETW (MIT / Apache-2.0), Windows-sys (MIT / Apache-2.0), Clap (MIT / Apache-2.0), Serde (MIT / Apache-2.0).
- **Frontend Ecosystem**: React (MIT), TypeScript (Apache-2.0), Vite (MIT), Lucide Icons (ISC), TanStack Virtual (MIT).
