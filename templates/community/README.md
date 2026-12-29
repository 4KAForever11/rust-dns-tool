# Community Templates (`rustdns-share-v1`) / 社区配置模板库与贡献指南

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

This directory hosts community-contributed, **sanitized** RustDNS configuration bundles (`rustdns-share-v1`). Every template can be previewed and applied in **Pro Mode → Platform → Templates · Share · Drill → Import Community Share Bundle**, with an automatic local backup created before applying.

### Available Community Templates

| Template File | Scenario | Highlights | Author |
| --- | --- | --- | --- |
| [`example-clean-dev.json`](./example-clean-dev.json) | Developer & Proxy Coexist | AliDNS DoH + Cloudflare DoH geo-split, GitHub/npm/crates.io SpeedPick, Clash/v2rayN Hosts auto-suspend, optional 600s dev TTL Rhai hook | `@4KAForever11` |

### How to Contribute a Template

1. **Tune & Test Locally**
   - Configure your custom presets, public Hosts groups, filter rules/subscriptions, proxy routing, or Rhai hooks in RustDNS `v4.0.0+`.
   - Run **Platform → Templates · Share · Drill → Safe Rollback Drill** to verify your Rhai hooks and configuration integrity.
2. **Export a Sanitized Bundle**
   - Open **Platform → Templates · Share · Drill → Export Sanitized Share Bundle**.
   - Enter a clear English/Chinese title and short description, then click **Generate Sanitized Share Bundle**.
   - Double-check the **Redaction Audit Report** to verify zero private IPs (`10.x`, `172.16-31.x`, `192.168.x`), intranet domains (`*.local`, `*.lan`, `*.corp`), Wi-Fi SSIDs/MACs, or Webhook/API secrets remain.
   - Click **Save `.json`**.
3. **Submit via PR or Issue**
   - **Option A (Pull Request — Recommended)**:
     1. Fork `4KAForever11/rust-dns-tool`.
     2. Add your file as `templates/community/<kebab-case-name>.json`.
     3. Add a row to the table above (both English and Chinese tables) describing the scenario and highlights.
     4. Open a PR titled `templates: add <template-name>`.
   - **Option B (GitHub Issue)**:
     1. Open a new Issue titled `[Template] <Template Name>`.
     2. Describe the target network/scenario (e.g., ISP gaming, strict privacy, campus network) and attach or paste the exported `rustdns-share-v1` JSON.

### Review Checklist
- `"format"` must be `"rustdns-share-v1"` and `"sanitized"` must be `true`.
- No private/intranet IPs, corporate hostnames, personal tokens, or hardcoded external webhook URLs.
- Any included Rhai hook scripts should be clean, well-commented, and default `enabled: false` unless explicitly documented.

---

## 🇨🇳 简体中文

本目录收录社区贡献的、**经过自动脱敏校验**的 RustDNS 配置分享包（`rustdns-share-v1`）。任何用户均可在 **专业模式 → 平台扩展 → 模板 · 分享 · 演练 → 导入社区配置分享包** 中预览并一键套用（套用前软件会自动生成本地还原点，支持随时一键还原）。

### 现有社区模板索引

| 模板文件 | 适用场景 | 核心亮点 | 贡献者 |
| --- | --- | --- | --- |
| [`example-clean-dev.json`](./example-clean-dev.json) | 开发者与代理共存 | 阿里 DoH + Cloudflare DoH 国内外分流、GitHub/npm/crates.io 优选、开启代理自动暂停 Hosts、内置可选 600s 开发域名 TTL 延长脚本 | `@4KAForever11` |

### 贡献步骤

1. **本地调优并验证**
   - 在 RustDNS `v4.0.0+` 中完成你的预设、公共 Hosts 分组、广告过滤规则/订阅、代理分流或 Rhai 钩子配置。
   - 建议先运行一次 **平台扩展 → 安全回滚演练**，确认脚本无语法/死循环问题。
2. **导出脱敏分享包**
   - 打开 **专业模式 → 平台扩展 → 模板 · 分享 · 演练 → 一键脱敏导出配置分享包**。
   - 填写清晰的标题与适用场景简介，点击 **「生成脱敏分享包」**。
   - 核对 **脱敏审计报告**，确认所有内网 IP/域名、Wi-Fi SSID/MAC 规则、本机路径及 Webhook/Bark/Server酱密钥均已剔除。
   - 点击 **「保存 .json」**。
3. **提交 PR 或 Issue**
   - **方式 A（提交 Pull Request，推荐）**：
     1. Fork 本仓库 `4KAForever11/rust-dns-tool`。
     2. 将文件保存为 `templates/community/<英文短横线名称>.json`。
     3. 在本文件上方索引表中补充一行适用场景与亮点说明。
     4. 提交标题为 `templates: add <模板名>` 的 PR。
   - **方式 B（提交 GitHub Issue）**：
     1. 新建标题为 `[Template] 模板名称` 的 Issue。
     2. 说明适用网络环境（如电信游戏、强隐私去广告、高校网络等）并附上脱敏后的 `rustdns-share-v1` JSON。

### 审核标准
- `format` 必须为 `"rustdns-share-v1"` 且 `sanitized` 为 `true`。
- 不得包含任何内网 IP/域名、个人 Token、私有订阅鉴权链接或个人 Webhook 地址。
- 若包含 Rhai 脚本钩子，代码应简洁、有注释，且建议默认 `enabled: false` 由导入者按需启用。
