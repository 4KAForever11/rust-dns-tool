# 社区配置模板库与贡献指南（`rustdns-share-v1`）

**简体中文** | [English](README_EN.md)

---

本目录收录社区贡献的、**经过自动脱敏校验**的 RustDNS 配置分享包（`rustdns-share-v1`）。任何用户均可在 **专业模式 → 平台扩展 → 模板 · 分享 · 演练 → 导入社区配置分享包** 中预览并一键套用（套用前软件会自动生成本地还原点，支持随时一键还原）。

## 现有社区模板索引

| 模板文件 | 适用场景 | 核心亮点 | 贡献者 |
| :--- | :--- | :--- | :--- |
| [`example-clean-dev.json`](./example-clean-dev.json) | 开发者与代理共存 | 阿里 DoH + Cloudflare DoH 国内外分流、GitHub/npm/crates.io 优选、开启代理自动暂停 Hosts、内置可选 600s 开发域名 TTL 延长脚本 | `@4KAForever11` |

## 贡献步骤

1. **本地调优并验证**
   - 在 RustDNS `v4.0.0+` 中完成你的预设、公共 Hosts 分组、广告过滤规则/订阅、代理分流或 Rhai 钩子配置。
   - 建议先运行一次 **平台扩展 → 安全回滚演练**，确认脚本无语法/死循环问题。
2. **导出脱敏分享包**
   - 打开 **专业模式 → 平台扩展 → 模板 · 分享 · 演练 → 一键脱敏导出配置分享包**。
   - 填写清晰的标题与适用场景简介，点击 **「生成脱敏分享包」**。
   - 核对 **脱敏审计报告**，确认所有内网 IP（`10.x`、`172.16-31.x`、`192.168.x`）、内网域名（`*.local`、`*.lan`、`*.corp`）、Wi-Fi SSID/MAC 规则、本机路径及 Webhook/Bark/Server酱密钥均已剔除。
   - 点击 **「保存 .json」**。
3. **提交 PR 或 Issue**
   - **方式 A（提交 Pull Request，推荐）**：
     1. Fork 本仓库 `4KAForever11/rust-dns-tool`。
     2. 将文件保存为 `templates/community/<英文短横线名称>.json`。
     3. 在本文件与 [`README_EN.md`](./README_EN.md) 上方索引表中同步补充一行适用场景与亮点说明。
     4. 提交标题为 `templates: add <模板名>` 的 PR。
   - **方式 B（提交 GitHub Issue）**：
     1. 新建标题为 `[Template] 模板名称` 的 Issue。
     2. 说明适用网络环境（如电信游戏、强隐私去广告、高校网络等）并附上脱敏后的 `rustdns-share-v1` JSON。

## 审核标准

- `format` 必须为 `"rustdns-share-v1"` 且 `sanitized` 为 `true`。
- 不得包含任何内网 IP/域名、个人 Token、私有订阅鉴权链接或个人 Webhook 地址。
- 若包含 Rhai 脚本钩子，代码应简洁、有注释，且建议默认 `enabled: false` 由导入者按需启用。
