# Code Signing Policy / 代码签名策略

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

> **Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).**
>
> *(Note: SignPath Foundation OSS enrollment is actively being submitted for RustDNS. Official releases built after enrollment approval are Authenticode-signed via SignPath Foundation; all official GitHub Releases are built transparently on GitHub-hosted runners with SHA-256 checksums and SLSA Build Provenance attestations.)*

### 1. Team Roles & Accountability

All team members maintain Multi-Factor Authentication (2FA) on both GitHub and SignPath accounts:

- **Authors / Committers**: [`@4KAForever11`](https://github.com/4KAForever11)
- **Reviewers**: [`@4KAForever11`](https://github.com/4KAForever11) (all external Pull Requests require maintainer review and passing CI checks before merge)
- **Approvers (Release Signing Authorization)**: [`@4KAForever11`](https://github.com/4KAForever11) (every release signing request requires explicit manual approval inside SignPath)

### 2. Trusted Build Pipeline & Binary Metadata

- Every signed binary is built exclusively from public open-source code in [`4KAForever11/rust-dns-tool`](https://github.com/4KAForever11/rust-dns-tool) on **GitHub-hosted `windows-latest` runners** via [`.github/workflows/release.yml`](./.github/workflows/release.yml).
- No local/manual binaries or unrelated third-party upstream binaries are submitted for signing.
- All signed Windows executables (`RustDNS-*-windows-x64-portable.exe`, `rustdns-*-windows-x64.exe`, and any NSIS installer) enforce uniform Windows PE metadata:
  - `ProductName`: `RustDNS`
  - `ProductVersion`: exact release version matching the Git tag (e.g., `4.0.0`)
- Every build passes our full automated verification suite (`scripts/verify-regression.ps1`: TypeScript/Vite build, 100+ unit tests, and integration regression tests for DNS rollback, Port 53 conflict detection, WFP dynamic session safety, and resource budgets).

### 3. System Changes, Transparency & Uninstallation

- **Announced System Changes**: RustDNS never modifies Windows DNS settings, `hosts`, Windows Firewall rules, or WFP filters silently without explicit user action. All write operations require UAC administrator elevation, display clear warnings, and create reversible snapshots prior to modification (with 15-second Safe Apply auto-rollback on connectivity failure and `FWPM_SESSION_FLAG_DYNAMIC` kernel-enforced rule cleanup on exit/crash).
- **Clean Uninstallation**:
  - **Portable EXE**: Simply stop the local proxy (or click **One-Click Restore** to restore your original adapter DNS), exit RustDNS, delete the portable `.exe`, and optionally remove `%APPDATA%\RustDNS\` (and `%LOCALAPPDATA%\RustDNS\`).
  - **NSIS Installer (when provided)**: Uninstall cleanly via **Windows Settings → Apps → Installed Apps → RustDNS → Uninstall**.

### 4. Privacy Policy & Third-Party Components

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

- Full Privacy Policy: **[`PRIVACY.md`](./PRIVACY.md)**
- Open-Source & Data Attribution (including DB-IP Lite CC BY 4.0): **[`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md)**

### 5. Security & Policy Violation Reporting

If you suspect any signed binary violates this Code Signing Policy or exhibits unexpected behavior, please open an issue at [GitHub Issues](https://github.com/4KAForever11/rust-dns-tool/issues) or email `4kaforever11@gmail.com`. Maintainers commit to prompt investigation and root-cause verification in cooperation with SignPath Foundation.

---

## 🇨🇳 简体中文

> **免费开源代码签名由 [SignPath.io](https://signpath.io) 提供，签名证书由 [SignPath Foundation](https://signpath.org) 签发。**
>
> *（说明：RustDNS 正在申请加入 SignPath Foundation 免费开源代码签名计划；获批后的正式发行版将由 SignPath Foundation 自动化签名，当前及所有正式版本均在 GitHub 托管 Runner 公开构建并提供 SHA-256 与 SLSA Build Provenance 溯源证明。）*

### 1. 团队角色与安全规范
所有团队成员均已为 GitHub 与 SignPath 账号启用双因素认证（2FA）：
- **代码作者 / 提交者（Authors / Committers）**：[`@4KAForever11`](https://github.com/4KAForever11)
- **代码审查者（Reviewers）**：[`@4KAForever11`](https://github.com/4KAForever11)（外部 PR 须经审查且 CI 全绿后方可合并）
- **签名审批者（Approvers）**：[`@4KAForever11`](https://github.com/4KAForever11)（每次正式版签名请求均须人工显式审批）

### 2. 可信构建与二进制元数据
- 所有待签名程序均仅由 GitHub 托管 `windows-latest` Runner 通过 [`.github/workflows/release.yml`](./.github/workflows/release.yml) 从公开源码编译生成。
- 所有 Windows 可执行文件统一写入 PE 元数据 `ProductName = RustDNS` 与一致的 `ProductVersion`。
- 每次发版前必须通过全量单元测试与集成回归测试套件（`scripts/verify-regression.ps1`）。

### 3. 系统改动告知、卸载与隐私承诺
- **显式授权与可回滚**：所有写入网卡 DNS、Hosts、防火墙或 WFP 规则的操作均需用户主动触发并经 UAC 提权，修改前自动快照并支持 15 秒断网自动回滚；WFP 规则使用动态会话（退出或崩溃时 Windows 内核自动清除）。
- **彻底卸载**：便携版只需停止本地代理/恢复原 DNS 后退出并删除 `.exe` 及 `%APPDATA%\RustDNS\`；安装版可通过 Windows「设置 → 应用 → 卸载」一键移除。
- **隐私政策**：除非用户或操作者明确请求，本程序不会向任何外部网络系统传输数据。详情请见 **[`PRIVACY.md`](./PRIVACY.md)** 与 **[`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md)**。
