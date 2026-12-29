# Release Trust, Code Signing & Verification Guide / 发布信任、开源代码签名与验证指南

[English](#-english) · [简体中文](#-简体中文)

---

## 🌐 English

Modifying Windows adapter DNS settings, binding `127.0.0.1:53`, and installing user-mode WFP firewall rules are high-privilege networking actions that often trigger **Windows Defender SmartScreen** warnings on unsigned binaries. RustDNS establishes a transparent, verifiable trust chain in three layers:

### 1. Reproducible CI Builds & SLSA Build Provenance
- Every official release is built exclusively from public source on GitHub-hosted `windows-latest` runners via `.github/workflows/release.yml`, with verifiable **SLSA Build Provenance Attestations** (`actions/attest-build-provenance@v2`).
- Verify any downloaded release binary locally in PowerShell:
  ```powershell
  Get-FileHash .\RustDNS-v4.0.0-windows-x64-portable.exe -Algorithm SHA256
  gh attestation verify .\RustDNS-v4.0.0-windows-x64-portable.exe --owner 4KAForever11
  ```

### 2. Open-Source Code Signing (SignPath Foundation / Authenticode)
`.github/workflows/release.yml` ships ready-to-activate Authenticode signing that automatically re-computes `SHA256SUMS.txt` and `latest.json` after signing:

- **Option A — SignPath Foundation (Recommended for MIT OSS)**:
  1. Apply for a free open-source certificate at [signpath.org](https://signpath.org/) (public MIT repo, automated GitHub Actions builds, published signing policy).
  2. Configure `SIGNPATH_API_TOKEN` in repository Actions Secrets to enable automated artifact signing on every tag.
- **Option B — Custom Authenticode Certificate (PFX)**:
  Configure `WINDOWS_CODESIGN_PFX_B64` (Base64 `.pfx`) and `WINDOWS_CODESIGN_PASSWORD` in GitHub Actions Secrets. `release.yml` will sign all `.exe` files via `signtool.exe` with SHA-256 + RFC 3161 DigiCert timestamping.

Verify a signed executable:
```powershell
Get-AuthenticodeSignature .\RustDNS-v4.0.0-windows-x64-portable.exe | Format-List Status, SignerCertificate, TimeStamperCertificate
```

### 3. Automated Integration Regression Verification
Run the full local/CI verification script anytime:
```powershell
.\scripts\verify-regression.ps1
```
Validates TypeScript/Vite build, 100+ unit tests, disconnect/snapshot rollback, real Port 53 UDP/TCP conflict & crash lock recovery, WFP dynamic session / GeoIP lazy release, and cold-start resource budget redlines.

---

## 🇨🇳 简体中文

修改 Windows 网卡 DNS、监听 `127.0.0.1:53` 本地代理及下发 WFP 用户态规则属于高敏感网络操作，未签名可执行文件容易触发 **Windows Defender SmartScreen** 拦截。RustDNS 通过三层机制建立可审计的发布信任链：

### 1. 公开构建与 SLSA Provenance 溯源证明
- 所有正式版均由 GitHub Actions（`.github/workflows/release.yml`）在托管 `windows-latest` Runner 上从公开源码编译，并通过 `actions/attest-build-provenance@v2` 签发可验证的构建溯源证明。
- 下载后可在 PowerShell 中核验 SHA-256 与构建来源：
  ```powershell
  Get-FileHash .\RustDNS-v4.0.0-windows-x64-portable.exe -Algorithm SHA256
  gh attestation verify .\RustDNS-v4.0.0-windows-x64-portable.exe --owner 4KAForever11
  ```

### 2. 开源代码签名接入（SignPath Foundation / Authenticode）
仓库的 `release.yml` 已内置标准 Authenticode 签名与签名后重算 `SHA256SUMS.txt` / `latest.json` 流程：
- **方式 A：SignPath Foundation（推荐，面向 MIT 开源免费）**：在 [SignPath Foundation](https://signpath.org/) 申请开源签名并配置 `SIGNPATH_API_TOKEN` 即可自动签名。
- **方式 B：自有 Authenticode 证书（PFX）**：在 Actions Secrets 中配置 `WINDOWS_CODESIGN_PFX_B64` 与 `WINDOWS_CODESIGN_PASSWORD`，`release.yml` 会自动调用 `signtool.exe` 执行 SHA-256 + DigiCert 时间戳签名。

### 3. 自动化集成回归验证
```powershell
.\scripts\verify-regression.ps1
```
一键校验前端构建、100+ 单元测试、断网快照回滚、真实 53 端口冲突与异常锁恢复、WFP/GeoIP 懒加载释放与冷启动资源预算红线。
