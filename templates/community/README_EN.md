# Community Templates & Contribution Guide (`rustdns-share-v1`)

[简体中文](README.md) | **English**

---

This directory hosts community-contributed, **sanitized** RustDNS configuration bundles (`rustdns-share-v1`). Every template can be previewed and applied in **Pro Mode → Platform → Templates · Share · Drill → Import Community Share Bundle**, with an automatic local backup created before applying.

## Available Community Templates

| Template File | Scenario | Highlights | Author |
| :--- | :--- | :--- | :--- |
| [`example-clean-dev.json`](./example-clean-dev.json) | Developer & Proxy Coexist | AliDNS DoH + Cloudflare DoH geo-split, GitHub/npm/crates.io SpeedPick, Clash/v2rayN Hosts auto-suspend, optional 600s dev TTL Rhai hook | `@4KAForever11` |

## How to Contribute a Template

1. **Tune & Test Locally**
   - Configure your custom presets, public Hosts groups, filter rules/subscriptions, proxy routing, or Rhai hooks in RustDNS `v4.0.0+`.
   - Run **Platform → Templates · Share · Drill → Safe Rollback Drill** to verify your Rhai hooks and configuration integrity.
2. **Export a Sanitized Bundle**
   - Open **Pro Mode → Platform → Templates · Share · Drill → Export Sanitized Share Bundle**.
   - Enter a clear English/Chinese title and short description, then click **Generate Sanitized Share Bundle**.
   - Double-check the **Redaction Audit Report** to verify zero private IPs (`10.x`, `172.16-31.x`, `192.168.x`), intranet domains (`*.local`, `*.lan`, `*.corp`), Wi-Fi SSIDs/MACs, or Webhook/API secrets remain.
   - Click **Save `.json`**.
3. **Submit via PR or Issue**
   - **Option A (Pull Request — Recommended)**:
     1. Fork `4KAForever11/rust-dns-tool`.
     2. Add your file as `templates/community/<kebab-case-name>.json`.
     3. Add a matching row to both this table and [`README.md`](./README.md) describing the scenario and highlights.
     4. Open a PR titled `templates: add <template-name>`.
   - **Option B (GitHub Issue)**:
     1. Open a new Issue titled `[Template] <Template Name>`.
     2. Describe the target network/scenario (e.g., ISP gaming, strict privacy, campus network) and attach or paste the exported `rustdns-share-v1` JSON.

## Review Checklist

- `"format"` must be `"rustdns-share-v1"` and `"sanitized"` must be `true`.
- No private/intranet IPs, corporate hostnames, personal tokens, or hardcoded external webhook URLs.
- Any included Rhai hook scripts should be clean, well-commented, and default `enabled: false` unless explicitly documented.
