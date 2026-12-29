import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const WIKI_DIR = path.join(REPO_ROOT, "docs-site", "wiki");
const OUT_FILE = path.join(REPO_ROOT, "docs-site", "docs-bundle.js");

const GROUPS = [
  {
    id: "getting-started",
    labelEn: "Getting Started",
    labelZh: "入门指南",
    items: [
      {
        slug: "Home",
        titleEn: "Documentation Home",
        titleZh: "文档首页",
        summaryEn: "Complete RustDNS v4.0 overview, navigation matrix, and quick links.",
        summaryZh: "RustDNS v4.0 总览、全模块文档索引与快速直达。",
      },
      {
        slug: "Quick-Start",
        titleEn: "Quick Start & Dual Modes",
        titleZh: "快速上手与双模式",
        summaryEn: "System requirements, Simple/Pro modes, bottom-left EN/ZH toggle, shortcuts & UAC model.",
        summaryZh: "环境要求、简洁/专业双模式、左下角中英切换、快捷键与权限模型。",
      },
      {
        slug: "Health-Doctor-and-Insights",
        titleEn: "Health Check, Site Doctor & Trace",
        titleZh: "一键体检、网站诊断与解析追踪",
        summaryEn: "9-item health score, 7-step unreachable site diagnosis, DNS path trace & per-network auto-quality.",
        summaryZh: "9 项网络体检、网站打不开 7 步排查、解析路径追踪与智能优选。",
      },
    ],
  },
  {
    id: "core-dns",
    labelEn: "Core DNS & Acceleration",
    labelZh: "核心测速与加速",
    items: [
      {
        slug: "Benchmark-and-Switching",
        titleEn: "Benchmark, Safe Apply & Rollback",
        titleZh: "测速切换与安全回滚",
        summaryEn: "5-factor DNS scoring, DoH/DoT/DoQ smart apply, 15s Safe Apply & crash recovery.",
        summaryZh: "5 维综合评分、DoH/DoT/DoQ 统一应用、15 秒倒计时回滚与崩溃恢复。",
      },
      {
        slug: "Local-Proxy-and-SpeedPick",
        titleEn: "Local DNS Proxy & SpeedPick",
        titleZh: "本地代理与最速优选",
        summaryEn: "Dual-stack 127.0.0.1:53 proxy, lock-free ArcSwap cache & StrictRace fastest-IP selection.",
        summaryZh: "双栈本地代理、无锁乐观缓存、热点预刷新与 SmartDNS 级最速 IP 优选。",
      },
      {
        slug: "Proxy-Coexistence-and-Split",
        titleEn: "Proxy Coexistence (Clash / v2rayN)",
        titleZh: "代理共存与国内外分流",
        summaryEn: "Auto-suspend Hosts on proxy/TUN, global DoH over system proxy & Fake-IP compatibility.",
        summaryZh: "系统代理/TUN 自动感知、暂停 Hosts 防冲突、海外 DoH 经代理分流。",
      },
      {
        slug: "Hosts-and-AutoProfile",
        titleEn: "Hosts Workbench & Auto-Profile",
        titleZh: "Hosts 工作台与场景自动切",
        summaryEn: "Grouped Hosts governance, ETag sync, Docker/WSL preservation & Wi-Fi SSID auto-switching.",
        summaryZh: "Hosts 分组与冲突检测、Docker/WSL 保护、按 Wi-Fi/网关自动切 DNS。",
      },
    ],
  },
  {
    id: "v4-hub",
    labelEn: "v4.0 Network Hub & Extensions",
    labelZh: "v4.0 安防与平台扩展",
    items: [
      {
        slug: "Platform-Firewall-Links-and-Risk",
        titleEn: "WFP Firewall, WinMTR, Risk & Platform",
        titleZh: "防火墙·链路·风控·平台扩展",
        summaryEn: "Driverless WFP firewall, WinMTR, behavior baseline, Rhai hooks, E2EE sync & community template contribution.",
        summaryZh: "免驱动 WFP 防火墙、WinMTR、行为风控、Rhai 脚本、E2EE 同步与社区模板投稿。",
      },
      {
        slug: "Process-Attribution-and-Apps",
        titleEn: "ETW Process Attribution & Apps",
        titleZh: "ETW 进程归因与应用画像",
        summaryEn: "Windows ETW + socket attribution, reliability badges, NEW domains & per-app policies.",
        summaryZh: "Windows ETW 与端口表双重溯源、可信度徽章、应用时间线与专属策略。",
      },
      {
        slug: "Security-and-Rule-Engine",
        titleEn: "100k+ Rule Engine & Anti-Leak",
        titleZh: "十万级规则与防泄漏锁",
        summaryEn: "Reversed-label trie, safe atomic filter governance, Rebinding/DGA/Tunnel detection & anti-leak.",
        summaryZh: "无锁前缀树规则引擎、广告过滤治理、威胁启发式检测与防泄漏严格锁。",
      },
      {
        slug: "Diagnostics-and-Telemetry",
        titleEn: "Diagnostics, SQLite & Alerts",
        titleZh: "解析诊断、观测与告警",
        summaryEn: "EDNS0 + ECS probing, IDN/PTR lookup, incremental P50/P95/P99 histogram & privacy controls.",
        summaryZh: "ECS 分省排查、中文域名与反查、SQLite 增量直方图、隐私模式与主动告警。",
      },
    ],
  },
  {
    id: "ops-dev",
    labelEn: "CLI, FAQ & Architecture",
    labelZh: "命令行、排障与架构",
    items: [
      {
        slug: "CLI-Reference",
        titleEn: "CLI & Local MCP Server",
        titleZh: "命令行与本地 MCP 手册",
        summaryEn: "All headless rustdns.exe subcommands, --json automation & rustdns mcp stdio setup.",
        summaryZh: "全部无头 CLI 子命令、--json 自动化脚本与 AI 助手 MCP 接入配置。",
      },
      {
        slug: "FAQ-and-Troubleshooting",
        titleEn: "FAQ & Troubleshooting",
        titleZh: "常见问题与排障手册",
        summaryEn: "Port 53 conflicts, crash lock recovery, WFP session cleanup, SmartScreen & language switch.",
        summaryZh: "53 端口占用、断网与异常锁恢复、WFP 规则清理、SmartScreen 校验。",
      },
      {
        slug: "Architecture-and-Development",
        titleEn: "Architecture, Budget & Regression",
        titleZh: "架构设计、资源预算与回归",
        summaryEn: "5-crate Cargo workspace, <30 MB/<1% CPU budget monitor, verify-regression.ps1 & Provenance.",
        summaryZh: "五 Crate 架构、资源预算红线监控、自动化集成回归套件与发布信任。",
      },
    ],
  },
];

const pages = {};
for (const group of GROUPS) {
  for (const item of group.items) {
    const mdPath = path.join(WIKI_DIR, `${item.slug}.md`);
    if (!fs.existsSync(mdPath)) {
      throw new Error(`Missing wiki markdown file: ${mdPath}`);
    }
    const markdown = fs.readFileSync(mdPath, "utf8");
    pages[item.slug] = {
      ...item,
      groupId: group.id,
      groupLabelEn: group.labelEn,
      groupLabelZh: group.labelZh,
      markdown,
    };
  }
}

const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf8"));
const payload = {
  version: pkg.version,
  generatedAt: new Date().toISOString(),
  repoUrl: "https://github.com/4KAForever11/rust-dns-tool",
  wikiBaseUrl: "https://github.com/4KAForever11/rust-dns-tool/wiki",
  groups: GROUPS,
  pages,
};

const banner = `/* Auto-generated by scripts/build-docs-site.mjs from docs-site/wiki/*.md — do not edit manually */\n`;
fs.writeFileSync(OUT_FILE, `${banner}window.RUSTDNS_DOCS = ${JSON.stringify(payload)};\n`, "utf8");
const sizeKb = Math.round(fs.statSync(OUT_FILE).size / 1024);
console.log(`Built docs-site/docs-bundle.js (${Object.keys(pages).length} pages, ${sizeKb} KB, v${pkg.version})`);
