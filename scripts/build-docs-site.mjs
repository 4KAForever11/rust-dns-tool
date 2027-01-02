import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const SITE_DIR = path.join(REPO_ROOT, "docs-site");
const WIKI_DIR = path.join(SITE_DIR, "wiki");
const OUT_FILE = path.join(SITE_DIR, "docs-bundle.js");
const SITE_ORIGIN = "https://4kaforever11.github.io/rust-dns-tool";
const INDEXNOW_KEY = "a4e9f2c71d8b46a395c2e8f10b7d3e6a";

const GROUPS = [
  {
    id: "getting-started",
    labelEn: "1. Getting Started",
    labelZh: "1. 入门与双模式",
    items: [
      {
        slug: "Home",
        titleEn: "Documentation Home",
        titleZh: "文档首页",
        summaryEn: "Complete RustDNS v4.7.0 overview, 7-crate highlights, 5-category navigation matrix, and quick links for Windows DNS optimization.",
        summaryZh: "RustDNS v4.7.0 全景总览、7-Crate 亮点、五大分类 15 篇文档索引与快速直达。",
        priority: "0.9",
      },
      {
        slug: "Quick-Start",
        titleEn: "Quick Start, Dual Modes & Auto-Update",
        titleZh: "快速上手、双模式与自动更新",
        summaryEn: "Windows 10/11 setup, Simple & Pro modes, bottom-left EN/ZH toggle, 6s startup auto-update modal, Stable/Beta channels & shortcuts.",
        summaryZh: "环境要求、简洁/专业双模式、左下角中英切换、启动 6 秒自动更新弹窗与 Stable/Beta 双通道。",
        priority: "0.9",
      },
    ],
  },
  {
    id: "benchmark-quality-faults",
    labelEn: "2. Benchmark, Quality & Fault Center",
    labelZh: "2. 测速优选、质量与故障分析",
    items: [
      {
        slug: "Benchmark-and-Switching",
        titleEn: "Precision Benchmark, Network Profiles & Rollback",
        titleZh: "精准测速、独立网络档案与安全回滚",
        summaryEn: "Isolated per-network profiles, 5-tier precision benchmarking (3/10/30/100 rounds + continuous), P50/P95 & confidence, multi-IP CDN, 15s Safe Apply & rollback.",
        summaryZh: "按网卡/SSID/网关隔离的独立网络档案、5 档精准测速、P50/P95 分位数、多 IP CDN 校验与 15 秒 Safe Apply 回滚。",
        priority: "0.95",
      },
      {
        slug: "Health-Doctor-and-Insights",
        titleEn: "Health Check, Path Trace & Smart Quality 2.0",
        titleZh: "一键体检、解析追踪与长期质量分析 2.0",
        summaryEn: "9-item Windows network health check, DNS Path Trace with direct Edit Rule jumps & 18-site batch test, and 3–10 candidate Smart Quality Analysis 2.0.",
        summaryZh: "9 项网络体检、解析追踪一键跳规则与 18 站批量测试、3–10 候选长期智能质量分析 2.0。",
        priority: "0.9",
      },
      {
        slug: "Fault-Center-and-Monitoring",
        titleEn: "Fault Analysis Center, Site Doctor 2.0 & Reports",
        titleZh: "网络故障分析中心、网站诊断 2.0 与脱敏日报",
        summaryEn: "On-demand SQLite WAL Network Fault Timeline, Site Doctor 2.0 (TLS cert/TTFB/Proxy vs. Direct & before/after re-test), Common Site Monitor, 24h Daily Report & Redacted Export.",
        summaryZh: "按需短连接 SQLite 故障时间轴、网站诊断 2.0（TLS/TTFB/代理对照与修复前后复测）、常用网站监测日报与敏感字段脱敏导出。",
        priority: "0.95",
      },
    ],
  },
  {
    id: "proxy-cache-rules",
    labelEn: "3. Local Proxy, Cache & Filtering",
    labelZh: "3. 本地代理、缓存与规则治理",
    items: [
      {
        slug: "Local-Proxy-and-SpeedPick",
        titleEn: "Local Proxy, Cache Manager & Acrylic Rules",
        titleZh: "本地代理、精细化缓存与 Acrylic 覆写",
        summaryEn: "Dual-stack 127.0.0.1:53 proxy, concurrent DoH bootstrap, Granular Cache Manager & selective invalidation, right-click temp allowlist, Acrylic wildcard/regex/CNAME overrides & SpeedPick.",
        summaryZh: "双栈本地代理、并发 DoH 引导、精细化缓存管理与选择性失效、日志右键临时放行、Acrylic 泛域名覆写与最速优选。",
        priority: "0.95",
      },
      {
        slug: "Security-and-Rule-Engine",
        titleEn: "100k+ Filter Audit 2.0 & Anti-Leak Lock",
        titleZh: "十万级规则订阅审计 2.0 与防泄漏锁",
        summaryEn: "Lock-free 300k+ rule trie, Filter Subscription Health Audit 2.0 (18-site pre-update preview, 5-version rollback, conflicts), threat heuristics & anti-leak firewall lock.",
        summaryZh: "无锁前缀树、规则订阅健康审计 2.0（更新前 18 站影响预览、5 版本回滚、黑白冲突）、威胁启发式与防泄漏严格锁。",
        priority: "0.9",
      },
      {
        slug: "Proxy-Coexistence-and-Split",
        titleEn: "Proxy Coexistence (Clash / v2rayN / TUN)",
        titleZh: "代理共存与国内外分流",
        summaryEn: "Seamless coexistence with Clash Verge, Mihomo, v2rayN & TUN mode: auto-suspend Hosts, geo-split DoH & Fake-IP support.",
        summaryZh: "系统代理/TUN 自动感知、暂停 Hosts 防冲突、海外 DoH 经代理分流。",
        priority: "0.9",
      },
      {
        slug: "Hosts-and-AutoProfile",
        titleEn: "Hosts Workbench & Auto-Profile",
        titleZh: "Hosts 工作台与场景自动切",
        summaryEn: "Grouped Windows Hosts editor with ETag remote sync, conflict detection, Docker/WSL protection & Wi-Fi SSID auto-switching.",
        summaryZh: "Hosts 分组与冲突检测、Docker/WSL 保护、按 Wi-Fi/网关自动切 DNS。",
        priority: "0.8",
      },
    ],
  },
  {
    id: "v4-hub",
    labelEn: "4. Firewall, Focus Mode & Extensions",
    labelZh: "4. 防火墙、专注模式与链路扩展",
    items: [
      {
        slug: "Platform-Firewall-Links-and-Risk",
        titleEn: "WFP Firewall 2.0, Focus Mode 2.0, WinMTR Pro & Platform",
        titleZh: "WFP 防火墙 2.0·专注模式 2.0·WinMTR Pro·扩展",
        summaryEn: "WFP App Firewall 2.0 (timed/exit rules, read-only preview, batch/undo, timeline), Focus Mode 2.0 (6 presets, 4-stage counters, end reports), WinMTR Pro (IPv6, sparklines, ICMP rate-limit), Bufferbloat, SendARP, Rhai hooks & E2EE sync.",
        summaryZh: "WFP 防火墙 2.0（限时/退出解除、只读预览、分组批量撤销、联网时间轴）、专注模式 2.0（6 预设/4 阶段/结束报告）、WinMTR Pro (IPv6)、Bufferbloat、Rhai 与加密同步。",
        priority: "0.95",
      },
      {
        slug: "Process-Attribution-and-Apps",
        titleEn: "ETW Process Attribution & GeoIP/ASN",
        titleZh: "ETW 进程归因与应用画像",
        summaryEn: "Windows ETW + socket process DNS attribution, Authenticode signatures, GeoIP/ASN sync, per-app timelines & custom resolver policies.",
        summaryZh: "Windows ETW 与端口表双重溯源、可信度徽章、应用时间线与专属策略。",
        priority: "0.8",
      },
      {
        slug: "Diagnostics-and-Telemetry",
        titleEn: "Diagnostics, SQLite Telemetry & Alerts",
        titleZh: "协议诊断、SQLite 观测与告警",
        summaryEn: "EDNS0 + RFC 7871 ECS probing, IDN/PTR lookup, incremental SQLite P50/P95/P99 latency histograms, privacy modes & Webhook/Bark alerts.",
        summaryZh: "ECS 分省排查、中文域名与反查、SQLite 增量直方图、隐私模式与主动告警。",
        priority: "0.8",
      },
    ],
  },
  {
    id: "ops-dev",
    labelEn: "5. CLI, FAQ & Architecture",
    labelZh: "5. 命令行、排障与工程规范",
    items: [
      {
        slug: "CLI-Reference",
        titleEn: "CLI & Local MCP Server",
        titleZh: "命令行与本地 MCP 手册",
        summaryEn: "Headless rustdns.exe CLI reference, --json scripting, and local stdio MCP Server (rustdns mcp) for AI coding assistants.",
        summaryZh: "全部无头 CLI 子命令、--json 自动化脚本与 AI 助手 MCP 接入配置。",
        priority: "0.85",
      },
      {
        slug: "FAQ-and-Troubleshooting",
        titleEn: "FAQ & Troubleshooting",
        titleZh: "常见问题与排障手册",
        summaryEn: "Fix local proxy self-test timeouts, 0.0.0.0:53 wildcard conflicts, DoH bootstrap, crash lock recovery, WFP session cleanup & SmartScreen verification.",
        summaryZh: "本地代理自检超时、53 端口通配符占用、断网与异常锁恢复、WFP 规则清理、SmartScreen 校验。",
        priority: "0.9",
      },
      {
        slug: "Architecture-and-Development",
        titleEn: "7-Crate Architecture, Budget & Regression",
        titleZh: "7-Crate 架构、资源预算与自动化回归",
        summaryEn: "7-crate Rust Cargo workspace, 4 engineering gates, 7 on-demand modules (<10 MB private RAM / 0.62% idle CPU), 160 automated tests, 100k malformed-packet fuzzing & Build Provenance.",
        summaryZh: "7-Crate 解耦架构、四道开发纪律门槛、7 大按需挂载模块（<10 MB 私有内存 / 0.62% CPU）、160 项测试与发布信任。",
        priority: "0.85",
      },
    ],
  },
];

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function mdToSeoHtml(md, basePrefix) {
  // Lightweight semantic HTML pre-renderer for search crawlers (hydrated by app.js in browsers)
  const lines = md.replace(/\r\n/g, "\n").split("\n");
  const out = [];
  let i = 0;
  const inline = (raw) => {
    let s = escapeHtml(raw);
    s = s.replace(/`([^`]+)`/g, "<code>$1</code>");
    s = s.replace(/\[([^\]]+)\]\(([^)]+)\)/g, (_, label, href) => {
      if (href.startsWith("http") || href.startsWith("#")) return `<a href="${href}">${label}</a>`;
      const slug = href.replace(/\.md$/, "").replace(/^\.\//, "");
      if (pages[slug]) return `<a href="${basePrefix}/docs/${slug}/">${label}</a>`;
      return `<a href="https://github.com/4KAForever11/rust-dns-tool/blob/main/${slug}">${label}</a>`;
    });
    s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    return s;
  };
  while (i < lines.length) {
    const t = lines[i].trim();
    if (!t) { i++; continue; }
    if (t.startsWith("```")) {
      const buf = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith("```")) { buf.push(lines[i]); i++; }
      i++;
      out.push(`<pre><code>${escapeHtml(buf.join("\n"))}</code></pre>`);
      continue;
    }
    const img = t.match(/^!\[([^\]]*)\]\(([^)]+)\)$/);
    if (img) {
      const src = img[2].startsWith("http") ? img[2] : `${basePrefix}/${img[2].replace(/^\.?\//, "")}`;
      out.push(`<figure class="md-figure"><img src="${escapeHtml(src)}" alt="${escapeHtml(img[1])}" /></figure>`);
      i++; continue;
    }
    const h = t.match(/^(#{1,4})\s+(.+)$/);
    if (h) { out.push(`<h${h[1].length}>${inline(h[2])}</h${h[1].length}>`); i++; continue; }
    if (t.startsWith(">")) {
      const q = [];
      while (i < lines.length && lines[i].trim().startsWith(">")) { q.push(lines[i].trim().replace(/^>\s?/, "")); i++; }
      out.push(`<blockquote><p>${inline(q.join(" "))}</p></blockquote>`);
      continue;
    }
    if (/^([-*+]|\d+\.)\s+/.test(t)) {
      const tag = /^\d+\./.test(t) ? "ol" : "ul";
      const items = [];
      while (i < lines.length && /^\s*([-*+]|\d+\.)\s+/.test(lines[i])) {
        items.push(`<li>${inline(lines[i].replace(/^\s*([-*+]|\d+\.)\s+/, ""))}</li>`);
        i++;
      }
      out.push(`<${tag}>${items.join("")}</${tag}>`);
      continue;
    }
    if (/^(-{3,}|\*{3,})$/.test(t)) { out.push("<hr />"); i++; continue; }
    const p = [];
    while (i < lines.length && lines[i].trim() !== "" && !/^(#{1,4}\s|```|>|[-*+]\s|\d+\.\s|---$|!\[)/.test(lines[i].trim())) {
      if (!/^\[English\]\(#-english\)/.test(lines[i].trim())) p.push(lines[i].trim());
      i++;
    }
    if (p.length) out.push(`<p>${inline(p.join(" "))}</p>`);
  }
  return out.join("\n");
}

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
const nowIso = new Date().toISOString();
const lastModDate = nowIso.slice(0, 10);

const payload = {
  version: pkg.version,
  generatedAt: nowIso,
  siteOrigin: SITE_ORIGIN,
  repoUrl: "https://github.com/4KAForever11/rust-dns-tool",
  wikiBaseUrl: "https://github.com/4KAForever11/rust-dns-tool/wiki",
  groups: GROUPS,
  pages,
};

// 1. Write static JS docs bundle for instant client hydration & Ctrl+K search
const banner = `/* Auto-generated by scripts/build-docs-site.mjs from docs-site/wiki/*.md — do not edit manually */\n`;
fs.writeFileSync(OUT_FILE, `${banner}window.RUSTDNS_DOCS = ${JSON.stringify(payload)};\n`, "utf8");

// 2. Generate 14 real crawlable static HTML pages at docs-site/docs/<Slug>/index.html
const indexHtmlTemplate = fs.readFileSync(path.join(SITE_DIR, "index.html"), "utf8");
const docsOutRoot = path.join(SITE_DIR, "docs");
fs.mkdirSync(docsOutRoot, { recursive: true });

for (const slug of Object.keys(pages)) {
  const p = pages[slug];
  const canonical = `${SITE_ORIGIN}/docs/${slug}/`;
  const pageTitle = `${p.titleEn} (${p.titleZh}) — RustDNS v${pkg.version} Docs`;
  const pageDesc = `${p.summaryEn} ${p.summaryZh}`;
  const firstImgMatch = p.markdown.match(/!\[[^\]]*\]\((images\/[^)]+)\)/);
  const ogImg = `${SITE_ORIGIN}/${firstImgMatch ? firstImgMatch[1] : "images/home-simple-en.png"}`;

  const jsonLd = JSON.stringify({
    "@context": "https://schema.org",
    "@graph": [
      {
        "@type": "TechArticle",
        headline: `${p.titleEn} — RustDNS v${pkg.version}`,
        description: p.summaryEn,
        url: canonical,
        image: ogImg,
        dateModified: lastModDate,
        inLanguage: ["en", "zh-CN"],
        author: { "@type": "Person", name: "4KAForever11", url: "https://github.com/4KAForever11" },
        isPartOf: { "@type": "WebSite", name: "RustDNS Documentation", url: `${SITE_ORIGIN}/` },
      },
      {
        "@type": "BreadcrumbList",
        itemListElement: [
          { "@type": "ListItem", position: 1, name: "RustDNS", item: `${SITE_ORIGIN}/` },
          { "@type": "ListItem", position: 2, name: p.groupLabelEn, item: `${SITE_ORIGIN}/docs/Home/` },
          { "@type": "ListItem", position: 3, name: p.titleEn, item: canonical },
        ],
      },
    ],
  });

  const preRenderedBody = mdToSeoHtml(p.markdown, "../..");

  let html = indexHtmlTemplate;
  // Rewrite relative asset & root links ./ -> ../../
  html = html.replace(/href="\.\/(images\/|styles\.css|docs\/)/g, 'href="../../$1');
  html = html.replace(/href="\.\/"/g, 'href="../../"');
  html = html.replace(/src="\.\/(images\/|docs-bundle\.js|app\.js)/g, 'src="../../$1');
  // Replace title, description, canonical, OG tags, and JSON-LD
  html = html.replace(/<title>[\s\S]*?<\/title>/, `<title>${escapeHtml(pageTitle)}</title>`);
  html = html.replace(
    /<meta name="description" content="[^"]*"\s*\/>/,
    `<meta name="description" content="${escapeHtml(pageDesc)}" />`
  );
  html = html.replace(
    /<link rel="canonical" href="[^"]*"\s*\/>/,
    `<link rel="canonical" href="${canonical}" />`
  );
  html = html.replace(
    /<meta property="og:title" content="[^"]*"\s*\/>/,
    `<meta property="og:title" content="${escapeHtml(pageTitle)}" />`
  );
  html = html.replace(
    /<meta property="og:description" content="[^"]*"\s*\/>/,
    `<meta property="og:description" content="${escapeHtml(pageDesc)}" />`
  );
  html = html.replace(
    /<meta property="og:url" content="[^"]*"\s*\/>/,
    `<meta property="og:url" content="${canonical}" />`
  );
  html = html.replace(
    /<meta property="og:image" content="[^"]*"\s*\/>/,
    `<meta property="og:image" content="${ogImg}" />`
  );
  html = html.replace(
    /<meta name="twitter:title" content="[^"]*"\s*\/>/,
    `<meta name="twitter:title" content="${escapeHtml(pageTitle)}" />`
  );
  html = html.replace(
    /<meta name="twitter:description" content="[^"]*"\s*\/>/,
    `<meta name="twitter:description" content="${escapeHtml(pageDesc)}" />`
  );
  html = html.replace(
    /<meta name="twitter:image" content="[^"]*"\s*\/>/,
    `<meta name="twitter:image" content="${ogImg}" />`
  );
  html = html.replace(
    /<script type="application\/ld\+json">[\s\S]*?<\/script>/,
    `<script type="application/ld+json">${jsonLd}</script>`
  );
  // Set body attributes so app.js knows basePath="../.." and initialDoc=slug
  html = html.replace(
    /<body[^>]*>/,
    `<body data-base="../.." data-initial-doc="${escapeHtml(slug)}">`
  );
  // Make docs-view visible & overview-view hidden immediately (zero FOUC & full SSR crawlability!)
  html = html.replace(
    /<main id="overview-view" class="overview-view">/,
    `<main id="overview-view" class="overview-view" hidden>`
  );
  html = html.replace(
    /<div id="docs-view" class="docs-shell" hidden>/,
    `<div id="docs-view" class="docs-shell">`
  );
  html = html.replace(
    /<div id="article-content" class="markdown-body"><\/div>/,
    `<div id="article-content" class="markdown-body">${preRenderedBody}</div>`
  );

  const pageDir = path.join(docsOutRoot, slug);
  fs.mkdirSync(pageDir, { recursive: true });
  fs.writeFileSync(path.join(pageDir, "index.html"), html, "utf8");
}

// 3. Generate sitemap.xml
const sitemapUrls = [
  { loc: `${SITE_ORIGIN}/`, priority: "1.0", changefreq: "weekly" },
  ...Object.values(pages).map((p) => ({
    loc: `${SITE_ORIGIN}/docs/${p.slug}/`,
    priority: p.priority || "0.8",
    changefreq: "weekly",
  })),
];
const sitemapXml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${sitemapUrls
  .map(
    (u) => `  <url>
    <loc>${u.loc}</loc>
    <lastmod>${lastModDate}</lastmod>
    <changefreq>${u.changefreq}</changefreq>
    <priority>${u.priority}</priority>
  </url>`
  )
  .join("\n")}
</urlset>
`;
fs.writeFileSync(path.join(SITE_DIR, "sitemap.xml"), sitemapXml, "utf8");

// 4. Generate robots.txt
const robotsTxt = `User-agent: *
Allow: /

Sitemap: ${SITE_ORIGIN}/sitemap.xml
`;
fs.writeFileSync(path.join(SITE_DIR, "robots.txt"), robotsTxt, "utf8");

// 5. Generate llms.txt for AI search engines (Perplexity, ChatGPT Search, Gemini)
const llmsTxt = `# RustDNS v${pkg.version}

> Driverless, Rust-native Windows DNS benchmark, SmartDNS local proxy, user-mode WFP app firewall, built-in ICMP WinMTR, behavior risk engine, sandboxed Rhai hooks, and zero-knowledge E2EE config sync. Open-source MIT license.

- Homepage & Docs Portal: ${SITE_ORIGIN}/
- GitHub Repository: https://github.com/4KAForever11/rust-dns-tool
- Download Releases (Windows x64 Portable GUI & CLI): https://github.com/4KAForever11/rust-dns-tool/releases
- Code Signing Policy: https://github.com/4KAForever11/rust-dns-tool/blob/main/CODE_SIGNING_POLICY.md
- Privacy Policy: https://github.com/4KAForever11/rust-dns-tool/blob/main/PRIVACY.md

## Documentation Pages
${Object.values(pages)
  .map((p) => `- [${p.titleEn}](${SITE_ORIGIN}/docs/${p.slug}/): ${p.summaryEn}`)
  .join("\n")}
`;
fs.writeFileSync(path.join(SITE_DIR, "llms.txt"), llmsTxt, "utf8");

// 6. Generate IndexNow ownership key file (for Bing, Yandex, Naver, Seznam)
fs.writeFileSync(path.join(SITE_DIR, `${INDEXNOW_KEY}.txt`), `${INDEXNOW_KEY}\n`, "utf8");

const sizeKb = Math.round(fs.statSync(OUT_FILE).size / 1024);
console.log(
  `Built docs-site: docs-bundle.js (${sizeKb} KB), ${Object.keys(pages).length} static SEO HTML pages, sitemap.xml (${sitemapUrls.length} URLs), robots.txt, llms.txt & IndexNow key`
);
