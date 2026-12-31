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
    labelEn: "Getting Started",
    labelZh: "入门指南",
    items: [
      {
        slug: "Home",
        titleEn: "Documentation Home",
        titleZh: "文档首页",
        summaryEn: "Complete RustDNS v4.3 overview, 7-crate highlights, navigation matrix, and quick links for Windows DNS optimization.",
        summaryZh: "RustDNS v4.3 总览、7-Crate 亮点、全模块文档索引与快速直达。",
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
      {
        slug: "Health-Doctor-and-Insights",
        titleEn: "Health Check, Site Doctor & Trace",
        titleZh: "一键体检、网站诊断与解析追踪",
        summaryEn: "9-item Windows network health check, 7-step unreachable website doctor, DNS path trace & per-network auto-quality.",
        summaryZh: "9 项网络体检、网站打不开 7 步排查、解析路径追踪与智能优选。",
        priority: "0.85",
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
        summaryEn: "5-factor DNS benchmarking (UDP/TCP/DoH/DoT/DoQ), smart apply, 15s Safe Apply connectivity verification & crash rollback.",
        summaryZh: "5 维综合评分、DoH/DoT/DoQ 统一应用、15 秒倒计时回滚与崩溃恢复。",
        priority: "0.9",
      },
      {
        slug: "Local-Proxy-and-SpeedPick",
        titleEn: "Local DNS Proxy, SpeedPick & Acrylic Rules",
        titleZh: "本地代理、优选与 Acrylic 本地覆写",
        summaryEn: "Dual-stack 127.0.0.1:53 local DNS proxy, Acrylic wildcard/regex/CNAME/NX overrides & AcrylicHosts.txt import, ArcSwap cache & SmartDNS StrictRace.",
        summaryZh: "双栈本地代理、Acrylic 泛域名/正则/CNAME 覆写与一键导入、无锁缓存、SmartDNS 最速优选与慢域名追踪。",
        priority: "0.9",
      },
      {
        slug: "Proxy-Coexistence-and-Split",
        titleEn: "Proxy Coexistence (Clash / v2rayN)",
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
    labelEn: "v4.3 Network Hub & Extensions",
    labelZh: "v4.3 安防、链路与平台扩展",
    items: [
      {
        slug: "Platform-Firewall-Links-and-Risk",
        titleEn: "WFP Firewall, WinMTR, Focus Mode & Platform",
        titleZh: "WFP 防火墙·无驱动 MTR·专注模式·平台扩展",
        summaryEn: "Independent rustdns-wfp dynamic firewall, rustdns-netdiag Win32 WinMTR, Game/Meeting Focus telemetry suppression, Bufferbloat, SendARP, Rhai hooks & E2EE sync.",
        summaryZh: "独立 WFP 动态防火墙、纯 Rust 无驱动 WinMTR、游戏专注遥测压制、Bufferbloat、Win32 SendARP、Rhai 脚本与加密同步。",
        priority: "0.95",
      },
      {
        slug: "Process-Attribution-and-Apps",
        titleEn: "ETW Process Attribution & Apps",
        titleZh: "ETW 进程归因与应用画像",
        summaryEn: "Windows ETW + socket process DNS attribution, Authenticode signatures, per-app timelines & custom resolver policies.",
        summaryZh: "Windows ETW 与端口表双重溯源、可信度徽章、应用时间线与专属策略。",
        priority: "0.8",
      },
      {
        slug: "Security-and-Rule-Engine",
        titleEn: "100k+ Rule Engine & Anti-Leak",
        titleZh: "十万级规则与防泄漏锁",
        summaryEn: "Lock-free 100k+ AdGuard/Hosts/Regex rule trie, safe atomic filter updates, DNS Rebinding/DGA/Tunnel detection & anti-leak firewall lock.",
        summaryZh: "无锁前缀树规则引擎、广告过滤治理、威胁启发式检测与防泄漏严格锁。",
        priority: "0.85",
      },
      {
        slug: "Diagnostics-and-Telemetry",
        titleEn: "Diagnostics, SQLite & Alerts",
        titleZh: "解析诊断、观测与告警",
        summaryEn: "EDNS0 + RFC 7871 ECS probing, IDN/PTR lookup, incremental SQLite P50/P95/P99 latency histograms, privacy modes & Webhook/Bark alerts.",
        summaryZh: "ECS 分省排查、中文域名与反查、SQLite 增量直方图、隐私模式与主动告警。",
        priority: "0.8",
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
        summaryEn: "Headless rustdns.exe CLI reference, --json scripting, and local stdio MCP Server (rustdns mcp) for AI coding assistants.",
        summaryZh: "全部无头 CLI 子命令、--json 自动化脚本与 AI 助手 MCP 接入配置。",
        priority: "0.85",
      },
      {
        slug: "FAQ-and-Troubleshooting",
        titleEn: "FAQ & Troubleshooting",
        titleZh: "常见问题与排障手册",
        summaryEn: "Fix Windows Port 53 conflicts, crash lock recovery, WFP session cleanup, SmartScreen verification & language switching.",
        summaryZh: "53 端口占用、断网与异常锁恢复、WFP 规则清理、SmartScreen 校验。",
        priority: "0.85",
      },
      {
        slug: "Architecture-and-Development",
        titleEn: "7-Crate Architecture, Budget & Regression",
        titleZh: "7-Crate 架构、资源预算与回归",
        summaryEn: "7-crate Rust Cargo workspace (rustdns-wfp, rustdns-netdiag), 10.1 MB idle RAM budget monitor, cargo-fuzz CI, 135 automated tests & Build Provenance.",
        summaryZh: "7-Crate 解耦架构、实测 10.1 MB 空闲资源预算、cargo-fuzz CI、135 项回归测试与发布信任。",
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
