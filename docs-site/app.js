(function () {
  const DATA = window.RUSTDNS_DOCS;
  if (!DATA) return;
  const BASE = document.body.dataset.base || ".";
  const INITIAL_DOC = document.body.dataset.initialDoc || "";
  const docHref = (slug) => `${BASE}/docs/${slug}/`;
  const overviewHref = () => `${BASE}/`;
  const assetSrc = (rel) => `${BASE}/${rel.replace(/^\.?\//, "")}`;

  const UI = {
    en: {
      navOverview: "Overview",
      navDocs: "Docs",
      navV4: "v4.7 Hub",
      navWiki: "Wiki ↗",
      navReleases: "Releases ↗",
      searchBtn: "Search docs…",
      searchInput: "Search all 15 bilingual guides (Network Profiles, Cache, Filter Audit, Fault Center, Site Doctor 2.0, WinMTR IPv6, Focus 2.0, WFP 2.0)…",
      eyebrow: "7 Rust Crates · 7 On-Demand Modules · Native Win32 · Zero Kernel Drivers · MIT",
      heroTitle: "The driverless Windows DNS & network control center.",
      heroLead:
        "5-tier precision benchmarking with isolated network profiles, SmartDNS & Granular Cache proxy, Fault Analysis Center & Site Doctor 2.0, Focus Mode 2.0, WFP App Firewall 2.0, and driverless IPv6 WinMTR Pro — staying under 10 MB private RAM idle.",
      ctaDownload: `Download v${DATA.version} Portable`,
      ctaDocs: "Read Documentation",
      ctaTemplates: "Fault Center · WFP 2.0 →",
      heroFoot: "Windows 10 / 11 x64 · 7 Rust Crates · 160 Automated Tests · 6s Auto-Update Modal & Stable/Beta · Synced 1:1 with GitHub Wiki",
      tracksTitle: "Complete Documentation Library (5 Categories · 15 Guides)",
      tracksSub:
        "Every guide from the official GitHub Wiki is mirrored here with instant full-text search, live v4.7.0 screenshots, and synchronized EN / 中文 sections.",
      tracksOpenAll: "Open Full Reader →",
      trustTitle: "Verifiable Builds & 4-Gate Engineering Discipline",
      trustDesc:
        "Every release ships with SHA-256 checksums, 160 automated unit & self-healing regression tests, 100k malformed-packet fuzz resilience + weekly <code>cargo-fuzz</code> CI, and Build Provenance. Export sanitized <code>rustdns-share-v1</code> templates with zero secret leaks.",
      trustArch: "7-Crate Architecture & Budget",
      trustTpl: "Browse templates/community/ ↗",
      backOverview: "← Overview",
      tocTitle: "On this page",
      prevLabel: "← Previous",
      nextLabel: "Next →",
      footerCopy: `v${DATA.version} · MIT License · Mirrored in sync with GitHub Wiki`,
      copy: "Copy",
      copied: "Copied",
      proof: [
        { val: "160", label: "Automated unit & self-healing tests" },
        { val: "9.9 MB", label: "Measured idle Rust backend RAM" },
        { val: "7 Modules", label: "Strictly on-demand (0.62% idle CPU)" },
        { val: "0", label: "Kernel drivers or Npcap required" },
      ],
      shots: [
        { label: "Simple (EN)", file: "home-simple-en.png", caption: "RustDNS v4.7.0 — Simple Mode with bottom-left EN/ZH Toggle" },
        { label: "Benchmark", file: "benchmark.png", caption: "RustDNS v4.7.0 — Isolated Network Profiles, 5 Precision Tiers & Top 8 Latency Chart" },
        { label: "Site Doctor 2.0", file: "site-doctor.png", caption: "RustDNS v4.7.0 — Site Doctor 2.0 (TLS Cert/CN, HTTP TTFB & Multi-Source DNS)" },
        { label: "WinMTR Pro", file: "links-mtr.png", caption: "RustDNS v4.7.0 — Driverless IPv4/IPv6 WinMTR Pro, Sparklines & ICMP Rate-Limit Detection" },
        { label: "Focus Mode 2.0", file: "links-focus.png", caption: "RustDNS v4.7.0 — 6 Curated Presets, 4-Stage Counters & Session End Reports" },
        { label: "WFP Firewall 2.0", file: "firewall.png", caption: "RustDNS v4.7.0 — Timed/Exit Rules, Read-Only Impact Preview & GeoIP/ASN Audit" },
        { label: "Fault Timeline", file: "fault-timeline.png", caption: "RustDNS v4.7.0 — Short-Lived SQLite Fault Timeline & Redacted Report Export" },
      ],
    },
    zh: {
      navOverview: "总览",
      navDocs: "完整文档",
      navV4: "v4.7 专题",
      navWiki: "Wiki 镜像 ↗",
      navReleases: "下载发行版 ↗",
      searchBtn: "搜索文档…",
      searchInput: "全文搜索 5 大分类全部 15 篇双语文档（独立网络档案、缓存管理、订阅审计 2.0、故障时间轴、网站诊断 2.0、WinMTR IPv6、专注 2.0、WFP 2.0）…",
      eyebrow: "7 Crate 解耦 · 7 大按需模块 · 原生 Win32 · 免内核驱动 · MIT",
      heroTitle: "免驱动的 Windows 高性能 DNS 与网络中枢。",
      heroLead:
        "融合独立网络档案与 5 档精准测速、精细化缓存与订阅审计 2.0、按需 SQLite 故障分析中心与网站诊断 2.0、6 场景专注模式 2.0、限时动态 WFP 防火墙 2.0 与无驱动 IPv6 WinMTR Pro——实测空闲后端私有内存低至 8.7–9.9 MB。",
      ctaDownload: `下载 v${DATA.version} 便携版`,
      ctaDocs: "阅读完整文档",
      ctaTemplates: "故障中心 · 防火墙 2.0 →",
      heroFoot: "Windows 10 / 11 x64 · 7 Crate 架构 · 160 项全量回归 · 启动 6 秒自动更新弹窗与 Stable/Beta 双通道 · 与 GitHub Wiki 1:1 同步",
      tracksTitle: "完整文档中心（5 大清晰分类 · 15 篇详尽指南）",
      tracksSub:
        "与官方 GitHub Wiki 1:1 同步，收录 26 张 v4.7.0 真实实机截图，支持 Ctrl+K 秒级全文检索与中英文自由切换。",
      tracksOpenAll: "进入文档阅读器 →",
      trustTitle: "四道工程开发纪律、可验证构建与社区模板",
      trustDesc:
        "每个版本均附带 SHA-256 校验、160 项工作区单元与断网自愈回归门禁、10 万畸形包压测 + 每周 <code>cargo-fuzz</code> CI 及 Build Provenance 溯源证明。支持一键导出自动脱敏的 <code>rustdns-share-v1</code> 社区模板。",
      trustArch: "7-Crate 架构与资源预算",
      trustTpl: "浏览 templates/community/ ↗",
      backOverview: "← 返回总览",
      tocTitle: "本页目录",
      prevLabel: "← 上一篇",
      nextLabel: "下一篇 →",
      footerCopy: `v${DATA.version} · MIT 开源许可 · 与 GitHub Wiki 同步维护`,
      copy: "复制",
      copied: "已复制",
      proof: [
        { val: "160", label: "项自动化单元与自愈回归测试" },
        { val: "9.9 MB", label: "实测空闲后端私有内存 (<30MB)" },
        { val: "7 大模块", label: "按需挂载 (稳态空闲 CPU 0.62%)" },
        { val: "0", label: "内核驱动与 Npcap 依赖" },
      ],
      shots: [
        { label: "精准测速", file: "benchmark.png", caption: "RustDNS v4.7.0 — 独立网络环境档案、5 档测速精度与 Top 8 实测延迟对比" },
        { label: "网站诊断 2.0", file: "site-doctor.png", caption: "RustDNS v4.7.0 — 网站诊断 2.0：TLS 证书/CN、HTTP TTFB 与多源 A/AAAA 对照" },
        { label: "WinMTR Pro", file: "links-mtr.png", caption: "RustDNS v4.7.0 — 无驱动 IPv4/IPv6 WinMTR Pro、每跳折线与 ICMP 限速智能提示" },
        { label: "专注模式 2.0", file: "links-focus.png", caption: "RustDNS v4.7.0 — 6 大预设场景、4 阶段实效统计与会话结束报告" },
        { label: "WFP 防火墙 2.0", file: "firewall.png", caption: "RustDNS v4.7.0 — 限时/进程退出自动解除、只读影响预览与 GeoIP/ASN 审计" },
        { label: "故障时间轴", file: "fault-timeline.png", caption: "RustDNS v4.7.0 — 按需短连接 SQLite 网络故障时间轴与敏感字段脱敏导出" },
        { label: "缓存管理", file: "cache-manager.png", caption: "RustDNS v4.7.0 — 精细化缓存管理、负缓存治理、30 域名预热与选择性失效" },
      ],
    },
  };

  let lang = localStorage.getItem("rustdns-docs-lang") === "zh" ? "zh" : "en";
  let docFilter = localStorage.getItem("rustdns-docs-filter") || lang;
  let activeShotIdx = 0;
  let currentSlug = null;

  const flatSlugs = DATA.groups.flatMap((g) => g.items.map((i) => i.slug));
  const $ = (id) => document.getElementById(id);

  function escapeHtml(s) {
    return s
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function slugifyHeading(text, used) {
    let base = text
      .replace(/[^\p{L}\p{N}\s-]/gu, "")
      .trim()
      .toLowerCase()
      .replace(/\s+/g, "-");
    if (!base) base = "section";
    let id = base;
    let n = 2;
    while (used.has(id)) {
      id = `${base}-${n++}`;
    }
    used.add(id);
    return id;
  }

  // Split markdown into shared top intro, English section, and Chinese section when bilingual markers exist
  function filterMarkdownByLang(md, mode) {
    if (mode === "both") return md;
    const enMatch = md.match(/^##\s+🌐\s+English/m);
    const zhMatch = md.match(/^##\s+🇨🇳\s+简体中文/m);
    if (!enMatch || !zhMatch) return md;
    const enIdx = enMatch.index;
    const zhIdx = zhMatch.index;
    const topTitleMatch = md.match(/^#\s+[^\r\n]+/);
    let topH1 = topTitleMatch ? topTitleMatch[0] : "";
    if (topH1.includes(" / ")) {
      const parts = topH1.replace(/^#\s+/, "").split(" / ");
      topH1 = mode === "en" ? `# ${parts[0].trim()}` : `# ${parts[parts.length - 1].trim()}`;
    }
    const titleBlock = topH1 ? topH1 + "\n\n" : "";

    if (mode === "en") {
      const beforeEn = md.slice(0, enIdx);
      const topImgs = (beforeEn.match(/!\[[^\]]*\]\([^)]+\)/g) || []).join("\n\n");
      const enBody = md.slice(enIdx, zhIdx).replace(/^---\s*$/gm, "").trim();
      return `${titleBlock}${topImgs ? topImgs + "\n\n" : ""}${enBody}\n`;
    } else {
      const beforeEn = md.slice(0, enIdx);
      const topImgs = (beforeEn.match(/!\[[^\]]*\]\([^)]+\)/g) || []).join("\n\n");
      const zhBody = md.slice(zhIdx).trim();
      const hasImgInZh = /!\[[^\]]*\]\([^)]+\)/.test(zhBody);
      return `${titleBlock}${!hasImgInZh && topImgs ? topImgs + "\n\n" : ""}${zhBody}\n`;
    }
  }

  function renderInline(raw) {
    let s = escapeHtml(raw);
    // Inline code first with placeholder tokens
    const codeTokens = [];
    s = s.replace(/`([^`]+)`/g, (_, c) => {
      const idx = codeTokens.push(`<code>${c}</code>`) - 1;
      return `\x00C${idx}\x00`;
    });
    // Images inline (rare)
    s = s.replace(/!\[([^\]]*)\]\(([^)]+)\)/g, (_, alt, src) => {
      const fixed = src.startsWith("http") ? src : assetSrc(src);
      return `<img src="${fixed}" alt="${alt}" loading="lazy" />`;
    });
    // Links (rewrite internal Wiki page links into real crawlable /docs/<Slug>/ URLs)
    s = s.replace(/\[([^\]]+)\]\(([^)]+)\)/g, (_, label, href) => {
      if (href.startsWith("http://") || href.startsWith("https://")) {
        return `<a href="${href}" target="_blank" rel="noopener">${label}</a>`;
      }
      if (href.startsWith("#")) {
        return `<a href="${href}">${label}</a>`;
      }
      const clean = href.replace(/\.md$/, "").replace(/^\.\//, "");
      if (DATA.pages[clean]) {
        return `<a href="${docHref(clean)}">${label}</a>`;
      }
      return `<a href="${DATA.repoUrl}/blob/main/${clean}" target="_blank" rel="noopener">${label}</a>`;
    });
    // Bold & italic
    s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    s = s.replace(/(^|[^*])\*([^*]+)\*(?!\*)/g, "$1<em>$2</em>");
    // Restore inline code
    s = s.replace(/\x00C(\d+)\x00/g, (_, i) => codeTokens[Number(i)]);
    return s;
  }

  function renderMarkdown(md) {
    const lines = md.replace(/\r\n/g, "\n").split("\n");
    const out = [];
    const toc = [];
    const usedIds = new Set();
    let i = 0;

    while (i < lines.length) {
      const line = lines[i];
      const trimmed = line.trim();

      if (!trimmed) {
        i++;
        continue;
      }

      // Fenced code block
      const fence = trimmed.match(/^```([\w-]*)/);
      if (fence) {
        const langTag = fence[1] || "text";
        const buf = [];
        i++;
        while (i < lines.length && !lines[i].trim().startsWith("```")) {
          buf.push(lines[i]);
          i++;
        }
        i++; // consume closing fence
        const codeStr = buf.join("\n");
        out.push(
          `<div class="md-pre-wrap"><div class="md-pre-head"><span>${escapeHtml(langTag)}</span><button type="button" class="copy-mini-btn md-copy-btn">${UI[lang].copy}</button></div><pre><code>${escapeHtml(codeStr)}</code></pre></div>`
        );
        continue;
      }

      // Horizontal rule
      if (/^(-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
        out.push("<hr />");
        i++;
        continue;
      }

      // Standalone image figure
      const imgMatch = trimmed.match(/^!\[([^\]]*)\]\(([^)]+)\)$/);
      if (imgMatch) {
        const alt = imgMatch[1];
        const src = imgMatch[2].startsWith("http")
          ? imgMatch[2]
          : assetSrc(imgMatch[2]);
        out.push(
          `<figure class="md-figure"><img src="${escapeHtml(src)}" alt="${escapeHtml(alt)}" loading="lazy" data-lightbox-caption="${escapeHtml(alt)}" />${alt ? `<figcaption>${escapeHtml(alt)}</figcaption>` : ""}</figure>`
        );
        i++;
        continue;
      }

      // Headings
      const hMatch = trimmed.match(/^(#{1,4})\s+(.+)$/);
      if (hMatch) {
        const level = hMatch[1].length;
        const text = hMatch[2].trim();
        const id = slugifyHeading(text, usedIds);
        if (level === 2 || level === 3) {
          toc.push({ level, id, text: text.replace(/`([^`]+)`/g, "$1") });
        }
        out.push(`<h${level} id="${id}">${renderInline(text)}</h${level}>`);
        i++;
        continue;
      }

      // Blockquote
      if (trimmed.startsWith(">")) {
        const qLines = [];
        while (i < lines.length && lines[i].trim().startsWith(">")) {
          qLines.push(lines[i].trim().replace(/^>\s?/, ""));
          i++;
        }
        out.push(`<blockquote><p>${renderInline(qLines.join(" "))}</p></blockquote>`);
        continue;
      }

      // Markdown Table
      if (
        trimmed.includes("|") &&
        i + 1 < lines.length &&
        /^\|?[\s:-]+\|[\s|:-]+$/.test(lines[i + 1].trim())
      ) {
        const splitRow = (r) =>
          r
            .trim()
            .replace(/^\|/, "")
            .replace(/\|$/, "")
            .split("|")
            .map((c) => c.trim());
        const headers = splitRow(line);
        i += 2; // skip separator
        const rows = [];
        while (i < lines.length && lines[i].trim().includes("|") && lines[i].trim() !== "") {
          rows.push(splitRow(lines[i]));
          i++;
        }
        const thead = `<thead><tr>${headers.map((h) => `<th>${renderInline(h)}</th>`).join("")}</tr></thead>`;
        const tbody = `<tbody>${rows
          .map((r) => `<tr>${r.map((c) => `<td>${renderInline(c)}</td>`).join("")}</tr>`)
          .join("")}</tbody>`;
        out.push(`<div class="table-scroll"><table>${thead}${tbody}</table></div>`);
        continue;
      }

      // Unordered / ordered list
      if (/^([-*+]|\d+\.)\s+/.test(trimmed)) {
        const isOrdered = /^\d+\.\s+/.test(trimmed);
        const tag = isOrdered ? "ol" : "ul";
        const items = [];
        while (i < lines.length && /^(\s*)([-*+]|\d+\.)\s+/.test(lines[i])) {
          const itemText = lines[i].replace(/^\s*([-*+]|\d+\.)\s+/, "");
          items.push(`<li>${renderInline(itemText)}</li>`);
          i++;
        }
        out.push(`<${tag}>${items.join("")}</${tag}>`);
        continue;
      }

      // Paragraph
      const pLines = [];
      while (
        i < lines.length &&
        lines[i].trim() !== "" &&
        !/^(#{1,4}\s|```|>|[-*+]\s|\d+\.\s|---$|!\[)/.test(lines[i].trim())
      ) {
        // Ignore raw top-bar language links inside wiki markdown since UI has interactive filter
        if (!/^\[English\]\(#-english\)/.test(lines[i].trim())) {
          pLines.push(lines[i].trim());
        }
        i++;
      }
      if (pLines.length) {
        out.push(`<p>${renderInline(pLines.join(" "))}</p>`);
      }
    }

    return { html: out.join("\n"), toc };
  }

  function applyChromeStrings() {
    const t = UI[lang];
    document.documentElement.lang = lang === "zh" ? "zh-CN" : "en";
    $("version-pill").textContent = `v${DATA.version}`;
    $("nav-overview").textContent = t.navOverview;
    $("nav-docs").textContent = t.navDocs;
    $("nav-v4").textContent = t.navV4;
    $("nav-wiki").textContent = t.navWiki;
    $("nav-releases").textContent = t.navReleases;
    $("search-placeholder-text").textContent = t.searchBtn;
    $("search-input").placeholder = t.searchInput;
    $("hero-eyebrow").textContent = t.eyebrow;
    $("hero-title").textContent = t.heroTitle;
    $("hero-lead").textContent = t.heroLead;
    $("cta-download").textContent = t.ctaDownload;
    $("cta-docs").textContent = t.ctaDocs;
    $("cta-templates").textContent = t.ctaTemplates;
    $("hero-footnote").textContent = t.heroFoot;
    $("tracks-title").textContent = t.tracksTitle;
    $("tracks-sub").textContent = t.tracksSub;
    $("tracks-open-all").textContent = t.tracksOpenAll;
    $("trust-title").textContent = t.trustTitle;
    $("trust-desc").innerHTML = t.trustDesc;
    $("trust-arch-btn").textContent = t.trustArch;
    $("trust-tpl-btn").textContent = t.trustTpl;
    $("back-overview-link").textContent = t.backOverview;
    $("toc-title").textContent = t.tocTitle;
    $("footer-copy").textContent = t.footerCopy;
    $("ft-overview").textContent = t.navOverview;
    $("ft-docs").textContent = t.navDocs;
    $("copy-verify-btn").textContent = t.copy;

    $("nav-overview").href = overviewHref();
    $("nav-docs").href = docHref("Home");
    $("nav-v4").href = docHref("Platform-Firewall-Links-and-Risk");
    $("cta-docs").href = docHref("Quick-Start");
    $("cta-templates").href = docHref("Platform-Firewall-Links-and-Risk");
    $("tracks-open-all").href = docHref("Home");
    $("trust-arch-btn").href = docHref("Architecture-and-Development");
    $("back-overview-link").href = overviewHref();
    $("ft-overview").href = overviewHref();
    $("ft-docs").href = docHref("Home");
    document.querySelector(".brand").href = overviewHref();

    $("lang-en").setAttribute("aria-pressed", String(lang === "en"));
    $("lang-zh").setAttribute("aria-pressed", String(lang === "zh"));

    renderHeroShowcase();
    renderProofStrip();
    renderOverviewTracks();
    renderSidebar();
  }

  function renderHeroShowcase() {
    const shots = UI[lang].shots;
    const active = shots[activeShotIdx] || shots[0];
    $("hero-shot").src = assetSrc(`images/${active.file}`);
    $("hero-shot").alt = active.caption;
    $("showcase-caption").textContent = active.caption;
    $("hero-shot-tabs").innerHTML = shots
      .map(
        (s, idx) =>
          `<button type="button" class="${idx === activeShotIdx ? "active" : ""}" data-shot-idx="${idx}">${escapeHtml(s.label)}</button>`
      )
      .join("");
  }

  function renderProofStrip() {
    $("proof-strip").innerHTML = UI[lang].proof
      .map(
        (p) =>
          `<div class="proof-item"><div class="proof-val">${escapeHtml(p.val)}</div><div class="proof-label">${escapeHtml(p.label)}</div></div>`
      )
      .join("");
  }

  function renderOverviewTracks() {
    $("tracks-grid").innerHTML = DATA.groups
      .map((g) => {
        const gLabel = lang === "zh" ? g.labelZh : g.labelEn;
        const items = g.items
          .map((item) => {
            const title = lang === "zh" ? item.titleZh : item.titleEn;
            const summary = lang === "zh" ? item.summaryZh : item.summaryEn;
            return `<li><a class="track-link" href="${docHref(item.slug)}"><strong>${escapeHtml(title)} <span>→</span></strong><span>${escapeHtml(summary)}</span></a></li>`;
          })
          .join("");
        return `<div class="track-card"><h3 class="track-title">${escapeHtml(gLabel)}</h3><ul class="track-links">${items}</ul></div>`;
      })
      .join("");
  }

  function renderSidebar() {
    $("sidebar-groups").innerHTML = DATA.groups
      .map((g) => {
        const gLabel = lang === "zh" ? g.labelZh : g.labelEn;
        const links = g.items
          .map((item) => {
            const title = lang === "zh" ? item.titleZh : item.titleEn;
            const active = currentSlug === item.slug ? " active" : "";
            return `<a class="sidebar-link${active}" href="${docHref(item.slug)}">${escapeHtml(title)}</a>`;
          })
          .join("");
        return `<div class="sidebar-group"><div class="sidebar-group-label">${escapeHtml(gLabel)}</div>${links}</div>`;
      })
      .join("");
  }

  function renderDocPage(slug) {
    const page = DATA.pages[slug] || DATA.pages.Home;
    currentSlug = page.slug;
    const gLabel = lang === "zh" ? page.groupLabelZh : page.groupLabelEn;
    const pTitle = lang === "zh" ? page.titleZh : page.titleEn;

    $("article-breadcrumbs").innerHTML = `<a href="${overviewHref()}">${UI[lang].navOverview}</a> <span>/</span> <span>${escapeHtml(gLabel)}</span> <span>/</span> <strong>${escapeHtml(pTitle)}</strong>`;
    $("wiki-source-link").href = `${DATA.wikiBaseUrl}/${page.slug}`;

    document.querySelectorAll(".doc-lang-filter button").forEach((b) => {
      b.classList.toggle("active", b.dataset.filter === docFilter);
    });

    const filteredMd = filterMarkdownByLang(page.markdown, docFilter);
    const { html, toc } = renderMarkdown(filteredMd);
    $("article-content").innerHTML = html;

    // Bind code copy buttons & lightbox clicks inside article
    $("article-content")
      .querySelectorAll(".md-copy-btn")
      .forEach((btn) => {
        btn.addEventListener("click", () => {
          const code = btn.closest(".md-pre-wrap").querySelector("code").textContent;
          navigator.clipboard?.writeText(code);
          btn.textContent = UI[lang].copied;
          setTimeout(() => (btn.textContent = UI[lang].copy), 1500);
        });
      });

    $("article-content")
      .querySelectorAll(".md-figure img")
      .forEach((img) => {
        img.addEventListener("click", () =>
          openLightbox(img.src, img.dataset.lightboxCaption || img.alt)
        );
      });

    // Right TOC
    $("toc-list").innerHTML = toc
      .map(
        (h) =>
          `<a class="toc-link depth-${h.level}" href="#doc/${page.slug}#${h.id}" data-anchor="${h.id}">${escapeHtml(h.text)}</a>`
      )
      .join("");

    $("toc-list")
      .querySelectorAll("a")
      .forEach((a) => {
        a.addEventListener("click", (e) => {
          e.preventDefault();
          const target = document.getElementById(a.dataset.anchor);
          if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
        });
      });

    // Prev / Next pagination
    const idx = flatSlugs.indexOf(page.slug);
    const prev = idx > 0 ? DATA.pages[flatSlugs[idx - 1]] : null;
    const next = idx < flatSlugs.length - 1 ? DATA.pages[flatSlugs[idx + 1]] : null;
    $("article-pager").innerHTML = `
      ${
        prev
          ? `<a class="pager-card prev" href="${docHref(prev.slug)}"><small>${UI[lang].prevLabel}</small><strong>${escapeHtml(lang === "zh" ? prev.titleZh : prev.titleEn)}</strong></a>`
          : `<div></div>`
      }
      ${
        next
          ? `<a class="pager-card next" href="${docHref(next.slug)}"><small>${UI[lang].nextLabel}</small><strong>${escapeHtml(lang === "zh" ? next.titleZh : next.titleEn)}</strong></a>`
          : `<div></div>`
      }
    `;

    renderSidebar();
    document.title = `${pTitle} — RustDNS v${DATA.version} Docs`;
  }

  function route() {
    const hash = window.location.hash || "";
    const docMatch = hash.match(/^#doc\/([^#]+)/);
    const activeDoc = (docMatch && DATA.pages[docMatch[1]]) ? docMatch[1] : (INITIAL_DOC && DATA.pages[INITIAL_DOC] ? INITIAL_DOC : "");

    closeMobileSidebar();

    if (activeDoc) {
      $("overview-view").hidden = true;
      $("docs-view").hidden = false;
      renderDocPage(activeDoc);
      $("nav-overview").classList.remove("active");
      $("nav-docs").classList.toggle("active", activeDoc !== "Platform-Firewall-Links-and-Risk");
      $("nav-v4").classList.toggle("active", activeDoc === "Platform-Firewall-Links-and-Risk");
      if (!INITIAL_DOC) window.scrollTo({ top: 0, behavior: "instant" });
    } else {
      currentSlug = null;
      $("overview-view").hidden = false;
      $("docs-view").hidden = true;
      $("nav-overview").classList.add("active");
      $("nav-docs").classList.remove("active");
      $("nav-v4").classList.remove("active");
      document.title = `RustDNS v${DATA.version} — Free Driverless Windows DNS Benchmark, SmartDNS Proxy & WFP Firewall`;
    }
  }

  // ── Search Modal ──
  function openSearch() {
    $("search-modal").hidden = false;
    $("search-input").value = "";
    renderSearchResults("");
    setTimeout(() => $("search-input").focus(), 20);
  }
  function closeSearch() {
    $("search-modal").hidden = true;
  }
  function renderSearchResults(q) {
    const query = q.trim().toLowerCase();
    const hits = [];
    for (const slug of flatSlugs) {
      const p = DATA.pages[slug];
      const title = lang === "zh" ? p.titleZh : p.titleEn;
      const summary = lang === "zh" ? p.summaryZh : p.summaryEn;
      if (!query) {
        hits.push({ slug, title, group: lang === "zh" ? p.groupLabelZh : p.groupLabelEn, excerpt: summary });
        continue;
      }
      const hay = `${p.titleEn} ${p.titleZh} ${p.summaryEn} ${p.summaryZh} ${p.markdown}`.toLowerCase();
      const pos = hay.indexOf(query);
      if (pos !== -1) {
        const mdPos = p.markdown.toLowerCase().indexOf(query);
        let excerpt = summary;
        if (mdPos !== -1) {
          const start = Math.max(0, mdPos - 48);
          const end = Math.min(p.markdown.length, mdPos + query.length + 80);
          excerpt = p.markdown
            .slice(start, end)
            .replace(/[#`*>\[\]]/g, "")
            .replace(/\s+/g, " ")
            .trim();
        }
        hits.push({ slug, title, group: lang === "zh" ? p.groupLabelZh : p.groupLabelEn, excerpt });
      }
    }

    if (!hits.length) {
      $("search-results").innerHTML = `<div class="search-empty">${lang === "zh" ? "未找到匹配的文档内容" : "No matching guides found."}</div>`;
      return;
    }

    $("search-results").innerHTML = hits
      .slice(0, 14)
      .map(
        (h) =>
          `<button type="button" class="search-item" data-slug="${h.slug}"><div class="search-item-head"><strong>${escapeHtml(h.title)}</strong><span>${escapeHtml(h.group)}</span></div><div class="search-item-excerpt">${escapeHtml(h.excerpt)}</div></button>`
      )
      .join("");

    $("search-results")
      .querySelectorAll(".search-item")
      .forEach((btn) => {
        btn.addEventListener("click", () => {
          closeSearch();
          window.location.href = docHref(btn.dataset.slug);
        });
      });
  }

  // ── Lightbox ──
  function openLightbox(src, caption) {
    $("lightbox-img").src = src;
    $("lightbox-img").alt = caption || "";
    $("lightbox-caption").textContent = caption || "";
    $("lightbox-modal").hidden = false;
  }
  function closeLightbox() {
    $("lightbox-modal").hidden = true;
  }

  // ── Mobile Sidebar ──
  function toggleMobileSidebar() {
    if ($("docs-view").hidden) {
      window.location.hash = "#doc/Home";
    }
    const open = !$("docs-sidebar").classList.contains("open");
    $("docs-sidebar").classList.toggle("open", open);
    $("sidebar-backdrop").hidden = !open;
  }
  function closeMobileSidebar() {
    $("docs-sidebar").classList.remove("open");
    $("sidebar-backdrop").hidden = true;
  }

  // ── Event Listeners ──
  $("lang-en").addEventListener("click", () => {
    lang = "en";
    docFilter = "en";
    activeShotIdx = 0;
    localStorage.setItem("rustdns-docs-lang", "en");
    localStorage.setItem("rustdns-docs-filter", "en");
    applyChromeStrings();
    if (currentSlug) renderDocPage(currentSlug);
  });
  $("lang-zh").addEventListener("click", () => {
    lang = "zh";
    docFilter = "zh";
    activeShotIdx = 0;
    localStorage.setItem("rustdns-docs-lang", "zh");
    localStorage.setItem("rustdns-docs-filter", "zh");
    applyChromeStrings();
    if (currentSlug) renderDocPage(currentSlug);
  });

  document.querySelectorAll(".doc-lang-filter button").forEach((btn) => {
    btn.addEventListener("click", () => {
      docFilter = btn.dataset.filter;
      localStorage.setItem("rustdns-docs-filter", docFilter);
      if (currentSlug) renderDocPage(currentSlug);
    });
  });

  $("theme-toggle").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("rustdns-docs-theme", next);
  });

  $("hero-shot-tabs").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-shot-idx]");
    if (!btn) return;
    activeShotIdx = Number(btn.dataset.shotIdx);
    renderHeroShowcase();
  });
  $("hero-shot-trigger").addEventListener("click", () => {
    const s = UI[lang].shots[activeShotIdx] || UI[lang].shots[0];
    openLightbox(assetSrc(`images/${s.file}`), s.caption);
  });

  $("copy-verify-btn").addEventListener("click", () => {
    navigator.clipboard?.writeText($("verify-snippet").textContent);
    $("copy-verify-btn").textContent = UI[lang].copied;
    setTimeout(() => ($("copy-verify-btn").textContent = UI[lang].copy), 1500);
  });

  $("search-trigger").addEventListener("click", openSearch);
  $("search-close").addEventListener("click", closeSearch);
  $("search-modal").addEventListener("click", (e) => {
    if (e.target === $("search-modal")) closeSearch();
  });
  $("search-input").addEventListener("input", (e) => renderSearchResults(e.target.value));

  $("lightbox-close").addEventListener("click", closeLightbox);
  $("lightbox-modal").addEventListener("click", (e) => {
    if (e.target === $("lightbox-modal")) closeLightbox();
  });

  $("mobile-menu-btn").addEventListener("click", toggleMobileSidebar);
  $("sidebar-backdrop").addEventListener("click", closeMobileSidebar);

  window.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openSearch();
    } else if (e.key === "/" && !e.target.matches("input, textarea") && $("search-modal").hidden) {
      e.preventDefault();
      openSearch();
    } else if (e.key === "Escape") {
      closeSearch();
      closeLightbox();
      closeMobileSidebar();
    }
  });

  window.addEventListener("hashchange", route);

  applyChromeStrings();
  route();
})();
