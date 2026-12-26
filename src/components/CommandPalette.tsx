import {
  Activity,
  AppWindow,
  BookmarkCheck,
  FileCode2,
  Globe,
  Info,
  Languages,
  LineChart,
  Monitor,
  Moon,
  Network,
  Play,
  Radar,
  Radio,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  SlidersHorizontal,
  Sun,
  Trash2,
  Workflow,
  Zap,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import type { Dict } from "../lib/i18n";
import type {
  AdapterInfo,
  BenchmarkResult,
  DnsPreset,
  ThemeMode,
} from "../types/dns";
import type { NavTab } from "./Sidebar";

interface CommandItem {
  id: string;
  group: "actions" | "adapters" | "presets";
  label: string;
  sub?: string;
  keywords: string;
  shortcut?: string;
  metric?: string;
  icon: React.ReactNode;
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  dict: Dict;
  isAdmin: boolean;
  adapters: AdapterInfo[];
  selectedAdapter: string;
  presets: DnsPreset[];
  results: Record<string, BenchmarkResult>;
  onSelectAdapter: (name: string) => void;
  onNavigate: (tab: NavTab) => void;
  onStartBenchmark: () => void;
  onApplyBest: () => void;
  onApplyPreset: (preset: DnsPreset) => void;
  onFlushCache: () => void;
  onResetDhcp: () => void;
  onRefreshAdapters: () => void;
  onSetTheme: (mode: ThemeMode) => void;
  onToggleLanguage: () => void;
  onElevate: () => void;
}

export function CommandPalette({
  open,
  onClose,
  dict,
  isAdmin,
  adapters,
  selectedAdapter,
  presets,
  results,
  onSelectAdapter,
  onNavigate,
  onStartBenchmark,
  onApplyBest,
  onApplyPreset,
  onFlushCache,
  onResetDhcp,
  onRefreshAdapters,
  onSetTheme,
  onToggleLanguage,
  onElevate,
}: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [activeIdx, setActiveIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (open) {
      setQuery("");
      setActiveIdx(0);
      window.setTimeout(() => inputRef.current?.focus(), 10);
    }
  }, [open]);

  const allItems = useMemo<CommandItem[]>(() => {
    const actions: CommandItem[] = [
      {
        id: "cmd-benchmark",
        group: "actions",
        label: dict.startBenchmark,
        sub: "对全部 DNS 节点发起异步并发真实解析测速",
        keywords: "测速 benchmark test speed ping f5 开始",
        shortcut: "F5",
        icon: <Play size={14} />,
        run: () => {
          onNavigate("benchmark");
          onStartBenchmark();
        },
      },
      {
        id: "cmd-apply-best",
        group: "actions",
        label: dict.applyBest,
        sub: "自动选择当前延迟最低的可达 DNS 并写入网卡",
        keywords: "应用最优 最快 best fastest apply ctrl+b",
        shortcut: "Ctrl+B",
        icon: <Zap size={14} />,
        run: onApplyBest,
      },
      {
        id: "cmd-flush",
        group: "actions",
        label: dict.flushCache,
        sub: "调用 Win32 DnsFlushResolverCache 立即清空解析缓存",
        keywords: "刷新缓存 清空缓存 flush dns cache ipconfig ctrl+f",
        shortcut: "Ctrl+F",
        icon: <Trash2 size={14} />,
        run: onFlushCache,
      },
      {
        id: "cmd-dhcp",
        group: "actions",
        label: dict.restoreDhcp,
        sub: selectedAdapter
          ? `将「${selectedAdapter}」恢复为自动获取 DNS`
          : "恢复当前网卡为自动获取 DNS",
        keywords: "恢复 dhcp 自动获取 重置 reset auto ctrl+r",
        shortcut: "Ctrl+R",
        icon: <RotateCcw size={14} />,
        run: onResetDhcp,
      },
      {
        id: "cmd-refresh-adapters",
        group: "actions",
        label: dict.refreshAdapters,
        sub: "重新通过 Win32 IP Helper 枚举网络适配器与当前 DNS",
        keywords: "刷新网卡 适配器 adapter refresh",
        shortcut: "Ctrl+Shift+R",
        icon: <RefreshCw size={14} />,
        run: onRefreshAdapters,
      },
      {
        id: "cmd-theme-dark",
        group: "actions",
        label: "切换到深色主题",
        sub: "Dark Theme (中性深色界面)",
        keywords: "深色 暗色 夜间 dark theme mode 切换",
        icon: <Moon size={14} />,
        run: () => onSetTheme("dark"),
      },
      {
        id: "cmd-theme-light",
        group: "actions",
        label: "切换到浅色主题",
        sub: "Light Theme (Framed Sheet 浅色界面)",
        keywords: "浅色 亮色 日间 light theme mode 切换",
        icon: <Sun size={14} />,
        run: () => onSetTheme("light"),
      },
      {
        id: "cmd-theme-system",
        group: "actions",
        label: "主题跟随 Windows 系统",
        sub: "自动监听系统深浅色切换",
        keywords: "跟随系统 自动 system theme auto windows",
        icon: <Monitor size={14} />,
        run: () => onSetTheme("system"),
      },
      {
        id: "cmd-lang",
        group: "actions",
        label: "切换界面语言 (中文 / English)",
        sub: "Toggle interface language",
        keywords: "语言 英文 中文 english chinese language i18n",
        icon: <Languages size={14} />,
        run: onToggleLanguage,
      },
      {
        id: "nav-benchmark",
        group: "actions",
        label: `前往：${dict.navBenchmark}`,
        keywords: "前往 测速 主页 benchmark home",
        icon: <Activity size={14} />,
        run: () => onNavigate("benchmark"),
      },
      {
        id: "nav-presets",
        group: "actions",
        label: `前往：${dict.navPresets}`,
        keywords: "前往 预设 快照 回滚 presets snapshots",
        icon: <BookmarkCheck size={14} />,
        run: () => onNavigate("presets"),
      },
      {
        id: "nav-diagnostics",
        group: "actions",
        label: `前往：${dict.navDiagnostics}`,
        keywords: "前往 诊断 查询 劫持 dig nslookup diagnostics",
        icon: <Radar size={14} />,
        run: () => onNavigate("diagnostics"),
      },
      {
        id: "nav-hosts",
        group: "actions",
        label: `前往：${dict.navHosts}`,
        sub: "管理本机 Hosts 分组、远程订阅、语法校验与域名冲突检测",
        keywords: "前往 hosts 本机 映射 分组 switchhosts 订阅 冲突",
        icon: <FileCode2 size={14} />,
        run: () => onNavigate("hosts"),
      },
      {
        id: "nav-proxy",
        group: "actions",
        label: `前往：${dict.navProxy}`,
        sub: "开启 127.0.0.1:53 本地代理，解锁 DoT/DoQ 全系统支持、乐观缓存与实时查询日志",
        keywords: "前往 代理 本地 proxy 53 dot doq 日志 拦截 分流 hedged",
        icon: <Radio size={14} />,
        run: () => onNavigate("proxy"),
      },
      {
        id: "nav-apps",
        group: "actions",
        label: `前往：${dict.navApps}`,
        sub: "ETW 进程级 DNS 归因、数字签名画像与进程专属策略",
        keywords: "前往 应用 画像 进程 etw 签名 apps process",
        icon: <AppWindow size={14} />,
        run: () => onNavigate("apps"),
      },
      {
        id: "nav-security",
        group: "actions",
        label: `前往：${dict.navSecurity}`,
        sub: "十万级规则引擎、DNS 绕过审计、防泄漏严格锁与本地威胁启发式",
        keywords: "前往 安防 防泄漏 绕过 规则 dga rebinding security firewall",
        icon: <ShieldAlert size={14} />,
        run: () => onNavigate("security"),
      },
      {
        id: "nav-telemetry",
        group: "actions",
        label: `前往：${dict.navTelemetry}`,
        sub: "SQLite WAL 长期时序观测、P50/P95/P99 延迟趋势、7 天历史检索与主动告警",
        keywords: "前往 趋势 观测 告警 sqlite p95 p99 telemetry alerts webhook bark",
        icon: <LineChart size={14} />,
        run: () => onNavigate("telemetry"),
      },
      {
        id: "nav-automation",
        group: "actions",
        label: `前往：${dict.navAutomation}`,
        sub: "配置按 Wi-Fi SSID、网关 MAC 或内网后缀自动切换 DNS",
        keywords: "前往 自动 规则 场景 ssid wifi 网关 automation profile",
        icon: <Workflow size={14} />,
        run: () => onNavigate("automation"),
      },
      {
        id: "nav-settings",
        group: "actions",
        label: `前往：${dict.navSettings}`,
        keywords: "前往 设置 偏好 settings preferences",
        icon: <SlidersHorizontal size={14} />,
        run: () => onNavigate("settings"),
      },
      {
        id: "nav-about",
        group: "actions",
        label: `前往：${dict.navAbout}`,
        sub: "检查新版本、配置 GitHub 加速站 (gh-proxy) 与访问仓库主页",
        keywords: "前往 关于 更新 升级 仓库 github gh-proxy update about",
        icon: <Info size={14} />,
        run: () => onNavigate("about"),
      },
    ];

    if (!isAdmin) {
      actions.unshift({
        id: "cmd-elevate",
        group: "actions",
        label: dict.elevateAction,
        sub: "通过 UAC 获取管理员权限以修改网卡 DNS",
        keywords: "管理员 提权 重启 admin uac elevate",
        icon: <ShieldAlert size={14} />,
        run: onElevate,
      });
    }

    const adapterItems: CommandItem[] = adapters.map((a) => ({
      id: `adapter-${a.guid || a.name}`,
      group: "adapters",
      label: a.name,
      sub: `${a.connected ? "已连接" : "未连接"} · ${a.adapterType} · ${a.description}`,
      keywords: `${a.name} ${a.description} ${a.adapterType} 网卡 adapter`,
      metric: a.name === selectedAdapter ? "当前" : undefined,
      icon: <Network size={14} />,
      run: () => onSelectAdapter(a.name),
    }));

    const presetItems: CommandItem[] = presets.map((p) => {
      const r = results[p.id];
      return {
        id: `preset-${p.id}`,
        group: "presets",
        label: p.name,
        sub: `${p.protocol === "doh" && p.dohUrl ? p.dohUrl : p.primary} · ${p.group}`,
        keywords: `${p.name} ${p.primary} ${p.secondary ?? ""} ${p.dohUrl ?? ""} ${p.group} ${p.tags.join(" ")} ${p.protocol}`,
        metric:
          r?.avgMs !== null && r?.avgMs !== undefined
            ? `${r.avgMs.toFixed(1)} ms`
            : undefined,
        icon: <Globe size={14} />,
        run: () => onApplyPreset(p),
      };
    });

    return [...actions, ...adapterItems, ...presetItems];
  }, [
    dict,
    isAdmin,
    adapters,
    selectedAdapter,
    presets,
    results,
    onNavigate,
    onStartBenchmark,
    onApplyBest,
    onFlushCache,
    onResetDhcp,
    onRefreshAdapters,
    onSetTheme,
    onToggleLanguage,
    onElevate,
    onSelectAdapter,
    onApplyPreset,
  ]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) {
      // Show top quick actions + top 6 fastest/first presets when empty
      const actions = allItems.filter((i) => i.group === "actions").slice(0, 8);
      const topPresets = allItems
        .filter((i) => i.group === "presets")
        .sort((a, b) => {
          const ma = a.metric ? parseFloat(a.metric) : 9999;
          const mb = b.metric ? parseFloat(b.metric) : 9999;
          return ma - mb;
        })
        .slice(0, 6);
      return [...actions, ...topPresets];
    }
    const tokens = q.split(/\s+/).filter(Boolean);
    return allItems
      .filter((item) => {
        const hay = `${item.label} ${item.sub ?? ""} ${item.keywords}`.toLowerCase();
        return tokens.every((tok) => hay.includes(tok));
      })
      .slice(0, 18);
  }, [allItems, query]);

  useEffect(() => {
    setActiveIdx(0);
  }, [query]);

  // Keep active row scrolled into view
  useEffect(() => {
    const activeEl = listRef.current?.querySelector<HTMLElement>(
      `[data-cmd-idx="${activeIdx}"]`
    );
    activeEl?.scrollIntoView({ block: "nearest" });
  }, [activeIdx]);

  if (!open) return null;

  const execute = (item: CommandItem) => {
    onClose();
    item.run();
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") {
      e.preventDefault();
      onClose();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      setActiveIdx((prev) => (filtered.length > 0 ? (prev + 1) % filtered.length : 0));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActiveIdx((prev) =>
        filtered.length > 0 ? (prev - 1 + filtered.length) % filtered.length : 0
      );
    } else if (e.key === "Enter" && filtered[activeIdx]) {
      e.preventDefault();
      execute(filtered[activeIdx]);
    }
  };

  // Group filtered items preserving flat keyboard index
  const sections: { key: CommandItem["group"]; title: string; items: { item: CommandItem; flatIdx: number }[] }[] = [];
  const groupTitles: Record<CommandItem["group"], string> = {
    actions: dict.cmdGroupActions,
    adapters: dict.cmdGroupAdapters,
    presets: dict.cmdGroupPresets,
  };
  let flat = 0;
  for (const grp of ["actions", "adapters", "presets"] as const) {
    const matched = filtered.filter((i) => i.group === grp);
    if (matched.length > 0) {
      sections.push({
        key: grp,
        title: groupTitles[grp],
        items: matched.map((item) => ({ item, flatIdx: flat++ })),
      });
    }
  }

  return (
    <div
      className="cmd-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Command Palette"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      onKeyDown={handleKeyDown}
    >
      <div className="cmd-dialog">
        <div className="cmd-input-row">
          <Search size={15} className="cmd-search-icon" aria-hidden="true" />
          <input
            ref={inputRef}
            type="text"
            className="cmd-input"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={dict.cmdPlaceholder}
            aria-label={dict.cmdPlaceholder}
          />
          <span className="kbd">Esc</span>
        </div>

        <div className="cmd-list" ref={listRef}>
          {sections.length === 0 ? (
            <div className="cmd-empty">{dict.cmdEmpty}</div>
          ) : (
            sections.map((sec) => (
              <div key={sec.key} className="cmd-section">
                <div className="cmd-section-title">{sec.title}</div>
                {sec.items.map(({ item, flatIdx }) => (
                  <button
                    key={item.id}
                    type="button"
                    data-cmd-idx={flatIdx}
                    className={`cmd-item${flatIdx === activeIdx ? " active" : ""}`}
                    onMouseEnter={() => setActiveIdx(flatIdx)}
                    onClick={() => execute(item)}
                  >
                    <span className="cmd-item-icon" aria-hidden="true">
                      {item.icon}
                    </span>
                    <span className="cmd-item-body">
                      <span className="cmd-item-label">{item.label}</span>
                      {item.sub && (
                        <span className="cmd-item-sub">{item.sub}</span>
                      )}
                    </span>
                    {item.metric && (
                      <span className="cmd-item-metric num mono">
                        {item.metric}
                      </span>
                    )}
                    {item.shortcut && (
                      <span className="kbd">{item.shortcut}</span>
                    )}
                  </button>
                ))}
              </div>
            ))
          )}
        </div>

        <div className="cmd-footer">
          <span>{dict.cmdHintNavigate}</span>
          <span className="num">{filtered.length} 项</span>
        </div>
      </div>
    </div>
  );
}
