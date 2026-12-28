import {
  Menu,
  Monitor,
  Moon,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sun,
} from "lucide-react";
import type { Dict } from "../lib/i18n";
import type { AdapterInfo, SystemEnvInfo, ThemeMode } from "../types/dns";
import { BrandMark } from "./BrandMark";

interface TitleBarProps {
  dict: Dict;
  env: SystemEnvInfo | null;
  adapters: AdapterInfo[];
  selectedAdapter: string;
  onSelectAdapter: (name: string) => void;
  onRefreshAdapters: () => void;
  loadingAdapters: boolean;
  onOpenPalette?: () => void;
  onElevate: () => void;
  themeMode: ThemeMode;
  onCycleTheme: () => void;
  onOpenMobileNav: () => void;
  maximized: boolean;
  onMinimize: () => void;
  onToggleMaximize: () => void;
  onClose: () => void;
}

export function TitleBar({
  dict,
  env,
  adapters,
  selectedAdapter,
  onSelectAdapter,
  onRefreshAdapters,
  loadingAdapters,
  onOpenPalette,
  onElevate,
  themeMode,
  onCycleTheme,
  onOpenMobileNav,
  maximized,
  onMinimize,
  onToggleMaximize,
  onClose,
}: TitleBarProps) {
  const themeLabel =
    themeMode === "system"
      ? dict.themeSystem
      : themeMode === "dark"
      ? dict.themeDark
      : dict.themeLight;

  const handleDoubleClick = (e: React.MouseEvent<HTMLElement>) => {
    const target = e.target as HTMLElement;
    if (target.closest("button, select, input, a")) return;
    onToggleMaximize();
  };

  return (
    <header
      className="titlebar"
      data-tauri-drag-region
      onDoubleClick={handleDoubleClick}
    >
      {/* Left: Mobile Menu + Brand Mark aligned with sidebar */}
      <div className="titlebar-brand" data-tauri-drag-region>
        <button
          type="button"
          className="menu-btn"
          aria-label="Open navigation menu"
          onClick={onOpenMobileNav}
        >
          <Menu size={15} />
        </button>
        <BrandMark className="titlebar-mark" />
        <span className="titlebar-name" data-tauri-drag-region>
          {dict.appName}
        </span>
        {env && (
          <span className="titlebar-ver num" data-tauri-drag-region>
            v{env.appVersion}
          </span>
        )}
      </div>

      {/* Adapter Quick Switcher */}
      <div className="titlebar-adapter">
        <select
          className="titlebar-select"
          aria-label={dict.adapterLabel}
          value={selectedAdapter}
          onChange={(e) => onSelectAdapter(e.target.value)}
        >
          {adapters.length === 0 ? (
            <option value="">--</option>
          ) : (
            adapters.map((a) => (
              <option key={a.guid || a.name} value={a.name}>
                {a.name} ({a.connected ? "已连接" : "未连接"} · {a.adapterType})
              </option>
            ))
          )}
        </select>
        <button
          type="button"
          className="tb-icon-btn"
          title={`${dict.refreshAdapters} (Ctrl+Shift+R)`}
          aria-label={dict.refreshAdapters}
          onClick={onRefreshAdapters}
          disabled={loadingAdapters}
        >
          <RefreshCw size={13} />
        </button>
      </div>

      {/* Center Command Palette Trigger */}
      <div className="titlebar-center" data-tauri-drag-region>
        {onOpenPalette && <button
          type="button"
          className="cmd-trigger"
          onClick={onOpenPalette}
          aria-label={dict.searchPlaceholder}
        >
          <Search size={13} aria-hidden="true" />
          <span className="cmd-trigger-text">{dict.searchPlaceholder}</span>
          <span className="kbd">Ctrl K</span>
        </button>}
      </div>

      {/* Right: Privilege Pill + Theme Mode + Native Windows Caption Controls */}
      <div className="titlebar-right">
        {env &&
          (env.isAdmin ? (
            <span
              className="priv-pill ok"
              title={env.windowsVersion}
              data-tauri-drag-region
            >
              <ShieldCheck size={13} />
              <span className="priv-pill-text">{dict.adminBadge}</span>
            </span>
          ) : (
            <button
              type="button"
              className="priv-pill warn clickable"
              onClick={onElevate}
              title={dict.elevateAction}
            >
              <ShieldAlert size={13} />
              <span className="priv-pill-text">
                只读模式 · 点击提权
              </span>
            </button>
          ))}

        <button
          type="button"
          className="tb-icon-btn"
          onClick={onCycleTheme}
          title={`${themeLabel} (点击切换)`}
          aria-label={themeLabel}
        >
          {themeMode === "system" ? (
            <Monitor size={14} />
          ) : themeMode === "dark" ? (
            <Moon size={14} />
          ) : (
            <Sun size={14} />
          )}
        </button>

        <span className="titlebar-sep" aria-hidden="true" />

        <div className="win-controls" aria-label="Window controls">
          <button
            type="button"
            className="win-btn"
            onClick={onMinimize}
            aria-label="Minimize"
            title="最小化"
          >
            <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
              <path d="M1 5.5h8" stroke="currentColor" strokeWidth="1.1" />
            </svg>
          </button>
          <button
            type="button"
            className="win-btn"
            onClick={onToggleMaximize}
            aria-label={maximized ? "Restore" : "Maximize"}
            title={maximized ? "向下还原" : "最大化"}
          >
            {maximized ? (
              <svg width="10" height="10" viewBox="0 0 10 10" fill="none" aria-hidden="true">
                <rect x="1.5" y="3" width="5.5" height="5.5" stroke="currentColor" strokeWidth="1.1" />
                <path d="M3 3V1.5h5.5V7H7" stroke="currentColor" strokeWidth="1.1" />
              </svg>
            ) : (
              <svg width="10" height="10" viewBox="0 0 10 10" fill="none" aria-hidden="true">
                <rect x="1.5" y="1.5" width="7" height="7" stroke="currentColor" strokeWidth="1.1" />
              </svg>
            )}
          </button>
          <button
            type="button"
            className="win-btn win-btn-close"
            onClick={onClose}
            aria-label="Close"
            title="关闭"
          >
            <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
              <path
                d="M1.5 1.5l7 7M8.5 1.5l-7 7"
                stroke="currentColor"
                strokeWidth="1.15"
                strokeLinecap="round"
              />
            </svg>
          </button>
        </div>
      </div>
    </header>
  );
}
