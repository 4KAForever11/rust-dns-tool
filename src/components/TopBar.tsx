import {
  Menu,
  Moon,
  RefreshCw,
  RotateCcw,
  Search,
  Sun,
  Trash2,
} from "lucide-react";
import type { RefObject } from "react";
import type { Dict } from "../lib/i18n";
import type { AdapterInfo } from "../types/dns";

interface TopBarProps {
  dict: Dict;
  adapters: AdapterInfo[];
  selectedAdapter: string;
  onSelectAdapter: (name: string) => void;
  onRefreshAdapters: () => void;
  onFlushCache: () => void;
  onResetDhcp: () => void;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  searchInputRef: RefObject<HTMLInputElement | null>;
  theme: "light" | "dark";
  onToggleTheme: () => void;
  onOpenMobileNav: () => void;
  loadingAdapters: boolean;
}

export function TopBar({
  dict,
  adapters,
  selectedAdapter,
  onSelectAdapter,
  onRefreshAdapters,
  onFlushCache,
  onResetDhcp,
  searchQuery,
  onSearchChange,
  searchInputRef,
  theme,
  onToggleTheme,
  onOpenMobileNav,
  loadingAdapters,
}: TopBarProps) {
  return (
    <header className="topbar">
      <button
        type="button"
        className="menu-btn"
        aria-label="Open navigation menu"
        onClick={onOpenMobileNav}
      >
        <Menu size={16} />
      </button>

      <div className="adapter-picker">
        <select
          className="adapter-select"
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
          className="btn btn-icon"
          title={dict.refreshAdapters}
          aria-label={dict.refreshAdapters}
          onClick={onRefreshAdapters}
          disabled={loadingAdapters}
        >
          <RefreshCw size={14} />
        </button>
      </div>

      <div className="topbar-search">
        <Search aria-hidden="true" />
        <input
          ref={searchInputRef}
          type="search"
          value={searchQuery}
          onChange={(e) => onSearchChange(e.target.value)}
          placeholder={dict.searchPlaceholder}
          aria-label={dict.searchPlaceholder}
        />
      </div>

      <div className="topbar-actions">
        <button
          type="button"
          className="btn"
          onClick={onFlushCache}
          title={`${dict.flushCache} (Ctrl+F)`}
          aria-label={dict.flushCache}
        >
          <Trash2 />
          <span className="topbar-btn-label">{dict.flushCache}</span>
        </button>
        <button
          type="button"
          className="btn"
          onClick={onResetDhcp}
          disabled={!selectedAdapter}
          title={`${dict.restoreDhcp} (Ctrl+R)`}
          aria-label={dict.restoreDhcp}
        >
          <RotateCcw />
          <span className="topbar-btn-label">{dict.restoreDhcp}</span>
        </button>
        <button
          type="button"
          className="btn btn-icon"
          onClick={onToggleTheme}
          aria-label={theme === "light" ? dict.themeDark : dict.themeLight}
          title={theme === "light" ? dict.themeDark : dict.themeLight}
        >
          {theme === "light" ? <Moon size={15} /> : <Sun size={15} />}
        </button>
      </div>
    </header>
  );
}
