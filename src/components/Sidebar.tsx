import {
  Activity,
  BookmarkCheck,
  Radar,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
} from "lucide-react";
import type { Dict } from "../lib/i18n";
import type { SystemEnvInfo } from "../types/dns";
import { BrandMark } from "./BrandMark";

export type NavTab = "benchmark" | "presets" | "diagnostics" | "settings";

interface SidebarProps {
  active: NavTab;
  onSelect: (tab: NavTab) => void;
  dict: Dict;
  env: SystemEnvInfo | null;
  snapshotCount: number;
  onElevate: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

export function Sidebar({
  active,
  onSelect,
  dict,
  env,
  snapshotCount,
  onElevate,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const choose = (tab: NavTab) => {
    onSelect(tab);
    onCloseMobile();
  };

  return (
    <>
      <div
        className={`drawer-backdrop${mobileOpen ? " open" : ""}`}
        onClick={onCloseMobile}
        aria-hidden="true"
      />
      <aside
        className={`sidebar${mobileOpen ? " open" : ""}`}
        aria-label="Primary navigation"
      >
        <div className="brand">
          <BrandMark className="brand-mark" />
          <div className="brand-text">
            <div className="brand-name">{dict.appName}</div>
            <div className="brand-scope">{dict.appScope}</div>
          </div>
        </div>

        <nav className="nav-group" aria-label={dict.navGroupWork}>
          <div className="nav-group-label">{dict.navGroupWork}</div>
          <div className="nav-list">
            <button
              type="button"
              className="nav-item"
              aria-current={active === "benchmark" ? "page" : undefined}
              onClick={() => choose("benchmark")}
            >
              <Activity />
              <span>{dict.navBenchmark}</span>
            </button>
            <button
              type="button"
              className="nav-item"
              aria-current={active === "presets" ? "page" : undefined}
              onClick={() => choose("presets")}
            >
              <BookmarkCheck />
              <span>{dict.navPresets}</span>
              {snapshotCount > 0 && (
                <span className="nav-count">{snapshotCount}</span>
              )}
            </button>
            <button
              type="button"
              className="nav-item"
              aria-current={active === "diagnostics" ? "page" : undefined}
              onClick={() => choose("diagnostics")}
            >
              <Radar />
              <span>{dict.navDiagnostics}</span>
            </button>
          </div>
        </nav>

        <nav className="nav-group" aria-label={dict.navGroupSystem}>
          <div className="nav-group-label">{dict.navGroupSystem}</div>
          <div className="nav-list">
            <button
              type="button"
              className="nav-item"
              aria-current={active === "settings" ? "page" : undefined}
              onClick={() => choose("settings")}
            >
              <SlidersHorizontal />
              <span>{dict.navSettings}</span>
            </button>
          </div>
        </nav>

        <div className="sidebar-footer">
          <div className="priv-box">
            <div className="priv-row">
              <span className="priv-label">
                <span
                  className={`priv-dot ${env?.isAdmin ? "ok" : "warn"}`}
                  aria-hidden="true"
                />
                {env?.isAdmin ? dict.adminBadge : dict.readOnlyBadge}
              </span>
              {env?.isAdmin ? (
                <ShieldCheck size={14} color="var(--positive)" />
              ) : (
                <ShieldAlert size={14} color="var(--warning)" />
              )}
            </div>
            <div className="priv-sub">
              {env
                ? `${env.windowsVersion.split("(")[0].trim()} · v${env.appVersion}`
                : "Windows x64"}
            </div>
            {env && !env.isAdmin && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={onElevate}
                style={{ width: "100%" }}
              >
                {dict.elevateAction}
              </button>
            )}
          </div>
        </div>
      </aside>
    </>
  );
}
