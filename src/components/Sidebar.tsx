import {
  Activity,
  AppWindow,
  BookmarkCheck,
  FileCode2,
  Info,
  LineChart,
  Radar,
  Radio,
  RotateCcw,
  Shield,
  SlidersHorizontal,
  Trash2,
  Workflow,
} from "lucide-react";
import type { Dict } from "../lib/i18n";
import type { SystemEnvInfo } from "../types/dns";

export type NavTab =
  | "benchmark"
  | "presets"
  | "diagnostics"
  | "hosts"
  | "proxy"
  | "apps"
  | "security"
  | "telemetry"
  | "automation"
  | "settings"
  | "about";

interface SidebarProps {
  active: NavTab;
  onSelect: (tab: NavTab) => void;
  dict: Dict;
  env: SystemEnvInfo | null;
  snapshotCount: number;
  hostsConflictCount?: number;
  hostsActiveCount?: number;
  proxyRunning?: boolean;
  appCount?: number;
  securityAlertCount?: number;
  antiLeakLocked?: boolean;
  ruleCount?: number;
  hasUpdateBadge?: boolean;
  hasAdapter: boolean;
  onFlushCache: () => void;
  onResetDhcp: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

export function Sidebar({
  active,
  onSelect,
  dict,
  env,
  snapshotCount,
  hostsConflictCount = 0,
  hostsActiveCount = 0,
  proxyRunning = false,
  appCount = 0,
  securityAlertCount = 0,
  antiLeakLocked = false,
  ruleCount = 0,
  hasUpdateBadge = false,
  hasAdapter,
  onFlushCache,
  onResetDhcp,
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
        <nav className="nav-group first" aria-label={dict.navGroupWork}>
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
            <button
              type="button"
              className="nav-item"
              aria-current={active === "hosts" ? "page" : undefined}
              onClick={() => choose("hosts")}
            >
              <FileCode2 />
              <span>{dict.navHosts}</span>
              {hostsConflictCount > 0 ? (
                <span
                  className="nav-count nav-count-danger"
                  title={`${hostsConflictCount} 个 Hosts 域名冲突`}
                >
                  {hostsConflictCount}
                </span>
              ) : hostsActiveCount > 0 ? (
                <span className="nav-count">{hostsActiveCount}</span>
              ) : null}
            </button>
            <button
              type="button"
              className="nav-item"
              aria-current={active === "proxy" ? "page" : undefined}
              onClick={() => choose("proxy")}
            >
              <Radio />
              <span>{dict.navProxy}</span>
              {proxyRunning && (
                <span
                  className="active-mini-dot"
                  style={{ marginLeft: "auto" }}
                  title="本地 DNS 代理运行中 (127.0.0.1:53)"
                />
              )}
            </button>
            <button
              type="button"
              className="nav-item"
              aria-current={active === "apps" ? "page" : undefined}
              onClick={() => choose("apps")}
            >
              <AppWindow />
              <span>{dict.navApps}</span>
              {appCount > 0 && <span className="nav-count">{appCount}</span>}
            </button>
            <button
              type="button"
              className="nav-item"
              aria-current={active === "security" ? "page" : undefined}
              onClick={() => choose("security")}
            >
              <Shield />
              <span>{dict.navSecurity}</span>
              {securityAlertCount > 0 ? (
                <span className="nav-count nav-count-danger">
                  {securityAlertCount}
                </span>
              ) : antiLeakLocked ? (
                <span
                  className="active-mini-dot"
                  style={{ marginLeft: "auto" }}
                  title="防泄漏严格锁已开启"
                />
              ) : null}
            </button>
            <button
              type="button"
              className="nav-item"
              aria-current={active === "telemetry" ? "page" : undefined}
              onClick={() => choose("telemetry")}
            >
              <LineChart />
              <span>{dict.navTelemetry}</span>
            </button>
            <button
              type="button"
              className="nav-item"
              aria-current={active === "automation" ? "page" : undefined}
              onClick={() => choose("automation")}
            >
              <Workflow />
              <span>{dict.navAutomation}</span>
              {ruleCount > 0 && <span className="nav-count">{ruleCount}</span>}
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
            <button
              type="button"
              className="nav-item"
              aria-current={active === "about" ? "page" : undefined}
              onClick={() => choose("about")}
            >
              <Info />
              <span>{dict.navAbout}</span>
              {hasUpdateBadge && (
                <span
                  className="active-mini-dot"
                  style={{ marginLeft: "auto" }}
                  title="发现新版本"
                />
              )}
            </button>
          </div>
        </nav>

        <div className="sidebar-footer">
          <div className="nav-group-label" style={{ paddingLeft: 6 }}>
            {dict.quickToolsLabel}
          </div>
          <button
            type="button"
            className="sidebar-action"
            onClick={onFlushCache}
            title="Ctrl+F"
          >
            <Trash2 size={14} />
            <span>{dict.flushCache}</span>
            <span className="kbd">^F</span>
          </button>
          <button
            type="button"
            className="sidebar-action"
            onClick={onResetDhcp}
            disabled={!hasAdapter}
            title="Ctrl+R"
          >
            <RotateCcw size={14} />
            <span>{dict.restoreDhcp}</span>
            {env && !env.isAdmin && <Shield size={11} className="uac-shield" />}
            <span className="kbd">^R</span>
          </button>

          <div className="sidebar-env-foot">
            {env
              ? `${env.windowsVersion.split("(")[0].trim()}${
                  env.backdropMaterial === "mica" ? " · Mica" : ""
                }`
              : "Windows x64"}
          </div>
        </div>
      </aside>
    </>
  );
}
