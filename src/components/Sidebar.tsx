import {
  House, Globe, Activity,
  AppWindow,
  BookmarkCheck,
  FileCode2,
  Info,
  LineChart,
  Puzzle,
  Radar,
  Radio,
  RotateCcw,
  Shield, ShieldAlert,
  SlidersHorizontal,
  Route, Gauge, Stethoscope,
  Trash2,
  Workflow,
} from "lucide-react";
import type { Dict, Lang } from "../lib/i18n";
import type { SystemEnvInfo } from "../types/dns";

export type NavTab = "home"|"site"|"restore"
  | "platform" | "risk" | "links" | "firewall" | "trace" | "quality" | "health"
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
  simple:boolean; onMode:(simple:boolean)=>void;
  lang: Lang;
  onChangeLang: (lang: Lang) => void;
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
  simple,onMode,
  lang,
  onChangeLang,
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
        <nav className="nav-group first" aria-label={lang === "en" ? "Primary" : "常用功能"}>
          <div className="mode-switch">
            <button type="button" aria-pressed={simple} onClick={()=>{onMode(true);onCloseMobile()}}>{dict.modeSimple}</button>
            <button type="button" aria-pressed={!simple} onClick={()=>{onMode(false);onCloseMobile()}}>{dict.modePro}</button>
          </div>
          <div className="nav-list">
            <button type="button" className="nav-item" aria-current={active==="home"?"page":undefined} onClick={()=>choose("home")}><House/><span>{dict.navHome}</span></button>
            {simple && ([
              ["benchmark",dict.navSimpleBenchmark,Gauge],["health",dict.navSimpleHealth,Stethoscope],["site",dict.navSimpleSite,Globe],["security",dict.navSimpleAdFilter,Shield],["restore",dict.navSimpleRestore,RotateCcw],
              ["presets",dict.navPresets,BookmarkCheck],["settings",dict.navSettings,SlidersHorizontal],["about",dict.navAbout,Info]
            ] as const).map(([tab,label,Icon])=><button type="button" key={tab} className="nav-item" aria-current={active===tab?"page":undefined} onClick={()=>choose(tab)}><Icon/><span>{label}</span>{tab==="about"&&hasUpdateBadge&&<span className="active-mini-dot" title={lang === "en" ? "Update available" : "发现新版本"}/>}</button>)}
          </div>
        </nav>
        {simple && (
          <div className="sidebar-footer sidebar-simple-footer">
            <div className="lang-switch" role="group" aria-label={lang === "en" ? "Language" : "界面语言"}>
              <button
                type="button"
                aria-pressed={lang === "zh"}
                onClick={() => onChangeLang("zh")}
              >
                中
              </button>
              <button
                type="button"
                aria-pressed={lang === "en"}
                onClick={() => onChangeLang("en")}
              >
                EN
              </button>
            </div>
            <div className="sidebar-env-foot">
              {env
                ? `${env.windowsVersion.split("(")[0].trim()}${
                    env.backdropMaterial === "mica" ? " · Mica" : ""
                  }`
                : "Windows x64"}
            </div>
          </div>
        )}
        {!simple && <>
        <nav className="nav-group" aria-label={dict.navGroupWork}>
          <div className="nav-group-label">{dict.navGroupWork}</div>
          <div className="nav-list">
            <button
              type="button"
              className="nav-item"
              aria-current={active === "health" ? "page" : undefined}
              onClick={() => choose("health")}
            >
              <Stethoscope />
              <span>{dict.navHealthCenter}</span>
            </button>
            <button type="button" className="nav-item" aria-current={active==="trace"?"page":undefined} onClick={()=>choose("trace")}><Route/><span>{dict.navTrace}</span></button>
            <button type="button" className="nav-item" aria-current={active==="quality"?"page":undefined} onClick={()=>choose("quality")}><Gauge/><span>{dict.navQuality}</span>
            </button>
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

        <nav className="nav-group" aria-label={dict.navGroupExpert}>
          <div className="nav-group-label">{dict.navGroupExpert}</div>
          <div className="nav-list">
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
            <button type="button" className="nav-item" aria-current={active==="links"?"page":undefined} onClick={()=>choose("links")}><Activity/><span>{dict.navLinks}</span></button>
            <button type="button" className="nav-item" aria-current={active==="firewall"?"page":undefined} onClick={()=>choose("firewall")}><Shield/><span>{dict.navFirewall}</span></button>
            <button type="button" className="nav-item" aria-current={active==="risk"?"page":undefined} onClick={()=>choose("risk")}><ShieldAlert/><span>{dict.navRisk}</span></button>
            <button type="button" className="nav-item" aria-current={active==="platform"?"page":undefined} onClick={()=>choose("platform")}><Puzzle/><span>{dict.navPlatform}</span></button>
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

          <div className="lang-switch" role="group" aria-label={lang === "en" ? "Language" : "界面语言"}>
            <button
              type="button"
              aria-pressed={lang === "zh"}
              onClick={() => onChangeLang("zh")}
            >
              中
            </button>
            <button
              type="button"
              aria-pressed={lang === "en"}
              onClick={() => onChangeLang("en")}
            >
              EN
            </button>
          </div>

          <div className="sidebar-env-foot">
            {env
              ? `${env.windowsVersion.split("(")[0].trim()}${
                  env.backdropMaterial === "mica" ? " · Mica" : ""
                }`
              : "Windows x64"}
          </div>
        </div>
        </>}
      </aside>
    </>
  );
}
