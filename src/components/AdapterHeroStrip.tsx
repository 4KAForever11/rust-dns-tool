import {
  AlertTriangle,
  Cable,
  Cpu,
  Lock,
  LockOpen,
  Radio,
  Wifi,
} from "lucide-react";
import type { Dict } from "../lib/i18n";
import type {
  AdapterInfo,
  DnsPreset,
  LocalProxyStatus,
  SystemEnvInfo,
} from "../types/dns";
import { Copyable } from "./Copyable";

interface AdapterHeroStripProps {
  dict: Dict;
  adapter: AdapterInfo | null;
  env: SystemEnvInfo | null;
  proxyStatus?: LocalProxyStatus | null;
  presets?: DnsPreset[];
  dohAllowFallback?: boolean;
  onCopied: (val: string) => void;
}

export function AdapterHeroStrip({
  dict,
  adapter,
  env,
  proxyStatus,
  presets = [],
  dohAllowFallback = true,
  onCopied,
}: AdapterHeroStripProps) {
  if (!adapter) return null;

  const AdapterIcon =
    adapter.adapterType === "Wi-Fi"
      ? Wifi
      : adapter.adapterType === "Virtual"
      ? Cpu
      : Cable;

  const modeLabel =
    adapter.ipv4DnsMode === "dhcp"
      ? dict.modeDhcp
      : adapter.ipv4DnsMode === "static"
      ? dict.modeStatic
      : dict.modeUnknown;

  const isLocalProxyBound = Boolean(
    proxyStatus?.running &&
      (adapter.ipv4Dns[0] === "127.0.0.1" ||
        proxyStatus.boundAdapter === adapter.name)
  );

  const proxyPrimaryPreset = isLocalProxyBound
    ? presets.find((p) => p.id === proxyStatus?.config.primaryPresetId) ?? null
    : null;

  const proxyProto = proxyPrimaryPreset?.protocol?.toUpperCase() ?? "DOH";
  const proxyEncrypted =
    proxyPrimaryPreset !== null
      ? proxyPrimaryPreset.protocol === "doh" ||
        proxyPrimaryPreset.protocol === "dot" ||
        proxyPrimaryPreset.protocol === "doq"
      : true;

  const healthList = proxyStatus?.upstreamHealth ?? [];
  const primaryHealth = isLocalProxyBound
    ? healthList.find(
        (h) =>
          proxyPrimaryPreset &&
          h.label.toLowerCase().includes(proxyPrimaryPreset.name.toLowerCase())
      ) ?? healthList[0]
    : undefined;
  const proxyDegraded =
    primaryHealth?.circuitState === "open" ||
    primaryHealth?.circuitState === "half_open";

  return (
    <section className="hero-strip" aria-label="Active network adapter status">
      <div className="hero-strip-identity" title={adapter.description}>
        <AdapterIcon size={16} className="hero-strip-icon" aria-hidden="true" />
        <span
          className={`hero-conn-dot ${adapter.connected ? "up" : "down"}`}
          aria-hidden="true"
        />
        <span className="hero-adapter-name">{adapter.name}</span>
        <span className="pill pill-neutral">{modeLabel}</span>
      </div>

      <div className="hero-strip-capsules">
        {isLocalProxyBound ? (
          <span
            className="dns-capsule"
            title={`本地 53 端口代理接管中 -> 上游 ${
              proxyPrimaryPreset?.dohUrl ?? proxyPrimaryPreset?.primary ?? "默认 DoH"
            }`}
          >
            <span className="dns-capsule-tag">
              <Radio size={10} style={{ marginRight: 3, verticalAlign: "-1px" }} />
              代理
            </span>
            <span className="mono">
              {proxyPrimaryPreset?.name ?? "本地代理"} · {proxyProto}
            </span>
          </span>
        ) : adapter.ipv4Dns.length > 0 ? (
          adapter.ipv4Dns.slice(0, 2).map((ip, idx) => (
            <span key={`v4-${ip}-${idx}`} className="dns-capsule">
              <span className="dns-capsule-tag">{idx === 0 ? "主" : "备"}</span>
              <Copyable
                value={ip}
                className="mono"
                onCopied={onCopied}
                titlePrefix={dict.clickToCopy}
              />
            </span>
          ))
        ) : (
          <span className="hero-strip-muted">未配置 IPv4 DNS</span>
        )}

        {!isLocalProxyBound && adapter.ipv6Dns[0] && (
          <span className="dns-capsule">
            <span className="dns-capsule-tag">IPv6</span>
            <Copyable
              value={adapter.ipv6Dns[0]}
              className="mono"
              onCopied={onCopied}
              titlePrefix={dict.clickToCopy}
            />
          </span>
        )}
      </div>

      <div className="hero-strip-right" style={{ display: "flex", gap: 6, alignItems: "center" }}>
        {isLocalProxyBound ? (
          <>
            <span
              className={`pill ${proxyEncrypted ? "pill-positive" : "pill-neutral"}`}
              title={
                proxyEncrypted
                  ? `实际生效协议：${proxyProto}（经本地 127.0.0.1:53 代理全程加密）`
                  : `实际生效协议：${proxyProto}（经本地代理转发）`
              }
            >
              {proxyEncrypted ? (
                <Lock size={11} style={{ marginRight: 4 }} />
              ) : (
                <LockOpen size={11} style={{ marginRight: 4 }} />
              )}
              {proxyEncrypted ? `${proxyProto} 已加密` : `${proxyProto} 代理`}
            </span>
            {proxyDegraded && (
              <span
                className="pill pill-negative"
                title="主上游触发熔断，当前已自动降级至备用上游解析"
              >
                <AlertTriangle size={11} style={{ marginRight: 3 }} />
                已降级备援
              </span>
            )}
          </>
        ) : adapter.dohEnabled ? (
          <span
            className="pill pill-positive"
            title={
              dohAllowFallback
                ? "Windows 11 原生 DoH 已开启（允许异常时回退明文）"
                : "Windows 11 原生 DoH 严格加密已开启"
            }
          >
            <Lock size={11} style={{ marginRight: 4 }} />
            原生 DoH {dohAllowFallback ? "· 可回退" : "· 严格"}
          </span>
        ) : env?.dohSupported ? (
          <span
            className="pill pill-neutral"
            title="当前为系统明文 UDP DNS；点击 DoH / DoT / DoQ 预设可自动启用加密解析"
          >
            <LockOpen size={11} style={{ marginRight: 4 }} />
            UDP 明文
          </span>
        ) : (
          <span
            className="pill pill-neutral"
            title="当前为 Windows 10；点击 DoH / DoT / DoQ 预设将自动通过本地 53 端口代理启用加密"
          >
            <LockOpen size={11} style={{ marginRight: 4 }} />
            UDP 明文（支持代理加密）
          </span>
        )}
      </div>
    </section>
  );
}
