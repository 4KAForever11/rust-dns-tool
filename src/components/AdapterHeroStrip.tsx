import { Cable, Cpu, Lock, LockOpen, Wifi } from "lucide-react";
import type { Dict } from "../lib/i18n";
import type { AdapterInfo, SystemEnvInfo } from "../types/dns";
import { Copyable } from "./Copyable";

interface AdapterHeroStripProps {
  dict: Dict;
  adapter: AdapterInfo | null;
  env: SystemEnvInfo | null;
  onCopied: (val: string) => void;
}

export function AdapterHeroStrip({
  dict,
  adapter,
  env,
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
        {adapter.ipv4Dns.length > 0 ? (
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

        {adapter.ipv6Dns[0] && (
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

      <div className="hero-strip-right">
        {adapter.dohEnabled ? (
          <span
            className="pill pill-positive"
            title="Windows 11 原生 DNS-over-HTTPS 已开启"
          >
            <Lock size={11} style={{ marginRight: 4 }} />
            DoH 已加密
          </span>
        ) : env?.dohSupported ? (
          <span
            className="pill pill-neutral"
            title="当前为标准 UDP/TCP DNS；切换至 DoH 分组可启用 Windows 11 加密"
          >
            <LockOpen size={11} style={{ marginRight: 4 }} />
            DoH 未启用
          </span>
        ) : (
          <span
            className="pill pill-neutral"
            title="当前系统支持 DoH 测速与诊断；系统级 DoH 写入需 Windows 11"
          >
            <LockOpen size={11} style={{ marginRight: 4 }} />
            DoH 仅测速
          </span>
        )}
      </div>
    </section>
  );
}
