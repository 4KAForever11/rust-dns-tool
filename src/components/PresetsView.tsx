import {
  ArrowRight,
  Clock,
  Download,
  Plus,
  RotateCcw,
  Save,
  Shield,
  Trash2,
  Upload,
} from "lucide-react";
import { useState } from "react";
import { formatRelativeTime } from "../lib/format";
import type { Dict, Lang } from "../lib/i18n";
import type { DnsPreset, DnsProtocol, DnsSnapshot } from "../types/dns";
import { Copyable } from "./Copyable";

interface PresetsViewProps {
  dict: Dict;
  lang: Lang;
  isAdmin: boolean;
  presets: DnsPreset[];
  snapshots: DnsSnapshot[];
  selectedAdapter: string;
  onSaveCustomPreset: (preset: DnsPreset) => Promise<void>;
  onDeleteCustomPreset: (id: string) => Promise<void>;
  onImportJson: (jsonText: string) => Promise<void>;
  onExportJson: () => Promise<string>;
  onCreateSnapshot: () => Promise<void>;
  onRollbackSnapshot: (id: string) => Promise<void>;
  onDeleteSnapshot: (id: string) => Promise<void>;
  onApplyPreset: (preset: DnsPreset) => void;
  onCopied: (val: string) => void;
}

export function PresetsView({
  dict,
  lang,
  isAdmin,
  presets,
  snapshots,
  selectedAdapter,
  onSaveCustomPreset,
  onDeleteCustomPreset,
  onImportJson,
  onExportJson,
  onCreateSnapshot,
  onRollbackSnapshot,
  onDeleteSnapshot,
  onApplyPreset,
  onCopied,
}: PresetsViewProps) {
  const [subTab, setSubTab] = useState<"custom" | "snapshots">("snapshots");
  const [showAddForm, setShowAddForm] = useState(false);
  const [showImportBox, setShowImportBox] = useState(false);
  const [importText, setImportText] = useState("");

  const [name, setName] = useState("");
  const [group, setGroup] = useState("自定义");
  const [protocol, setProtocol] = useState<DnsProtocol>("udp");
  const [primary, setPrimary] = useState("");
  const [secondary, setSecondary] = useState("");
  const [ipv6Primary, setIpv6Primary] = useState("");
  const [dohUrl, setDohUrl] = useState("");
  const [tlsServerName, setTlsServerName] = useState("");
  const [note, setNote] = useState("");

  const customPresets = presets.filter((p) => !p.isBuiltin);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    await onSaveCustomPreset({
      id: "",
      group: group.trim() || "自定义",
      name: name.trim(),
      primary: primary.trim(),
      secondary: secondary.trim() || null,
      ipv6Primary: ipv6Primary.trim() || null,
      ipv6Secondary: null,
      dohUrl: dohUrl.trim() || null,
      tlsServerName: tlsServerName.trim() || null,
      protocol,
      note: note.trim(),
      isBuiltin: false,
      tags: ["自定义"],
    });
    setName("");
    setPrimary("");
    setSecondary("");
    setIpv6Primary("");
    setDohUrl("");
    setTlsServerName("");
    setNote("");
    setShowAddForm(false);
  };

  const handleExport = async () => {
    const json = await onExportJson();
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "rustdns-custom-presets.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleImport = async () => {
    if (!importText.trim()) return;
    await onImportJson(importText);
    setImportText("");
    setShowImportBox(false);
  };

  const formatExactTime = (iso: string) => {
    try {
      return new Date(iso).toLocaleString("zh-CN", {
        hour12: false,
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
    } catch {
      return iso;
    }
  };

  const describeBefore = (snap: DnsSnapshot) => {
    if (snap.ipv4Mode === "dhcp") {
      return snap.ipv4Dns.length > 0
        ? `DHCP (${snap.ipv4Dns[0]})`
        : "DHCP 自动获取";
    }
    return snap.ipv4Dns.length > 0 ? snap.ipv4Dns.join(", ") : "静态（空）";
  };

  const describeAfter = (snap: DnsSnapshot) => {
    if (snap.targetSummary) return snap.targetSummary;
    const match = snap.reason.match(/切换至\s+(.+?)(?:前自动备份|$)/);
    if (match) return match[1].trim();
    if (snap.reason.includes("DHCP")) return "DHCP 自动获取";
    return null;
  };

  return (
    <div className="sheet-inner">
      <div className="page-header">
        <div className="page-title-block">
          <h1 className="page-title">{dict.pageTitlePresets}</h1>
          <p className="page-subtitle">
            历史快照 {snapshots.length} 条 · 自定义预设 {customPresets.length} 组
          </p>
        </div>
        <div className="page-actions">
          {subTab === "custom" ? (
            <>
              <button
                type="button"
                className="btn"
                onClick={() => setShowImportBox((v) => !v)}
              >
                <Upload />
                <span>{dict.importJson}</span>
              </button>
              <button type="button" className="btn" onClick={handleExport}>
                <Download />
                <span>{dict.exportJson}</span>
              </button>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => setShowAddForm((v) => !v)}
              >
                <Plus />
                <span>{dict.addPreset}</span>
              </button>
            </>
          ) : (
            <button
              type="button"
              className="btn btn-primary"
              onClick={onCreateSnapshot}
              disabled={!selectedAdapter}
            >
              <Save />
              <span>{dict.createSnapshot}</span>
            </button>
          )}
        </div>
      </div>

      <div className="tabs-bar">
        <div className="tabs-list" role="tablist">
          <button
            type="button"
            role="tab"
            className="tab-btn"
            aria-selected={subTab === "snapshots"}
            onClick={() => setSubTab("snapshots")}
          >
            {dict.tabSnapshots}
            <span className="tab-count">{snapshots.length}</span>
          </button>
          <button
            type="button"
            role="tab"
            className="tab-btn"
            aria-selected={subTab === "custom"}
            onClick={() => setSubTab("custom")}
          >
            {dict.tabCustomPresets}
            <span className="tab-count">{customPresets.length}</span>
          </button>
        </div>
      </div>

      {subTab === "snapshots" &&
        (snapshots.length === 0 ? (
          <div className="empty-box">{dict.noSnapshots}</div>
        ) : (
          <div className="diff-timeline" aria-label="DNS configuration snapshot timeline">
            {snapshots.map((snap, idx) => {
              const beforeText = describeBefore(snap);
              const afterText = describeAfter(snap);
              const exact = formatExactTime(snap.createdAt);
              const rel = formatRelativeTime(snap.createdAt, lang);

              return (
                <div key={snap.id} className="timeline-item">
                  <div className="timeline-rail" aria-hidden="true">
                    <span
                      className={`timeline-node${idx === 0 ? " latest" : ""}`}
                    />
                    {idx < snapshots.length - 1 && (
                      <span className="timeline-line" />
                    )}
                  </div>

                  <div className="timeline-card">
                    <div className="timeline-card-head">
                      <div className="timeline-title-wrap">
                        <span className="timeline-reason">{snap.reason}</span>
                        <span className="pill pill-neutral">
                          {snap.adapterName}
                        </span>
                        {snap.dohEnabled && (
                          <span className="pill pill-accent">DoH 加密</span>
                        )}
                      </div>
                      <span
                        className="timeline-time"
                        title={exact}
                      >
                        <Clock size={12} aria-hidden="true" />
                        <span>{rel}</span>
                      </span>
                    </div>

                    <div className="diff-row">
                      <div className="diff-chip before">
                        <span className="diff-tag">变更前（回滚目标）</span>
                        <Copyable
                          value={
                            snap.ipv4Mode === "dhcp"
                              ? "DHCP"
                              : snap.ipv4Dns.join(", ") || "DHCP"
                          }
                          display={beforeText}
                          className="mono"
                          onCopied={onCopied}
                          titlePrefix={dict.clickToCopy}
                        />
                      </div>

                      {afterText && (
                        <>
                          <ArrowRight
                            size={14}
                            className="diff-arrow"
                            aria-hidden="true"
                          />
                          <div className="diff-chip after">
                            <span className="diff-tag">变更后</span>
                            <Copyable
                              value={afterText}
                              className="mono"
                              onCopied={onCopied}
                              titlePrefix={dict.clickToCopy}
                            />
                          </div>
                        </>
                      )}

                      <div className="timeline-actions">
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => onRollbackSnapshot(snap.id)}
                        >
                          {!isAdmin && <Shield size={11} className="uac-shield" />}
                          <RotateCcw size={12} />
                          <span>{dict.rollbackAction}</span>
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          aria-label={dict.deleteAction}
                          onClick={() => onDeleteSnapshot(snap.id)}
                        >
                          <Trash2 size={12} />
                        </button>
                      </div>
                    </div>

                    {snap.ipv6Mode === "static" && snap.ipv6Dns.length > 0 && (
                      <div className="timeline-v6 mono">
                        IPv6 备份：{snap.ipv6Dns.join(", ")}
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        ))}

      {subTab === "custom" && (
        <>
          {showAddForm && (
            <form className="panel" onSubmit={handleSave}>
              <h2 className="panel-title">{dict.addPreset}</h2>
              <div className="form-grid-2">
                <div className="field">
                  <label htmlFor="p-name">名称</label>
                  <input
                    id="p-name"
                    required
                    placeholder="例如：公司内网 DNS / 自建 AdGuard"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="p-group">分组</label>
                  <input
                    id="p-group"
                    placeholder="自定义"
                    value={group}
                    onChange={(e) => setGroup(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="p-proto">协议</label>
                  <select
                    id="p-proto"
                    value={protocol}
                    onChange={(e) => setProtocol(e.target.value as DnsProtocol)}
                  >
                    <option value="udp">UDP (标准 53)</option>
                    <option value="tcp">TCP (53)</option>
                    <option value="doh">DoH (HTTPS RFC 8484)</option>
                    <option value="dot">DoT (TLS 853 · RFC 7858)</option>
                    <option value="doq">DoQ (QUIC 853 · RFC 9250)</option>
                  </select>
                </div>
                <div className="field">
                  <label htmlFor="p-primary">主 DNS IP</label>
                  <input
                    id="p-primary"
                    className="mono"
                    required={protocol !== "doh"}
                    placeholder="223.5.5.5 或 2400:3200::1"
                    value={primary}
                    onChange={(e) => setPrimary(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="p-sec">备用 DNS IP (可选)</label>
                  <input
                    id="p-sec"
                    className="mono"
                    placeholder="223.6.6.6"
                    value={secondary}
                    onChange={(e) => setSecondary(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="p-v6">配套 IPv6 DNS (可选)</label>
                  <input
                    id="p-v6"
                    className="mono"
                    placeholder="2400:3200::1"
                    value={ipv6Primary}
                    onChange={(e) => setIpv6Primary(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="p-doh">DoH URL (DoH 时必填)</label>
                  <input
                    id="p-doh"
                    className="mono"
                    placeholder="https://dns.alidns.com/dns-query"
                    value={dohUrl}
                    onChange={(e) => setDohUrl(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="p-sni">TLS SNI 主机名 (DoT / DoQ 推荐)</label>
                  <input
                    id="p-sni"
                    className="mono"
                    placeholder="例如 dns.alidns.com 或 one.one.one.one"
                    value={tlsServerName}
                    onChange={(e) => setTlsServerName(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="p-note">备注</label>
                  <input
                    id="p-note"
                    placeholder="说明用途"
                    value={note}
                    onChange={(e) => setNote(e.target.value)}
                  />
                </div>
              </div>
              <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
                <button
                  type="button"
                  className="btn"
                  onClick={() => setShowAddForm(false)}
                >
                  {dict.cancel}
                </button>
                <button type="submit" className="btn btn-primary">
                  {dict.savePreset}
                </button>
              </div>
            </form>
          )}

          {showImportBox && (
            <div className="panel">
              <h2 className="panel-title">{dict.importJson}</h2>
              <div className="field">
                <label htmlFor="import-json-area">粘贴预设 JSON 数组</label>
                <textarea
                  id="import-json-area"
                  placeholder='[{"id":"","group":"自定义","name":"办公 DNS","primary":"10.0.0.53","protocol":"udp","note":"","isBuiltin":false,"tags":[]}]'
                  value={importText}
                  onChange={(e) => setImportText(e.target.value)}
                />
              </div>
              <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
                <button
                  type="button"
                  className="btn"
                  onClick={() => setShowImportBox(false)}
                >
                  {dict.cancel}
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={handleImport}
                >
                  {dict.importJson}
                </button>
              </div>
            </div>
          )}

          {customPresets.length === 0 ? (
            <div className="empty-box">{dict.noCustomPresets}</div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>{dict.colName}</th>
                    <th>{dict.colAddress}</th>
                    <th>{dict.colProtocol}</th>
                    <th className="num">{dict.colAction}</th>
                  </tr>
                </thead>
                <tbody>
                  {customPresets.map((p) => (
                    <tr key={p.id}>
                      <td>
                        <div className="resolver-name">{p.name}</div>
                        <div className="resolver-sub">
                          {p.group} · {p.note || "—"}
                        </div>
                      </td>
                      <td>
                        <div className="addr-primary">
                          <Copyable
                            value={p.dohUrl ?? p.primary}
                            onCopied={onCopied}
                            titlePrefix={dict.clickToCopy}
                          />
                        </div>
                        <div className="addr-secondary">
                          {p.secondary ?? p.ipv6Primary ? (
                            <Copyable
                              value={(p.secondary ?? p.ipv6Primary)!}
                              onCopied={onCopied}
                              titlePrefix={dict.clickToCopy}
                            />
                          ) : (
                            "—"
                          )}
                        </div>
                      </td>
                      <td>
                        <span className="pill pill-neutral">
                          {p.protocol.toUpperCase()}
                        </span>
                      </td>
                      <td className="num">
                        <div style={{ display: "inline-flex", gap: 6 }}>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => onApplyPreset(p)}
                            disabled={!selectedAdapter}
                          >
                            {!isAdmin && <Shield size={11} className="uac-shield" />}
                            <span>{dict.applyAction}</span>
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-danger"
                            onClick={() => onDeleteCustomPreset(p.id)}
                          >
                            <Trash2 size={13} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
}
