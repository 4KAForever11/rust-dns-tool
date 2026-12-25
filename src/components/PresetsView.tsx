import { Download, Plus, RotateCcw, Save, Trash2, Upload } from "lucide-react";
import { useState } from "react";
import type { Dict } from "../lib/i18n";
import type { DnsPreset, DnsProtocol, DnsSnapshot } from "../types/dns";

interface PresetsViewProps {
  dict: Dict;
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
}

export function PresetsView({
  dict,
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
}: PresetsViewProps) {
  const [subTab, setSubTab] = useState<"custom" | "snapshots">("custom");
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

  const formatTime = (iso: string) => {
    try {
      return new Date(iso).toLocaleString("zh-CN", {
        hour12: false,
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

  return (
    <div className="sheet-inner">
      <div className="page-header">
        <div className="page-title-block">
          <h1 className="page-title">{dict.pageTitlePresets}</h1>
          <p className="page-subtitle">
            自定义预设 {customPresets.length} 组 · 历史快照 {snapshots.length} 条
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
            aria-selected={subTab === "custom"}
            onClick={() => setSubTab("custom")}
          >
            {dict.tabCustomPresets}
            <span className="tab-count">{customPresets.length}</span>
          </button>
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
        </div>
      </div>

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
                  <label htmlFor="p-doh">DoH URL (协议选 DoH 时必填)</label>
                  <input
                    id="p-doh"
                    className="mono"
                    placeholder="https://dns.alidns.com/dns-query"
                    value={dohUrl}
                    onChange={(e) => setDohUrl(e.target.value)}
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
                          {p.dohUrl ?? p.primary}
                        </div>
                        <div className="addr-secondary">
                          {p.secondary ?? p.ipv6Primary ?? "—"}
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
                            {dict.applyAction}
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

      {subTab === "snapshots" &&
        (snapshots.length === 0 ? (
          <div className="empty-box">{dict.noSnapshots}</div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>时间与原因</th>
                  <th>网卡</th>
                  <th>IPv4 配置</th>
                  <th>IPv6 配置</th>
                  <th className="num">{dict.colAction}</th>
                </tr>
              </thead>
              <tbody>
                {snapshots.map((snap) => (
                  <tr key={snap.id}>
                    <td>
                      <div className="resolver-name">{snap.reason}</div>
                      <div className="resolver-sub mono">
                        {formatTime(snap.createdAt)}
                      </div>
                    </td>
                    <td>{snap.adapterName}</td>
                    <td>
                      <div className="addr-primary">
                        {snap.ipv4Mode === "dhcp"
                          ? "DHCP"
                          : snap.ipv4Dns.join(", ") || "—"}
                      </div>
                    </td>
                    <td>
                      <div className="addr-primary">
                        {snap.ipv6Mode === "dhcp"
                          ? "DHCP"
                          : snap.ipv6Dns.join(", ") || "—"}
                      </div>
                    </td>
                    <td className="num">
                      <div style={{ display: "inline-flex", gap: 6 }}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => onRollbackSnapshot(snap.id)}
                        >
                          <RotateCcw size={13} />
                          <span>{dict.rollbackAction}</span>
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          onClick={() => onDeleteSnapshot(snap.id)}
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
        ))}
    </div>
  );
}
