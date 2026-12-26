import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  ClipboardCopy,
  CloudDownload,
  FileCode2,
  Globe,
  Loader2,
  Lock,
  Plus,
  RotateCcw,
  Save,
  Shield,
  Trash2,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../lib/api";
import { formatRelativeTime } from "../lib/format";
import type { Dict, Lang } from "../lib/i18n";
import type {
  HostsConflict,
  HostsGroup,
  HostsGroupKind,
  HostsSyntaxIssue,
  HostsWorkbenchState,
  SystemEnvInfo,
} from "../types/dns";
import { Copyable } from "./Copyable";

interface HostsViewProps {
  dict: Dict;
  lang: Lang;
  env: SystemEnvInfo | null;
  state: HostsWorkbenchState | null;
  initialSelectGroupId?: string | null;
  onRefresh: () => Promise<void>;
  onSaveGroup: (group: HostsGroup) => Promise<HostsWorkbenchState | null>;
  onDeleteGroup: (groupId: string) => Promise<void>;
  onReorderGroups: (orderedIds: string[]) => Promise<void>;
  onSyncRemote: (groupId: string) => Promise<void>;
  onApplySystem: () => Promise<void>;
  onRestoreOriginal: () => Promise<void>;
  onResumeHostsAfterProxy?: () => Promise<void>;
  onCopied: (val: string) => void;
}

type SelectionKey = "__system__" | "__merged__" | string;

function renderHighlightedLine(
  line: string,
  lineNo: number,
  conflictDomains: Set<string>,
  errorLines: Set<number>,
  warnLines: Set<number>
) {
  const isErr = errorLines.has(lineNo);
  const isWarn = warnLines.has(lineNo);
  const trimmed = line.trim();

  if (!trimmed) {
    return <span className="hl-line">{"\u00A0"}</span>;
  }
  if (trimmed.startsWith("#")) {
    const isMarker =
      trimmed.startsWith("# >>> RustDNS") ||
      trimmed.startsWith("# <<< RustDNS") ||
      trimmed.startsWith("# [Group:");
    return (
      <span className={`hl-line ${isMarker ? "hl-marker" : "hl-comment"}`}>
        {line}
      </span>
    );
  }

  const hashIdx = line.indexOf("#");
  const codePart = hashIdx >= 0 ? line.slice(0, hashIdx) : line;
  const commentPart = hashIdx >= 0 ? line.slice(hashIdx) : "";

  const tokens = codePart.split(/(\s+)/);
  let seenIp = false;

  return (
    <span
      className={`hl-line${isErr ? " hl-err-line" : isWarn ? " hl-warn-line" : ""}`}
    >
      {tokens.map((tok, i) => {
        if (!tok || /^\s+$/.test(tok)) {
          return <span key={i}>{tok}</span>;
        }
        if (!seenIp) {
          seenIp = true;
          const validIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(tok) || tok.includes(":");
          return (
            <span key={i} className={validIp ? "hl-ip" : "hl-bad"}>
              {tok}
            </span>
          );
        }
        const norm = tok.toLowerCase().replace(/\.$/, "");
        const isConflict = conflictDomains.has(norm);
        return (
          <span
            key={i}
            className={isConflict ? "hl-conflict" : "hl-host"}
          >
            {tok}
          </span>
        );
      })}
      {commentPart && <span className="hl-comment">{commentPart}</span>}
    </span>
  );
}

function countValidEntries(content: string): number {
  let count = 0;
  for (const raw of content.split(/\r?\n/)) {
    const body = raw.split("#")[0].trim();
    if (!body) continue;
    const toks = body.split(/\s+/);
    if (toks.length >= 2) {
      count += toks.length - 1;
    }
  }
  return count;
}

export function HostsView({
  dict,
  lang,
  env,
  state,
  initialSelectGroupId,
  onRefresh,
  onSaveGroup,
  onDeleteGroup,
  onReorderGroups,
  onSyncRemote,
  onApplySystem,
  onRestoreOriginal,
  onResumeHostsAfterProxy,
  onCopied,
}: HostsViewProps) {
  const [selected, setSelected] = useState<SelectionKey>(
    initialSelectGroupId || state?.groups[0]?.id || "__merged__"
  );
  const [draftName, setDraftName] = useState("");
  const [draftContent, setDraftContent] = useState("");
  const [draftRemoteUrl, setDraftRemoteUrl] = useState("");
  const [draftInterval, setDraftInterval] = useState<number>(12);
  const [draftNote, setDraftNote] = useState("");
  const [hasUnsavedDraft, setHasUnsavedDraft] = useState(false);

  const [issues, setIssues] = useState<HostsSyntaxIssue[]>([]);
  const [syncingId, setSyncingId] = useState<string | null>(null);
  const [applying, setApplying] = useState(false);
  const [confirmRestore, setConfirmRestore] = useState(false);

  const [showNewForm, setShowNewForm] = useState(false);
  const [newKind, setNewKind] = useState<HostsGroupKind>("local");
  const [newName, setNewName] = useState("");
  const [newUrl, setNewUrl] = useState("");
  const [newInterval, setNewInterval] = useState<number>(12);

  const preRef = useRef<HTMLPreElement>(null);
  const gutterRef = useRef<HTMLDivElement>(null);
  const isAdmin = env?.isAdmin ?? true;

  useEffect(() => {
    if (initialSelectGroupId) {
      setSelected(initialSelectGroupId);
    }
  }, [initialSelectGroupId]);

  const activeGroup = useMemo(() => {
    if (!state || selected === "__system__" || selected === "__merged__") {
      return null;
    }
    return state.groups.find((g) => g.id === selected) ?? null;
  }, [state, selected]);

  // Keep selected valid when groups change
  useEffect(() => {
    if (!state) return;
    if (
      selected !== "__system__" &&
      selected !== "__merged__" &&
      !state.groups.some((g) => g.id === selected)
    ) {
      setSelected(state.groups[0]?.id ?? "__merged__");
    }
  }, [state, selected]);

  // Populate editor draft when switching selected group
  useEffect(() => {
    if (!activeGroup) {
      setHasUnsavedDraft(false);
      setIssues([]);
      return;
    }
    setDraftName(activeGroup.name);
    setDraftContent(activeGroup.content);
    setDraftRemoteUrl(activeGroup.remoteUrl ?? "");
    setDraftInterval(activeGroup.updateIntervalHours || 0);
    setDraftNote(activeGroup.note ?? "");
    setHasUnsavedDraft(false);
  }, [activeGroup?.id, activeGroup?.content, activeGroup?.lastSyncedAt]);

  // Debounced Rust-backed syntax validation for active editor text
  useEffect(() => {
    if (!activeGroup) return;
    const timer = window.setTimeout(() => {
      void api.validateHostsText(draftContent).then(setIssues);
    }, 180);
    return () => window.clearTimeout(timer);
  }, [activeGroup, draftContent]);

  const conflictDomains = useMemo(() => {
    const set = new Set<string>();
    if (!state) return set;
    for (const c of state.conflicts) {
      set.add(c.domain.toLowerCase());
    }
    return set;
  }, [state]);

  const groupConflictMap = useMemo(() => {
    const map = new Map<string, HostsConflict[]>();
    if (!state) return map;
    for (const c of state.conflicts) {
      for (const cand of c.candidates) {
        const arr = map.get(cand.groupId) ?? [];
        arr.push(c);
        map.set(cand.groupId, arr);
      }
    }
    return map;
  }, [state]);

  const errorLines = useMemo(
    () =>
      new Set(
        issues.filter((i) => i.severity === "error").map((i) => i.line)
      ),
    [issues]
  );

  const warnLines = useMemo(
    () =>
      new Set(
        issues.filter((i) => i.severity === "warning").map((i) => i.line)
      ),
    [issues]
  );

  const handleSaveDraft = async (alsoApply: boolean) => {
    if (!activeGroup) return;
    setApplying(true);
    try {
      const updated = await onSaveGroup({
        ...activeGroup,
        name: draftName.trim() || activeGroup.name,
        content: draftContent,
        remoteUrl:
          activeGroup.kind === "remote" ? draftRemoteUrl.trim() || null : null,
        updateIntervalHours:
          activeGroup.kind === "remote" ? draftInterval : 0,
        note: draftNote.trim(),
      });
      setHasUnsavedDraft(false);
      if (alsoApply && updated) {
        await onApplySystem();
      }
    } finally {
      setApplying(false);
    }
  };

  const handleCreateGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim()) return;
    if (newKind === "remote" && !newUrl.trim()) return;
    setApplying(true);
    try {
      const updated = await onSaveGroup({
        id: "",
        name: newName.trim(),
        kind: newKind,
        enabled: true,
        priority: 0,
        content:
          newKind === "local"
            ? "# 在此添加本地 Hosts 映射，格式：IP 域名\n# 127.0.0.1 demo.local.test\n"
            : "",
        remoteUrl: newKind === "remote" ? newUrl.trim() : null,
        updateIntervalHours: newKind === "remote" ? newInterval : 0,
        etag: null,
        lastModified: null,
        lastSyncedAt: null,
        lastSyncStatus: null,
        lastSyncError: null,
        note: "",
      });
      setShowNewForm(false);
      setNewName("");
      setNewUrl("");
      if (updated && updated.groups.length > 0) {
        const created = updated.groups[updated.groups.length - 1];
        setSelected(created.id);
        if (created.kind === "remote") {
          setSyncingId(created.id);
          try {
            await onSyncRemote(created.id);
          } finally {
            setSyncingId(null);
          }
        }
      }
    } finally {
      setApplying(false);
    }
  };

  const handleMovePriority = async (groupId: string, delta: -1 | 1) => {
    if (!state) return;
    const ids = state.groups.map((g) => g.id);
    const idx = ids.indexOf(groupId);
    const target = idx + delta;
    if (idx < 0 || target < 0 || target >= ids.length) return;
    [ids[idx], ids[target]] = [ids[target], ids[idx]];
    await onReorderGroups(ids);
  };

  const syncScroll = (e: React.UIEvent<HTMLTextAreaElement>) => {
    const { scrollTop, scrollLeft } = e.currentTarget;
    if (preRef.current) {
      preRef.current.scrollTop = scrollTop;
      preRef.current.scrollLeft = scrollLeft;
    }
    if (gutterRef.current) {
      gutterRef.current.scrollTop = scrollTop;
    }
  };

  const readOnlyContent =
    selected === "__system__"
      ? state?.systemUnmanagedContent ?? ""
      : selected === "__merged__"
      ? state?.mergedPreview ?? ""
      : activeGroup?.content ?? "";

  const displayLines = (
    activeGroup?.kind === "local" ? draftContent : readOnlyContent
  ).split(/\r?\n/);

  return (
    <div className="sheet-inner">
      {/* Page Title & Primary Controls */}
      <div className="page-header">
        <div className="page-title-block">
          <h1 className="page-title">Hosts 分组工作台</h1>
          <p className="page-subtitle">
            {state
              ? `托管生效 ${state.activeEntryCount} 条映射 · 系统原生段 ${state.systemUnmanagedEntryCount} 条 · ${
                  state.hasOriginalBackup
                    ? "已保留原始备份 hosts.rustdns.orig"
                    : "首次写入将自动创建原始备份"
                }`
              : "正在读取系统 Hosts 状态…"}
          </p>
        </div>
        <div className="page-actions">
          {confirmRestore ? (
            <button
              type="button"
              className="btn btn-danger"
              disabled={applying}
              onClick={async () => {
                setConfirmRestore(false);
                setApplying(true);
                try {
                  await onRestoreOriginal();
                } finally {
                  setApplying(false);
                }
              }}
            >
              {!isAdmin && <Shield size={12} />}
              <span>确认还原原始 Hosts？</span>
            </button>
          ) : (
            <button
              type="button"
              className="btn"
              disabled={applying}
              onClick={() => {
                setConfirmRestore(true);
                window.setTimeout(() => setConfirmRestore(false), 4500);
              }}
              title="从 hosts.rustdns.orig 还原并移除 RustDNS 托管段落"
            >
              <RotateCcw size={13} />
              <span>还原原始 Hosts</span>
            </button>
          )}

          <button
            type="button"
            className="btn"
            onClick={() => {
              setNewKind("local");
              setShowNewForm((v) => !v);
            }}
          >
            <Plus size={14} />
            <span>新建分组</span>
          </button>

          <button
            type="button"
            className="btn btn-primary"
            disabled={applying}
            onClick={async () => {
              if (hasUnsavedDraft && activeGroup) {
                await handleSaveDraft(true);
              } else {
                setApplying(true);
                try {
                  await onApplySystem();
                } finally {
                  setApplying(false);
                }
              }
            }}
          >
            {!isAdmin && <Shield size={12} className="uac-shield-inv" />}
            <Save size={13} />
            <span>
              {state?.isDirty || hasUnsavedDraft
                ? "写入系统 Hosts *"
                : "写入系统 Hosts"}
            </span>
          </button>
        </div>
      </div>

      {/* v3.4 Proxy Coexistence Hosts Suspended Notice */}
      {state?.suspendedByProxy && (
        <div className="coexist-hosts-banner" role="status">
          <div className="coexist-hosts-banner-text">
            <strong>
              受管 Hosts 已由代理共存策略自动暂停（系统 Hosts 当前已恢复默认，保留 Docker/WSL 原生段）
            </strong>
            <span>
              原因：{state.suspendedReason ?? "检测到外部代理或 TUN 活跃"} · 您的分组勾选与编辑内容均完整保留，关闭代理后将自动还原。
            </span>
          </div>
          {onResumeHostsAfterProxy && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => void onResumeHostsAfterProxy()}
            >
              {!isAdmin && <Shield size={12} className="uac-shield" />}
              <span>强制立即恢复托管 Hosts</span>
            </button>
          )}
        </div>
      )}

      {/* Inline New Group Creator */}
      {showNewForm && (
        <form className="panel" onSubmit={handleCreateGroup}>
          <div className="panel-head">
            <div>
              <h2 className="panel-title">新建 Hosts 分组</h2>
              <div className="panel-sub">
                支持本地规则分组（语法高亮与实时校验）或远程订阅分组（ETag 增量同步 + 失败保留缓存）
              </div>
            </div>
          </div>

          <div className="form-grid-2">
            <div className="field">
              <label htmlFor="new-hosts-kind">分组类型</label>
              <select
                id="new-hosts-kind"
                value={newKind}
                onChange={(e) => setNewKind(e.target.value as HostsGroupKind)}
              >
                <option value="local">本地编辑分组 (Local)</option>
                <option value="remote">远程订阅分组 (Remote URL)</option>
              </select>
            </div>

            <div className="field">
              <label htmlFor="new-hosts-name">分组名称</label>
              <input
                id="new-hosts-name"
                required
                placeholder={
                  newKind === "local"
                    ? "例如：Local Dev / 生产灰度"
                    : "例如：GitHub Accelerate / 广告过滤"
                }
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
              />
            </div>

            {newKind === "remote" && (
              <>
                <div className="field">
                  <label htmlFor="new-hosts-url">远程订阅 URL</label>
                  <input
                    id="new-hosts-url"
                    required
                    className="mono"
                    placeholder="https://raw.hellogithub.com/hosts"
                    value={newUrl}
                    onChange={(e) => setNewUrl(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="new-hosts-interval">定时自动刷新周期</label>
                  <select
                    id="new-hosts-interval"
                    value={newInterval}
                    onChange={(e) => setNewInterval(Number(e.target.value))}
                  >
                    <option value={0}>仅手动拉取</option>
                    <option value={6}>每 6 小时自动检查 (ETag)</option>
                    <option value={12}>每 12 小时自动检查 (ETag)</option>
                    <option value={24}>每 24 小时自动检查 (ETag)</option>
                  </select>
                </div>
              </>
            )}
          </div>

          <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
            <button
              type="button"
              className="btn"
              onClick={() => setShowNewForm(false)}
            >
              {dict.cancel}
            </button>
            <button type="submit" className="btn btn-primary" disabled={applying}>
              创建分组
            </button>
          </div>
        </form>
      )}

      {/* Cross-Group Domain Conflict Alert Panel */}
      {state && state.conflicts.length > 0 && (
        <section className="hosts-conflict-card" aria-label="Hosts 域名冲突警告">
          <div className="hosts-conflict-head">
            <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
              <AlertTriangle size={15} />
              <strong>
                检测到 {state.conflicts.length} 个域名存在多分组冲突（按优先级从高到低，首条命中生效）
              </strong>
            </span>
            <span className="panel-sub">
              调整左侧分组上下顺序即可改变生效优先级
            </span>
          </div>
          <div className="hosts-conflict-list">
            {state.conflicts.map((c) => (
              <div key={c.domain} className="hosts-conflict-row">
                <Copyable
                  value={c.domain}
                  className="mono hosts-conflict-domain"
                  onCopied={onCopied}
                  titlePrefix={dict.clickToCopy}
                />
                <div className="hosts-conflict-chain">
                  {c.candidates.map((cand, idx) => (
                    <button
                      key={`${cand.groupId}-${cand.ip}-${idx}`}
                      type="button"
                      className={`pill ${
                        cand.isWinner ? "pill-positive" : "pill-negative"
                      } hosts-conflict-pill`}
                      onClick={() => setSelected(cand.groupId)}
                      title={`点击定位到「${cand.groupName}」第 ${cand.line} 行`}
                    >
                      {cand.isWinner ? "最终生效" : "被覆盖"} · {cand.groupName} →{" "}
                      <span className="mono">{cand.ip}</span>
                    </button>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Two-Pane Workbench: Left Group Rail + Right Syntax-Highlighted Editor */}
      <div className="hosts-workbench">
        {/* Left Rail */}
        <aside className="hosts-rail" aria-label="Hosts 分组列表">
          <div className="hosts-rail-section">
            <div className="hosts-rail-label">系统与合并视图</div>
            <button
              type="button"
              className={`hosts-rail-item${selected === "__system__" ? " active" : ""}`}
              onClick={() => setSelected("__system__")}
            >
              <div className="hosts-rail-item-top">
                <span className="hosts-rail-name">
                  <Lock size={12} style={{ opacity: 0.7 }} />
                  <span>系统原生段 (非托管)</span>
                </span>
                <span className="mono num panel-sub">
                  {state?.systemUnmanagedEntryCount ?? 0}
                </span>
              </div>
              <div className="hosts-rail-sub">
                保留 Docker Desktop / WSL 等第三方段落
              </div>
            </button>

            <button
              type="button"
              className={`hosts-rail-item${selected === "__merged__" ? " active" : ""}`}
              onClick={() => setSelected("__merged__")}
            >
              <div className="hosts-rail-item-top">
                <span className="hosts-rail-name">
                  <FileCode2 size={12} style={{ opacity: 0.7 }} />
                  <span>最终合并预览</span>
                </span>
                {state?.isDirty ? (
                  <span className="pill pill-warning">待写入</span>
                ) : (
                  <span className="pill pill-positive">已同步</span>
                )}
              </div>
              <div className="hosts-rail-sub mono">
                {state?.hostsPath ?? "C:\\Windows\\System32\\drivers\\etc\\hosts"}
              </div>
            </button>
          </div>

          <div className="hosts-rail-section" style={{ flex: 1 }}>
            <div className="hosts-rail-label">
              <span>托管分组（优先级 高 → 低）</span>
              <span className="mono num">{state?.groups.length ?? 0}</span>
            </div>

            <div className="hosts-group-list">
              {(state?.groups ?? []).map((g, idx) => {
                const entryCount = countValidEntries(g.content);
                const hasConf = (groupConflictMap.get(g.id)?.length ?? 0) > 0;
                const isSel = selected === g.id;
                return (
                  <div
                    key={g.id}
                    className={`hosts-rail-item${isSel ? " active" : ""}${
                      hasConf && g.enabled ? " has-conflict" : ""
                    }`}
                    onClick={() => setSelected(g.id)}
                    role="button"
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") setSelected(g.id);
                    }}
                  >
                    <div className="hosts-rail-item-top">
                      <span className="hosts-rail-name">
                        <span className="mono num hosts-prio-tag">
                          #{idx + 1}
                        </span>
                        <span className="hosts-rail-title">{g.name}</span>
                      </span>
                      <button
                        type="button"
                        role="switch"
                        className="toggle"
                        aria-label={`启用分组 ${g.name}`}
                        aria-checked={g.enabled}
                        onClick={(e) => {
                          e.stopPropagation();
                          void onSaveGroup({ ...g, enabled: !g.enabled });
                        }}
                      />
                    </div>

                    <div className="hosts-rail-item-foot">
                      <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                        <span
                          className={`pill ${
                            g.kind === "remote" ? "pill-accent" : "pill-neutral"
                          }`}
                        >
                          {g.kind === "remote" ? "订阅" : "本地"}
                        </span>
                        <span className="mono num panel-sub">
                          {entryCount} 条
                        </span>
                        {hasConf && g.enabled && (
                          <span className="pill pill-negative">冲突</span>
                        )}
                      </div>

                      <div
                        className="hosts-reorder-btns"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <button
                          type="button"
                          className="hosts-mini-btn"
                          disabled={idx === 0}
                          title="提高优先级（向上移动）"
                          aria-label="提高优先级"
                          onClick={() => void handleMovePriority(g.id, -1)}
                        >
                          <ArrowUp size={11} />
                        </button>
                        <button
                          type="button"
                          className="hosts-mini-btn"
                          disabled={idx === (state?.groups.length ?? 1) - 1}
                          title="降低优先级（向下移动）"
                          aria-label="降低优先级"
                          onClick={() => void handleMovePriority(g.id, 1)}
                        >
                          <ArrowDown size={11} />
                        </button>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="hosts-rail-footer">
            <button
              type="button"
              className="btn btn-sm"
              style={{ flex: 1 }}
              onClick={() => {
                setNewKind("local");
                setShowNewForm(true);
              }}
            >
              <Plus size={12} />
              <span>本地分组</span>
            </button>
            <button
              type="button"
              className="btn btn-sm"
              style={{ flex: 1 }}
              onClick={() => {
                setNewKind("remote");
                setShowNewForm(true);
              }}
            >
              <Globe size={12} />
              <span>远程订阅</span>
            </button>
          </div>
        </aside>

        {/* Right Editor / Inspector Pane */}
        <section className="panel hosts-editor-pane" aria-label="Hosts 规则编辑与预览">
          {selected === "__system__" || selected === "__merged__" ? (
            <>
              <div className="panel-head">
                <div>
                  <h2 className="panel-title">
                    {selected === "__system__"
                      ? "系统原生 Hosts 段落（只读保护）"
                      : "最终写入系统 Hosts 合并预览"}
                  </h2>
                  <div className="panel-sub mono">
                    {selected === "__system__"
                      ? `永久备份路径：${state?.backupPath ?? "hosts.rustdns.orig"}`
                      : state?.hostsPath ?? "C:\\Windows\\System32\\drivers\\etc\\hosts"}
                  </div>
                </div>
                <div style={{ display: "flex", gap: 6 }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      void navigator.clipboard.writeText(readOnlyContent);
                      onCopied(
                        selected === "__system__"
                          ? "系统原生 Hosts 内容"
                          : "合并后的 Hosts 内容"
                      );
                    }}
                  >
                    <ClipboardCopy size={12} />
                    <span>复制内容</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => void onRefresh()}
                  >
                    <span>刷新读取</span>
                  </button>
                </div>
              </div>

              <div className="hosts-code-shell readonly">
                <div className="hosts-gutter mono num" aria-hidden="true">
                  {displayLines.map((_, i) => (
                    <div key={i} className="hosts-gutter-ln">
                      {i + 1}
                    </div>
                  ))}
                </div>
                <pre className="hosts-code-pre mono">
                  {displayLines.map((line, i) => (
                    <div key={i}>
                      {renderHighlightedLine(
                        line,
                        i + 1,
                        conflictDomains,
                        new Set(),
                        new Set()
                      )}
                    </div>
                  ))}
                </pre>
              </div>
            </>
          ) : activeGroup ? (
            <>
              <div className="panel-head">
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div className="hosts-editor-title-row">
                    <input
                      className="hosts-title-input"
                      value={draftName}
                      aria-label="分组名称"
                      onChange={(e) => {
                        setDraftName(e.target.value);
                        setHasUnsavedDraft(true);
                      }}
                    />
                    <span
                      className={`pill ${
                        activeGroup.kind === "remote"
                          ? "pill-accent"
                          : "pill-neutral"
                      }`}
                    >
                      {activeGroup.kind === "remote" ? "远程订阅" : "本地分组"}
                    </span>
                    <span className="pill pill-neutral mono num">
                      优先级 {activeGroup.priority}
                    </span>
                  </div>
                </div>

                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  {activeGroup.kind === "remote" && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={syncingId === activeGroup.id}
                      onClick={async () => {
                        if (hasUnsavedDraft) {
                          await handleSaveDraft(false);
                        }
                        setSyncingId(activeGroup.id);
                        try {
                          await onSyncRemote(activeGroup.id);
                        } finally {
                          setSyncingId(null);
                        }
                      }}
                    >
                      {syncingId === activeGroup.id ? (
                        <Loader2 size={12} className="spin" />
                      ) : (
                        <CloudDownload size={12} />
                      )}
                      <span>立即拉取</span>
                    </button>
                  )}

                  <button
                    type="button"
                    className="btn btn-sm btn-danger"
                    title="删除此分组"
                    onClick={() => void onDeleteGroup(activeGroup.id)}
                  >
                    <Trash2 size={12} />
                    <span>删除</span>
                  </button>
                </div>
              </div>

              {/* Remote Subscription Controls & ETag Status */}
              {activeGroup.kind === "remote" && (
                <div className="hosts-remote-meta">
                  <div className="form-grid-2">
                    <div className="field">
                      <label htmlFor="edit-remote-url">订阅源 URL</label>
                      <input
                        id="edit-remote-url"
                        className="mono"
                        value={draftRemoteUrl}
                        onChange={(e) => {
                          setDraftRemoteUrl(e.target.value);
                          setHasUnsavedDraft(true);
                        }}
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="edit-remote-interval">自动拉取周期</label>
                      <select
                        id="edit-remote-interval"
                        value={draftInterval}
                        onChange={(e) => {
                          setDraftInterval(Number(e.target.value));
                          setHasUnsavedDraft(true);
                        }}
                      >
                        <option value={0}>仅手动拉取</option>
                        <option value={6}>每 6 小时 (ETag 增量)</option>
                        <option value={12}>每 12 小时 (ETag 增量)</option>
                        <option value={24}>每 24 小时 (ETag 增量)</option>
                      </select>
                    </div>
                  </div>

                  <div className="hosts-sync-status-row">
                    <span
                      className={`pill ${
                        activeGroup.lastSyncStatus === "error"
                          ? "pill-negative"
                          : activeGroup.lastSyncStatus === "ok" ||
                            activeGroup.lastSyncStatus === "not_modified"
                          ? "pill-positive"
                          : "pill-neutral"
                      }`}
                    >
                      {activeGroup.lastSyncStatus === "ok"
                        ? "已拉取最新内容"
                        : activeGroup.lastSyncStatus === "not_modified"
                        ? "HTTP 304 · 缓存已是最新"
                        : activeGroup.lastSyncStatus === "error"
                        ? "拉取失败 · 已保留上次缓存"
                        : "尚未拉取"}
                    </span>
                    {activeGroup.lastSyncedAt && (
                      <span className="panel-sub">
                        上次同步：{formatRelativeTime(activeGroup.lastSyncedAt, lang)}
                      </span>
                    )}
                    {activeGroup.etag && (
                      <span className="panel-sub mono" title="ETag 增量校验标识">
                        ETag {activeGroup.etag}
                      </span>
                    )}
                  </div>
                  {activeGroup.lastSyncError && (
                    <div className="notice-bar warning">
                      <span>{activeGroup.lastSyncError}</span>
                    </div>
                  )}
                </div>
              )}

              {/* Syntax-Highlighted Hosts Code Editor / Viewer */}
              <div
                className={`hosts-code-shell${
                  activeGroup.kind === "remote" ? " readonly" : ""
                }`}
              >
                <div
                  className="hosts-gutter mono num"
                  ref={gutterRef}
                  aria-hidden="true"
                >
                  {displayLines.map((_, i) => {
                    const ln = i + 1;
                    const isErr = errorLines.has(ln);
                    const isWarn = warnLines.has(ln);
                    return (
                      <div
                        key={i}
                        className={`hosts-gutter-ln${
                          isErr ? " err" : isWarn ? " warn" : ""
                        }`}
                      >
                        {ln}
                      </div>
                    );
                  })}
                </div>

                <div className="hosts-code-stage">
                  <pre
                    className="hosts-code-pre mono"
                    ref={preRef}
                    aria-hidden={activeGroup.kind === "local"}
                  >
                    {displayLines.map((line, i) => (
                      <div key={i}>
                        {renderHighlightedLine(
                          line,
                          i + 1,
                          conflictDomains,
                          errorLines,
                          warnLines
                        )}
                      </div>
                    ))}
                  </pre>

                  {activeGroup.kind === "local" && (
                    <textarea
                      className="hosts-code-textarea mono"
                      spellCheck={false}
                      autoCapitalize="off"
                      autoCorrect="off"
                      aria-label="Hosts 规则代码编辑器"
                      value={draftContent}
                      onScroll={syncScroll}
                      onChange={(e) => {
                        setDraftContent(e.target.value);
                        setHasUnsavedDraft(true);
                      }}
                    />
                  )}
                </div>
              </div>

              {/* Syntax Validation Summary & Save Footer */}
              {issues.length > 0 && (
                <div className="hosts-issues-box">
                  {issues.slice(0, 5).map((iss, idx) => (
                    <div
                      key={`${iss.line}-${idx}`}
                      className={`hosts-issue-row ${iss.severity}`}
                    >
                      <span className="mono num">第 {iss.line} 行</span>
                      <span>{iss.message}</span>
                    </div>
                  ))}
                  {issues.length > 5 && (
                    <div className="panel-sub">
                      另有 {issues.length - 5} 条语法提醒…
                    </div>
                  )}
                </div>
              )}

              <div className="hosts-editor-foot">
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  {issues.some((i) => i.severity === "error") ? (
                    <span className="pill pill-negative">
                      <AlertTriangle size={11} style={{ marginRight: 4 }} />
                      {issues.filter((i) => i.severity === "error").length} 处语法错误
                    </span>
                  ) : (
                    <span className="pill pill-positive">
                      <CheckCircle2 size={11} style={{ marginRight: 4 }} />
                      语法校验通过 · {countValidEntries(draftContent)} 条有效映射
                    </span>
                  )}
                  {hasUnsavedDraft && (
                    <span className="panel-sub">有未保存修改</span>
                  )}
                </div>

                <div style={{ display: "flex", gap: 8 }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={applying || !hasUnsavedDraft}
                    onClick={() => void handleSaveDraft(false)}
                  >
                    保存分组
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    disabled={applying}
                    onClick={() => void handleSaveDraft(true)}
                  >
                    {!isAdmin && <Shield size={11} className="uac-shield-inv" />}
                    <span>保存并写入系统</span>
                  </button>
                </div>
              </div>
            </>
          ) : null}
        </section>
      </div>
    </div>
  );
}
