import {
  AlertTriangle,
  CheckCircle2,
  Download,
  ExternalLink,
  Loader2,
  RotateCcw,
  Settings2,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../lib/api";
import type { Lang } from "../lib/i18n";
import type {
  AppSettings,
  DownloadedUpdateInfo,
  UpdateChannel,
  UpdateCheckResult,
  UpdateDownloadProgressEvent,
} from "../types/dns";
import "./update-modal.css";

const appIcon = new URL("../../src-tauri/icons/128x128.png", import.meta.url).href;
const DEFAULT_GH_PROXY = "https://gh-proxy.gdpicp.top/";

interface UpdateModalProps {
  checkResult: UpdateCheckResult | null;
  lang: Lang;
  settings: AppSettings;
  onClose: () => void;
  onSkipVersion: (version: string) => void;
  onOpenSettings: () => void;
  onToast: (kind: "ok" | "err" | "info", text: string) => void;
}

function formatBytes(bytes: number | null | undefined): string {
  if (!bytes || bytes <= 0) return "—";
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function UpdateModal({
  checkResult,
  lang,
  settings,
  onClose,
  onSkipVersion,
  onOpenSettings,
  onToast,
}: UpdateModalProps) {
  const isEn = lang === "en";
  const [stage, setStage] = useState<"idle" | "downloading" | "verifying" | "installing" | "error">("idle");
  const [progress, setProgress] = useState<UpdateDownloadProgressEvent | null>(null);
  const [downloaded, setDownloaded] = useState<DownloadedUpdateInfo | null>(null);
  const [errorText, setErrorText] = useState<string | null>(null);

  useEffect(() => {
    setStage("idle");
    setProgress(null);
    setDownloaded(null);
    setErrorText(null);
  }, [checkResult?.latestVersion]);

  useEffect(() => {
    if (!checkResult) return;
    let disposed = false;
    let unlisten: (() => void) | null = null;
    api
      .onUpdateDownloadProgress((evt) => {
        if (disposed) return;
        setProgress(evt);
        if (evt.stage === "verifying") {
          setStage("verifying");
        }
      })
      .then((fn) => {
        if (disposed) fn();
        else unlisten = fn;
      })
      .catch(() => {});
    return () => {
      disposed = true;
      if (unlisten) unlisten();
    };
  }, [checkResult]);

  useEffect(() => {
    if (!checkResult) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && stage === "idle") {
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [checkResult, stage, onClose]);

  if (!checkResult) return null;

  const busy = stage === "downloading" || stage === "verifying" || stage === "installing";

  const handleDownloadAndRestart = async () => {
    if (!checkResult.githubDownloadUrl) {
      void api.openExternalUrl(checkResult.htmlUrl);
      return;
    }
    setErrorText(null);

    try {
      let pkg = downloaded;
      if (!pkg) {
        setStage("downloading");
        setProgress({
          downloadedBytes: 0,
          totalBytes: checkResult.assetSize,
          percent: 0,
          routeUsed: checkResult.network.chosenRouteLabel,
          stage: "downloading",
        });
        const channel: UpdateChannel =
          settings.updateChannel === "beta" ? "beta" : "stable";
        pkg = await api.downloadAppUpdate(
          checkResult.githubDownloadUrl,
          checkResult.latestVersion,
          settings.updateRouteMode,
          settings.updateMirrorUrl || DEFAULT_GH_PROXY,
          channel,
        );
        setDownloaded(pkg);
      }

      setStage("installing");
      const outcome = await api.installAppUpdate(pkg.filePath);
      if (outcome.ok) {
        onToast("ok", outcome.message);
      } else {
        setStage("error");
        setErrorText(outcome.message);
        onToast("err", outcome.message);
      }
    } catch (e) {
      const msg = String(e);
      setStage("error");
      setErrorText(msg);
      onToast("err", isEn ? `Update failed: ${msg}` : `自动更新失败：${msg}`);
    }
  };

  return (
    <div
      className="update-modal-backdrop"
      role="presentation"
      onClick={() => {
        if (!busy) onClose();
      }}
    >
      <div
        className="update-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="update-modal-title"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="update-modal-head">
          <div className="update-modal-brand">
            <img src={appIcon} alt="RustDNS" className="update-modal-icon" />
            <div>
              <div className="update-modal-title-row">
                <Sparkles size={16} className="update-modal-sparkle" />
                <h2 id="update-modal-title">
                  {isEn ? "New RustDNS Update Available" : "发现 RustDNS 新版本"}
                </h2>
                {checkResult.isPrerelease && (
                  <span className="pill pill-warning mono">Beta</span>
                )}
              </div>
              <div className="update-modal-version-line mono num">
                <span>v{checkResult.currentVersion}</span>
                <span className="update-modal-arrow">→</span>
                <strong>v{checkResult.latestVersion}</strong>
                {checkResult.assetSize ? (
                  <span className="pill pill-neutral">
                    {formatBytes(checkResult.assetSize)}
                  </span>
                ) : null}
              </div>
            </div>
          </div>

          <button
            type="button"
            className="icon-btn"
            aria-label={isEn ? "Close" : "关闭"}
            disabled={busy}
            onClick={onClose}
          >
            <X size={16} />
          </button>
        </div>

        <div className="update-modal-route">
          <ShieldCheck size={15} />
          <div>
            <strong>{checkResult.network.chosenRouteLabel}</strong>
            <span>
              {isEn
                ? "Verified against GitHub official SHA-256 before atomic replacement; rolls back safely on any error."
                : "下载后与安装前均校验 GitHub 官方 SHA-256，校验通过后原子替换当前便携版并自动重启。"}
            </span>
          </div>
        </div>

        {checkResult.releaseNotes && (
          <div className="update-modal-notes-wrap">
            <div className="update-modal-notes-label">
              <span>{isEn ? "What's New" : "更新内容"}</span>
              <button
                type="button"
                className="link-action-btn"
                onClick={() => void api.openExternalUrl(checkResult.htmlUrl)}
              >
                <span>{isEn ? "View on GitHub" : "查看完整发行说明"}</span>
                <ExternalLink size={12} />
              </button>
            </div>
            <pre className="update-modal-notes">{checkResult.releaseNotes}</pre>
          </div>
        )}

        {(busy || downloaded) && (
          <div className="update-modal-progress">
            <div className="update-modal-progress-meta mono num">
              <span>
                {stage === "installing"
                  ? isEn
                    ? "Verified · Swapping binary & restarting…"
                    : "SHA-256 校验通过 · 正在替换并重启…"
                  : stage === "verifying"
                    ? isEn
                      ? "Verifying official SHA-256 checksum…"
                      : "正在核对 GitHub 官方 SHA-256 校验值…"
                    : progress?.routeUsed ||
                      (isEn ? "Downloading update package…" : "正在下载更新包…")}
              </span>
              {progress && (
                <span>
                  {formatBytes(progress.downloadedBytes)}
                  {progress.totalBytes
                    ? ` / ${formatBytes(progress.totalBytes)}`
                    : ""}
                  {progress.percent !== null
                    ? ` (${progress.percent.toFixed(0)}%)`
                    : ""}
                </span>
              )}
            </div>
            <div className="update-bar-track">
              <div
                className="update-bar-fill"
                style={{
                  width: `${
                    stage === "installing" || stage === "verifying"
                      ? 100
                      : Math.max(5, progress?.percent ?? 15)
                  }%`,
                }}
              />
            </div>
            {downloaded && stage !== "installing" && (
              <div className="update-modal-verified">
                <CheckCircle2 size={13} />
                <span className="mono">{downloaded.sha256OrNote}</span>
              </div>
            )}
          </div>
        )}

        {errorText && (
          <div className="update-modal-error" role="alert">
            <AlertTriangle size={15} />
            <span>{errorText}</span>
          </div>
        )}

        <div className="update-modal-footer">
          <div className="update-modal-footer-left">
            <button
              type="button"
              className="link-action-btn"
              disabled={busy}
              onClick={() => {
                onClose();
                onOpenSettings();
              }}
            >
              <Settings2 size={13} />
              <span>{isEn ? "Update Settings" : "线路与通道设置"}</span>
            </button>
            <button
              type="button"
              className="link-action-btn"
              disabled={busy}
              onClick={() => onSkipVersion(checkResult.latestVersion)}
            >
              {isEn ? "Skip This Version" : "跳过此版本"}
            </button>
          </div>

          <div className="update-modal-footer-right">
            <button
              type="button"
              className="btn"
              disabled={busy}
              onClick={onClose}
            >
              {isEn ? "Remind Later" : "稍后提醒"}
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy}
              onClick={() => void handleDownloadAndRestart()}
            >
              {busy ? (
                <Loader2 size={14} className="spin" />
              ) : downloaded ? (
                <RotateCcw size={14} />
              ) : (
                <Download size={14} />
              )}
              <span>
                {stage === "installing"
                  ? isEn
                    ? "Restarting…"
                    : "正在重启…"
                  : stage === "verifying"
                    ? isEn
                      ? "Verifying…"
                      : "校验中…"
                    : stage === "downloading"
                      ? isEn
                        ? "Downloading…"
                        : "正在下载…"
                      : downloaded
                        ? isEn
                          ? "Install & Restart Now"
                          : "立即替换并重启"
                        : isEn
                          ? "Download & Restart"
                          : "下载更新并重启"}
              </span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
