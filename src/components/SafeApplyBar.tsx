import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  RotateCcw,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import type { SafeApplyStateEvent } from "../types/dns";

interface SafeApplyBarProps {
  session: SafeApplyStateEvent | null;
  onKeep: (sessionId: string) => Promise<void>;
  onRollback: (sessionId: string) => Promise<void>;
}

/**
 * Pure reactive presenter for the Rust-owned Safe Apply state machine.
 * Countdown, 3-tier graded connectivity probe, crash recovery, and auto-rollback
 * all run authoritatively in `src-tauri/src/safe_apply.rs`.
 */
export function SafeApplyBar({
  session,
  onKeep,
  onRollback,
}: SafeApplyBarProps) {
  if (
    !session ||
    session.phase === "kept" ||
    session.phase === "rolled_back"
  ) {
    return null;
  }

  const { phase, secondsLeft, totalSeconds, probeResult } = session;
  const pct =
    phase === "confirming" && totalSeconds > 0
      ? Math.max(0, Math.min(100, (secondsLeft / totalSeconds) * 100))
      : 100;

  return (
    <div
      className={`safe-apply-bar phase-${phase}`}
      role="alertdialog"
      aria-live="assertive"
      aria-label="Safe Apply 后端三级连通性校验与确认"
    >
      <div className="safe-apply-progress">
        <div
          className="safe-apply-progress-fill"
          style={{ width: `${pct}%` }}
        />
      </div>

      <div className="safe-apply-body">
        <div className="safe-apply-head">
          <div className="safe-apply-title">
            {phase === "probing" ? (
              <Loader2 size={15} className="spin" />
            ) : phase === "rolling_back" ? (
              <AlertTriangle size={15} />
            ) : (
              <ShieldCheck size={15} />
            )}
            <span>
              {phase === "probing"
                ? `正在执行三级连通性校验「${session.label}」…`
                : phase === "rolling_back"
                ? `正在自动回滚「${session.adapterName}」至安全快照…`
                : probeResult?.grade === "degraded"
                ? `已切换至「${session.label}」· 基础可用（部分降级）`
                : `已切换至「${session.label}」· 三级校验通过`}
            </span>
            {session.wasLocalProxyRunning && (
              <span
                className="probe-chip ok"
                style={{ marginLeft: 6, fontSize: 11 }}
                title="旧本地 53 端口代理保持热备，确认保留后再释放；若回滚则无缝恢复"
              >
                旧代理热备中
              </span>
            )}
          </div>

          {phase === "confirming" && (
            <span className="safe-apply-timer mono num">
              {secondsLeft}s 后后端自动回滚
            </span>
          )}
        </div>

        {probeResult && (
          <div className="safe-apply-probes mono num">
            <span
              className={`probe-chip ${probeResult.directDnsOk ? "ok" : "fail"}`}
              title="Tier 1：目标 DNS 直连多域名解析（需 ≥ 2/3 通过）"
            >
              {probeResult.directDnsOk ? (
                <CheckCircle2 size={11} />
              ) : (
                <XCircle size={11} />
              )}
              <span>
                直连 {probeResult.passed}/{probeResult.total}
              </span>
            </span>

            <span
              className={`probe-chip ${
                probeResult.systemResolveOk ? "ok" : "fail"
              }`}
              title="Tier 2：Windows 系统实际解析器校验（IPv4/IPv6）"
            >
              {probeResult.systemResolveOk ? (
                <CheckCircle2 size={11} />
              ) : (
                <XCircle size={11} />
              )}
              <span>
                系统解析
                {probeResult.ipv6Ok
                  ? " v4/v6"
                  : probeResult.ipv4Ok
                  ? " v4"
                  : ""}
              </span>
            </span>

            <span
              className={`probe-chip ${probeResult.httpsOk ? "ok" : "fail"}`}
              title="Tier 3：目标 IP TCP:443 HTTPS 真实连通性校验"
            >
              {probeResult.httpsOk ? (
                <CheckCircle2 size={11} />
              ) : (
                <XCircle size={11} />
              )}
              <span>
                HTTPS
                {probeResult.httpsLatencyMs != null
                  ? ` ${probeResult.httpsLatencyMs.toFixed(0)}ms`
                  : ""}
              </span>
            </span>

            {probeResult.probes.map((p) => (
              <span
                key={p.domain}
                className={`probe-chip ${p.ok ? "ok" : "fail"}`}
                title={p.resolvedIp ?? p.error ?? ""}
              >
                {p.ok ? <CheckCircle2 size={11} /> : <XCircle size={11} />}
                <span>{p.domain.replace(/^www\./, "")}</span>
                {p.latencyMs !== null && (
                  <span className="probe-chip-ms">
                    {p.latencyMs.toFixed(0)}ms
                  </span>
                )}
              </span>
            ))}
          </div>
        )}

        <div className="safe-apply-actions">
          <button
            type="button"
            className="btn btn-sm btn-danger"
            disabled={phase === "rolling_back"}
            onClick={() => void onRollback(session.sessionId)}
          >
            <RotateCcw size={12} />
            <span>立即回滚</span>
          </button>

          {phase === "confirming" && (
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={() => void onKeep(session.sessionId)}
            >
              <ShieldCheck size={12} />
              <span>保留此配置</span>
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
