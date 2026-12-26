import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  RotateCcw,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { ConnectivityCheckResult } from "../types/dns";

export interface SafeApplySession {
  label: string;
  adapterName: string;
  snapshotId: string;
  targetIp: string | null;
  dohUrl: string | null;
}

interface SafeApplyBarProps {
  session: SafeApplySession | null;
  onVerify: (
    targetIp: string | null,
    dohUrl: string | null
  ) => Promise<ConnectivityCheckResult>;
  onKeep: () => void;
  onRollback: (reason: "user" | "timeout" | "probe_failed") => Promise<void>;
}

const COUNTDOWN_SECONDS = 15;

export function SafeApplyBar({
  session,
  onVerify,
  onKeep,
  onRollback,
}: SafeApplyBarProps) {
  const [phase, setPhase] = useState<"probing" | "confirming" | "rolling_back">(
    "probing"
  );
  const [probeResult, setProbeResult] = useState<ConnectivityCheckResult | null>(
    null
  );
  const [secondsLeft, setSecondsLeft] = useState<number>(COUNTDOWN_SECONDS);
  const handledRef = useRef(false);

  // Trigger real DNS connectivity probe whenever a new SafeApplySession starts
  useEffect(() => {
    if (!session) return;
    let cancelled = false;
    handledRef.current = false;
    setPhase("probing");
    setProbeResult(null);
    setSecondsLeft(COUNTDOWN_SECONDS);

    (async () => {
      try {
        const res = await onVerify(session.targetIp, session.dohUrl);
        if (cancelled || handledRef.current) return;
        setProbeResult(res);
        if (!res.ok) {
          handledRef.current = true;
          setPhase("rolling_back");
          await onRollback("probe_failed");
        } else {
          setPhase("confirming");
        }
      } catch {
        if (cancelled || handledRef.current) return;
        handledRef.current = true;
        setPhase("rolling_back");
        await onRollback("probe_failed");
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [session, onVerify, onRollback]);

  // 15-second auto-rollback countdown during confirming phase
  useEffect(() => {
    if (!session || phase !== "confirming") return;
    const timer = window.setInterval(() => {
      setSecondsLeft((prev) => {
        if (prev <= 1) {
          window.clearInterval(timer);
          if (!handledRef.current) {
            handledRef.current = true;
            setPhase("rolling_back");
            void onRollback("timeout");
          }
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [session, phase, onRollback]);

  if (!session) return null;

  const pct =
    phase === "confirming"
      ? Math.max(0, Math.min(100, (secondsLeft / COUNTDOWN_SECONDS) * 100))
      : 100;

  return (
    <div
      className={`safe-apply-bar phase-${phase}`}
      role="alertdialog"
      aria-live="assertive"
      aria-label="Safe Apply 连通性校验与确认"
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
                ? `正在校验新 DNS「${session.label}」的连通性…`
                : phase === "rolling_back"
                ? `正在自动回滚「${session.adapterName}」至切换前配置…`
                : `已切换至「${session.label}」· 连通性校验通过`}
            </span>
          </div>

          {phase === "confirming" && (
            <span className="safe-apply-timer mono num">
              {secondsLeft}s 后自动回滚
            </span>
          )}
        </div>

        {probeResult && (
          <div className="safe-apply-probes mono num">
            {probeResult.probes.map((p) => (
              <span
                key={p.domain}
                className={`probe-chip ${p.ok ? "ok" : "fail"}`}
                title={p.resolvedIp ?? p.error ?? ""}
              >
                {p.ok ? <CheckCircle2 size={11} /> : <XCircle size={11} />}
                <span>{p.domain.replace(/^www\./, "")}</span>
                {p.latencyMs !== null && (
                  <span className="probe-chip-ms">{p.latencyMs.toFixed(0)}ms</span>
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
            onClick={() => {
              if (handledRef.current) return;
              handledRef.current = true;
              setPhase("rolling_back");
              void onRollback("user");
            }}
          >
            <RotateCcw size={12} />
            <span>立即回滚</span>
          </button>

          {phase === "confirming" && (
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={() => {
                handledRef.current = true;
                onKeep();
              }}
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
