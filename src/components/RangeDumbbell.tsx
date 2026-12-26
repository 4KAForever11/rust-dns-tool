interface RangeDumbbellProps {
  minMs: number;
  avgMs: number;
  maxMs: number;
  jitterMs: number | null;
  scaleMax: number;
  tier: "fast" | "mid" | "slow";
}

export function RangeDumbbell({
  minMs,
  avgMs,
  maxMs,
  jitterMs,
  scaleMax,
  tier,
}: RangeDumbbellProps) {
  const safeScale = Math.max(scaleMax, maxMs, 20);
  const padL = 6;
  const padR = 106;
  const span = padR - padL;

  const toX = (ms: number) => {
    const ratio = Math.max(0, Math.min(1, ms / safeScale));
    return padL + ratio * span;
  };

  const xMin = toX(minMs);
  const xAvg = toX(avgMs);
  const xMax = toX(maxMs);
  const whiskerSpan = xMax - xMin;

  const tierColor =
    tier === "fast"
      ? "var(--tier-fast)"
      : tier === "mid"
      ? "var(--tier-mid)"
      : "var(--tier-slow)";

  const tip = `最小 ${minMs.toFixed(1)} ms · 均值 ${avgMs.toFixed(1)} ms · 最大 ${maxMs.toFixed(1)} ms${
    jitterMs !== null ? ` · 抖动 ±${jitterMs.toFixed(1)} ms` : ""
  }`;

  return (
    <div className="dumbbell-cell" title={tip}>
      <svg
        className="dumbbell-svg"
        viewBox="0 0 112 18"
        width="112"
        height="18"
        aria-label={tip}
      >
        <line
          x1={padL}
          y1="9"
          x2={padR}
          y2="9"
          stroke="var(--rule)"
          strokeWidth="2"
          strokeLinecap="round"
        />
        <line
          x1={xMin}
          y1="9"
          x2={Math.max(xMax, xMin + 1.5)}
          y2="9"
          stroke={tierColor}
          strokeOpacity="0.65"
          strokeWidth="2.5"
          strokeLinecap="round"
        />
        {whiskerSpan >= 5 && (
          <>
            <line
              x1={xMin}
              y1="5.5"
              x2={xMin}
              y2="12.5"
              stroke={tierColor}
              strokeOpacity="0.7"
              strokeWidth="1.25"
              strokeLinecap="round"
            />
            <line
              x1={xMax}
              y1="5.5"
              x2={xMax}
              y2="12.5"
              stroke={tierColor}
              strokeOpacity="0.7"
              strokeWidth="1.25"
              strokeLinecap="round"
            />
          </>
        )}
        <circle
          cx={xAvg}
          cy="9"
          r="3.6"
          fill={tierColor}
          stroke="var(--surface)"
          strokeWidth="1.2"
        />
      </svg>
      <div className="dumbbell-meta mono num">
        <span>
          {minMs.toFixed(1)}–{maxMs.toFixed(1)}
        </span>
        {jitterMs !== null && (
          <span className="dumbbell-jitter">±{jitterMs.toFixed(1)}</span>
        )}
      </div>
    </div>
  );
}
