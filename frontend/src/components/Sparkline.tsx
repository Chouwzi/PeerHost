import type { StandbyScoreBreakdown } from "../api/types";

export type SparkTone = "accent" | "info" | "warn" | "ok";

export function Sparkline({
  values,
  tone,
  max = 100,
  label,
}: {
  values: number[];
  tone: SparkTone;
  max?: number;
  label: string;
}) {
  const w = 160;
  const h = 30;
  const padY = 3;
  const usableH = h - padY * 2;
  const safeVals = values.length > 0 ? values : [0];
  const lastVal = safeVals[safeVals.length - 1] ?? 0;

  const toY = (v: number): number => {
    const clamped = Math.max(0, Math.min(max, Number.isFinite(v) ? v : 0));
    return Number((padY + usableH * (1 - clamped / max)).toFixed(2));
  };

  const points =
    safeVals.length === 1
      ? `0,${toY(lastVal)} ${w},${toY(lastVal)}`
      : safeVals
          .map((v, i) => {
            const x = Number(((i / (safeVals.length - 1)) * w).toFixed(2));
            return `${x},${toY(v)}`;
          })
          .join(" ");

  return (
    <svg
      class="sparkline-svg"
      viewBox={`0 0 ${w} ${h}`}
      preserveAspectRatio="none"
      role="img"
      aria-label={label}
    >
      <line x1="0" y1={h / 2} x2={w} y2={h / 2} class="spark-midline" vector-effect="non-scaling-stroke" />
      <line x1="0" y1={h - 1} x2={w} y2={h - 1} class="spark-baseline" vector-effect="non-scaling-stroke" />
      <polyline points={points} class={`spark-line spark-${tone}`} vector-effect="non-scaling-stroke" />
    </svg>
  );
}

/**
 * Stacked horizontal standby election score breakdown bar using pure SVG geometry
 * (zero inline style attributes for strict style-src 'self' CSP).
 */
export function ScoreBreakdownBar({
  breakdown,
  label,
}: {
  breakdown: StandbyScoreBreakdown;
  label: string;
}) {
  const raw = [
    Math.max(0, breakdown.freshness || 0),
    Math.max(0, breakdown.rtt || 0),
    Math.max(0, breakdown.upload || 0),
    Math.max(0, breakdown.ram || 0),
    Math.max(0, breakdown.stability || 0),
  ];
  const sum = raw.reduce((a, b) => a + b, 0);
  // Support either 0..1 weighted sum (max 1.0) or 0..100 weighted sum (max 100)
  const scale = sum > 1.05 ? 1 : 100;
  const widths = raw.map((v) => Math.max(0, Math.min(100, v * scale)));
  const totalW = widths.reduce((a, b) => a + b, 0);
  const norm = totalW > 100 ? 100 / totalW : 1;

  const classes = [
    "score-fresh",
    "score-rtt",
    "score-up",
    "score-ram",
    "score-stab",
  ];

  let cursor = 0;
  const rects = widths.map((w, idx) => {
    const segW = Number((w * norm).toFixed(2));
    const x = Number(cursor.toFixed(2));
    cursor += segW;
    return (
      <rect
        key={classes[idx]}
        x={x}
        y={0}
        width={segW}
        height={8}
        class={classes[idx]}
      />
    );
  });

  return (
    <svg
      class="score-bar-svg"
      viewBox="0 0 100 8"
      preserveAspectRatio="none"
      role="img"
      aria-label={label}
    >
      <rect x={0} y={0} width={100} height={8} class="score-track" />
      {rects}
    </svg>
  );
}
