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
  const h = 34;
  const padY = 4;
  const usableH = h - padY * 2;
  const safeVals = values.length > 0 ? values : [0];
  const lastVal = safeVals[safeVals.length - 1] ?? 0;

  const toY = (v: number): number => {
    const clamped = Math.max(0, Math.min(max, Number.isFinite(v) ? v : 0));
    return Number((padY + usableH * (1 - clamped / max)).toFixed(2));
  };

  const coords =
    safeVals.length === 1
      ? [
          { x: 0, y: toY(lastVal) },
          { x: w, y: toY(lastVal) },
        ]
      : safeVals.map((v, i) => ({
          x: Number(((i / (safeVals.length - 1)) * w).toFixed(2)),
          y: toY(v),
        }));

  const points = coords.map((c) => `${c.x},${c.y}`).join(" ");
  const baselineY = h - 1;
  const areaPoints = `0,${baselineY} ${points} ${w},${baselineY}`;

  return (
    <svg
      class="sparkline-svg"
      viewBox={`0 0 ${w} ${h}`}
      preserveAspectRatio="none"
      role="img"
      aria-label={label}
    >
      <line
        x1="0"
        y1={h / 2}
        x2={w}
        y2={h / 2}
        class="spark-midline"
        vector-effect="non-scaling-stroke"
      />
      <line
        x1="0"
        y1={baselineY}
        x2={w}
        y2={baselineY}
        class="spark-baseline"
        vector-effect="non-scaling-stroke"
      />
      <polygon points={areaPoints} class={`spark-area spark-area-${tone}`} />
      <polyline
        points={points}
        class={`spark-line spark-${tone}`}
        vector-effect="non-scaling-stroke"
      />
    </svg>
  );
}

/**
 * Stacked horizontal standby election score breakdown bar using pure SVG geometry
 * with 1px visual separation between contiguous colored segments (Apple HIG Charts).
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

  const detailTitle = `${label} - F:${(widths[0] ?? 0).toFixed(1)} R:${(widths[1] ?? 0).toFixed(1)} U:${(widths[2] ?? 0).toFixed(1)} M:${(widths[3] ?? 0).toFixed(1)} S:${(widths[4] ?? 0).toFixed(1)}`;

  let cursor = 0;
  const segments: Array<{ key: string; x: number; w: number; cls: string }> = [];
  widths.forEach((w, idx) => {
    const segW = Number((w * norm).toFixed(2));
    if (segW > 0.2) {
      segments.push({
        key: classes[idx] ?? String(idx),
        x: Number(cursor.toFixed(2)),
        w: segW,
        cls: classes[idx] ?? "score-stab",
      });
    }
    cursor += segW;
  });

  return (
    <svg
      class="score-bar-svg"
      viewBox="0 0 100 8"
      preserveAspectRatio="none"
      role="img"
      aria-label={detailTitle}
    >
      <title>{detailTitle}</title>
      <rect x={0} y={0} width={100} height={8} class="score-track" />
      {segments.map((seg, i) => (
        <g key={seg.key}>
          <rect x={seg.x} y={0} width={seg.w} height={8} class={seg.cls} />
          {i > 0 ? (
            <rect x={seg.x} y={0} width={0.9} height={8} class="score-sep" />
          ) : null}
        </g>
      ))}
    </svg>
  );
}

export interface StorageSegment {
  key: string;
  bytes: number;
  className: string;
}

/**
 * Pure-SVG segmented storage composition bar with 1px separators (zero inline styles).
 */
export function StorageBreakdownBar({
  segments,
  totalBytes,
  label,
}: {
  segments: StorageSegment[];
  totalBytes: number;
  label: string;
}) {
  const denom = Math.max(1, totalBytes);
  let cursor = 0;
  const drawn: Array<{ key: string; x: number; w: number; cls: string }> = [];

  for (const seg of segments) {
    if (seg.bytes <= 0) continue;
    const rawW = (seg.bytes / denom) * 100;
    const clampedW = Math.min(100 - cursor, Math.max(rawW, 0.7));
    if (clampedW <= 0) continue;
    drawn.push({
      key: seg.key,
      x: Number(cursor.toFixed(2)),
      w: Number(clampedW.toFixed(2)),
      cls: seg.className,
    });
    cursor += clampedW;
  }

  return (
    <svg
      class="storage-bar-svg"
      viewBox="0 0 100 12"
      preserveAspectRatio="none"
      role="img"
      aria-label={label}
    >
      <title>{label}</title>
      <rect x={0} y={0} width={100} height={12} class="storage-free" />
      {drawn.map((seg, idx) => (
        <g key={seg.key}>
          <rect x={seg.x} y={0} width={seg.w} height={12} class={seg.cls} />
          {idx > 0 ? (
            <rect x={seg.x} y={0} width={0.7} height={12} class="storage-sep" />
          ) : null}
        </g>
      ))}
    </svg>
  );
}
