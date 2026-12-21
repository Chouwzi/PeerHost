import { useEffect, useMemo, useState } from "preact/hooks";
import type { SnapshotSummary, TelemetryPoint } from "../api/types";
import {
  computeSavingsRatio,
  formatBytes,
  formatClock,
  formatDateTime,
  formatPercent,
  formatRatio,
  formatShortClock,
} from "../lib/format";
import { useI18n } from "../lib/i18n";

type ResourceSeriesId = "cpu" | "ram" | "disk";

function useContainerWidth(minWidth: number, fallbackWidth: number) {
  const [node, setNode] = useState<HTMLDivElement | null>(null);
  const [width, setWidth] = useState(fallbackWidth);

  useEffect(() => {
    if (!node) return;

    const update = (next: number) => {
      const clamped = Math.max(minWidth, Math.round(next));
      setWidth((prev) => (Math.abs(prev - clamped) >= 4 ? clamped : prev));
    };

    const rect = node.getBoundingClientRect();
    if (rect.width > 0) update(rect.width);

    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.contentRect.width > 0) {
          update(entry.contentRect.width);
        }
      }
    });
    ro.observe(node);
    return () => ro.disconnect();
  }, [node, minWidth]);

  return { ref: setNode, width };
}

function statsOf(nums: number[]): { avg: number; peak: number } {
  if (nums.length === 0) return { avg: 0, peak: 0 };
  let sum = 0;
  let peak = 0;
  for (const n of nums) {
    sum += n;
    if (n > peak) peak = n;
  }
  return { avg: sum / nums.length, peak };
}

/**
 * Interactive multi-series pure-SVG VPS resource chart (CPU, RAM, Disk).
 * Follows Apple HIG Charts guidance:
 * - Fixed 0% / 50% / 100% reference ticks for bounded percentage metrics
 * - Distinct stroke patterns (solid / dashed / dotted) + color swatches
 * - Full-plot-area hover & keyboard ArrowLeft/ArrowRight scrubbing
 * - 1:1 ResizeObserver viewBox width so text & strokes stay crisp from mobile to 4K
 * - Zero inline style attributes (strict style-src 'self' CSP)
 */
export function ResourceTrendChart({ history }: { history: TelemetryPoint[] }) {
  const { t } = useI18n();
  const { ref: canvasRef, width: vbW } = useContainerWidth(520, 960);
  const [visible, setVisible] = useState<Record<ResourceSeriesId, boolean>>({
    cpu: true,
    ram: true,
    disk: true,
  });
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const toggleSeries = (id: ResourceSeriesId) => {
    setVisible((prev) => {
      const next = { ...prev, [id]: !prev[id] };
      if (!next.cpu && !next.ram && !next.disk) return prev;
      return next;
    });
  };

  const count = history.length;
  const activeIdx =
    count === 0 ? -1 : hoverIdx !== null && hoverIdx < count ? hoverIdx : count - 1;
  const activePt = activeIdx >= 0 ? history[activeIdx] : null;

  const cpuStats = useMemo(
    () => statsOf(history.map((p) => p.cpu_percent)),
    [history],
  );
  const ramStats = useMemo(
    () => statsOf(history.map((p) => p.ram_percent)),
    [history],
  );
  const diskStats = useMemo(
    () => statsOf(history.map((p) => p.disk_percent)),
    [history],
  );

  const vbH = 212;
  const padL = 40;
  const padR = 14;
  const padT = 12;
  const padB = 26;
  const plotW = vbW - padL - padR;
  const plotH = vbH - padT - padB;

  const xAt = (idx: number): number => {
    if (count <= 1) return padL + plotW;
    return Number((padL + (idx / (count - 1)) * plotW).toFixed(2));
  };

  const yAt = (pct: number): number => {
    const clamped = Math.max(0, Math.min(100, Number.isFinite(pct) ? pct : 0));
    return Number((padT + plotH * (1 - clamped / 100)).toFixed(2));
  };

  const buildPolyline = (getter: (p: TelemetryPoint) => number): string => {
    if (count === 0) return "";
    if (count === 1) {
      const y = yAt(getter(history[0]!));
      return `${padL},${y} ${padL + plotW},${y}`;
    }
    return history.map((p, i) => `${xAt(i)},${yAt(getter(p))}`).join(" ");
  };

  const buildArea = (getter: (p: TelemetryPoint) => number): string => {
    const line = buildPolyline(getter);
    if (!line) return "";
    const base = padT + plotH;
    return `${padL},${base} ${line} ${padL + plotW},${base}`;
  };

  const cpuLine = useMemo(() => buildPolyline((p) => p.cpu_percent), [history, vbW]);
  const ramLine = useMemo(() => buildPolyline((p) => p.ram_percent), [history, vbW]);
  const diskLine = useMemo(() => buildPolyline((p) => p.disk_percent), [history, vbW]);
  const cpuArea = useMemo(() => buildArea((p) => p.cpu_percent), [history, vbW]);

  const handlePointer = (e: MouseEvent) => {
    if (count <= 1) return;
    const svg = e.currentTarget as SVGSVGElement;
    const ctm = typeof svg.getScreenCTM === "function" ? svg.getScreenCTM() : null;
    let relX: number;
    if (ctm && ctm.a > 0) {
      relX = (e.clientX - ctm.e) / ctm.a;
    } else {
      const rect = svg.getBoundingClientRect();
      if (rect.width <= 0) return;
      relX = ((e.clientX - rect.left) / rect.width) * vbW;
    }
    const frac = Math.max(0, Math.min(1, (relX - padL) / plotW));
    setHoverIdx(Math.round(frac * (count - 1)));
  };

  const handleKeyDown = (e: KeyboardEvent) => {
    if (count <= 1) return;
    if (e.key === "ArrowLeft") {
      e.preventDefault();
      setHoverIdx((prev) => Math.max(0, (prev ?? count - 1) - 1));
    } else if (e.key === "ArrowRight") {
      e.preventDefault();
      setHoverIdx((prev) => Math.min(count - 1, (prev ?? count - 1) + 1));
    } else if (e.key === "Escape") {
      setHoverIdx(null);
    }
  };

  const ariaSummary = activePt
    ? `${t("resourceChartTitle")}: ${t("seriesCpu")} ${formatPercent(activePt.cpu_percent)} (${t("statPeak")} ${formatPercent(cpuStats.peak)}), ${t("seriesRam")} ${formatPercent(activePt.ram_percent)}, ${t("seriesDisk")} ${formatPercent(activePt.disk_percent)}`
    : t("chartWaiting");

  const midIdx = count > 2 ? Math.floor((count - 1) / 2) : -1;

  return (
    <section class="panel" aria-label={t("resourceChartTitle")}>
      <div class="panel-head">
        <div>
          <h2 class="panel-title">{t("resourceChartTitle")}</h2>
          <p class="panel-subtitle">{t("resourceChartSub")}</p>
        </div>
        <div class="toolbar-group">
          <button
            type="button"
            class={visible.cpu ? "chip chip-active" : "chip"}
            aria-pressed={visible.cpu}
            onClick={() => toggleSeries("cpu")}
          >
            <span class="legend-swatch swatch-cpu" aria-hidden="true" />
            <span>{t("seriesCpu")}</span>
          </button>
          <button
            type="button"
            class={visible.ram ? "chip chip-active" : "chip"}
            aria-pressed={visible.ram}
            onClick={() => toggleSeries("ram")}
          >
            <span class="legend-swatch swatch-ram-series" aria-hidden="true" />
            <span>{t("seriesRam")}</span>
          </button>
          <button
            type="button"
            class={visible.disk ? "chip chip-active" : "chip"}
            aria-pressed={visible.disk}
            onClick={() => toggleSeries("disk")}
          >
            <span class="legend-swatch swatch-disk-series" aria-hidden="true" />
            <span>{t("seriesDisk")}</span>
          </button>
        </div>
      </div>

      <div class="chart-body">
        {count === 0 ? (
          <div class="empty-state">
            <p class="empty-desc">{t("chartWaiting")}</p>
          </div>
        ) : (
          <>
            <div class="chart-readout">
              <div class="chart-readout-series">
                {visible.cpu ? (
                  <span class="chart-readout-item tnum">
                    <span class="legend-swatch swatch-cpu" aria-hidden="true" />
                    <span>{t("seriesCpu")}</span>
                    <span class="chart-readout-val">
                      {formatPercent(activePt?.cpu_percent)}
                    </span>
                    <span class="text-muted">
                      ({t("statAvg")} {formatPercent(cpuStats.avg)}, {t("statPeak")}{" "}
                      {formatPercent(cpuStats.peak)})
                    </span>
                  </span>
                ) : null}
                {visible.ram ? (
                  <span class="chart-readout-item tnum">
                    <span class="legend-swatch swatch-ram-series" aria-hidden="true" />
                    <span>{t("seriesRam")}</span>
                    <span class="chart-readout-val">
                      {formatPercent(activePt?.ram_percent)}
                    </span>
                    <span class="text-muted">
                      ({t("statPeak")} {formatPercent(ramStats.peak)})
                    </span>
                  </span>
                ) : null}
                {visible.disk ? (
                  <span class="chart-readout-item tnum">
                    <span class="legend-swatch swatch-disk-series" aria-hidden="true" />
                    <span>{t("seriesDisk")}</span>
                    <span class="chart-readout-val">
                      {formatPercent(activePt?.disk_percent)}
                    </span>
                    <span class="text-muted">
                      ({t("statPeak")} {formatPercent(diskStats.peak)})
                    </span>
                  </span>
                ) : null}
              </div>
              <span class="mono tnum text-muted">
                {formatClock(activePt?.ts)}
              </span>
            </div>

            <div
              ref={canvasRef}
              class="chart-canvas"
              tabIndex={0}
              onKeyDown={handleKeyDown}
              aria-label={ariaSummary}
            >
              <svg
                class="chart-svg"
                viewBox={`0 0 ${vbW} ${vbH}`}
                role="img"
                aria-label={ariaSummary}
                onMouseMove={handlePointer}
                onClick={handlePointer}
                onMouseLeave={() => setHoverIdx(null)}
              >
                {/* Fixed 0% / 50% / 100% Y-axis ticks & grid lines */}
                {[100, 50, 0].map((tick) => {
                  const y = yAt(tick);
                  return (
                    <g key={tick} aria-hidden="true">
                      <line
                        x1={padL}
                        y1={y}
                        x2={padL + plotW}
                        y2={y}
                        class={tick === 0 ? "chart-grid" : "chart-grid-dashed"}
                      />
                      <text
                        x={padL - 6}
                        y={y + 3.5}
                        text-anchor="end"
                        class="chart-axis-text"
                      >
                        {tick}%
                      </text>
                    </g>
                  );
                })}

                {/* X-axis timestamps */}
                <g aria-hidden="true">
                  <text
                    x={padL}
                    y={vbH - 5}
                    text-anchor="start"
                    class="chart-axis-text"
                  >
                    {formatShortClock(history[0]?.ts)}
                  </text>
                  {midIdx > 0 ? (
                    <text
                      x={xAt(midIdx)}
                      y={vbH - 5}
                      text-anchor="middle"
                      class="chart-axis-text"
                    >
                      {formatShortClock(history[midIdx]?.ts)}
                    </text>
                  ) : null}
                  {count > 1 ? (
                    <text
                      x={padL + plotW}
                      y={vbH - 5}
                      text-anchor="end"
                      class="chart-axis-text"
                    >
                      {formatShortClock(history[count - 1]?.ts)}
                    </text>
                  ) : null}
                </g>

                {/* Area tint for CPU when enabled */}
                {visible.cpu && cpuArea ? (
                  <polygon points={cpuArea} class="chart-area chart-area-cpu" />
                ) : null}

                {/* Series lines */}
                {visible.disk && diskLine ? (
                  <polyline points={diskLine} class="chart-line chart-line-disk" />
                ) : null}
                {visible.ram && ramLine ? (
                  <polyline points={ramLine} class="chart-line chart-line-ram" />
                ) : null}
                {visible.cpu && cpuLine ? (
                  <polyline points={cpuLine} class="chart-line chart-line-cpu" />
                ) : null}

                {/* Interactive scrub crosshair & points */}
                {activePt && activeIdx >= 0 ? (
                  <g aria-hidden="true">
                    <line
                      x1={xAt(activeIdx)}
                      y1={padT}
                      x2={xAt(activeIdx)}
                      y2={padT + plotH}
                      class="chart-crosshair"
                    />
                    {visible.disk ? (
                      <circle
                        cx={xAt(activeIdx)}
                        cy={yAt(activePt.disk_percent)}
                        r={3.5}
                        class="chart-dot-disk"
                      />
                    ) : null}
                    {visible.ram ? (
                      <circle
                        cx={xAt(activeIdx)}
                        cy={yAt(activePt.ram_percent)}
                        r={3.5}
                        class="chart-dot-ram"
                      />
                    ) : null}
                    {visible.cpu ? (
                      <circle
                        cx={xAt(activeIdx)}
                        cy={yAt(activePt.cpu_percent)}
                        r={4}
                        class="chart-dot-cpu"
                      />
                    ) : null}
                  </g>
                ) : null}
              </svg>
            </div>

            <div class="chart-foot">
              <span>{t("chartScrubHint")}</span>
              <span class="tnum">
                {count} {t("chartSamples")}
              </span>
            </div>
          </>
        )}
      </div>
    </section>
  );
}

/**
 * Interactive pure-SVG bar chart comparing uploaded delta bytes vs full raw world
 * size across the latest 20 snapshots.
 */
export function SnapshotTransferChart({
  snapshots,
}: {
  snapshots: SnapshotSummary[];
}) {
  const { t } = useI18n();
  const { ref: canvasRef, width: vbW } = useContainerWidth(520, 960);
  const series = useMemo(() => [...snapshots].slice(0, 20).reverse(), [snapshots]);
  const [selectedIdx, setSelectedIdx] = useState<number | null>(null);

  if (series.length === 0) return null;

  const activeIdx =
    selectedIdx !== null && selectedIdx < series.length
      ? selectedIdx
      : series.length - 1;
  const activeSnap = series[activeIdx]!;

  const maxBytes = Math.max(
    1,
    ...series.map((s) =>
      Math.max(s.raw_bytes_equivalent || s.total_raw_bytes || 0, s.uploaded_bytes || 0),
    ),
  );

  const vbH = 168;
  const padL = 62;
  const padR = 14;
  const padT = 12;
  const padB = 26;
  const plotW = vbW - padL - padR;
  const plotH = vbH - padT - padB;
  const slotW = plotW / series.length;
  const barW = Math.max(8, Math.min(40, slotW * 0.62));

  const activeRaw = activeSnap.raw_bytes_equivalent || activeSnap.total_raw_bytes;
  const activeRatio = computeSavingsRatio(activeSnap.uploaded_bytes, activeRaw);

  const handleKeyDown = (e: KeyboardEvent) => {
    if (series.length <= 1) return;
    if (e.key === "ArrowLeft") {
      e.preventDefault();
      setSelectedIdx((prev) => Math.max(0, (prev ?? series.length - 1) - 1));
    } else if (e.key === "ArrowRight") {
      e.preventDefault();
      setSelectedIdx((prev) =>
        Math.min(series.length - 1, (prev ?? series.length - 1) + 1),
      );
    }
  };

  const ariaLabel = `${t("snapChartTitle")}: rev ${activeSnap.rev}, ${t("snapUploaded")} ${formatBytes(activeSnap.uploaded_bytes)}, ${t("snapRawEquiv")} ${formatBytes(activeRaw)}, ${t("colSavings")} ${formatRatio(activeRatio)}`;

  return (
    <section class="panel" aria-label={t("snapChartTitle")}>
      <div class="panel-head">
        <div>
          <h2 class="panel-title">{t("snapChartTitle")}</h2>
          <p class="panel-subtitle">{t("snapChartSub")}</p>
        </div>
        <div class="toolbar-group">
          <span class="legend-item">
            <span class="legend-swatch swatch-cpu" aria-hidden="true" />
            <span>{t("snapUploaded")}</span>
          </span>
          <span class="legend-item">
            <span class="legend-swatch swatch-free" aria-hidden="true" />
            <span>{t("snapRawEquiv")}</span>
          </span>
        </div>
      </div>

      <div class="chart-body">
        <div class="chart-readout">
          <div class="chart-readout-series">
            <span class="chart-readout-item">
              <span class="mono chart-readout-val">rev {activeSnap.rev}</span>
              <span class="text-muted tnum">{formatDateTime(activeSnap.created_at)}</span>
            </span>
            <span class="chart-readout-item tnum">
              <span>{t("snapUploaded")}</span>
              <span class="chart-readout-val">{formatBytes(activeSnap.uploaded_bytes)}</span>
            </span>
            <span class="chart-readout-item tnum">
              <span>{t("snapRawEquiv")}</span>
              <span class="chart-readout-val">{formatBytes(activeRaw)}</span>
            </span>
            <span class="chart-readout-item tnum">
              <span>{t("colSavings")}</span>
              <span class="chart-readout-val text-ok">{formatRatio(activeRatio)}</span>
            </span>
          </div>
          {activeSnap.host_id ? (
            <span class="mono text-muted">{activeSnap.host_id}</span>
          ) : null}
        </div>

        <div
          ref={canvasRef}
          class="chart-canvas"
          tabIndex={0}
          onKeyDown={handleKeyDown}
          aria-label={ariaLabel}
        >
          <svg
            class="chart-svg-bars"
            viewBox={`0 0 ${vbW} ${vbH}`}
            role="img"
            aria-label={ariaLabel}
          >
            {[1, 0.5, 0].map((frac) => {
              const y = Number((padT + plotH * (1 - frac)).toFixed(2));
              return (
                <g key={frac} aria-hidden="true">
                  <line
                    x1={padL}
                    y1={y}
                    x2={padL + plotW}
                    y2={y}
                    class={frac === 0 ? "chart-grid" : "chart-grid-dashed"}
                  />
                  <text
                    x={padL - 6}
                    y={y + 3.5}
                    text-anchor="end"
                    class="chart-axis-text"
                  >
                    {frac === 0 ? "0" : formatBytes(maxBytes * frac, 0)}
                  </text>
                </g>
              );
            })}

            {series.map((snap, i) => {
              const raw = snap.raw_bytes_equivalent || snap.total_raw_bytes || 0;
              const rawH = Math.max(2, (raw / maxBytes) * plotH);
              const upH =
                snap.uploaded_bytes > 0
                  ? Math.max(2, (snap.uploaded_bytes / maxBytes) * plotH)
                  : 0;
              const cx = padL + slotW * i + slotW / 2;
              const bx = Number((cx - barW / 2).toFixed(2));
              const isSelected = i === activeIdx;
              const showLabel =
                series.length <= 10 ||
                i === 0 ||
                i === series.length - 1 ||
                i % Math.ceil(series.length / 8) === 0;

              return (
                <g key={snap.rev}>
                  <rect
                    x={bx}
                    y={Number((padT + plotH - rawH).toFixed(2))}
                    width={Number(barW.toFixed(2))}
                    height={Number(rawH.toFixed(2))}
                    rx={2}
                    class={isSelected ? "chart-bar-raw-active" : "chart-bar-raw"}
                  />
                  {upH > 0 ? (
                    <rect
                      x={bx}
                      y={Number((padT + plotH - upH).toFixed(2))}
                      width={Number(barW.toFixed(2))}
                      height={Number(upH.toFixed(2))}
                      rx={2}
                      class={isSelected ? "chart-bar-up-active" : "chart-bar-up"}
                    />
                  ) : null}
                  {showLabel ? (
                    <text
                      x={Number(cx.toFixed(2))}
                      y={vbH - 5}
                      text-anchor="middle"
                      class="chart-axis-text"
                    >
                      r{snap.rev}
                    </text>
                  ) : null}
                  <rect
                    x={Number((padL + slotW * i).toFixed(2))}
                    y={padT}
                    width={Number(slotW.toFixed(2))}
                    height={plotH}
                    class="chart-bar-hit"
                    onMouseEnter={() => setSelectedIdx(i)}
                    onClick={() => setSelectedIdx(i)}
                  >
                    <title>
                      {`rev ${snap.rev}: ${formatBytes(snap.uploaded_bytes)} / ${formatBytes(raw)}`}
                    </title>
                  </rect>
                </g>
              );
            })}
          </svg>
        </div>
      </div>
    </section>
  );
}
