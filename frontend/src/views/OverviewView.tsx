import type { AdminEventRecord, TelemetryPoint, TelemetryResponse } from "../api/types";
import { IconAlert, IconFailover, IconRefresh } from "../components/Icons";
import { ScoreBreakdownBar, Sparkline } from "../components/Sparkline";
import { StatusBadge } from "../components/StatusBadge";
import {
  formatBytes,
  formatClock,
  formatDuration,
  formatMs,
  formatPercent,
  formatRatio,
  normalizeScore100,
} from "../lib/format";
import { useI18n } from "../lib/i18n";
import type { RouteId } from "../lib/router";

export function OverviewView({
  telemetry,
  history,
  liveEvents,
  loading,
  error,
  onRefresh,
  onNavigate,
}: {
  telemetry: TelemetryResponse | null;
  history: TelemetryPoint[];
  liveEvents: AdminEventRecord[];
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
  onNavigate: (r: RouteId) => void;
}) {
  const { t } = useI18n();

  const cpuSeries = history.map((p) => p.cpu_percent);
  const ramSeries = history.map((p) => p.ram_percent);
  const diskSeries = history.map((p) => p.disk_percent);
  const deltaSeries = history.map((p) =>
    p.delta_saved_ratio <= 1 ? p.delta_saved_ratio * 100 : p.delta_saved_ratio,
  );

  const session = telemetry?.session ?? null;
  const standby = telemetry?.standby ?? [];
  const topEvents = (
    liveEvents.length > 0 ? liveEvents : telemetry?.recent_events ?? []
  ).slice(0, 5);

  return (
    <div class="view-stage">
      <header class="page-header">
        <div class="page-header-copy">
          <h1 class="page-title">{t("overviewTitle")}</h1>
          <p class="page-subtitle">{t("overviewSub")}</p>
        </div>
        <div class="page-actions">
          <button
            type="button"
            class="btn btn-secondary"
            disabled={loading}
            onClick={onRefresh}
          >
            <IconRefresh size={14} />
            <span>{t("refresh")}</span>
          </button>
        </div>
      </header>

      {error ? (
        <div class="banner banner-danger" role="alert">
          <span class="banner-copy">
            <IconAlert size={16} />
            <span>{error}</span>
          </span>
          <button type="button" class="btn btn-secondary btn-sm" onClick={onRefresh}>
            {t("retry")}
          </button>
        </div>
      ) : null}

      {/* Full-width operational Lease Lock status strip */}
      <section class="lease-strip" aria-label={t("activeHost")}>
        <div class="lease-cell">
          <span class="lease-label">{t("activeHost")}</span>
          <div class="lease-value lease-value-lg">
            <span
              class={`dot ${session?.is_locked ? "dot-ok" : "dot-muted"}`}
              aria-hidden="true"
            />
            <span class={session?.host_id ? "mono truncate" : "truncate text-muted"}>
              {session?.is_locked && session.host_id
                ? session.host_id
                : t("unlockedHost")}
            </span>
          </div>
        </div>

        <div class="lease-cell">
          <span class="lease-label">{t("epoch")}</span>
          <div class="lease-value tnum">
            {session ? `e${session.host_epoch}` : "-"}
          </div>
        </div>

        <div class="lease-cell">
          <span class="lease-label">{t("heartbeatLag")}</span>
          <div class="lease-value tnum">
            {session?.is_locked ? formatMs(session.heartbeat_lag_ms) : "-"}
          </div>
        </div>

        <div class="lease-cell">
          <span class="lease-label">{t("onlinePlayers")}</span>
          <div class="lease-value tnum">
            {telemetry
              ? telemetry.proxy_enabled
                ? String(telemetry.online_players)
                : t("proxyDisabled")
              : "-"}
          </div>
        </div>

        <div class="lease-cell">
          <span class="lease-label">{t("latestRev")}</span>
          <div class="lease-value tnum">
            {telemetry ? `rev ${telemetry.latest_rev}` : "-"}
          </div>
        </div>

        <div class="lease-cell-action">
          <button
            type="button"
            class="btn btn-primary"
            onClick={() => onNavigate("failover")}
          >
            <IconFailover size={14} />
            <span>{t("handOffHost")}</span>
          </button>
        </div>
      </section>

      {/* Contiguous hairline-divided 4-KPI telemetry ledger */}
      <section class="kpi-ledger" aria-label="Telemetry">
        <div class="kpi-cell">
          <div class="kpi-head">
            <span class="kpi-label">{t("cpuUsage")}</span>
            <span class="kpi-meta tnum">
              {telemetry
                ? `${t("uptimeLabel")} ${formatDuration(telemetry.uptime_seconds)}`
                : ""}
            </span>
          </div>
          <div class="kpi-figure tnum">
            {formatPercent(telemetry?.cpu_percent)}
          </div>
          <Sparkline
            values={cpuSeries}
            tone="accent"
            label={`${t("cpuUsage")} ${formatPercent(telemetry?.cpu_percent)}`}
          />
        </div>

        <div class="kpi-cell">
          <div class="kpi-head">
            <span class="kpi-label">{t("ramUsage")}</span>
            <span class="kpi-meta tnum">
              {telemetry
                ? `${formatBytes(telemetry.ram_used_bytes)} / ${formatBytes(telemetry.ram_total_bytes)}`
                : ""}
            </span>
          </div>
          <div class="kpi-figure tnum">
            {formatPercent(telemetry?.ram_percent)}
          </div>
          <Sparkline
            values={ramSeries}
            tone="info"
            label={`${t("ramUsage")} ${formatPercent(telemetry?.ram_percent)}`}
          />
        </div>

        <div class="kpi-cell">
          <div class="kpi-head">
            <span class="kpi-label">{t("diskUsage")}</span>
            <span class="kpi-meta tnum">
              {telemetry
                ? `${formatBytes(telemetry.disk_used_bytes)} / ${formatBytes(telemetry.disk_total_bytes)}`
                : ""}
            </span>
          </div>
          <div class="kpi-figure tnum">
            {formatPercent(telemetry?.disk_percent)}
          </div>
          <Sparkline
            values={diskSeries}
            tone="warn"
            label={`${t("diskUsage")} ${formatPercent(telemetry?.disk_percent)}`}
          />
        </div>

        <div class="kpi-cell">
          <div class="kpi-head">
            <span class="kpi-label">{t("deltaSaved")}</span>
            <span class="kpi-meta tnum">
              {telemetry ? formatBytes(telemetry.delta_saved_bytes) : ""}
            </span>
          </div>
          <div class="kpi-figure tnum">
            {formatRatio(telemetry?.delta_saved_ratio)}
          </div>
          <Sparkline
            values={deltaSeries}
            tone="ok"
            label={`${t("deltaSaved")} ${formatRatio(telemetry?.delta_saved_ratio)}`}
          />
        </div>
      </section>

      {/* Asymmetric split: Standby election leaderboard + Recent 5 events */}
      <div class="split-overview">
        <section class="panel">
          <div class="panel-head">
            <div>
              <h2 class="panel-title">{t("standbyTitle")}</h2>
              <p class="panel-subtitle">{t("standbySub")}</p>
            </div>
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              onClick={() => onNavigate("failover")}
            >
              {t("navFailover")}
            </button>
          </div>

          {standby.length === 0 ? (
            <div class="empty-state">
              <div class="empty-title">{t("noStandbyTitle")}</div>
              <p class="empty-desc">{t("noStandbyDesc")}</p>
            </div>
          ) : (
            <>
              <div class="table-wrap">
                <table class="table table-compact">
                  <thead>
                    <tr>
                      <th>{t("colRank")}</th>
                      <th>{t("colPeer")}</th>
                      <th class="col-num">{t("colScore")}</th>
                      <th>{t("colBreakdown")}</th>
                      <th class="col-num">{t("colRev")}</th>
                      <th class="col-num">{t("colRtt")}</th>
                      <th>{t("colStatus")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {standby.map((peer) => {
                      const score = normalizeScore100(peer.score);
                      return (
                        <tr key={peer.host_id}>
                          <td class="tnum">#{peer.rank}</td>
                          <td class="mono">{peer.host_id}</td>
                          <td class="col-num tnum">{score.toFixed(1)}</td>
                          <td>
                            <ScoreBreakdownBar
                              breakdown={peer.breakdown}
                              label={`${peer.host_id} ${score.toFixed(1)}`}
                            />
                          </td>
                          <td class="col-num tnum">rev {peer.acked_rev}</td>
                          <td class="col-num tnum">{formatMs(peer.rtt_ms)}</td>
                          <td>
                            {peer.is_active ? (
                              <StatusBadge tone="ok" dot>
                                {t("statusActive")}
                              </StatusBadge>
                            ) : peer.cooldown_remaining_seconds > 0 ? (
                              <StatusBadge tone="warn">
                                {t("statusCooldown")} ({Math.ceil(peer.cooldown_remaining_seconds)}s)
                              </StatusBadge>
                            ) : peer.eligible ? (
                              <StatusBadge tone="accent">
                                {t("statusReady")}
                              </StatusBadge>
                            ) : (
                              <StatusBadge tone="neutral">
                                {peer.reason || t("statusIneligible")}
                              </StatusBadge>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <div class="legend-row">
                <span class="legend-item">
                  <span class="legend-swatch swatch-fresh" />
                  {t("legendFresh")}
                </span>
                <span class="legend-item">
                  <span class="legend-swatch swatch-rtt" />
                  {t("legendRtt")}
                </span>
                <span class="legend-item">
                  <span class="legend-swatch swatch-up" />
                  {t("legendUp")}
                </span>
                <span class="legend-item">
                  <span class="legend-swatch swatch-ram" />
                  {t("legendRam")}
                </span>
                <span class="legend-item">
                  <span class="legend-swatch swatch-stab" />
                  {t("legendStab")}
                </span>
              </div>
            </>
          )}
        </section>

        <section class="panel">
          <div class="panel-head">
            <h2 class="panel-title">{t("recentEventsTitle")}</h2>
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              onClick={() => onNavigate("console")}
            >
              {t("viewAllEvents")}
            </button>
          </div>
          {topEvents.length === 0 ? (
            <div class="empty-state">
              <p class="empty-desc">{t("noEventsDesc")}</p>
            </div>
          ) : (
            <div class="event-list">
              {topEvents.map((ev) => (
                <div key={ev.id} class="event-row">
                  <span class="event-time">{formatClock(ev.ts)}</span>
                  <div class="event-body">
                    <span class="event-title mono">{ev.event}</span>
                    <span class="event-detail">{ev.summary}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
