import { useCallback, useEffect, useState } from "preact/hooks";
import { api } from "../api/client";
import type {
  AdminEventRecord,
  FailoverResponse,
  TelemetryPoint,
  TelemetryResponse,
} from "../api/types";
import {
  IconAlert,
  IconCopy,
  IconFailover,
  IconRefresh,
  IconTrash,
} from "../components/Icons";
import {
  ScoreBreakdownBar,
  Sparkline,
  StorageBreakdownBar,
  type StorageSegment,
} from "../components/Sparkline";
import { StatusBadge } from "../components/StatusBadge";
import { ResourceTrendChart } from "../components/TelemetryChart";
import { useToast } from "../components/Toast";
import {
  eventLabelKey,
  formatBytes,
  formatClock,
  formatDuration,
  formatMb,
  formatMbps,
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
  failoverTick,
  onRefresh,
  onNavigate,
  onOpenEvents,
}: {
  telemetry: TelemetryResponse | null;
  history: TelemetryPoint[];
  liveEvents: AdminEventRecord[];
  loading: boolean;
  error: string | null;
  failoverTick: number;
  onRefresh: () => void;
  onNavigate: (r: RouteId) => void;
  onOpenEvents: () => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const [infra, setInfra] = useState<FailoverResponse | null>(null);

  const loadInfra = useCallback(async (signal?: AbortSignal) => {
    try {
      const res = await api.getFailover(signal);
      setInfra(res);
    } catch {
      // Non-blocking supplementary overview metadata
    }
  }, []);

  useEffect(() => {
    const ac = new AbortController();
    void loadInfra(ac.signal);
    return () => ac.abort();
  }, [loadInfra, failoverTick]);

  const cpuSeries = history.map((p) => p.cpu_percent);
  const ramSeries = history.map((p) => p.ram_percent);
  const diskSeries = history.map((p) => p.disk_percent);
  const deltaSeries = history.map((p) =>
    p.delta_saved_ratio <= 1 ? p.delta_saved_ratio * 100 : p.delta_saved_ratio,
  );

  const session = telemetry?.session ?? null;
  const handoff = telemetry?.handoff ?? null;
  const standby = telemetry?.standby ?? [];
  const topEvents = (
    liveEvents.length > 0 ? liveEvents : telemetry?.recent_events ?? []
  ).slice(0, 6);

  const handoffInProgress =
    handoff !== null &&
    (handoff.state === "DRAINING" ||
      handoff.state === "FLUSHING" ||
      handoff.state === "PROMOTING" ||
      handoff.state === "TRANSFERRING");
  const handoffAborted = handoff?.state === "ABORT";

  // Storage composition breakdown (using existing telemetry fields)
  const diskTotal = telemetry?.disk_total_bytes ?? 0;
  const diskUsed = telemetry?.disk_used_bytes ?? 0;
  const diskFree = Math.max(0, diskTotal - diskUsed);
  const worldBytes = telemetry?.world_bytes ?? 0;
  const orphanBytes = telemetry?.orphan_blob_bytes ?? 0;
  const activeBlobBytes = Math.max(0, (telemetry?.blob_bytes ?? 0) - orphanBytes);
  const otherDiskBytes = Math.max(0, diskUsed - worldBytes - activeBlobBytes - orphanBytes);

  const storageSegments: StorageSegment[] = [
    { key: "world", bytes: worldBytes, className: "storage-world" },
    { key: "blobs", bytes: activeBlobBytes, className: "storage-blobs" },
    { key: "orphans", bytes: orphanBytes, className: "storage-orphans" },
    { key: "other", bytes: otherDiskBytes, className: "storage-other" },
  ];

  const quotaPct =
    telemetry?.max_world_bytes && telemetry.max_world_bytes > 0
      ? Math.min(100, (telemetry.world_bytes / telemetry.max_world_bytes) * 100)
      : null;

  const gameAddress = infra?.tunnel.hostname
    ? infra.tunnel.local_port && infra.tunnel.local_port !== 25565
      ? `${infra.tunnel.hostname}:${infra.tunnel.local_port}`
      : infra.tunnel.hostname
    : "";

  const copyGameAddress = async () => {
    if (!gameAddress) return;
    try {
      await navigator.clipboard.writeText(gameAddress);
      toast.push("ok", t("copied"));
    } catch {
      toast.push("warn", gameAddress);
    }
  };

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

      {/* Active or aborted handoff operational alert */}
      {handoffInProgress || handoffAborted ? (
        <div
          class={handoffAborted ? "banner banner-danger" : "banner banner-info"}
          role="status"
        >
          <span class="banner-copy">
            <IconFailover size={15} />
            <span>
              <strong>
                {handoffAborted ? t("handoffAbortedBanner") : t("handoffActiveBanner")}
              </strong>{" "}
              ({handoff?.state})
              {handoff?.from_host_id && handoff?.to_host_id
                ? `: ${handoff.from_host_id} ${t("handoffRouteSep")} ${handoff.to_host_id}`
                : ""}
              {handoff?.message ? ` (${handoff.message})` : ""}
            </span>
          </span>
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            onClick={() => onNavigate("failover")}
          >
            {t("openFailover")}
          </button>
        </div>
      ) : null}

      {/* Full-width operational Lease Lock dispatch strip */}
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
          {session?.is_locked && session.slot_name ? (
            <span class="lease-sub-meta mono">{session.slot_name}</span>
          ) : null}
        </div>

        <div class="lease-cell">
          <span class="lease-label">{t("epoch")}</span>
          <div class="lease-value tnum">
            {session ? `#${session.host_epoch}` : "-"}
          </div>
          <span class="lease-sub-meta">
            {session?.is_locked ? t("leaseActive") : t("leaseFree")}
          </span>
        </div>

        <div class="lease-cell">
          <span class="lease-label">{t("heartbeatLag")}</span>
          <div class="lease-value tnum">
            {session?.is_locked ? formatMs(session.heartbeat_lag_ms) : "-"}
          </div>
          <span class="lease-sub-meta tnum">
            {session?.is_locked && session.expires_in_seconds !== null
              ? `${t("leaseRemainingShort")} ${formatDuration(session.expires_in_seconds)}`
              : "-"}
          </span>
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
          <span class="lease-sub-meta">
            {infra?.proxy.enabled
              ? infra.proxy.healthy
                ? t("proxyHealthy")
                : t("proxyDegraded")
              : t("proxyCardTitle")}
          </span>
        </div>

        <div class="lease-cell">
          <span class="lease-label">{t("latestRev")}</span>
          <div class="lease-value tnum">
            {telemetry ? `rev ${telemetry.latest_rev}` : "-"}
          </div>
          <span class="lease-sub-meta tnum">
            {telemetry ? `${telemetry.world_files} ${t("filesUnit")}` : "-"}
          </span>
        </div>

        <div class="lease-cell-action">
          <button
            type="button"
            class={session?.is_locked ? "btn btn-primary" : "btn btn-secondary"}
            onClick={() => onNavigate("failover")}
          >
            <IconFailover size={14} />
            <span>{session?.is_locked ? t("handOffHost") : t("openFailover")}</span>
          </button>
        </div>
      </section>

      {/* Contiguous hairline-divided 4-KPI telemetry ledger */}
      <section class="kpi-ledger" aria-label={t("telemetryAriaLabel")}>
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
              {telemetry
                ? telemetry.delta_raw_bytes > 0
                  ? `${formatBytes(telemetry.delta_saved_bytes)} / ${formatBytes(telemetry.delta_raw_bytes)}`
                  : formatBytes(telemetry.delta_saved_bytes)
                : ""}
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

      {/* Interactive multi-series VPS resource chart */}
      <ResourceTrendChart history={history} />

      {/* Storage composition & Access/Proxy operational health */}
      <div class="split-infra">
        <section class="panel">
          <div class="panel-head">
            <div>
              <h2 class="panel-title">{t("storagePanelTitle")}</h2>
              <p class="panel-subtitle tnum">
                {telemetry
                  ? `${formatBytes(diskUsed)} / ${formatBytes(diskTotal)} (${formatPercent(telemetry.disk_percent)})`
                  : "-"}
              </p>
            </div>
            {orphanBytes > 0 ? (
              <button
                type="button"
                class="btn btn-secondary btn-sm"
                onClick={() => onNavigate("snapshots")}
              >
                <IconTrash size={13} />
                <span>{t("cleanUpOrphans")}</span>
              </button>
            ) : (
              <button
                type="button"
                class="btn btn-secondary btn-sm"
                onClick={() => onNavigate("files")}
              >
                {t("navFiles")}
              </button>
            )}
          </div>
          <div class="panel-body stack-md">
            <StorageBreakdownBar
              segments={storageSegments}
              totalBytes={diskTotal}
              label={`${t("storagePanelTitle")}: ${t("storageWorld")} ${formatBytes(worldBytes)}, ${t("storageBlobs")} ${formatBytes(activeBlobBytes)}, ${t("storageOrphans")} ${formatBytes(orphanBytes)}, ${t("storageFree")} ${formatBytes(diskFree)}`}
            />

            <div class="storage-list">
              <div class="storage-row">
                <span class="storage-row-left">
                  <span class="legend-swatch swatch-world" aria-hidden="true" />
                  <span>{t("storageWorld")}</span>
                </span>
                <span class="storage-row-val tnum">
                  {formatBytes(worldBytes)}{" "}
                  <span class="text-muted">
                    ({telemetry?.world_files ?? 0} {t("filesUnit")})
                  </span>
                </span>
              </div>
              <div class="storage-row">
                <span class="storage-row-left">
                  <span class="legend-swatch swatch-blobs" aria-hidden="true" />
                  <span>{t("storageBlobs")}</span>
                </span>
                <span class="storage-row-val tnum">
                  {formatBytes(activeBlobBytes)}{" "}
                  <span class="text-muted">
                    ({telemetry?.blob_count ?? 0} {t("gcBlobs").toLowerCase()})
                  </span>
                </span>
              </div>
              <div class="storage-row">
                <span class="storage-row-left">
                  <span class="legend-swatch swatch-orphans" aria-hidden="true" />
                  <span>{t("storageOrphans")}</span>
                </span>
                <span
                  class={
                    orphanBytes > 0
                      ? "storage-row-val tnum text-warn"
                      : "storage-row-val tnum text-muted"
                  }
                >
                  {formatBytes(orphanBytes)}
                </span>
              </div>
              <div class="storage-row">
                <span class="storage-row-left">
                  <span class="legend-swatch swatch-free" aria-hidden="true" />
                  <span>{t("storageFree")}</span>
                </span>
                <span class="storage-row-val tnum">{formatBytes(diskFree)}</span>
              </div>
            </div>

            {quotaPct !== null && telemetry ? (
              <div class="stack-sm">
                <div class="quota-meter-head">
                  <span>{t("worldQuota")}</span>
                  <span class="tnum">
                    {formatBytes(telemetry.world_bytes)} /{" "}
                    {formatBytes(telemetry.max_world_bytes)}
                  </span>
                </div>
                <progress
                  class={`progress ${quotaPct >= 90 ? "progress-danger" : quotaPct >= 75 ? "progress-warn" : "progress-ok"}`}
                  value={telemetry.world_bytes}
                  max={telemetry.max_world_bytes ?? 1}
                />
              </div>
            ) : null}
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h2 class="panel-title">{t("networkPanelTitle")}</h2>
            <StatusBadge
              tone={
                !infra?.proxy.enabled
                  ? "neutral"
                  : infra.proxy.healthy
                    ? "ok"
                    : "danger"
              }
              dot
            >
              {!infra?.proxy.enabled
                ? t("proxyDisabled")
                : infra.proxy.healthy
                  ? t("proxyHealthy")
                  : t("proxyDegraded")}
            </StatusBadge>
          </div>
          <div class="panel-body stack-md">
            <div class="field">
              <span class="kv-label">{t("gameAddress")}</span>
              <div class="address-copy-row">
                <span class={gameAddress ? "mono truncate" : "text-muted truncate"}>
                  {gameAddress || t("unset")}
                </span>
                {gameAddress ? (
                  <button
                    type="button"
                    class="btn btn-secondary btn-sm"
                    onClick={() => void copyGameAddress()}
                  >
                    <IconCopy size={12} />
                    <span>{t("copy")}</span>
                  </button>
                ) : null}
              </div>
            </div>

            <dl class="kv-grid">
              <div class="kv-item">
                <dt class="kv-label">{t("tunnelProvider")}</dt>
                <dd class="kv-value mono">{infra?.tunnel.provider ?? "-"}</dd>
              </div>
              <div class="kv-item">
                <dt class="kv-label">{t("activeSlot")}</dt>
                <dd class="kv-value mono">
                  {infra?.tunnel.active_slot || t("none")}
                </dd>
              </div>
              <div class="kv-item">
                <dt class="kv-label">{t("limboServer")}</dt>
                <dd class="kv-value mono">
                  {infra?.proxy.limbo_server || t("none")}
                </dd>
              </div>
              <div class="kv-item">
                <dt class="kv-label">{t("wsClients")}</dt>
                <dd class="kv-value tnum">
                  {infra ? String(infra.ws_clients) : String(standby.length)}
                </dd>
              </div>
            </dl>
          </div>
        </section>
      </div>

      {/* Asymmetric split: Standby election leaderboard + Recent events */}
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
              {t("openFailover")}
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
                      <th class="col-num">{t("colUpload")}</th>
                      <th class="col-num">{t("colRamFree")}</th>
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
                          <td class="col-num tnum">{formatMbps(peer.upload_mbps)}</td>
                          <td class="col-num tnum">{formatMb(peer.ram_free_mb)}</td>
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
              onClick={onOpenEvents}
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
              {topEvents.map((ev) => {
                const labelKey = eventLabelKey(ev.event);
                return (
                  <div key={ev.id} class="event-row">
                    <span class="event-time">{formatClock(ev.ts)}</span>
                    <div class="event-body">
                      <span class="event-title">
                        {labelKey ? t(labelKey) : ev.event}
                      </span>
                      <span class="event-detail">{ev.summary}</span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
