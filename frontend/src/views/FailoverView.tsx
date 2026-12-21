import { useCallback, useEffect, useState } from "preact/hooks";
import { ApiError, api } from "../api/client";
import type { FailoverResponse, HandoffState } from "../api/types";
import {
  IconAlert,
  IconCopy,
  IconFailover,
  IconLockOpen,
  IconRefresh,
} from "../components/Icons";
import { Modal } from "../components/Modal";
import { ScoreBreakdownBar } from "../components/Sparkline";
import { StatusBadge } from "../components/StatusBadge";
import { useToast } from "../components/Toast";
import {
  formatDateTime,
  formatDuration,
  formatMb,
  formatMbps,
  formatMs,
  normalizeScore100,
  standbyModeKey,
} from "../lib/format";
import { useI18n, type I18nKey } from "../lib/i18n";

const FSM_STEPS: ReadonlyArray<{ state: HandoffState; idx: string; key: I18nKey }> = [
  { state: "IDLE", idx: "01", key: "fsmIdle" },
  { state: "DRAINING", idx: "02", key: "fsmDraining" },
  { state: "FLUSHING", idx: "03", key: "fsmFlushing" },
  { state: "PROMOTING", idx: "04", key: "fsmPromoting" },
  { state: "TRANSFERRING", idx: "05", key: "fsmTransferring" },
  { state: "COMPLETE", idx: "06", key: "fsmComplete" },
];

export function FailoverView({ refreshTick }: { refreshTick: number }) {
  const { t } = useI18n();
  const toast = useToast();

  const [data, setData] = useState<FailoverResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [handoffTarget, setHandoffTarget] = useState<string | null | undefined>(undefined);
  const [handoffReason, setHandoffReason] = useState("");
  const [handoffBusy, setHandoffBusy] = useState(false);

  const [releaseOpen, setReleaseOpen] = useState(false);
  const [releaseReason, setReleaseReason] = useState("");
  const [releaseBusy, setReleaseBusy] = useState(false);

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    try {
      const res = await api.getFailover(signal);
      setData(res);
      setError(null);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      setError(err instanceof ApiError ? err.message : "Failed to load failover status.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const ac = new AbortController();
    void load(ac.signal);
    return () => ac.abort();
  }, [load, refreshTick]);

  const confirmHandoff = async () => {
    setHandoffBusy(true);
    try {
      const status = await api.triggerHandoff({
        target_host_id: handoffTarget ?? null,
        reason: handoffReason.trim() || undefined,
      });
      setData((prev) => (prev ? { ...prev, handoff: status } : prev));
      setHandoffTarget(undefined);
      setHandoffReason("");
      if (status.state === "ABORT") {
        toast.push("danger", status.message || t("fsmAbort"));
      } else if (status.state === "COMPLETE") {
        toast.push("ok", status.message || t("handoffCompleted"));
      } else {
        toast.push("ok", status.message || t("handoffStarted"));
      }
      void load();
    } catch (err) {
      toast.push("danger", err instanceof ApiError ? err.message : "Handoff failed.");
    } finally {
      setHandoffBusy(false);
    }
  };

  const confirmRelease = async () => {
    setReleaseBusy(true);
    try {
      await api.releaseLock({ reason: releaseReason.trim() || undefined });
      setReleaseOpen(false);
      setReleaseReason("");
      toast.push("ok", t("lockReleased"));
      void load();
    } catch (err) {
      toast.push("danger", err instanceof ApiError ? err.message : "Failed to release lock.");
    } finally {
      setReleaseBusy(false);
    }
  };

  const copyHostname = async () => {
    const host = data?.tunnel.hostname;
    if (!host) return;
    try {
      await navigator.clipboard.writeText(host);
      toast.push("ok", t("copied"));
    } catch {
      toast.push("warn", host);
    }
  };

  const session = data?.session;
  const handoff = data?.handoff;
  const currentState: HandoffState = handoff?.state ?? "IDLE";
  const inProgress =
    currentState === "DRAINING" ||
    currentState === "FLUSHING" ||
    currentState === "PROMOTING" ||
    currentState === "TRANSFERRING";
  const currentIdx = FSM_STEPS.findIndex((s) => s.state === currentState);
  const eligibleStandbys = (data?.standby ?? []).filter((p) => p.eligible && !p.is_active);

  return (
    <div class="view-stage">
      <header class="page-header">
        <div class="page-header-copy">
          <h1 class="page-title">{t("failoverTitle")}</h1>
          <p class="page-subtitle">{t("failoverSub")}</p>
        </div>
        <div class="page-actions">
          <button
            type="button"
            class="btn btn-secondary"
            disabled={loading}
            onClick={() => void load()}
          >
            <IconRefresh size={14} />
            <span>{t("refresh")}</span>
          </button>
          <button
            type="button"
            class="btn btn-primary"
            disabled={!session?.is_locked || inProgress || eligibleStandbys.length === 0}
            onClick={() => {
              setHandoffReason("");
              setHandoffTarget(null);
            }}
          >
            <IconFailover size={14} />
            <span>{t("handOffHost")}</span>
          </button>
        </div>
      </header>

      {error ? (
        <div class="banner banner-danger" role="alert">
          <span class="banner-copy">
            <IconAlert size={16} />
            <span>{error}</span>
          </span>
          <button type="button" class="btn btn-secondary btn-sm" onClick={() => void load()}>
            {t("retry")}
          </button>
        </div>
      ) : null}

      {/* 6-step sequential Handoff FSM rail */}
      <section class="panel">
        <div class="panel-head">
          <div>
            <h2 class="panel-title">{t("fsmTitle")}</h2>
            {handoff?.message ? (
              <p class="panel-subtitle">{handoff.message}</p>
            ) : handoff?.from_host_id && handoff?.to_host_id ? (
              <p class="panel-subtitle mono">
                {handoff.from_host_id} {t("handoffRouteSep")} {handoff.to_host_id}
                {handoff.target_epoch !== null ? ` (#${handoff.target_epoch})` : ""}
              </p>
            ) : null}
          </div>
          <StatusBadge
            tone={
              currentState === "ABORT"
                ? "danger"
                : currentState === "COMPLETE"
                  ? "ok"
                  : inProgress
                    ? "accent"
                    : "neutral"
            }
            dot
          >
            {currentState === "ABORT"
              ? t("fsmAbort")
              : t(FSM_STEPS[Math.max(0, currentIdx)]?.key ?? "fsmIdle")}
          </StatusBadge>
        </div>

        <ol class="fsm-rail">
          {FSM_STEPS.map((step, i) => {
            let cls = "fsm-step";
            if (currentState === "ABORT") {
              if (i === 0) cls += " fsm-step-abort";
            } else if (currentState === "COMPLETE") {
              cls += " fsm-step-done";
            } else if (i < currentIdx) {
              cls += " fsm-step-done";
            } else if (i === currentIdx && currentState !== "IDLE") {
              cls += " fsm-step-active";
            }
            return (
              <li key={step.state} class={cls}>
                <span class="fsm-step-idx">{step.idx}</span>
                <span class="fsm-step-name">{t(step.key)}</span>
              </li>
            );
          })}
        </ol>
      </section>

      {/* Active Lease Lock card */}
      <section class="panel">
        <div class="panel-head">
          <div class="row-wrap">
            <h2 class="panel-title">{t("leaseCardTitle")}</h2>
            <StatusBadge tone={session?.is_locked ? "ok" : "neutral"} dot>
              {session?.is_locked ? t("leaseActive") : t("leaseFree")}
            </StatusBadge>
          </div>
          <button
            type="button"
            class="btn btn-danger-outline btn-sm"
            disabled={!session?.is_locked}
            onClick={() => {
              setReleaseReason("");
              setReleaseOpen(true);
            }}
          >
            <IconLockOpen size={14} />
            <span>{t("releaseLock")}</span>
          </button>
        </div>

        <div class="panel-body">
          <dl class="kv-grid kv-grid-4">
            <div class="kv-item">
              <dt class="kv-label">{t("activeHost")}</dt>
              <dd class="kv-value mono">
                {session?.is_locked && session.host_id
                  ? session.host_id
                  : t("unlockedHost")}
              </dd>
            </div>
            <div class="kv-item">
              <dt class="kv-label">{t("epoch")}</dt>
              <dd class="kv-value tnum">{session ? `#${session.host_epoch}` : "-"}</dd>
            </div>
            <div class="kv-item">
              <dt class="kv-label">{t("heartbeatLag")}</dt>
              <dd class="kv-value tnum">{formatMs(session?.heartbeat_lag_ms)}</dd>
            </div>
            <div class="kv-item">
              <dt class="kv-label">{t("expiresIn")}</dt>
              <dd class="kv-value tnum">{formatDuration(session?.expires_in_seconds)}</dd>
            </div>
            <div class="kv-item">
              <dt class="kv-label">{t("claimedAt")}</dt>
              <dd class="kv-value tnum">{formatDateTime(session?.claimed_at)}</dd>
            </div>
            <div class="kv-item">
              <dt class="kv-label">{t("lastHeartbeat")}</dt>
              <dd class="kv-value tnum">{formatDateTime(session?.last_heartbeat_at)}</dd>
            </div>
            <div class="kv-item">
              <dt class="kv-label">{t("wsState")}</dt>
              <dd class="kv-value">
                {session?.ws_connected ? t("wsConnected") : t("wsDisconnected")}
              </dd>
            </div>
            <div class="kv-item">
              <dt class="kv-label">{t("wsClients")}</dt>
              <dd class="kv-value tnum">{data ? String(data.ws_clients) : "-"}</dd>
            </div>
          </dl>
        </div>
      </section>

      {/* Standby ranking table with peer hardware specs and per-peer Handoff action */}
      <section class="panel">
        <div class="panel-head">
          <div>
            <h2 class="panel-title">{t("standbyTitle")}</h2>
            <p class="panel-subtitle">{t("standbySub")}</p>
          </div>
        </div>
        {(data?.standby.length ?? 0) === 0 ? (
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
                    <th class="col-num">{t("colDiskFree")}</th>
                    <th>{t("colMode")}</th>
                    <th>{t("colStatus")}</th>
                    <th class="col-num">{t("colAction")}</th>
                  </tr>
                </thead>
                <tbody>
                  {data?.standby.map((peer) => {
                    const score = normalizeScore100(peer.score);
                    const modeKey = standbyModeKey(peer.standby_mode);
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
                        <td class="col-num tnum">{formatMb(peer.disk_free_mb)}</td>
                        <td>
                          <StatusBadge
                            tone={
                              peer.standby_mode === "hot_paper"
                                ? "ok"
                                : peer.standby_mode === "warm"
                                  ? "info"
                                  : "neutral"
                            }
                          >
                            {modeKey ? t(modeKey) : peer.standby_mode}
                          </StatusBadge>
                        </td>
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
                            <StatusBadge tone="accent">{t("statusReady")}</StatusBadge>
                          ) : (
                            <StatusBadge tone="neutral">
                              {peer.reason || t("statusIneligible")}
                            </StatusBadge>
                          )}
                        </td>
                        <td class="col-num">
                          {!peer.is_active ? (
                            <button
                              type="button"
                              class="btn btn-secondary btn-sm"
                              disabled={!peer.eligible || !session?.is_locked || inProgress}
                              onClick={() => {
                                setHandoffReason("");
                                setHandoffTarget(peer.host_id);
                              }}
                            >
                              {t("handOffToPeer")}
                            </button>
                          ) : (
                            <span class="text-muted">-</span>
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

      {/* Game Proxy & Tunnel Slot status */}
      <div class="split-even">
        <section class="panel">
          <div class="panel-head">
            <h2 class="panel-title">{t("proxyCardTitle")}</h2>
            <StatusBadge
              tone={
                !data?.proxy.enabled
                  ? "neutral"
                  : data.proxy.healthy
                    ? "ok"
                    : "danger"
              }
              dot
            >
              {!data?.proxy.enabled
                ? t("proxyDisabled")
                : data.proxy.healthy
                  ? t("proxyHealthy")
                  : t("proxyDegraded")}
            </StatusBadge>
          </div>
          <div class="panel-body">
            <dl class="kv-grid">
              <div class="kv-item">
                <dt class="kv-label">{t("limboServer")}</dt>
                <dd class="kv-value mono">
                  {data?.proxy.limbo_server || t("none")}
                </dd>
              </div>
              <div class="kv-item">
                <dt class="kv-label">{t("onlinePlayers")}</dt>
                <dd class="kv-value tnum">
                  {data?.proxy.enabled ? String(data.proxy.online_players) : "-"}
                </dd>
              </div>
              <div class="kv-item">
                <dt class="kv-label">{t("registeredSlot")}</dt>
                <dd class="kv-value mono">
                  {data?.proxy.registered_slot || t("none")}
                </dd>
              </div>
              <div class="kv-item">
                <dt class="kv-label">{t("registeredAddress")}</dt>
                <dd class="kv-value mono">
                  {data?.proxy.registered_address || t("none")}
                </dd>
              </div>
            </dl>
            {data?.proxy.detail ? (
              <p class="field-hint">{data.proxy.detail}</p>
            ) : null}
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h2 class="panel-title">{t("tunnelCardTitle")}</h2>
            <div class="toolbar-group">
              {data?.tunnel.hostname ? (
                <button
                  type="button"
                  class="btn btn-secondary btn-sm"
                  onClick={() => void copyHostname()}
                >
                  <IconCopy size={12} />
                  <span>{t("copy")}</span>
                </button>
              ) : null}
              <StatusBadge tone="info">
                {data?.tunnel.provider || "none"}
              </StatusBadge>
            </div>
          </div>
          <div class="panel-body">
            <dl class="kv-grid">
              <div class="kv-item">
                <dt class="kv-label">{t("tunnelProvider")}</dt>
                <dd class="kv-value mono">{data?.tunnel.provider || "-"}</dd>
              </div>
              <div class="kv-item">
                <dt class="kv-label">{t("tunnelHostname")}</dt>
                <dd class="kv-value mono">
                  {data?.tunnel.hostname || t("unset")}
                </dd>
              </div>
              <div class="kv-item">
                <dt class="kv-label">{t("tunnelPort")}</dt>
                <dd class="kv-value tnum">
                  {data ? String(data.tunnel.local_port) : "-"}
                </dd>
              </div>
              <div class="kv-item">
                <dt class="kv-label">{t("activeSlot")}</dt>
                <dd class="kv-value mono">
                  {data?.tunnel.active_slot
                    ? `${data.tunnel.active_slot}${data.tunnel.active_slot_port ? ` (:${data.tunnel.active_slot_port})` : ""}`
                    : t("none")}
                </dd>
              </div>
            </dl>
          </div>
        </section>
      </div>

      {/* Handoff confirm modal */}
      <Modal
        open={handoffTarget !== undefined}
        title={t("handoffModalTitle")}
        onClose={() => !handoffBusy && setHandoffTarget(undefined)}
        footer={
          <>
            <button
              type="button"
              class="btn btn-secondary"
              disabled={handoffBusy}
              onClick={() => setHandoffTarget(undefined)}
            >
              {t("cancel")}
            </button>
            <button
              type="button"
              class="btn btn-primary"
              disabled={handoffBusy}
              onClick={() => void confirmHandoff()}
            >
              {t("handOffHost")}
            </button>
          </>
        }
      >
        <p>{t("handoffModalDesc")}</p>
        <div class="field">
          <span class="field-label">{t("handoffTarget")}</span>
          <div class="mono">
            {handoffTarget === null ? t("handoffAutoTarget") : handoffTarget}
          </div>
        </div>
        <div class="field">
          <label class="field-label" for="handoff-reason">
            {t("reason")}
          </label>
          <input
            id="handoff-reason"
            type="text"
            class="input"
            data-autofocus
            maxLength={200}
            value={handoffReason}
            onInput={(e) => setHandoffReason((e.target as HTMLInputElement).value)}
          />
        </div>
      </Modal>

      {/* Force release lock danger confirm modal */}
      <Modal
        open={releaseOpen}
        title={t("releaseLockTitle")}
        onClose={() => !releaseBusy && setReleaseOpen(false)}
        footer={
          <>
            <button
              type="button"
              class="btn btn-secondary"
              disabled={releaseBusy}
              onClick={() => setReleaseOpen(false)}
            >
              {t("cancel")}
            </button>
            <button
              type="button"
              class="btn btn-danger"
              disabled={releaseBusy}
              onClick={() => void confirmRelease()}
            >
              {t("releaseLock")}
            </button>
          </>
        }
      >
        <div class="banner banner-danger">
          <span class="banner-copy">
            <IconAlert size={15} />
            <span>{t("releaseLockDesc")}</span>
          </span>
        </div>
        <div class="field">
          <label class="field-label" for="release-reason">
            {t("releaseLockReason")}
          </label>
          <input
            id="release-reason"
            type="text"
            class="input"
            data-autofocus
            maxLength={200}
            value={releaseReason}
            onInput={(e) => setReleaseReason((e.target as HTMLInputElement).value)}
          />
        </div>
      </Modal>
    </div>
  );
}
