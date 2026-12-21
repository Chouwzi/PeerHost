import { Fragment } from "preact";
import { useCallback, useEffect, useMemo, useState } from "preact/hooks";
import { ApiError, api } from "../api/client";
import type {
  GcResponse,
  SnapshotDiffResponse,
  SnapshotListResponse,
  SnapshotSummary,
} from "../api/types";
import {
  IconAlert,
  IconChevronDown,
  IconChevronRight,
  IconDownload,
  IconPlus,
  IconRefresh,
  IconRotateCcw,
  IconTrash,
} from "../components/Icons";
import { Modal } from "../components/Modal";
import { StatusBadge } from "../components/StatusBadge";
import { SnapshotTransferChart } from "../components/TelemetryChart";
import { useToast } from "../components/Toast";
import {
  computeSavingsRatio,
  formatBytes,
  formatDateTime,
  formatRatio,
  snapshotKindKey,
} from "../lib/format";
import { useI18n } from "../lib/i18n";

const SNAPSHOT_KINDS = ["auto", "manual", "handoff", "rollback", "admin"] as const;

export function SnapshotsView({ refreshTick }: { refreshTick: number }) {
  const { t } = useI18n();
  const toast = useToast();

  const [data, setData] = useState<SnapshotListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [triggerBusy, setTriggerBusy] = useState(false);

  const [kindFilter, setKindFilter] = useState<string>("ALL");
  const [searchFilter, setSearchFilter] = useState("");

  const [expandedRev, setExpandedRev] = useState<number | null>(null);
  const [diffs, setDiffs] = useState<Record<number, SnapshotDiffResponse>>({});
  const [diffLoading, setDiffLoading] = useState<number | null>(null);
  const [diffError, setDiffError] = useState<string | null>(null);

  const [restoreTarget, setRestoreTarget] = useState<SnapshotSummary | null>(null);
  const [restoreInput, setRestoreInput] = useState("");
  const [restoreNote, setRestoreNote] = useState("");
  const [restoreBusy, setRestoreBusy] = useState(false);

  const [gcOpen, setGcOpen] = useState(false);
  const [gcPreview, setGcPreview] = useState<GcResponse | null>(null);
  const [gcLoading, setGcLoading] = useState(false);
  const [gcBusy, setGcBusy] = useState(false);

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    try {
      const res = await api.getSnapshots(signal);
      setData(res);
      setError(null);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      setError(err instanceof ApiError ? err.message : "Failed to load snapshots.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const ac = new AbortController();
    void load(ac.signal);
    return () => ac.abort();
  }, [load, refreshTick]);

  const toggleDiff = async (snap: SnapshotSummary) => {
    if (expandedRev === snap.rev) {
      setExpandedRev(null);
      return;
    }
    setExpandedRev(snap.rev);
    setDiffError(null);
    if (diffs[snap.rev]) return;

    const baseRev = snap.parent_rev ?? Math.max(0, snap.rev - 1);
    setDiffLoading(snap.rev);
    try {
      const res = await api.diffSnapshots(baseRev, snap.rev);
      setDiffs((prev) => ({ ...prev, [snap.rev]: res }));
    } catch (err) {
      setDiffError(err instanceof ApiError ? err.message : "Failed to load snapshot diff.");
    } finally {
      setDiffLoading(null);
    }
  };

  const handleTrigger = async () => {
    setTriggerBusy(true);
    try {
      const res = await api.triggerSnapshot();
      toast.push("ok", res.message || t("snapshotTriggered"));
      void load();
    } catch (err) {
      toast.push("danger", err instanceof ApiError ? err.message : "Failed to trigger snapshot.");
    } finally {
      setTriggerBusy(false);
    }
  };

  const handleRestore = async () => {
    if (!restoreTarget) return;
    setRestoreBusy(true);
    try {
      const res = await api.rollbackSnapshot(restoreTarget.rev, {
        confirm_rev: restoreTarget.rev,
        note: restoreNote.trim() || undefined,
      });
      toast.push("ok", `${t("restored")} (rev ${res.new_rev})`);
      setRestoreTarget(null);
      setRestoreInput("");
      setRestoreNote("");
      void load();
    } catch (err) {
      toast.push("danger", err instanceof ApiError ? err.message : "Restore failed.");
    } finally {
      setRestoreBusy(false);
    }
  };

  const openGcModal = async () => {
    setGcOpen(true);
    setGcPreview(null);
    setGcLoading(true);
    try {
      const preview = await api.runSnapshotGc({ dry_run: true });
      setGcPreview(preview);
    } catch (err) {
      toast.push("danger", err instanceof ApiError ? err.message : "Failed to inspect blobs.");
      setGcOpen(false);
    } finally {
      setGcLoading(false);
    }
  };

  const executeGc = async () => {
    setGcBusy(true);
    try {
      const res = await api.runSnapshotGc({ dry_run: false });
      toast.push(
        "ok",
        `${t("gcDone")} (${res.deleted_blobs} ${t("gcBlobs").toLowerCase()}, ${formatBytes(res.deleted_bytes)})`,
      );
      setGcOpen(false);
      void load();
    } catch (err) {
      toast.push("danger", err instanceof ApiError ? err.message : "Garbage collection failed.");
    } finally {
      setGcBusy(false);
    }
  };

  const stats = data?.stats;
  const snapshots = data?.snapshots ?? [];

  const filteredSnapshots = useMemo(() => {
    const q = searchFilter.trim().toLowerCase();
    return snapshots.filter((snap) => {
      if (kindFilter !== "ALL" && snap.kind !== kindFilter) return false;
      if (!q) return true;
      return (
        String(snap.rev).includes(q) ||
        `rev ${snap.rev}`.includes(q) ||
        (snap.host_id ?? "").toLowerCase().includes(q) ||
        (snap.actor ?? "").toLowerCase().includes(q) ||
        (snap.note ?? "").toLowerCase().includes(q)
      );
    });
  }, [snapshots, kindFilter, searchFilter]);

  const restoreMatches =
    restoreTarget !== null && restoreInput.trim() === String(restoreTarget.rev);

  return (
    <div class="view-stage">
      <header class="page-header">
        <div class="page-header-copy">
          <h1 class="page-title">{t("snapshotsTitle")}</h1>
          <p class="page-subtitle">{t("snapshotsSub")}</p>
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
            class="btn btn-secondary"
            onClick={() => void openGcModal()}
          >
            <IconTrash size={14} />
            <span>{t("runGc")}</span>
          </button>
          <button
            type="button"
            class="btn btn-primary"
            disabled={triggerBusy}
            onClick={() => void handleTrigger()}
          >
            <IconPlus size={14} />
            <span>{t("triggerSnapshot")}</span>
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

      {/* Summary stats ledger */}
      <section class="kpi-ledger">
        <div class="kpi-cell">
          <span class="kpi-label">{t("statRevisions")}</span>
          <span class="kpi-figure tnum">{stats ? String(stats.snapshot_count) : "-"}</span>
        </div>
        <div class="kpi-cell">
          <span class="kpi-label">{t("statBlobs")}</span>
          <span class="kpi-figure tnum">{stats ? formatBytes(stats.blob_bytes) : "-"}</span>
          <span class="kpi-meta tnum">
            {stats ? `${stats.blob_count} ${t("gcBlobs").toLowerCase()}` : ""}
          </span>
        </div>
        <div class="kpi-cell">
          <span class="kpi-label">{t("statOrphans")}</span>
          <span class="kpi-figure tnum">
            {stats ? formatBytes(stats.orphan_blob_bytes) : "-"}
          </span>
          <span class="kpi-meta tnum">
            {stats ? `${stats.orphan_blob_count} ${t("gcBlobs").toLowerCase()}` : ""}
          </span>
        </div>
        <div class="kpi-cell">
          <span class="kpi-label">{t("statSaved")}</span>
          <span class="kpi-figure tnum">
            {stats ? formatBytes(stats.total_saved_bytes) : "-"}
          </span>
          <span class="kpi-meta tnum">
            {stats && stats.total_raw_equivalent_bytes > 0
              ? formatRatio(stats.total_saved_bytes / stats.total_raw_equivalent_bytes)
              : ""}
          </span>
        </div>
      </section>

      {/* Interactive snapshot upload vs raw world size chart */}
      <SnapshotTransferChart snapshots={snapshots} />

      <section class="panel">
        {snapshots.length > 0 ? (
          <div class="toolbar">
            <div class="toolbar-group">
              <button
                type="button"
                class={kindFilter === "ALL" ? "chip chip-active" : "chip"}
                onClick={() => setKindFilter("ALL")}
              >
                {t("allKinds")}
              </button>
              {SNAPSHOT_KINDS.map((k) => {
                const key = snapshotKindKey(k);
                return (
                  <button
                    key={k}
                    type="button"
                    class={kindFilter === k ? "chip chip-active" : "chip"}
                    onClick={() => setKindFilter(k)}
                  >
                    {key ? t(key) : k}
                  </button>
                );
              })}
            </div>
            <input
              type="search"
              class="input input-sm search-input-w"
              placeholder={t("search")}
              value={searchFilter}
              onInput={(e) => setSearchFilter((e.target as HTMLInputElement).value)}
            />
          </div>
        ) : null}

        {filteredSnapshots.length === 0 ? (
          <div class="empty-state">
            <div class="empty-title">
              {loading
                ? t("loading")
                : snapshots.length > 0
                  ? t("noResults")
                  : t("noSnapshotsTitle")}
            </div>
            {!loading && snapshots.length === 0 ? (
              <p class="empty-desc">{t("noSnapshotsDesc")}</p>
            ) : null}
          </div>
        ) : (
          <div class="table-wrap">
            <table class="table table-compact">
              <thead>
                <tr>
                  <th>{t("colRevision")}</th>
                  <th>{t("colTime")}</th>
                  <th>{t("colHost")}</th>
                  <th>{t("colKind")}</th>
                  <th class="col-num">{t("colChanges")}</th>
                  <th class="col-num">{t("colUploaded")}</th>
                  <th class="col-num">{t("colSavings")}</th>
                  <th class="col-num">{t("colAction")}</th>
                </tr>
              </thead>
              <tbody>
                {filteredSnapshots.map((snap) => {
                  const isExpanded = expandedRev === snap.rev;
                  const diff = diffs[snap.rev];
                  const kindKey = snapshotKindKey(snap.kind);
                  const ratio = computeSavingsRatio(
                    snap.uploaded_bytes,
                    snap.raw_bytes_equivalent || snap.total_raw_bytes,
                  );
                  const changeParts = [`${snap.changed_files} ${t("filesShort")}`];
                  if (snap.changed_chunks !== undefined && snap.changed_chunks > 0) {
                    changeParts.push(`${snap.changed_chunks} ${t("chunksShort")}`);
                  }
                  if (snap.deleted_files > 0) {
                    changeParts.push(`-${snap.deleted_files} ${t("deletedShort")}`);
                  }

                  return (
                    <Fragment key={snap.rev}>
                      <tr class={isExpanded ? "row-selected" : undefined}>
                        <td class="tnum nowrap">
                          <div class="row-nowrap">
                            <span class="mono">rev {snap.rev}</span>
                            {data?.head_rev === snap.rev ? (
                              <StatusBadge tone="accent">{t("badgeLatest")}</StatusBadge>
                            ) : null}
                          </div>
                        </td>
                        <td class="tnum text-secondary nowrap">
                          {formatDateTime(snap.created_at)}
                        </td>
                        <td
                          class="mono nowrap"
                          title={`${t("epoch")} #${snap.host_epoch}`}
                        >
                          {snap.host_id || snap.actor || "-"}
                        </td>
                        <td class="nowrap">
                          <StatusBadge
                            tone={
                              snap.kind === "rollback"
                                ? "warn"
                                : snap.kind === "handoff"
                                  ? "info"
                                  : snap.kind === "admin"
                                    ? "accent"
                                    : "neutral"
                            }
                          >
                            {kindKey ? t(kindKey) : snap.kind}
                          </StatusBadge>
                        </td>
                        <td class="col-num tnum nowrap">{changeParts.join(", ")}</td>
                        <td class="col-num tnum nowrap">
                          {formatBytes(snap.uploaded_bytes)} /{" "}
                          <span class="text-muted">
                            {formatBytes(snap.raw_bytes_equivalent || snap.total_raw_bytes)}
                          </span>
                        </td>
                        <td class="col-num tnum text-ok nowrap">{formatRatio(ratio)}</td>
                        <td class="col-num">
                          <div class="row-actions">
                            <button
                              type="button"
                              class="btn btn-ghost btn-sm"
                              aria-expanded={isExpanded}
                              onClick={() => void toggleDiff(snap)}
                            >
                              {isExpanded ? (
                                <IconChevronDown size={13} />
                              ) : (
                                <IconChevronRight size={13} />
                              )}
                              <span>{t("diffToggle")}</span>
                            </button>
                            <a
                              href={api.snapshotArchiveUrl(snap.rev)}
                              class="btn btn-ghost btn-icon-sm"
                              title={t("downloadArchive")}
                              aria-label={t("downloadArchive")}
                              download
                            >
                              <IconDownload size={14} />
                            </a>
                            <button
                              type="button"
                              class="btn btn-secondary btn-sm"
                              disabled={data?.head_rev === snap.rev}
                              onClick={() => {
                                setRestoreInput("");
                                setRestoreNote("");
                                setRestoreTarget(snap);
                              }}
                            >
                              <IconRotateCcw size={13} />
                              <span>{t("restoreRev")}</span>
                            </button>
                          </div>
                        </td>
                      </tr>
                      {isExpanded ? (
                        <tr class="row-detail">
                          <td colSpan={8}>
                            <p class="field-hint">
                              {t("epoch")} #{snap.host_epoch}
                              {snap.note ? ` - ${snap.note}` : ""}
                            </p>
                            {diffLoading === snap.rev ? (
                              <div class="text-muted">{t("diffLoading")}</div>
                            ) : diffError ? (
                              <div class="text-danger">{diffError}</div>
                            ) : diff ? (
                              <div class="diff-grid">
                                <div class="diff-col">
                                  <div class="diff-col-head text-ok">
                                    <span>+ {t("diffAdded")}</span>
                                    <span class="tnum">{diff.added.length}</span>
                                  </div>
                                  <div class="diff-list">
                                    {diff.added.length === 0 ? (
                                      <div class="diff-item text-muted">
                                        {t("diffEmpty")}
                                      </div>
                                    ) : (
                                      diff.added.map((e) => (
                                        <div key={e.path} class="diff-item text-ok">
                                          + {e.path}
                                        </div>
                                      ))
                                    )}
                                  </div>
                                </div>
                                <div class="diff-col">
                                  <div class="diff-col-head text-warn">
                                    <span>~ {t("diffModified")}</span>
                                    <span class="tnum">{diff.modified.length}</span>
                                  </div>
                                  <div class="diff-list">
                                    {diff.modified.length === 0 ? (
                                      <div class="diff-item text-muted">
                                        {t("diffEmpty")}
                                      </div>
                                    ) : (
                                      diff.modified.map((e) => (
                                        <div key={e.path} class="diff-item text-warn">
                                          ~ {e.path}
                                          {e.changed_chunks
                                            ? ` (${e.changed_chunks} ${t("chunksShort")})`
                                            : ""}
                                        </div>
                                      ))
                                    )}
                                  </div>
                                </div>
                                <div class="diff-col">
                                  <div class="diff-col-head text-danger">
                                    <span>- {t("diffDeleted")}</span>
                                    <span class="tnum">{diff.deleted.length}</span>
                                  </div>
                                  <div class="diff-list">
                                    {diff.deleted.length === 0 ? (
                                      <div class="diff-item text-muted">
                                        {t("diffEmpty")}
                                      </div>
                                    ) : (
                                      diff.deleted.map((e) => (
                                        <div key={e.path} class="diff-item text-danger">
                                          - {e.path}
                                        </div>
                                      ))
                                    )}
                                  </div>
                                </div>
                              </div>
                            ) : null}
                          </td>
                        </tr>
                      ) : null}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Non-destructive Restore modal (typed rev confirm) */}
      <Modal
        open={restoreTarget !== null}
        title={
          restoreTarget
            ? `${t("restoreTitle")} (rev ${restoreTarget.rev})`
            : t("restoreTitle")
        }
        onClose={() => !restoreBusy && setRestoreTarget(null)}
        footer={
          <>
            <button
              type="button"
              class="btn btn-secondary"
              disabled={restoreBusy}
              onClick={() => setRestoreTarget(null)}
            >
              {t("cancel")}
            </button>
            <button
              type="button"
              class="btn btn-primary"
              disabled={!restoreMatches || restoreBusy}
              onClick={() => void handleRestore()}
            >
              {t("restoreRev")}
            </button>
          </>
        }
      >
        <p>{t("restoreDesc")}</p>
        <div class="field">
          <label class="field-label" for="restore-confirm-rev">
            {t("restoreConfirmLabel")} ({restoreTarget?.rev})
          </label>
          <input
            id="restore-confirm-rev"
            type="text"
            inputMode="numeric"
            class="input mono"
            data-autofocus
            placeholder={restoreTarget ? String(restoreTarget.rev) : ""}
            value={restoreInput}
            onInput={(e) => setRestoreInput((e.target as HTMLInputElement).value)}
          />
        </div>
        <div class="field">
          <label class="field-label" for="restore-note">
            {t("restoreNoteLabel")}
          </label>
          <input
            id="restore-note"
            type="text"
            class="input"
            maxLength={200}
            value={restoreNote}
            onInput={(e) => setRestoreNote((e.target as HTMLInputElement).value)}
          />
        </div>
      </Modal>

      {/* Garbage collection modal with reclaimable dry-run preview */}
      <Modal
        open={gcOpen}
        title={t("gcTitle")}
        onClose={() => !gcBusy && setGcOpen(false)}
        footer={
          <>
            <button
              type="button"
              class="btn btn-secondary"
              disabled={gcBusy}
              onClick={() => setGcOpen(false)}
            >
              {t("cancel")}
            </button>
            <button
              type="button"
              class="btn btn-danger"
              disabled={
                gcLoading ||
                gcBusy ||
                !gcPreview ||
                gcPreview.reclaimable_blobs === 0
              }
              onClick={() => void executeGc()}
            >
              {t("gcExecute")}
            </button>
          </>
        }
      >
        <p>{t("gcDesc")}</p>
        {gcLoading ? (
          <p class="text-muted">{t("gcPreviewLoading")}</p>
        ) : gcPreview ? (
          <div class="stack-sm">
            {gcPreview.skipped_pinned ? (
              <div class="banner banner-warn">
                <span class="banner-copy">
                  <IconAlert size={15} />
                  <span>{t("gcPinnedWarn")}</span>
                </span>
              </div>
            ) : null}
            <dl class="kv-grid">
              <div class="kv-item">
                <dt class="kv-label">{t("gcBlobs")}</dt>
                <dd class="kv-value tnum">{gcPreview.reclaimable_blobs}</dd>
              </div>
              <div class="kv-item">
                <dt class="kv-label">{t("gcReclaimable")}</dt>
                <dd class="kv-value tnum">{formatBytes(gcPreview.reclaimable_bytes)}</dd>
              </div>
            </dl>
          </div>
        ) : null}
      </Modal>
    </div>
  );
}
