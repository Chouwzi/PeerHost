import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { ApiError, api } from "../api/client";
import type { SseConnectionState } from "../api/sse";
import type {
  AdminEventRecord,
  AuditListResponse,
  ConsoleLevel,
} from "../api/types";
import {
  IconAlert,
  IconDownload,
  IconPause,
  IconPlay,
  IconRefresh,
  IconTrash,
} from "../components/Icons";
import { StatusBadge } from "../components/StatusBadge";
import { useToast } from "../components/Toast";
import { parseAnsiLine, sanitizeLogLine, stripAnsi } from "../lib/ansi";
import {
  auditResultKey,
  eventLabelKey,
  formatClock,
  formatDateTime,
} from "../lib/format";
import { useI18n } from "../lib/i18n";
import { isValidConsoleCommand } from "../lib/validators";

export interface ConsoleBufferLine {
  id: string;
  ts: string;
  level: ConsoleLevel;
  line: string;
}

export type ConsoleTab = "console" | "events" | "audit";

const LEVELS: ReadonlyArray<ConsoleLevel> = ["INFO", "WARN", "ERROR", "DEBUG"];
const AUDIT_PAGE_SIZE = 50;

export function ConsoleView({
  sseState,
  activeHostId,
  consoleLines,
  events,
  activeTab,
  onTabChange,
  onClearConsole,
  onClearEvents,
  onAppendLocalLine,
  refreshTick,
}: {
  sseState: SseConnectionState;
  activeHostId: string | null;
  consoleLines: ConsoleBufferLine[];
  events: AdminEventRecord[];
  activeTab: ConsoleTab;
  onTabChange: (tab: ConsoleTab) => void;
  onClearConsole: () => void;
  onClearEvents: () => void;
  onAppendLocalLine: (level: ConsoleLevel, line: string) => void;
  refreshTick: number;
}) {
  const { t } = useI18n();
  const toast = useToast();

  const tab = activeTab;
  const [follow, setFollow] = useState(true);
  const [textFilter, setTextFilter] = useState("");
  const [levelFilter, setLevelFilter] = useState<ConsoleLevel | "ALL">("ALL");

  const [cmdInput, setCmdInput] = useState("");
  const [cmdBusy, setCmdBusy] = useState(false);
  const [cmdHistory, setCmdHistory] = useState<string[]>([]);
  const [histCursor, setHistCursor] = useState(-1);

  const [audit, setAudit] = useState<AuditListResponse | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [auditAction, setAuditAction] = useState("");
  const [auditSearch, setAuditSearch] = useState("");
  const [auditOffset, setAuditOffset] = useState(0);

  const boxRef = useRef<HTMLDivElement | null>(null);

  const filteredLines = useMemo(() => {
    const q = textFilter.trim().toLowerCase();
    return consoleLines.filter((item) => {
      if (levelFilter !== "ALL" && item.level !== levelFilter) return false;
      if (q && !stripAnsi(item.line).toLowerCase().includes(q)) return false;
      return true;
    });
  }, [consoleLines, textFilter, levelFilter]);

  const filteredEvents = useMemo(() => {
    const q = textFilter.trim().toLowerCase();
    if (!q) return events;
    return events.filter((ev) => {
      const labelKey = eventLabelKey(ev.event);
      const labelText = labelKey ? t(labelKey).toLowerCase() : "";
      return (
        ev.event.toLowerCase().includes(q) ||
        labelText.includes(q) ||
        ev.summary.toLowerCase().includes(q)
      );
    });
  }, [events, textFilter, t]);

  const filteredAuditItems = useMemo(() => {
    const rows = audit?.items ?? [];
    const q = auditSearch.trim().toLowerCase();
    if (!q) return rows;
    return rows.filter(
      (r) =>
        r.actor.toLowerCase().includes(q) ||
        r.action.toLowerCase().includes(q) ||
        (r.target ?? "").toLowerCase().includes(q) ||
        (r.detail ?? "").toLowerCase().includes(q) ||
        (r.ip ?? "").toLowerCase().includes(q),
    );
  }, [audit, auditSearch]);

  useEffect(() => {
    if (!follow || tab !== "console") return;
    const el = boxRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [filteredLines.length, follow, tab]);

  const loadAudit = useCallback(
    async (offset: number, action: string, signal?: AbortSignal) => {
      setAuditLoading(true);
      try {
        const res = await api.getAudit(
          {
            limit: AUDIT_PAGE_SIZE,
            offset,
            action: action || undefined,
          },
          signal,
        );
        setAudit(res);
        setAuditError(null);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setAuditError(err instanceof ApiError ? err.message : "Failed to load audit log.");
      } finally {
        setAuditLoading(false);
      }
    },
    [],
  );

  useEffect(() => {
    if (tab !== "audit") return;
    const ac = new AbortController();
    void loadAudit(auditOffset, auditAction, ac.signal);
    return () => ac.abort();
  }, [tab, auditOffset, auditAction, loadAudit, refreshTick]);

  const sendCommand = async (e: Event) => {
    e.preventDefault();
    const issue = isValidConsoleCommand(cmdInput);
    if (issue) {
      toast.push("warn", issue);
      return;
    }
    const clean = cmdInput.trim();
    setCmdBusy(true);
    try {
      const res = await api.sendConsoleCommand(clean);
      setCmdHistory((prev) => [clean, ...prev.filter((c) => c !== clean)].slice(0, 100));
      setHistCursor(-1);
      setCmdInput("");
      onAppendLocalLine("INFO", `> ${clean}`);
      if (res.output.trim()) {
        for (const outLine of res.output.split(/\r?\n/)) {
          if (outLine.trim()) onAppendLocalLine("INFO", outLine);
        }
      }
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : "Command failed.";
      toast.push("danger", msg);
      onAppendLocalLine("ERROR", msg);
    } finally {
      setCmdBusy(false);
    }
  };

  const onCmdKeyDown = (e: KeyboardEvent) => {
    if (e.key === "ArrowUp") {
      if (cmdHistory.length === 0) return;
      e.preventDefault();
      const next = Math.min(cmdHistory.length - 1, histCursor + 1);
      setHistCursor(next);
      setCmdInput(cmdHistory[next] ?? "");
    } else if (e.key === "ArrowDown") {
      if (histCursor < 0) return;
      e.preventDefault();
      const next = histCursor - 1;
      setHistCursor(next);
      setCmdInput(next < 0 ? "" : cmdHistory[next] ?? "");
    }
  };

  const exportLog = () => {
    const content =
      tab === "events"
        ? filteredEvents
            .map(
              (ev) =>
                `[${sanitizeLogLine(ev.ts)}] [${sanitizeLogLine(ev.event)}] ${sanitizeLogLine(ev.summary)}`,
            )
            .join("\n")
        : filteredLines
            .map(
              (l) =>
                `[${sanitizeLogLine(l.ts)}] [${sanitizeLogLine(l.level)}] ${sanitizeLogLine(l.line)}`,
            )
            .join("\n");
    const blob = new Blob([content + "\n"], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `peerhost-${tab}-${new Date().toISOString().slice(0, 19).replace(/:/g, "-")}.log`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const streamTone =
    sseState === "open"
      ? "ok"
      : sseState === "connecting" || sseState === "reconnecting"
        ? "warn"
        : "neutral";

  const streamText =
    sseState === "open"
      ? t("streamLive")
      : sseState === "reconnecting"
        ? t("streamReconnecting")
        : sseState === "connecting"
          ? t("streamConnecting")
          : t("streamOffline");

  const totalAudit = audit?.total ?? 0;
  const pageStart = totalAudit === 0 ? 0 : auditOffset + 1;
  const pageEnd = Math.min(totalAudit, auditOffset + (audit?.items.length ?? 0));

  return (
    <div class="view-stage view-stage-fill">
      <header class="page-header">
        <div class="page-header-copy">
          <h1 class="page-title">{t("consoleTitle")}</h1>
          <p class="page-subtitle">{t("consoleSub")}</p>
        </div>
        <div class="page-actions">
          <StatusBadge tone={streamTone} dot>
            {streamText}
          </StatusBadge>
          {tab !== "audit" ? (
            <button type="button" class="btn btn-secondary btn-sm" onClick={exportLog}>
              <IconDownload size={13} />
              <span>{t("exportLog")}</span>
            </button>
          ) : (
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              disabled={auditLoading}
              onClick={() => void loadAudit(auditOffset, auditAction)}
            >
              <IconRefresh size={13} />
              <span>{t("refresh")}</span>
            </button>
          )}
        </div>
      </header>

      <section class="panel console-panel">
        <div class="tab-strip" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "console"}
            class={tab === "console" ? "tab-btn tab-btn-active" : "tab-btn"}
            onClick={() => onTabChange("console")}
          >
            {t("tabLiveConsole")}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "events"}
            class={tab === "events" ? "tab-btn tab-btn-active" : "tab-btn"}
            onClick={() => onTabChange("events")}
          >
            {t("tabEvents")} ({events.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "audit"}
            class={tab === "audit" ? "tab-btn tab-btn-active" : "tab-btn"}
            onClick={() => onTabChange("audit")}
          >
            {t("tabAudit")}
          </button>
        </div>

        {tab === "console" ? (
          <>
            <div class="toolbar">
              <div class="toolbar-group">
                <input
                  type="search"
                  class="input input-sm search-input-w"
                  placeholder={t("search")}
                  value={textFilter}
                  onInput={(e) => setTextFilter((e.target as HTMLInputElement).value)}
                />
                <button
                  type="button"
                  class={levelFilter === "ALL" ? "chip chip-active" : "chip"}
                  onClick={() => setLevelFilter("ALL")}
                >
                  {t("allLevels")}
                </button>
                {LEVELS.map((lvl) => (
                  <button
                    key={lvl}
                    type="button"
                    class={levelFilter === lvl ? "chip chip-active" : "chip"}
                    onClick={() => setLevelFilter(lvl)}
                  >
                    {lvl}
                  </button>
                ))}
              </div>
              <div class="toolbar-group">
                <span class="field-hint tnum">
                  {filteredLines.length} ({t("ringCapNote")})
                </span>
                <button
                  type="button"
                  class="btn btn-secondary btn-sm"
                  onClick={() => setFollow((v) => !v)}
                >
                  {follow ? <IconPause size={12} /> : <IconPlay size={12} />}
                  <span>{follow ? t("pause") : t("resume")}</span>
                </button>
                <button
                  type="button"
                  class="btn btn-ghost btn-sm"
                  onClick={onClearConsole}
                >
                  <IconTrash size={13} />
                  <span>{t("clearBuffer")}</span>
                </button>
              </div>
            </div>

            <div
              ref={boxRef}
              class="console-box"
              role="log"
              aria-live={follow ? "polite" : "off"}
              onScroll={() => {
                const el = boxRef.current;
                if (!el) return;
                const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 28;
                if (!nearBottom && follow) setFollow(false);
              }}
            >
              {filteredLines.length === 0 ? (
                <div class="ansi-dim">{t("noConsoleLines")}</div>
              ) : (
                filteredLines.map((item) => {
                  const segs = parseAnsiLine(item.line);
                  const lvlCls = `console-lvl console-lvl-${item.level.toLowerCase()}`;
                  return (
                    <div key={item.id} class="console-line">
                      <span class="console-ts">{formatClock(item.ts)}</span>
                      <span class={lvlCls}>{item.level}</span>
                      <span>
                        {segs.map((s, i) =>
                          s.cls ? (
                            <span key={i} class={s.cls}>
                              {s.text}
                            </span>
                          ) : (
                            s.text
                          ),
                        )}
                      </span>
                    </div>
                  );
                })
              )}
            </div>

            <form class="console-input-bar" onSubmit={sendCommand}>
              <span class="console-prompt" aria-hidden="true">
                {activeHostId ? `${activeHostId}$` : "$"}
              </span>
              <input
                type="text"
                class="console-cmd-input"
                maxLength={512}
                disabled={cmdBusy || !activeHostId}
                placeholder={activeHostId ? t("cmdPlaceholder") : t("noActiveHostCmd")}
                value={cmdInput}
                onKeyDown={onCmdKeyDown}
                onInput={(e) => setCmdInput((e.target as HTMLInputElement).value)}
              />
              <button
                type="submit"
                class="btn btn-accent btn-sm"
                disabled={cmdBusy || !activeHostId || !cmdInput.trim()}
              >
                {t("sendCmd")}
              </button>
            </form>
          </>
        ) : tab === "events" ? (
          <>
            <div class="toolbar">
              <input
                type="search"
                class="input input-sm search-input-w"
                placeholder={t("search")}
                value={textFilter}
                onInput={(e) => setTextFilter((e.target as HTMLInputElement).value)}
              />
              <button
                type="button"
                class="btn btn-ghost btn-sm"
                onClick={onClearEvents}
              >
                <IconTrash size={13} />
                <span>{t("clearBuffer")}</span>
              </button>
            </div>
            {filteredEvents.length === 0 ? (
              <div class="empty-state">
                <p class="empty-desc">{t("noEventsDesc")}</p>
              </div>
            ) : (
              <div class="event-list">
                {filteredEvents.map((ev) => {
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
          </>
        ) : (
          <>
            <div class="toolbar">
              <div class="toolbar-group">
                <select
                  class="select select-sm search-input-w"
                  aria-label={t("colAction")}
                  value={auditAction}
                  onChange={(e) => {
                    setAuditAction((e.target as HTMLSelectElement).value);
                    setAuditOffset(0);
                  }}
                >
                  <option value="">{t("allActions")}</option>
                  {(audit?.actions ?? []).map((act) => (
                    <option key={act} value={act}>
                      {act}
                    </option>
                  ))}
                </select>
                <input
                  type="search"
                  class="input input-sm search-input-w"
                  placeholder={t("auditSearchPlaceholder")}
                  value={auditSearch}
                  onInput={(e) => setAuditSearch((e.target as HTMLInputElement).value)}
                />
              </div>
            </div>

            {auditError ? (
              <div class="panel-body">
                <div class="banner banner-danger" role="alert">
                  <span class="banner-copy">
                    <IconAlert size={15} />
                    <span>{auditError}</span>
                  </span>
                </div>
              </div>
            ) : filteredAuditItems.length === 0 ? (
              <div class="empty-state">
                <p class="empty-desc">
                  {auditLoading ? t("loading") : t("noAuditRows")}
                </p>
              </div>
            ) : (
              <>
                <div class="table-wrap">
                  <table class="table">
                    <thead>
                      <tr>
                        <th>{t("colTime")}</th>
                        <th>{t("colActor")}</th>
                        <th>{t("colAction")}</th>
                        <th>{t("colTarget")}</th>
                        <th>{t("colIp")}</th>
                        <th>{t("colResult")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredAuditItems.map((row) => {
                        const resKey = auditResultKey(row.result);
                        return (
                          <tr key={row.id}>
                            <td class="tnum text-muted nowrap">
                              {formatDateTime(row.ts)}
                            </td>
                            <td class="mono">{row.actor}</td>
                            <td class="mono">{row.action}</td>
                            <td>
                              <div class="mono text-secondary">{row.target || "-"}</div>
                              {row.detail ? (
                                <div class="audit-detail" title={row.detail}>
                                  {row.detail}
                                </div>
                              ) : null}
                            </td>
                            <td class="mono text-muted nowrap">{row.ip || "-"}</td>
                            <td>
                              <StatusBadge
                                tone={
                                  row.result === "ok"
                                    ? "ok"
                                    : row.result === "denied"
                                      ? "warn"
                                      : "danger"
                                }
                              >
                                {resKey ? t(resKey) : row.result}
                              </StatusBadge>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                <div class="pagination">
                  <span class="tnum">
                    {t("pageOf")} {pageStart}-{pageEnd} / {totalAudit}
                  </span>
                  <div class="toolbar-group">
                    <button
                      type="button"
                      class="btn btn-secondary btn-sm"
                      disabled={auditOffset === 0 || auditLoading}
                      onClick={() =>
                        setAuditOffset((o) => Math.max(0, o - AUDIT_PAGE_SIZE))
                      }
                    >
                      {t("prevPage")}
                    </button>
                    <button
                      type="button"
                      class="btn btn-secondary btn-sm"
                      disabled={auditOffset + AUDIT_PAGE_SIZE >= totalAudit || auditLoading}
                      onClick={() => setAuditOffset((o) => o + AUDIT_PAGE_SIZE)}
                    >
                      {t("nextPage")}
                    </button>
                  </div>
                </div>
              </>
            )}
          </>
        )}
      </section>
    </div>
  );
}
