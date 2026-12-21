import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { ApiError, api, setUnauthorizedHandler } from "./api/client";
import { eventStream, type SseConnectionState } from "./api/sse";
import type {
  AdminEventRecord,
  AuthSession,
  ConsoleLevel,
  TelemetryPoint,
  TelemetryResponse,
} from "./api/types";
import { CommandPalette } from "./components/CommandPalette";
import { Sidebar, type NavBadges } from "./components/Sidebar";
import {
  ToastContext,
  ToastStack,
  type ToastItem,
  type ToastTone,
} from "./components/Toast";
import { stripAnsi } from "./lib/ansi";
import { summarizeSseEvent } from "./lib/format";
import {
  I18nContext,
  readStoredLocale,
  storeLocale,
  translate,
  type I18nKey,
  type Locale,
} from "./lib/i18n";
import { useAdminRouter } from "./lib/router";
import {
  applyTheme,
  nextTheme,
  readStoredTheme,
  type ThemeMode,
} from "./lib/theme";
import { AddonsView } from "./views/AddonsView";
import {
  ConsoleView,
  type ConsoleBufferLine,
  type ConsoleTab,
} from "./views/ConsoleView";
import { FailoverView } from "./views/FailoverView";
import { FilesView } from "./views/FilesView";
import { LoginView } from "./views/LoginView";
import { OverviewView } from "./views/OverviewView";
import { PlayersView } from "./views/PlayersView";
import { SettingsView } from "./views/SettingsView";
import { SnapshotsView } from "./views/SnapshotsView";

type AuthPhase = "checking" | "disabled" | "unauthenticated" | "authenticated";

const CONSOLE_RING_MAX = 2000;
const EVENT_RING_MAX = 500;
const SPARK_HISTORY_MAX = 60;
const TELEMETRY_POLL_MS = 5000;
const ORPHAN_WARN_THRESHOLD_BYTES = 5 * 1024 * 1024;
const MC_LOG_LEVEL_RE = /\[[^\]\r\n]*\/(WARN(?:ING)?|ERROR|FATAL|SEVERE|DEBUG|TRACE)\]/i;

function normalizeConsoleLevel(raw: string): ConsoleLevel {
  const up = raw.trim().toUpperCase();
  if (up === "WARN" || up === "WARNING") return "WARN";
  if (up === "ERROR" || up === "FATAL" || up === "SEVERE") return "ERROR";
  if (up === "DEBUG" || up === "TRACE") return "DEBUG";
  return "INFO";
}

function inferConsoleLevel(data: Record<string, unknown>, line: string): ConsoleLevel {
  if (typeof data.level === "string" && data.level.trim()) {
    return normalizeConsoleLevel(data.level);
  }
  if (data.stream === "stderr") return "ERROR";
  const match = MC_LOG_LEVEL_RE.exec(stripAnsi(line));
  if (match && match[1]) {
    return normalizeConsoleLevel(match[1]);
  }
  return "INFO";
}

export function App() {
  const { route, navigate } = useAdminRouter();

  const [locale, setLocaleState] = useState<Locale>(() => readStoredLocale());
  const localeRef = useRef<Locale>(locale);
  localeRef.current = locale;

  const [theme, setThemeState] = useState<ThemeMode>(() => readStoredTheme());
  const [authPhase, setAuthPhase] = useState<AuthPhase>("checking");
  const [authNotice, setAuthNotice] = useState<string | null>(null);

  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [consoleTab, setConsoleTab] = useState<ConsoleTab>("console");

  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const toastSeq = useRef(1);

  const [sseState, setSseState] = useState<SseConnectionState>("closed");
  const [telemetry, setTelemetry] = useState<TelemetryResponse | null>(null);
  const [telemetryLoading, setTelemetryLoading] = useState(false);
  const [telemetryError, setTelemetryError] = useState<string | null>(null);
  const [history, setHistory] = useState<TelemetryPoint[]>([]);

  const [consoleLines, setConsoleLines] = useState<ConsoleBufferLine[]>([]);
  const [liveEvents, setLiveEvents] = useState<AdminEventRecord[]>([]);
  const [failoverTick, setFailoverTick] = useState(0);
  const [worldTick, setWorldTick] = useState(0);
  const [playersTick, setPlayersTick] = useState(0);
  const [settingsTick, setSettingsTick] = useState(0);
  const [auditTick, setAuditTick] = useState(0);

  const setLocale = useCallback((next: Locale) => {
    setLocaleState(next);
    storeLocale(next);
  }, []);

  const toggleLocale = useCallback(() => {
    setLocale(locale === "en" ? "vi" : "en");
  }, [locale, setLocale]);

  const cycleTheme = useCallback(() => {
    setThemeState((prev) => {
      const next = nextTheme(prev);
      applyTheme(next);
      return next;
    });
  }, []);

  useEffect(() => {
    storeLocale(locale);
  }, [locale]);

  useEffect(() => {
    applyTheme(theme);
  }, [theme]);

  const t = useCallback((key: I18nKey) => translate(locale, key), [locale]);
  const i18nValue = useMemo(
    () => ({ locale, setLocale, t }),
    [locale, setLocale, t],
  );

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const pushToast = useCallback((tone: ToastTone, message: string) => {
    const id = toastSeq.current++;
    setToasts((prev) => [...prev.slice(-3), { id, tone, message }]);
    const ttlMs = tone === "danger" || tone === "warn" ? 8000 : 4500;
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, ttlMs);
  }, []);

  const toastValue = useMemo(() => ({ push: pushToast }), [pushToast]);

  const openConsoleTab = useCallback(
    (tab: ConsoleTab) => {
      setConsoleTab(tab);
      navigate("console");
    },
    [navigate],
  );

  const checkSession = useCallback(async (signal?: AbortSignal) => {
    setAuthPhase("checking");
    try {
      const session = await api.me(signal);
      if (session.authenticated) {
        setAuthNotice(null);
        setAuthPhase("authenticated");
      } else {
        setAuthPhase("unauthenticated");
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (err instanceof ApiError && (err.status === 404 || err.status === 503)) {
        setAuthPhase("disabled");
      } else {
        setAuthPhase("unauthenticated");
      }
    }
  }, []);

  useEffect(() => {
    const ac = new AbortController();
    void checkSession(ac.signal);
    return () => ac.abort();
  }, [checkSession]);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      eventStream.stop();
      setAuthNotice(translate(locale, "sessionExpired"));
      setAuthPhase("unauthenticated");
    });
    return () => setUnauthorizedHandler(null);
  }, [locale]);

  const fetchTelemetry = useCallback(async (signal?: AbortSignal) => {
    setTelemetryLoading(true);
    try {
      const res = await api.getTelemetry(signal);
      setTelemetry(res);
      setTelemetryError(null);
      setHistory((prev) => {
        if (prev.length === 0 && Array.isArray(res.history) && res.history.length > 0) {
          return res.history.slice(-SPARK_HISTORY_MAX);
        }
        const pt: TelemetryPoint = {
          ts: res.server_time || new Date().toISOString(),
          cpu_percent: res.cpu_percent,
          ram_percent: res.ram_percent,
          disk_percent: res.disk_percent,
          delta_saved_ratio: res.delta_saved_ratio,
        };
        const next = [...prev, pt];
        return next.length > SPARK_HISTORY_MAX
          ? next.slice(next.length - SPARK_HISTORY_MAX)
          : next;
      });
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      setTelemetryError(
        err instanceof ApiError ? err.message : "Failed to fetch telemetry.",
      );
    } finally {
      setTelemetryLoading(false);
    }
  }, []);

  const triggerGlobalRefresh = useCallback(() => {
    void fetchTelemetry();
    setFailoverTick((n) => n + 1);
    setWorldTick((n) => n + 1);
    setPlayersTick((n) => n + 1);
    setSettingsTick((n) => n + 1);
    setAuditTick((n) => n + 1);
  }, [fetchTelemetry]);

  useEffect(() => {
    if (authPhase !== "authenticated") {
      eventStream.stop();
      return;
    }

    const ac = new AbortController();
    void fetchTelemetry(ac.signal);

    const pollId = window.setInterval(() => {
      if (document.visibilityState !== "hidden") {
        void fetchTelemetry();
      }
    }, TELEMETRY_POLL_MS);

    const unsubState = eventStream.subscribeState(setSseState);
    const unsubEvents = eventStream.subscribe((evt) => {
      if (evt.event === "console_line") {
        const line =
          typeof evt.data.line === "string"
            ? evt.data.line
            : JSON.stringify(evt.data);
        const entry: ConsoleBufferLine = {
          id: evt.id,
          ts: evt.ts,
          level: inferConsoleLevel(evt.data, line),
          line,
        };
        setConsoleLines((prev) => {
          const next = [...prev, entry];
          return next.length > CONSOLE_RING_MAX
            ? next.slice(next.length - CONSOLE_RING_MAX)
            : next;
        });
        return;
      }

      const record: AdminEventRecord = {
        id: evt.id,
        event: evt.event,
        ts: evt.ts,
        summary: summarizeSseEvent(evt, localeRef.current),
        data: evt.data,
      };
      setLiveEvents((prev) => [record, ...prev].slice(0, EVENT_RING_MAX));

      switch (evt.event) {
        case "standby_ranked":
          void fetchTelemetry();
          setFailoverTick((n) => n + 1);
          break;
        case "peer_suspect":
          setFailoverTick((n) => n + 1);
          break;
        case "session_claimed":
        case "session_released":
        case "session_expired":
        case "handoff_state":
          void fetchTelemetry();
          setFailoverTick((n) => n + 1);
          setPlayersTick((n) => n + 1);
          break;
        case "snapshot_committed":
          void fetchTelemetry();
          setWorldTick((n) => n + 1);
          break;
        case "audit_event":
          setAuditTick((n) => n + 1);
          break;
        case "resync_required":
          void fetchTelemetry();
          setFailoverTick((n) => n + 1);
          setWorldTick((n) => n + 1);
          setPlayersTick((n) => n + 1);
          setSettingsTick((n) => n + 1);
          setAuditTick((n) => n + 1);
          break;
      }
    });

    eventStream.start();

    return () => {
      ac.abort();
      window.clearInterval(pollId);
      unsubState();
      unsubEvents();
      eventStream.stop();
    };
  }, [authPhase, fetchTelemetry]);

  useEffect(() => {
    if (authPhase !== "authenticated") return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [authPhase]);

  const handleSignedIn = useCallback((_session: AuthSession) => {
    setAuthNotice(null);
    setAuthPhase("authenticated");
  }, []);

  const handleSignOut = useCallback(async () => {
    eventStream.stop();
    try {
      await api.logout();
    } catch {
      // Cookie cleared best-effort
    }
    setTelemetry(null);
    setHistory([]);
    setConsoleLines([]);
    setLiveEvents([]);
    setAuthNotice(null);
    setAuthPhase("unauthenticated");
    pushToast("info", translate(locale, "signedOut"));
  }, [locale, pushToast]);

  const appendLocalConsoleLine = useCallback((level: ConsoleLevel, line: string) => {
    const entry: ConsoleBufferLine = {
      id: `local-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      ts: new Date().toISOString(),
      level,
      line,
    };
    setConsoleLines((prev) => {
      const next = [...prev, entry];
      return next.length > CONSOLE_RING_MAX
        ? next.slice(next.length - CONSOLE_RING_MAX)
        : next;
    });
  }, []);

  const activeHostId =
    telemetry?.session.is_locked && telemetry.session.host_id
      ? telemetry.session.host_id
      : null;

  const consoleErrorCount = useMemo(
    () => consoleLines.reduce((acc, l) => acc + (l.level === "ERROR" ? 1 : 0), 0),
    [consoleLines],
  );

  const navBadges = useMemo<NavBadges>(() => {
    const hs = telemetry?.handoff?.state;
    const handoffAlert =
      hs === "ABORT"
        ? "abort"
        : hs === "DRAINING" ||
            hs === "FLUSHING" ||
            hs === "PROMOTING" ||
            hs === "TRANSFERRING"
          ? "active"
          : null;
    return {
      onlinePlayers: telemetry?.proxy_enabled ? telemetry.online_players : 0,
      handoffAlert,
      orphanWarn: (telemetry?.orphan_blob_bytes ?? 0) >= ORPHAN_WARN_THRESHOLD_BYTES,
      consoleErrors: consoleErrorCount,
    };
  }, [telemetry, consoleErrorCount]);

  return (
    <I18nContext.Provider value={i18nValue}>
      <ToastContext.Provider value={toastValue}>
        {authPhase === "checking" ? (
          <main class="auth-screen">
            <div class="text-muted">{t("loading")}</div>
          </main>
        ) : authPhase === "disabled" || authPhase === "unauthenticated" ? (
          <LoginView
            disabled={authPhase === "disabled"}
            notice={authNotice}
            theme={theme}
            onCycleTheme={cycleTheme}
            onToggleLocale={toggleLocale}
            onSignedIn={handleSignedIn}
            onRetryStatus={() => void checkSession()}
          />
        ) : (
          <div class="shell">
            <a class="skip-link" href="#main-content">
              {t("skipToContent")}
            </a>

            <Sidebar
              route={route}
              mobileOpen={mobileNavOpen}
              onOpenMobile={() => setMobileNavOpen(true)}
              onCloseMobile={() => setMobileNavOpen(false)}
              onNavigate={navigate}
              onOpenPalette={() => setPaletteOpen(true)}
              sseState={sseState}
              activeHostId={activeHostId}
              badges={navBadges}
              theme={theme}
              onCycleTheme={cycleTheme}
              onToggleLocale={toggleLocale}
              onSignOut={() => void handleSignOut()}
            />

            <main id="main-content" class="main-area" tabindex={-1}>
              <div class="main-inner">
                {route === "overview" ? (
                  <OverviewView
                    telemetry={telemetry}
                    history={history}
                    liveEvents={liveEvents}
                    loading={telemetryLoading}
                    error={telemetryError}
                    failoverTick={failoverTick}
                    onRefresh={() => {
                      void fetchTelemetry();
                      setFailoverTick((n) => n + 1);
                    }}
                    onNavigate={navigate}
                    onOpenEvents={() => openConsoleTab("events")}
                  />
                ) : route === "failover" ? (
                  <FailoverView refreshTick={failoverTick} />
                ) : route === "snapshots" ? (
                  <SnapshotsView refreshTick={worldTick} />
                ) : route === "files" ? (
                  <FilesView refreshTick={worldTick} />
                ) : route === "addons" ? (
                  <AddonsView refreshTick={worldTick} />
                ) : route === "players" ? (
                  <PlayersView refreshTick={playersTick} />
                ) : route === "settings" ? (
                  <SettingsView refreshTick={settingsTick} />
                ) : (
                  <ConsoleView
                    sseState={sseState}
                    activeHostId={activeHostId}
                    consoleLines={consoleLines}
                    events={liveEvents}
                    activeTab={consoleTab}
                    onTabChange={setConsoleTab}
                    onClearConsole={() => setConsoleLines([])}
                    onClearEvents={() => setLiveEvents([])}
                    onAppendLocalLine={appendLocalConsoleLine}
                    refreshTick={auditTick}
                  />
                )}
              </div>
            </main>

            <CommandPalette
              open={paletteOpen}
              onClose={() => setPaletteOpen(false)}
              onNavigate={navigate}
              onOpenConsoleTab={openConsoleTab}
              onCycleTheme={cycleTheme}
              onToggleLocale={toggleLocale}
              onRefresh={triggerGlobalRefresh}
            />
          </div>
        )}

        <ToastStack items={toasts} onDismiss={dismissToast} />
      </ToastContext.Provider>
    </I18nContext.Provider>
  );
}
