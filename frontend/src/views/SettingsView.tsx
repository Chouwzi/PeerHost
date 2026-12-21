import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { ApiError, api } from "../api/client";
import {
  MUTABLE_SETTING_KEYS,
  type MutableSettings,
  type SettingsResponse,
  type TunnelProvider,
} from "../api/types";
import { IconAlert, IconChevronDown, IconChevronRight, IconCopy, IconRefresh } from "../components/Icons";
import { StatusBadge } from "../components/StatusBadge";
import { useToast } from "../components/Toast";
import { formatBytes } from "../lib/format";
import { translateEnvDescription, useI18n } from "../lib/i18n";
import { parseJvmMemoryMb } from "../lib/validators";

const TUNNEL_OPTIONS: ReadonlyArray<TunnelProvider> = [
  "frp",
  "rathole",
  "none",
  "cloudflared",
];

function parseOptionalInt(raw: string): number | null {
  const s = raw.trim();
  if (!s) return null;
  const n = Number.parseInt(s, 10);
  return Number.isFinite(n) && n >= 1 ? n : null;
}

export function SettingsView({ refreshTick }: { refreshTick: number }) {
  const { t, locale } = useI18n();
  const toast = useToast();

  const [data, setData] = useState<SettingsResponse | null>(null);
  const [draft, setDraft] = useState<MutableSettings | null>(null);
  const [maxWorldBytesStr, setMaxWorldBytesStr] = useState("");
  const [maxWorldFilesStr, setMaxWorldFilesStr] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [snippetOpen, setSnippetOpen] = useState(false);
  const isDirtyRef = useRef(false);

  const hydrate = useCallback((res: SettingsResponse) => {
    setData(res);
    setDraft({ ...res.mutable });
    setMaxWorldBytesStr(
      res.mutable.max_world_bytes === null ? "" : String(res.mutable.max_world_bytes),
    );
    setMaxWorldFilesStr(
      res.mutable.max_world_files === null ? "" : String(res.mutable.max_world_files),
    );
  }, []);

  const load = useCallback(
    async (signal?: AbortSignal, opts?: { force?: boolean }) => {
      if (!opts?.force && isDirtyRef.current) return;
      setLoading(true);
      try {
        const res = await api.getSettings(signal);
        if (opts?.force || !isDirtyRef.current) {
          hydrate(res);
        }
        setError(null);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setError(err instanceof ApiError ? err.message : "Failed to load settings.");
      } finally {
        setLoading(false);
      }
    },
    [hydrate],
  );

  useEffect(() => {
    if (refreshTick > 0 && isDirtyRef.current) return;
    const ac = new AbortController();
    void load(ac.signal);
    return () => ac.abort();
  }, [load, refreshTick]);

  const effectiveDraft = useMemo<MutableSettings | null>(() => {
    if (!draft) return null;
    return {
      ...draft,
      max_world_bytes: parseOptionalInt(maxWorldBytesStr),
      max_world_files: parseOptionalInt(maxWorldFilesStr),
    };
  }, [draft, maxWorldBytesStr, maxWorldFilesStr]);

  const changedPatch = useMemo<Partial<MutableSettings>>(() => {
    if (!data || !effectiveDraft) return {};
    const out: Partial<MutableSettings> = {};
    for (const key of MUTABLE_SETTING_KEYS) {
      if (effectiveDraft[key] !== data.mutable[key]) {
        (out as Record<string, unknown>)[key] = effectiveDraft[key];
      }
    }
    return out;
  }, [data, effectiveDraft]);

  const dirtyKeys = Object.keys(changedPatch);
  const isDirty = dirtyKeys.length > 0;
  isDirtyRef.current = isDirty;

  const validationError = useMemo<string | null>(() => {
    if (!effectiveDraft) return null;
    if (effectiveDraft.lock_timeout <= effectiveDraft.heartbeat_interval) {
      return t("errLockTimeout");
    }
    const minMb = parseJvmMemoryMb(effectiveDraft.jvm_min_memory);
    const maxMb = parseJvmMemoryMb(effectiveDraft.jvm_max_memory);
    if (minMb === null || maxMb === null) return t("errJvmFormat");
    if (minMb > maxMb) return t("errJvmOrder");
    if (
      !Number.isInteger(effectiveDraft.game_local_port) ||
      effectiveDraft.game_local_port < 1 ||
      effectiveDraft.game_local_port > 65535
    ) {
      return t("errPort");
    }
    return null;
  }, [effectiveDraft, t]);

  const handleSave = async () => {
    if (!isDirty || validationError || saving) return;
    setSaving(true);
    try {
      const updated = await api.patchSettings(changedPatch);
      hydrate(updated);
      toast.push("ok", t("settingsSaved"));
    } catch (err) {
      toast.push("danger", err instanceof ApiError ? err.message : "Failed to save settings.");
    } finally {
      setSaving(false);
    }
  };

  const copySnippet = async () => {
    if (!data?.env_snippet) return;
    try {
      await navigator.clipboard.writeText(data.env_snippet);
      toast.push("ok", t("copied"));
    } catch {
      toast.push("warn", "Clipboard access unavailable in this browser context.");
    }
  };

  const setField = <K extends keyof MutableSettings>(k: K, v: MutableSettings[K]) => {
    setDraft((prev) => (prev ? { ...prev, [k]: v } : prev));
  };

  return (
    <div class="view-stage">
      <header class="page-header">
        <div class="page-header-copy">
          <h1 class="page-title">{t("settingsTitle")}</h1>
          <p class="page-subtitle">{t("settingsSub")}</p>
        </div>
        <div class="page-actions">
          <button
            type="button"
            class="btn btn-secondary"
            disabled={loading || saving}
            onClick={() => void load(undefined, { force: true })}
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
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            onClick={() => void load(undefined, { force: true })}
          >
            {t("retry")}
          </button>
        </div>
      ) : null}

      {validationError ? (
        <div class="banner banner-warn" role="alert">
          <span class="banner-copy">
            <IconAlert size={15} />
            <span>{validationError}</span>
          </span>
        </div>
      ) : null}

      {draft ? (
        <div class="settings-grid">
          <div class="settings-col">
            {/* World & JVM (4 fields) */}
            <section class="panel">
              <div class="panel-head">
                <h2 class="panel-title">{t("secWorldJvm")}</h2>
              </div>
              <div class="panel-body form-grid">
                <div class="field">
                  <label class="field-label" for="set-server-jar">
                    {t("fieldServerJar")}
                  </label>
                  <input
                    id="set-server-jar"
                    type="text"
                    class="input mono"
                    value={draft.server_jar}
                    onInput={(e) =>
                      setField("server_jar", (e.target as HTMLInputElement).value)
                    }
                  />
                </div>
                <div class="field">
                  <label class="field-label" for="set-java-ver">
                    {t("fieldJavaVersion")}
                  </label>
                  <input
                    id="set-java-ver"
                    type="text"
                    class="input mono"
                    placeholder="17 / 21 / 25"
                    value={draft.java_version}
                    onInput={(e) =>
                      setField("java_version", (e.target as HTMLInputElement).value)
                    }
                  />
                </div>
                <div class="field">
                  <label class="field-label" for="set-jvm-min">
                    {t("fieldJvmMin")}
                  </label>
                  <input
                    id="set-jvm-min"
                    type="text"
                    class="input mono"
                    placeholder="4G"
                    value={draft.jvm_min_memory}
                    onInput={(e) =>
                      setField("jvm_min_memory", (e.target as HTMLInputElement).value)
                    }
                  />
                </div>
                <div class="field">
                  <label class="field-label" for="set-jvm-max">
                    {t("fieldJvmMax")}
                  </label>
                  <input
                    id="set-jvm-max"
                    type="text"
                    class="input mono"
                    placeholder="4G"
                    value={draft.jvm_max_memory}
                    onInput={(e) =>
                      setField("jvm_max_memory", (e.target as HTMLInputElement).value)
                    }
                  />
                </div>
              </div>
            </section>

            {/* Tunnel & proxy (3 fields) */}
            <section class="panel">
              <div class="panel-head">
                <h2 class="panel-title">{t("secTunnelProxy")}</h2>
              </div>
              <div class="panel-body form-grid">
                <div class="field">
                  <label class="field-label" for="set-tunnel-provider">
                    {t("fieldTunnelProvider")}
                  </label>
                  <select
                    id="set-tunnel-provider"
                    class="select mono"
                    value={draft.tunnel_provider}
                    onChange={(e) =>
                      setField(
                        "tunnel_provider",
                        (e.target as HTMLSelectElement).value as TunnelProvider,
                      )
                    }
                  >
                    {TUNNEL_OPTIONS.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>
                </div>
                <div class="field">
                  <label class="field-label" for="set-game-host">
                    {t("fieldGameHostname")}
                  </label>
                  <input
                    id="set-game-host"
                    type="text"
                    class="input mono"
                    placeholder="mc.example.com"
                    value={draft.game_hostname}
                    onInput={(e) =>
                      setField("game_hostname", (e.target as HTMLInputElement).value)
                    }
                  />
                </div>
                <div class="field">
                  <label class="field-label" for="set-game-port">
                    {t("fieldGamePort")}
                  </label>
                  <input
                    id="set-game-port"
                    type="number"
                    min={1}
                    max={65535}
                    class="input tnum"
                    value={draft.game_local_port}
                    onInput={(e) =>
                      setField(
                        "game_local_port",
                        Number.parseInt((e.target as HTMLInputElement).value || "0", 10),
                      )
                    }
                  />
                </div>
              </div>
            </section>
          </div>

          {/* Sync & quotas (7 fields) */}
          <section class="panel">
            <div class="panel-head">
              <h2 class="panel-title">{t("secSyncQuotas")}</h2>
            </div>
            <div class="panel-body stack-md">
              <div class="switch-field">
                <div>
                  <div class="field-label">{t("fieldMirrorSync")}</div>
                  <div class="field-hint">{t("fieldMirrorSyncHint")}</div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={draft.mirror_sync}
                  aria-label={t("fieldMirrorSync")}
                  class={draft.mirror_sync ? "switch switch-on" : "switch"}
                  onClick={() => setField("mirror_sync", !draft.mirror_sync)}
                >
                  <span class="switch-thumb" />
                </button>
              </div>

              <div class="form-grid">
                <div class="field">
                  <label class="field-label" for="set-hb">
                    {t("fieldHeartbeat")}
                  </label>
                  <input
                    id="set-hb"
                    type="number"
                    min={1}
                    class="input tnum"
                    value={draft.heartbeat_interval}
                    onInput={(e) =>
                      setField(
                        "heartbeat_interval",
                        Math.max(1, Number.parseInt((e.target as HTMLInputElement).value || "1", 10)),
                      )
                    }
                  />
                </div>
                <div class="field">
                  <label class="field-label" for="set-lock-timeout">
                    {t("fieldLockTimeout")}
                  </label>
                  <input
                    id="set-lock-timeout"
                    type="number"
                    min={5}
                    class="input tnum"
                    value={draft.lock_timeout}
                    onInput={(e) =>
                      setField(
                        "lock_timeout",
                        Math.max(5, Number.parseInt((e.target as HTMLInputElement).value || "5", 10)),
                      )
                    }
                  />
                </div>
                <div class="field">
                  <label class="field-label" for="set-snap-interval">
                    {t("fieldSnapshotInterval")}
                  </label>
                  <input
                    id="set-snap-interval"
                    type="number"
                    min={5}
                    class="input tnum"
                    value={draft.snapshot_interval_seconds}
                    onInput={(e) =>
                      setField(
                        "snapshot_interval_seconds",
                        Math.max(5, Number.parseInt((e.target as HTMLInputElement).value || "5", 10)),
                      )
                    }
                  />
                </div>
                <div class="field">
                  <label class="field-label" for="set-max-upload">
                    {t("fieldMaxUpload")}
                  </label>
                  <input
                    id="set-max-upload"
                    type="number"
                    min={1}
                    class="input tnum"
                    value={draft.max_upload_bytes}
                    onInput={(e) =>
                      setField(
                        "max_upload_bytes",
                        Math.max(1, Number.parseInt((e.target as HTMLInputElement).value || "1", 10)),
                      )
                    }
                  />
                  <span class="field-hint tnum">
                    {formatBytes(draft.max_upload_bytes)}
                  </span>
                </div>
                <div class="field">
                  <label class="field-label" for="set-max-world-bytes">
                    {t("fieldMaxWorldBytes")}
                  </label>
                  <input
                    id="set-max-world-bytes"
                    type="number"
                    min={1}
                    class="input tnum"
                    placeholder={t("unset")}
                    value={maxWorldBytesStr}
                    onInput={(e) =>
                      setMaxWorldBytesStr((e.target as HTMLInputElement).value)
                    }
                  />
                  {parseOptionalInt(maxWorldBytesStr) !== null ? (
                    <span class="field-hint tnum">
                      {formatBytes(parseOptionalInt(maxWorldBytesStr))}
                    </span>
                  ) : null}
                </div>
                <div class="field">
                  <label class="field-label" for="set-max-world-files">
                    {t("fieldMaxWorldFiles")}
                  </label>
                  <input
                    id="set-max-world-files"
                    type="number"
                    min={1}
                    class="input tnum"
                    placeholder={t("unset")}
                    value={maxWorldFilesStr}
                    onInput={(e) =>
                      setMaxWorldFilesStr((e.target as HTMLInputElement).value)
                    }
                  />
                </div>
              </div>
            </div>
          </section>
        </div>
      ) : null}

      {/* Read-only env key status matrix (NEVER secret values!) */}
      <section class="panel">
        <div class="panel-head">
          <div>
            <h2 class="panel-title">{t("secEnvMatrix")}</h2>
            <p class="panel-subtitle">{t("secEnvSub")}</p>
          </div>
          {data?.env_snippet ? (
            <div class="toolbar-group">
              <button
                type="button"
                class="btn btn-secondary btn-sm"
                aria-expanded={snippetOpen}
                onClick={() => setSnippetOpen((v) => !v)}
              >
                {snippetOpen ? (
                  <IconChevronDown size={13} />
                ) : (
                  <IconChevronRight size={13} />
                )}
                <span>
                  {snippetOpen ? t("hideEnvSnippet") : t("showEnvSnippet")}
                </span>
              </button>
              <button
                type="button"
                class="btn btn-secondary btn-sm"
                onClick={() => void copySnippet()}
              >
                <IconCopy size={13} />
                <span>{t("copySnippet")}</span>
              </button>
            </div>
          ) : null}
        </div>
        <div class="table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>{t("envColKey")}</th>
                <th>{t("colStatus")}</th>
                <th>{t("envColNote")}</th>
              </tr>
            </thead>
            <tbody>
              {(data?.readonly_env ?? []).map((item) => (
                <tr key={item.key}>
                  <td class="mono">{item.key}</td>
                  <td>
                    <StatusBadge tone={item.configured ? "ok" : "neutral"} dot>
                      {item.configured ? t("configured") : t("unset")}
                    </StatusBadge>
                  </td>
                  <td class="text-secondary">
                    {translateEnvDescription(locale, item.key, item.description)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {data?.env_snippet && snippetOpen ? (
          <div class="panel-body">
            <div class="field">
              <span class="field-label">{t("envSnippetTitle")}</span>
              <pre class="code-block">{data.env_snippet}</pre>
            </div>
          </div>
        ) : null}
      </section>

      {/* Sticky unsaved changes bar */}
      {isDirty && data ? (
        <div class="dirty-bar" role="region" aria-live="polite">
          <span>
            {t("dirtyNotice")} ({dirtyKeys.length})
          </span>
          <div class="toolbar-group">
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              disabled={saving}
              onClick={() => hydrate(data)}
            >
              {t("discard")}
            </button>
            <button
              type="button"
              class="btn btn-primary btn-sm"
              disabled={saving || validationError !== null}
              onClick={() => void handleSave()}
            >
              {saving ? t("saving") : t("saveChanges")}
            </button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
