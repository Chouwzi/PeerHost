import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { ApiError, MAX_JAR_BYTES, api } from "../api/client";
import type { AddonItem, AddonKind } from "../api/types";
import {
  IconAlert,
  IconExternal,
  IconRefresh,
  IconTrash,
  IconUpload,
} from "../components/Icons";
import { Modal } from "../components/Modal";
import { StatusBadge } from "../components/StatusBadge";
import { useToast } from "../components/Toast";
import { formatBytes, formatDateTime, safeExternalUrl } from "../lib/format";
import { useI18n } from "../lib/i18n";

export function AddonsView({ refreshTick }: { refreshTick: number }) {
  const { t } = useI18n();
  const toast = useToast();

  const [kind, setKind] = useState<AddonKind>("plugins");
  const [items, setItems] = useState<AddonItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [uploading, setUploading] = useState<string | null>(null);
  const [toggling, setToggling] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<AddonItem | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);

  const [dragActive, setDragActive] = useState(false);
  const dragDepth = useRef(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const load = useCallback(async (targetKind: AddonKind, signal?: AbortSignal) => {
    setLoading(true);
    try {
      const res = await api.listAddons(targetKind, signal);
      setItems(res.items);
      setError(null);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      setError(err instanceof ApiError ? err.message : "Failed to load JAR list.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const ac = new AbortController();
    void load(kind, ac.signal);
    return () => ac.abort();
  }, [kind, load, refreshTick]);

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (item) =>
        item.name.toLowerCase().includes(q) ||
        item.filename.toLowerCase().includes(q) ||
        (item.description ?? "").toLowerCase().includes(q) ||
        item.loader.toLowerCase().includes(q),
    );
  }, [items, filter]);

  const enabledCount = useMemo(
    () => items.reduce((acc, it) => acc + (it.enabled ? 1 : 0), 0),
    [items],
  );
  const warningCount = useMemo(
    () =>
      items.reduce(
        (acc, it) =>
          acc + (it.is_client_only || it.is_proxy_plugin || it.warnings.length > 0 ? 1 : 0),
        0,
      ),
    [items],
  );
  const totalBytes = useMemo(
    () => items.reduce((acc, it) => acc + (it.size_bytes || 0), 0),
    [items],
  );

  const handleUploadList = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    for (const file of Array.from(files)) {
      if (!file.name.toLowerCase().endsWith(".jar") || file.size > MAX_JAR_BYTES) {
        toast.push("warn", `${file.name}: ${t("addonInvalidType")}`);
        continue;
      }
      setUploading(file.name);
      try {
        await api.uploadAddon(kind, file);
        toast.push("ok", `${file.name}: ${t("addonUploaded")}`);
        await load(kind);
      } catch (err) {
        toast.push(
          "danger",
          `${file.name}: ${err instanceof ApiError ? err.message : "Upload failed."}`,
        );
      } finally {
        setUploading(null);
      }
    }
  };

  const handleToggle = async (item: AddonItem) => {
    setToggling(item.filename);
    try {
      const res = await api.toggleAddon(kind, item.filename, !item.enabled);
      setItems((prev) =>
        prev.map((x) => (x.filename === item.filename ? res.item : x)),
      );
      toast.push(
        "ok",
        `${res.item.name}: ${res.item.enabled ? t("addonEnabled") : t("addonDisabled")}`,
      );
    } catch (err) {
      toast.push("danger", err instanceof ApiError ? err.message : "Toggle failed.");
    } finally {
      setToggling(null);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setDeleteBusy(true);
    try {
      await api.deleteAddon(kind, deleteTarget.filename);
      toast.push("ok", `${deleteTarget.filename}: ${t("addonDeleted")}`);
      setDeleteTarget(null);
      void load(kind);
    } catch (err) {
      toast.push("danger", err instanceof ApiError ? err.message : "Delete failed.");
    } finally {
      setDeleteBusy(false);
    }
  };

  return (
    <div class="view-stage">
      <header class="page-header">
        <div class="page-header-copy">
          <h1 class="page-title">{t("addonsTitle")}</h1>
          <p class="page-subtitle">{t("addonsSub")}</p>
        </div>
        <div class="page-actions">
          <button
            type="button"
            class="btn btn-secondary"
            disabled={loading}
            onClick={() => void load(kind)}
          >
            <IconRefresh size={14} />
            <span>{t("refresh")}</span>
          </button>
          <button
            type="button"
            class="btn btn-primary"
            disabled={uploading !== null}
            onClick={() => inputRef.current?.click()}
          >
            <IconUpload size={14} />
            <span>{t("uploadJar")}</span>
          </button>
          <input
            ref={inputRef}
            type="file"
            accept=".jar"
            multiple
            class="hidden-input"
            onChange={(e) => {
              const input = e.target as HTMLInputElement;
              void handleUploadList(input.files);
              input.value = "";
            }}
          />
        </div>
      </header>

      <div class="banner banner-info">
        <span class="banner-copy">
          <IconAlert size={15} />
          <span>{t("restartNotice")}</span>
        </span>
      </div>

      {error ? (
        <div class="banner banner-danger" role="alert">
          <span class="banner-copy">
            <IconAlert size={16} />
            <span>{error}</span>
          </span>
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            onClick={() => void load(kind)}
          >
            {t("retry")}
          </button>
        </div>
      ) : null}

      <section
        class="panel drop-surface"
        onDragEnter={(e) => {
          e.preventDefault();
          dragDepth.current += 1;
          setDragActive(true);
        }}
        onDragOver={(e) => e.preventDefault()}
        onDragLeave={(e) => {
          e.preventDefault();
          dragDepth.current = Math.max(0, dragDepth.current - 1);
          if (dragDepth.current === 0) setDragActive(false);
        }}
        onDrop={(e) => {
          e.preventDefault();
          dragDepth.current = 0;
          setDragActive(false);
          void handleUploadList(e.dataTransfer?.files ?? null);
        }}
      >
        {dragActive ? (
          <div class="drop-overlay">
            <IconUpload size={26} />
            <span>{t("dropJar")}</span>
          </div>
        ) : null}

        <div class="toolbar">
          <div class="toolbar-group">
            <div class="segmented" role="tablist" aria-label={t("addonsTitle")}>
              <button
                type="button"
                role="tab"
                aria-selected={kind === "plugins"}
                class={kind === "plugins" ? "seg-btn seg-btn-active mono" : "seg-btn mono"}
                onClick={() => setKind("plugins")}
              >
                {t("tabPlugins")}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={kind === "mods"}
                class={kind === "mods" ? "seg-btn seg-btn-active mono" : "seg-btn mono"}
                onClick={() => setKind("mods")}
              >
                {t("tabMods")}
              </button>
            </div>
            {items.length > 0 ? (
              <>
                <StatusBadge tone="neutral">
                  <span class="tnum">
                    {enabledCount}/{items.length} {t("addonsEnabledSummary")}
                  </span>
                </StatusBadge>
                <span class="field-hint tnum">{formatBytes(totalBytes)}</span>
                {warningCount > 0 ? (
                  <StatusBadge tone="warn">
                    <span class="tnum">
                      {warningCount} {t("addonsWarningsSummary")}
                    </span>
                  </StatusBadge>
                ) : null}
              </>
            ) : null}
          </div>

          <input
            type="search"
            class="input input-sm search-input-w"
            placeholder={t("search")}
            value={filter}
            onInput={(e) => setFilter((e.target as HTMLInputElement).value)}
          />
        </div>

        {uploading ? (
          <div class="quota-meter-row">
            <div class="quota-meter-head">
              <span class="mono">{uploading}</span>
              <span>{t("upload")}...</span>
            </div>
            <progress class="progress progress-shimmer" />
          </div>
        ) : null}

        {filtered.length === 0 ? (
          <div class="empty-state">
            <div class="empty-title">
              {loading ? t("loading") : t("noAddonsTitle")}
            </div>
            {!loading ? <p class="empty-desc">{t("noAddonsDesc")}</p> : null}
          </div>
        ) : (
          <div class="addon-list">
            {filtered.map((item) => {
              const homeHref = safeExternalUrl(item.homepage);
              const srcHref = safeExternalUrl(item.source_url);
              const busy = toggling === item.filename;
              return (
                <article
                  key={item.filename}
                  class={item.enabled ? "addon-row" : "addon-row addon-row-disabled"}
                >
                  <div class="addon-main">
                    <div class="addon-head">
                      <span class="addon-name">{item.name}</span>
                      {item.version ? (
                        <span class="mono text-muted">{item.version}</span>
                      ) : null}
                      <StatusBadge tone="accent">{item.loader}</StatusBadge>
                      {!item.enabled ? (
                        <StatusBadge tone="neutral">{t("disabled")}</StatusBadge>
                      ) : null}
                      {item.is_client_only ? (
                        <StatusBadge tone="warn">{t("clientOnlyBadge")}</StatusBadge>
                      ) : null}
                      {item.is_proxy_plugin ? (
                        <StatusBadge tone="warn">{t("proxyPluginBadge")}</StatusBadge>
                      ) : null}
                    </div>

                    {item.description ? (
                      <p class="addon-desc">{item.description}</p>
                    ) : null}

                    {item.warnings.length > 0 ? (
                      <div class="stack-sm">
                        {item.warnings.map((w) => (
                          <span key={w} class="text-warn">
                            {w}
                          </span>
                        ))}
                      </div>
                    ) : null}

                    <div class="addon-meta">
                      <span class="mono">{item.filename}</span>
                      <span class="tnum">{formatBytes(item.size_bytes)}</span>
                      <span class="tnum">{formatDateTime(item.modified_at)}</span>
                      {item.api_version ? (
                        <span>
                          {t("apiVersion")}: <span class="mono">{item.api_version}</span>
                        </span>
                      ) : null}
                      {item.authors.length > 0 ? (
                        <span>
                          {t("authors")}: {item.authors.join(", ")}
                        </span>
                      ) : null}
                      {item.dependencies.length > 0 ? (
                        <span>
                          {t("depends")}:{" "}
                          <span class="mono">{item.dependencies.slice(0, 6).join(", ")}</span>
                          {item.dependencies.length > 6
                            ? ` (+${item.dependencies.length - 6})`
                            : ""}
                        </span>
                      ) : null}
                      {homeHref ? (
                        <a
                          href={homeHref}
                          target="_blank"
                          rel="noopener noreferrer"
                          class="row-wrap"
                        >
                          <span>{t("homepage")}</span>
                          <IconExternal size={12} />
                        </a>
                      ) : null}
                      {srcHref ? (
                        <a
                          href={srcHref}
                          target="_blank"
                          rel="noopener noreferrer"
                          class="row-wrap"
                        >
                          <span>{t("sourceLink")}</span>
                          <IconExternal size={12} />
                        </a>
                      ) : null}
                    </div>
                  </div>

                  <div class="addon-controls">
                    <button
                      type="button"
                      role="switch"
                      aria-checked={item.enabled}
                      aria-label={`${item.name} ${item.enabled ? t("enabled") : t("disabled")}`}
                      class={item.enabled ? "switch switch-on" : "switch"}
                      disabled={busy}
                      onClick={() => void handleToggle(item)}
                    >
                      <span class="switch-thumb" />
                    </button>
                    <button
                      type="button"
                      class="btn btn-ghost btn-icon-sm text-danger"
                      title={t("delete")}
                      aria-label={`${t("delete")} ${item.filename}`}
                      onClick={() => setDeleteTarget(item)}
                    >
                      <IconTrash size={15} />
                    </button>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      <Modal
        open={deleteTarget !== null}
        title={t("deleteAddonTitle")}
        onClose={() => !deleteBusy && setDeleteTarget(null)}
        footer={
          <>
            <button
              type="button"
              class="btn btn-secondary"
              disabled={deleteBusy}
              onClick={() => setDeleteTarget(null)}
            >
              {t("cancel")}
            </button>
            <button
              type="button"
              class="btn btn-danger"
              disabled={deleteBusy}
              onClick={() => void handleDelete()}
            >
              {deleteBusy ? t("deleting") : t("delete")}
            </button>
          </>
        }
      >
        <p>{t("deleteAddonDesc")}</p>
        <div class="code-block">
          {kind}/{deleteTarget?.filename}
        </div>
      </Modal>
    </div>
  );
}
