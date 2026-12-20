import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import {
  ApiError,
  CHUNK_SIZE_BYTES,
  MAX_INLINE_EDIT_BYTES,
  api,
} from "../api/client";
import type { FileEntry, FileListResponse, TextFileFormat } from "../api/types";
import {
  IconAlert,
  IconChevronDown,
  IconChevronRight,
  IconChevronUp,
  IconClose,
  IconDownload,
  IconEdit,
  IconFile,
  IconFileText,
  IconFolder,
  IconFolderPlus,
  IconMove,
  IconPlus,
  IconRefresh,
  IconTrash,
  IconUpload,
} from "../components/Icons";
import { Drawer, Modal } from "../components/Modal";
import { StatusBadge } from "../components/StatusBadge";
import { useToast } from "../components/Toast";
import { formatBytes, formatDateTime, policyLabelKey } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { validateEditorText } from "../lib/validators";

type SortKey = "name" | "size" | "modified";

interface UploadJob {
  id: string;
  filename: string;
  sentBytes: number;
  totalBytes: number;
  status: "uploading" | "done" | "error" | "canceled";
  error?: string;
  controller: AbortController;
}

interface EditorState {
  path: string;
  original: string;
  content: string;
  mtimeNs: string | number | null;
  format: TextFileFormat;
  isNew: boolean;
  saving: boolean;
  serverError: { message: string; line: number | null } | null;
  force: boolean;
}

function joinPath(dir: string, name: string): string {
  const cleanDir = dir.replace(/^\/+|\/+$/g, "");
  const cleanName = name.replace(/^\/+/, "");
  return cleanDir ? `${cleanDir}/${cleanName}` : cleanName;
}

function guessFormat(path: string): TextFileFormat {
  const lower = path.toLowerCase();
  if (lower.endsWith(".json")) return "json";
  if (lower.endsWith(".yml") || lower.endsWith(".yaml")) return "yaml";
  if (lower.endsWith(".toml")) return "toml";
  if (lower.endsWith(".properties")) return "properties";
  return "text";
}

function policyTone(policy: FileEntry["policy"]) {
  if (policy === "readonly") return "info" as const;
  if (policy === "restricted") return "warn" as const;
  if (policy === "ignored") return "neutral" as const;
  return "neutral" as const;
}

export function FilesView({ refreshTick }: { refreshTick: number }) {
  const { t } = useI18n();
  const toast = useToast();

  const [cwd, setCwd] = useState("");
  const [data, setData] = useState<FileListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [filter, setFilter] = useState("");
  const [sortKey, setSortKey] = useState<SortKey>("name");
  const [sortAsc, setSortAsc] = useState(true);
  const [selected, setSelected] = useState<Set<string>>(() => new Set());

  const [dragActive, setDragActive] = useState(false);
  const dragDepth = useRef(0);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [uploads, setUploads] = useState<UploadJob[]>([]);

  const [mkdirOpen, setMkdirOpen] = useState(false);
  const [mkdirName, setMkdirName] = useState("");
  const [newFileOpen, setNewFileOpen] = useState(false);
  const [newFileName, setNewFileName] = useState("");

  const [renameTarget, setRenameTarget] = useState<FileEntry | null>(null);
  const [renameValue, setRenameValue] = useState("");
  const [moveTarget, setMoveTarget] = useState<FileEntry | null>(null);
  const [moveValue, setMoveValue] = useState("");
  const [deleteTarget, setDeleteTarget] = useState<FileEntry | null>(null);
  const [bulkDeleteOpen, setBulkDeleteOpen] = useState(false);
  const [forceOp, setForceOp] = useState(false);
  const [modalBusy, setModalBusy] = useState(false);

  const [editor, setEditor] = useState<EditorState | null>(null);
  const [editorLoading, setEditorLoading] = useState(false);
  const [confirmDiscardOpen, setConfirmDiscardOpen] = useState(false);
  const gutterRef = useRef<HTMLDivElement | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

  const load = useCallback(
    async (targetPath: string, signal?: AbortSignal) => {
      setLoading(true);
      try {
        const res = await api.listFiles(targetPath, signal);
        setData(res);
        setSelected((prev) => {
          if (prev.size === 0) return prev;
          const existing = new Set(res.entries.map((e) => e.path));
          const kept = new Set<string>();
          for (const p of prev) {
            if (existing.has(p)) kept.add(p);
          }
          return kept.size === prev.size ? prev : kept;
        });
        setError(null);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setError(err instanceof ApiError ? err.message : "Failed to load directory.");
      } finally {
        setLoading(false);
      }
    },
    [],
  );

  useEffect(() => {
    const ac = new AbortController();
    void load(cwd, ac.signal);
    return () => ac.abort();
  }, [cwd, load, refreshTick]);

  const crumbs = useMemo(() => {
    const parts = cwd.split("/").filter(Boolean);
    const out: Array<{ label: string; path: string }> = [
      { label: t("rootCrumb"), path: "" },
    ];
    let acc = "";
    for (const part of parts) {
      acc = acc ? `${acc}/${part}` : part;
      out.push({ label: part, path: acc });
    }
    return out;
  }, [cwd, t]);

  const entries = useMemo(() => {
    const raw = data?.entries ?? [];
    const q = filter.trim().toLowerCase();
    const filtered = q ? raw.filter((e) => e.name.toLowerCase().includes(q)) : raw;
    return [...filtered].sort((a, b) => {
      if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1;
      let cmp = 0;
      if (sortKey === "name") {
        cmp = a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" });
      } else if (sortKey === "size") {
        cmp = a.size_bytes - b.size_bytes;
      } else {
        cmp = a.mtime_ns - b.mtime_ns;
      }
      return sortAsc ? cmp : -cmp;
    });
  }, [data, filter, sortKey, sortAsc]);

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) setSortAsc((v) => !v);
    else {
      setSortKey(key);
      setSortAsc(true);
    }
  };

  const toggleSelect = (path: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  };

  const allSelected = entries.length > 0 && entries.every((e) => selected.has(e.path));
  const toggleSelectAll = () => {
    if (allSelected) {
      setSelected(new Set());
    } else {
      setSelected(new Set(entries.map((e) => e.path)));
    }
  };

  const uploadSingleFile = async (file: File, targetDir: string) => {
    const jobId = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    const controller = new AbortController();
    const job: UploadJob = {
      id: jobId,
      filename: file.name,
      sentBytes: 0,
      totalBytes: Math.max(1, file.size),
      status: "uploading",
      controller,
    };
    setUploads((prev) => [job, ...prev]);

    const updateJob = (patch: Partial<UploadJob>) => {
      setUploads((prev) => prev.map((j) => (j.id === jobId ? { ...j, ...patch } : j)));
    };

    try {
      const targetPath = joinPath(targetDir, file.name);
      const init = await api.uploadInit(
        {
          path: targetPath,
          total_bytes: file.size,
          chunk_size: CHUNK_SIZE_BYTES,
          overwrite: true,
        },
        controller.signal,
      );
      const chunkSize = Math.min(CHUNK_SIZE_BYTES, init.chunk_size || CHUNK_SIZE_BYTES);
      const totalChunks =
        file.size === 0
          ? 0
          : (init.expected_chunks ?? Math.ceil(file.size / chunkSize));

      for (let i = 0; i < totalChunks; i += 1) {
        const start = i * chunkSize;
        const end = Math.min(file.size, start + chunkSize);
        const slice = file.slice(start, end);
        await api.uploadChunk(init.upload_id, i, slice, controller.signal);
        updateJob({ sentBytes: end });
      }

      await api.uploadComplete({ upload_id: init.upload_id }, controller.signal);
      updateJob({ status: "done", sentBytes: Math.max(1, file.size) });
      toast.push("ok", `${file.name}: ${t("uploadDone")}`);
      void load(targetDir);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        updateJob({ status: "canceled" });
        toast.push("info", `${file.name}: ${t("uploadCanceled")}`);
      } else {
        const msg = err instanceof ApiError ? err.message : "Upload failed.";
        updateJob({ status: "error", error: msg });
        toast.push("danger", `${file.name}: ${msg}`);
      }
    }
  };

  const enqueueFiles = (list: FileList | null) => {
    if (!list || list.length === 0) return;
    const targetDir = cwd;
    for (const file of Array.from(list)) {
      void uploadSingleFile(file, targetDir);
    }
  };

  const openEditor = async (entry: FileEntry) => {
    if (entry.size_bytes > MAX_INLINE_EDIT_BYTES) {
      toast.push("warn", t("editorTooLarge"));
      return;
    }
    setEditorLoading(true);
    try {
      const res = await api.getFileContent(entry.path);
      setEditor({
        path: res.path,
        original: res.content,
        content: res.content,
        mtimeNs: res.mtime_ns_str ?? res.mtime_ns,
        format: res.format || guessFormat(res.path),
        isNew: false,
        saving: false,
        serverError: null,
        force: false,
      });
    } catch (err) {
      toast.push("danger", err instanceof ApiError ? err.message : "Failed to open file.");
    } finally {
      setEditorLoading(false);
    }
  };

  const clientValidation = useMemo(() => {
    if (!editor) return null;
    return validateEditorText(editor.path, editor.format, editor.content);
  }, [editor]);

  const editorDirty = editor !== null && (editor.isNew || editor.content !== editor.original);

  const saveEditor = useCallback(async () => {
    if (!editor || editor.saving) return;
    const localIssue = validateEditorText(editor.path, editor.format, editor.content);
    if (localIssue) {
      toast.push("warn", localIssue.message);
      return;
    }
    setEditor((prev) => (prev ? { ...prev, saving: true, serverError: null } : prev));
    try {
      const res = await api.saveFileContent({
        path: editor.path,
        content: editor.content,
        expected_mtime_ns: editor.isNew ? null : editor.mtimeNs,
        force: editor.force || undefined,
      });
      setEditor((prev) =>
        prev
          ? {
              ...prev,
              original: prev.content,
              mtimeNs: res.mtime_ns_str ?? res.mtime_ns,
              isNew: false,
              saving: false,
              serverError: null,
            }
          : prev,
      );
      toast.push("ok", t("fileSaved"));
      void load(cwd);
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : "Failed to save file.";
      const line = err instanceof ApiError ? err.line : null;
      setEditor((prev) =>
        prev ? { ...prev, saving: false, serverError: { message: msg, line } } : prev,
      );
      toast.push("danger", msg);
    }
  }, [editor, cwd, load, t, toast]);

  useEffect(() => {
    if (!editor) return;
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
        e.preventDefault();
        void saveEditor();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [editor, saveEditor]);

  const lineCount = useMemo(() => {
    if (!editor) return 1;
    return Math.max(1, editor.content.split("\n").length);
  }, [editor]);

  const gutterText = useMemo(() => {
    const nums: string[] = [];
    for (let i = 1; i <= lineCount; i += 1) nums.push(String(i));
    return nums.join("\n");
  }, [lineCount]);

  const handleMkdir = async () => {
    const name = mkdirName.trim();
    if (!name) return;
    setModalBusy(true);
    try {
      await api.mkdir(joinPath(cwd, name));
      setMkdirOpen(false);
      setMkdirName("");
      toast.push("ok", t("folderCreated"));
      void load(cwd);
    } catch (err) {
      toast.push("danger", err instanceof ApiError ? err.message : "Failed to create folder.");
    } finally {
      setModalBusy(false);
    }
  };

  const handleNewFile = () => {
    const name = newFileName.trim();
    if (!name) return;
    const fullPath = joinPath(cwd, name);
    setNewFileOpen(false);
    setNewFileName("");
    setEditor({
      path: fullPath,
      original: "",
      content: "",
      mtimeNs: null,
      format: guessFormat(fullPath),
      isNew: true,
      saving: false,
      serverError: null,
      force: false,
    });
  };

  const handleRename = async () => {
    if (!renameTarget) return;
    const nextName = renameValue.trim();
    if (!nextName) return;
    const parent = renameTarget.path.includes("/")
      ? renameTarget.path.slice(0, renameTarget.path.lastIndexOf("/"))
      : "";
    setModalBusy(true);
    try {
      await api.renameFile({
        source: renameTarget.path,
        destination: joinPath(parent, nextName),
        force: forceOp || undefined,
      });
      setRenameTarget(null);
      setForceOp(false);
      toast.push("ok", t("renamed"));
      void load(cwd);
    } catch (err) {
      toast.push("danger", err instanceof ApiError ? err.message : "Rename failed.");
    } finally {
      setModalBusy(false);
    }
  };

  const handleMove = async () => {
    if (!moveTarget) return;
    const dest = moveValue.trim().replace(/^\/+/, "");
    if (!dest) return;
    setModalBusy(true);
    try {
      await api.moveFile({
        source: moveTarget.path,
        destination: dest,
        force: forceOp || undefined,
      });
      setMoveTarget(null);
      setForceOp(false);
      toast.push("ok", t("moved"));
      void load(cwd);
    } catch (err) {
      toast.push("danger", err instanceof ApiError ? err.message : "Move failed.");
    } finally {
      setModalBusy(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setModalBusy(true);
    try {
      await api.deleteFile(deleteTarget.path, deleteTarget.is_dir, forceOp);
      setDeleteTarget(null);
      setForceOp(false);
      toast.push("ok", t("deleted"));
      void load(cwd);
    } catch (err) {
      toast.push("danger", err instanceof ApiError ? err.message : "Delete failed.");
    } finally {
      setModalBusy(false);
    }
  };

  const handleBulkDelete = async () => {
    const targets = entries.filter((e) => selected.has(e.path));
    if (targets.length === 0) return;
    setModalBusy(true);
    let okCount = 0;
    let firstErr: string | null = null;
    for (const item of targets) {
      try {
        await api.deleteFile(item.path, item.is_dir, forceOp);
        okCount += 1;
      } catch (err) {
        if (!firstErr) {
          firstErr = `${item.name}: ${err instanceof ApiError ? err.message : "failed"}`;
        }
      }
    }
    setModalBusy(false);
    setBulkDeleteOpen(false);
    setForceOp(false);
    if (okCount > 0) {
      toast.push("ok", `${t("deleted")} (${okCount}/${targets.length})`);
    }
    if (firstErr) {
      toast.push("danger", firstErr);
    }
    void load(cwd);
  };

  const validationBanner = editor?.serverError ?? clientValidation;
  const quotaPct =
    data?.max_world_bytes && data.max_world_bytes > 0
      ? Math.min(100, (data.world_bytes / data.max_world_bytes) * 100)
      : null;

  return (
    <div class="view-stage">
      <header class="page-header">
        <div class="page-header-copy">
          <h1 class="page-title">{t("filesTitle")}</h1>
          <p class="page-subtitle">{t("filesSub")}</p>
        </div>
        <div class="page-actions">
          <button
            type="button"
            class="btn btn-secondary"
            disabled={loading}
            onClick={() => void load(cwd)}
          >
            <IconRefresh size={14} />
            <span>{t("refresh")}</span>
          </button>
          <button
            type="button"
            class="btn btn-secondary"
            onClick={() => {
              setMkdirName("");
              setMkdirOpen(true);
            }}
          >
            <IconFolderPlus size={14} />
            <span>{t("newFolder")}</span>
          </button>
          <button
            type="button"
            class="btn btn-secondary"
            onClick={() => {
              setNewFileName("");
              setNewFileOpen(true);
            }}
          >
            <IconPlus size={14} />
            <span>{t("newFile")}</span>
          </button>
          <button
            type="button"
            class="btn btn-primary"
            onClick={() => fileInputRef.current?.click()}
          >
            <IconUpload size={14} />
            <span>{t("uploadFiles")}</span>
          </button>
          <input
            ref={fileInputRef}
            type="file"
            multiple
            class="hidden-input"
            onChange={(e) => {
              const input = e.target as HTMLInputElement;
              enqueueFiles(input.files);
              input.value = "";
            }}
          />
        </div>
      </header>

      {data?.active_host_locked ? (
        <div class="banner banner-info">
          <span class="banner-copy">
            <IconAlert size={15} />
            <span>{t("activeHostWarn")}</span>
          </span>
        </div>
      ) : null}

      {error ? (
        <div class="banner banner-danger" role="alert">
          <span class="banner-copy">
            <IconAlert size={16} />
            <span>{error}</span>
          </span>
          <button type="button" class="btn btn-secondary btn-sm" onClick={() => void load(cwd)}>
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
        onDragOver={(e) => {
          e.preventDefault();
        }}
        onDragLeave={(e) => {
          e.preventDefault();
          dragDepth.current = Math.max(0, dragDepth.current - 1);
          if (dragDepth.current === 0) setDragActive(false);
        }}
        onDrop={(e) => {
          e.preventDefault();
          dragDepth.current = 0;
          setDragActive(false);
          enqueueFiles(e.dataTransfer?.files ?? null);
        }}
      >
        {dragActive ? (
          <div class="drop-overlay">
            <IconUpload size={26} />
            <span>{t("dropHere")}</span>
          </div>
        ) : null}

        {data ? (
          <div class="quota-meter-row">
            <div class="quota-meter-head">
              <span>{t("worldQuota")}</span>
              <span class="tnum">
                {formatBytes(data.world_bytes)}
                {data.max_world_bytes ? ` / ${formatBytes(data.max_world_bytes)}` : ""} (
                {data.world_files}
                {data.max_world_files ? ` / ${data.max_world_files}` : ""}{" "}
                {t("filesUnit")})
              </span>
            </div>
            {quotaPct !== null ? (
              <progress
                class={`progress ${quotaPct >= 90 ? "progress-danger" : quotaPct >= 75 ? "progress-warn" : "progress-ok"}`}
                value={data.world_bytes}
                max={data.max_world_bytes ?? 1}
              />
            ) : null}
          </div>
        ) : null}

        {/* Breadcrumbs + search + bulk delete */}
        <div class="toolbar">
          <nav class="breadcrumbs" aria-label="Path">
            {crumbs.map((c, idx) => {
              const isLast = idx === crumbs.length - 1;
              return (
                <span key={c.path} class="row-wrap">
                  {idx > 0 ? (
                    <span class="crumb-sep" aria-hidden="true">
                      <IconChevronRight size={13} />
                    </span>
                  ) : null}
                  {isLast ? (
                    <span class="crumb-current mono">{c.label}</span>
                  ) : (
                    <button
                      type="button"
                      class="crumb-btn mono"
                      onClick={() => setCwd(c.path)}
                    >
                      {c.label}
                    </button>
                  )}
                </span>
              );
            })}
          </nav>

          <div class="toolbar-group">
            {selected.size > 0 ? (
              <button
                type="button"
                class="btn btn-danger-outline btn-sm"
                onClick={() => {
                  setForceOp(false);
                  setBulkDeleteOpen(true);
                }}
              >
                <IconTrash size={13} />
                <span>
                  {t("bulkDelete")} ({selected.size})
                </span>
              </button>
            ) : null}
            <input
              type="search"
              class="input input-sm search-input-w"
              placeholder={t("search")}
              value={filter}
              onInput={(e) => setFilter((e.target as HTMLInputElement).value)}
            />
          </div>
        </div>

        {/* Chunked upload progress queue (native <progress>, zero inline style) */}
        {uploads.length > 0 ? (
          <div class="upload-queue">
            {uploads.map((job) => (
              <div key={job.id} class="upload-row">
                <span class="mono truncate" title={job.filename}>
                  {job.filename}
                </span>
                <progress
                  class={`progress ${
                    job.status === "uploading"
                      ? "progress-shimmer"
                      : job.status === "done"
                        ? "progress-ok"
                        : job.status === "error"
                          ? "progress-danger"
                          : ""
                  }`}
                  value={job.sentBytes}
                  max={job.totalBytes}
                />
                <span class="tnum text-muted">
                  {job.status === "uploading"
                    ? `${Math.round((job.sentBytes / job.totalBytes) * 100)}%`
                    : job.status === "done"
                      ? t("uploadDone")
                      : job.status === "canceled"
                        ? t("uploadCanceled")
                        : job.error || "Error"}
                </span>
                {job.status === "uploading" ? (
                  <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    onClick={() => job.controller.abort()}
                  >
                    {t("cancel")}
                  </button>
                ) : (
                  <button
                    type="button"
                    class="btn btn-ghost btn-icon-sm"
                    aria-label={t("close")}
                    onClick={() =>
                      setUploads((prev) => prev.filter((u) => u.id !== job.id))
                    }
                  >
                    <IconClose size={13} />
                  </button>
                )}
              </div>
            ))}
          </div>
        ) : null}

        {entries.length === 0 ? (
          <div class="empty-state">
            <div class="empty-title">
              {loading ? t("loading") : t("noFilesTitle")}
            </div>
            {!loading ? <p class="empty-desc">{t("noFilesDesc")}</p> : null}
          </div>
        ) : (
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr>
                  <th class="col-check">
                    <input
                      type="checkbox"
                      class="checkbox"
                      aria-label={t("selectAll")}
                      checked={allSelected}
                      onChange={toggleSelectAll}
                    />
                  </th>
                  <th
                    aria-sort={
                      sortKey === "name"
                        ? sortAsc
                          ? "ascending"
                          : "descending"
                        : "none"
                    }
                  >
                    <button
                      type="button"
                      class={sortKey === "name" ? "sort-btn sort-btn-active" : "sort-btn"}
                      onClick={() => toggleSort("name")}
                    >
                      <span>{t("colName")}</span>
                      {sortKey === "name" ? (
                        sortAsc ? (
                          <IconChevronUp size={12} />
                        ) : (
                          <IconChevronDown size={12} />
                        )
                      ) : null}
                    </button>
                  </th>
                  <th
                    class="col-num"
                    aria-sort={
                      sortKey === "size"
                        ? sortAsc
                          ? "ascending"
                          : "descending"
                        : "none"
                    }
                  >
                    <button
                      type="button"
                      class={sortKey === "size" ? "sort-btn sort-btn-active" : "sort-btn"}
                      onClick={() => toggleSort("size")}
                    >
                      <span>{t("colSize")}</span>
                      {sortKey === "size" ? (
                        sortAsc ? (
                          <IconChevronUp size={12} />
                        ) : (
                          <IconChevronDown size={12} />
                        )
                      ) : null}
                    </button>
                  </th>
                  <th
                    aria-sort={
                      sortKey === "modified"
                        ? sortAsc
                          ? "ascending"
                          : "descending"
                        : "none"
                    }
                  >
                    <button
                      type="button"
                      class={
                        sortKey === "modified" ? "sort-btn sort-btn-active" : "sort-btn"
                      }
                      onClick={() => toggleSort("modified")}
                    >
                      <span>{t("colModified")}</span>
                      {sortKey === "modified" ? (
                        sortAsc ? (
                          <IconChevronUp size={12} />
                        ) : (
                          <IconChevronDown size={12} />
                        )
                      ) : null}
                    </button>
                  </th>
                  <th>{t("colPolicy")}</th>
                  <th class="col-num">{t("colAction")}</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((entry) => {
                  const checked = selected.has(entry.path);
                  const polKey = policyLabelKey(entry.policy);
                  return (
                    <tr
                      key={entry.path}
                      class={checked ? "row-selected" : undefined}
                    >
                      <td class="col-check">
                        <input
                          type="checkbox"
                          class="checkbox"
                          aria-label={entry.name}
                          checked={checked}
                          onChange={() => toggleSelect(entry.path)}
                        />
                      </td>
                      <td>
                        {entry.is_dir ? (
                          <button
                            type="button"
                            class="file-link mono"
                            onClick={() => setCwd(entry.path)}
                          >
                            <IconFolder size={15} />
                            <span class="truncate">{entry.name}/</span>
                          </button>
                        ) : entry.editable ? (
                          <button
                            type="button"
                            class="file-link mono"
                            disabled={editorLoading}
                            onClick={() => void openEditor(entry)}
                          >
                            <IconFileText size={15} />
                            <span class="truncate">{entry.name}</span>
                          </button>
                        ) : (
                          <span class="file-link mono">
                            <IconFile size={15} />
                            <span class="truncate">{entry.name}</span>
                          </span>
                        )}
                      </td>
                      <td class="col-num tnum text-secondary">
                        {entry.is_dir ? "-" : formatBytes(entry.size_bytes)}
                      </td>
                      <td class="tnum text-muted">
                        {formatDateTime(entry.modified_at)}
                      </td>
                      <td>
                        <StatusBadge tone={policyTone(entry.policy)}>
                          {polKey ? t(polKey) : entry.policy}
                        </StatusBadge>
                      </td>
                      <td class="col-num">
                        <div class="row-actions">
                          {!entry.is_dir && entry.editable ? (
                            <button
                              type="button"
                              class="btn btn-ghost btn-icon-sm"
                              title={t("editFile")}
                              aria-label={`${t("editFile")} ${entry.name}`}
                              onClick={() => void openEditor(entry)}
                            >
                              <IconEdit size={14} />
                            </button>
                          ) : null}
                          {!entry.is_dir ? (
                            <a
                              href={api.fileDownloadUrl(entry.path)}
                              class="btn btn-ghost btn-icon-sm"
                              title={t("download")}
                              aria-label={`${t("download")} ${entry.name}`}
                              download
                            >
                              <IconDownload size={14} />
                            </a>
                          ) : null}
                          <button
                            type="button"
                            class="btn btn-ghost btn-sm"
                            onClick={() => {
                              setRenameValue(entry.name);
                              setForceOp(false);
                              setRenameTarget(entry);
                            }}
                          >
                            {t("rename")}
                          </button>
                          <button
                            type="button"
                            class="btn btn-ghost btn-icon-sm"
                            title={t("move")}
                            aria-label={`${t("move")} ${entry.name}`}
                            onClick={() => {
                              setMoveValue(entry.path);
                              setForceOp(false);
                              setMoveTarget(entry);
                            }}
                          >
                            <IconMove size={14} />
                          </button>
                          <button
                            type="button"
                            class="btn btn-ghost btn-icon-sm text-danger"
                            title={t("delete")}
                            aria-label={`${t("delete")} ${entry.name}`}
                            onClick={() => {
                              setForceOp(false);
                              setDeleteTarget(entry);
                            }}
                          >
                            <IconTrash size={14} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Slide-over inline text editor with synchronized monospace line-number gutter */}
      <Drawer
        open={editor !== null}
        title={editor?.path ?? ""}
        subtitle={editor ? editor.format : undefined}
        onClose={() => {
          if (editor?.saving) return;
          if (editorDirty) {
            setConfirmDiscardOpen(true);
            return;
          }
          setEditor(null);
        }}
        headerActions={
          editor && editorDirty ? (
            <StatusBadge tone="warn">{t("unsavedChanges")}</StatusBadge>
          ) : null
        }
        footer={
          editor ? (
            <>
              {data?.active_host_locked ? (
                <label class="row-wrap field-hint">
                  <input
                    type="checkbox"
                    class="checkbox"
                    checked={editor.force}
                    onChange={(e) =>
                      setEditor((prev) =>
                        prev
                          ? { ...prev, force: (e.target as HTMLInputElement).checked }
                          : prev,
                      )
                    }
                  />
                  <span>{t("forceOverwrite")}</span>
                </label>
              ) : null}
              <button
                type="button"
                class="btn btn-secondary"
                disabled={editor.saving}
                onClick={() => {
                  if (editorDirty) {
                    setConfirmDiscardOpen(true);
                    return;
                  }
                  setEditor(null);
                }}
              >
                {t("close")}
              </button>
              <button
                type="button"
                class="btn btn-primary"
                disabled={editor.saving || !editorDirty || clientValidation !== null}
                onClick={() => void saveEditor()}
              >
                {editor.saving ? t("saving") : t("saveFile")}
              </button>
            </>
          ) : null
        }
      >
        {validationBanner ? (
          <div class="panel-body-tight">
            <div class="banner banner-danger" role="alert">
              <span class="banner-copy">
                <IconAlert size={15} />
                <span>
                  {t("editorSyntaxError")}
                  {validationBanner.line !== null
                    ? ` (${t("editorLinePrefix")} ${validationBanner.line})`
                    : ""}
                  : {validationBanner.message}
                </span>
              </span>
            </div>
          </div>
        ) : null}
        {editor ? (
          <div class="editor-shell">
            <div ref={gutterRef} class="editor-gutter" aria-hidden="true">
              <pre>{gutterText}</pre>
            </div>
            <textarea
              ref={textareaRef}
              class="editor-textarea"
              spellcheck={false}
              autocomplete="off"
              autocorrect="off"
              autocapitalize="off"
              aria-label={editor.path}
              data-autofocus
              value={editor.content}
              onScroll={() => {
                if (gutterRef.current && textareaRef.current) {
                  gutterRef.current.scrollTop = textareaRef.current.scrollTop;
                }
              }}
              onInput={(e) => {
                const val = (e.target as HTMLTextAreaElement).value;
                setEditor((prev) =>
                  prev ? { ...prev, content: val, serverError: null } : prev,
                );
              }}
            />
          </div>
        ) : null}
      </Drawer>

      {/* Unsaved editor changes confirmation */}
      <Modal
        open={confirmDiscardOpen}
        title={t("unsavedChanges")}
        onClose={() => setConfirmDiscardOpen(false)}
        footer={
          <>
            <button
              type="button"
              class="btn btn-secondary"
              onClick={() => setConfirmDiscardOpen(false)}
            >
              {t("keepEditing")}
            </button>
            <button
              type="button"
              class="btn btn-danger"
              onClick={() => {
                setConfirmDiscardOpen(false);
                setEditor(null);
              }}
            >
              {t("discardChanges")}
            </button>
          </>
        }
      >
        <p>{t("unsavedCloseConfirm")}</p>
      </Modal>

      {/* New folder modal */}
      <Modal
        open={mkdirOpen}
        title={t("createFolderTitle")}
        onClose={() => !modalBusy && setMkdirOpen(false)}
        footer={
          <>
            <button
              type="button"
              class="btn btn-secondary"
              onClick={() => setMkdirOpen(false)}
            >
              {t("cancel")}
            </button>
            <button
              type="button"
              class="btn btn-primary"
              disabled={!mkdirName.trim() || modalBusy}
              onClick={() => void handleMkdir()}
            >
              {t("confirm")}
            </button>
          </>
        }
      >
        <div class="field">
          <label class="field-label" for="mkdir-input">
            {t("folderName")}
          </label>
          <input
            id="mkdir-input"
            type="text"
            class="input mono"
            data-autofocus
            value={mkdirName}
            onInput={(e) => setMkdirName((e.target as HTMLInputElement).value)}
          />
        </div>
      </Modal>

      {/* New file modal */}
      <Modal
        open={newFileOpen}
        title={t("createFileTitle")}
        onClose={() => setNewFileOpen(false)}
        footer={
          <>
            <button
              type="button"
              class="btn btn-secondary"
              onClick={() => setNewFileOpen(false)}
            >
              {t("cancel")}
            </button>
            <button
              type="button"
              class="btn btn-primary"
              disabled={!newFileName.trim()}
              onClick={handleNewFile}
            >
              {t("confirm")}
            </button>
          </>
        }
      >
        <div class="field">
          <label class="field-label" for="newfile-input">
            {t("fileName")}
          </label>
          <input
            id="newfile-input"
            type="text"
            class="input mono"
            data-autofocus
            placeholder="bukkit.yml"
            value={newFileName}
            onInput={(e) => setNewFileName((e.target as HTMLInputElement).value)}
          />
        </div>
      </Modal>

      {/* Rename modal */}
      <Modal
        open={renameTarget !== null}
        title={t("renameTitle")}
        onClose={() => !modalBusy && setRenameTarget(null)}
        footer={
          <>
            <button
              type="button"
              class="btn btn-secondary"
              onClick={() => setRenameTarget(null)}
            >
              {t("cancel")}
            </button>
            <button
              type="button"
              class="btn btn-primary"
              disabled={!renameValue.trim() || modalBusy}
              onClick={() => void handleRename()}
            >
              {t("rename")}
            </button>
          </>
        }
      >
        <div class="field">
          <label class="field-label" for="rename-input">
            {t("newName")}
          </label>
          <input
            id="rename-input"
            type="text"
            class="input mono"
            data-autofocus
            value={renameValue}
            onInput={(e) => setRenameValue((e.target as HTMLInputElement).value)}
          />
        </div>
        {data?.active_host_locked ? (
          <label class="row-wrap field-hint">
            <input
              type="checkbox"
              class="checkbox"
              checked={forceOp}
              onChange={(e) => setForceOp((e.target as HTMLInputElement).checked)}
            />
            <span>{t("forceOverwrite")}</span>
          </label>
        ) : null}
      </Modal>

      {/* Move modal */}
      <Modal
        open={moveTarget !== null}
        title={t("moveTitle")}
        onClose={() => !modalBusy && setMoveTarget(null)}
        footer={
          <>
            <button
              type="button"
              class="btn btn-secondary"
              onClick={() => setMoveTarget(null)}
            >
              {t("cancel")}
            </button>
            <button
              type="button"
              class="btn btn-primary"
              disabled={!moveValue.trim() || modalBusy}
              onClick={() => void handleMove()}
            >
              {t("move")}
            </button>
          </>
        }
      >
        <div class="field">
          <label class="field-label" for="move-input">
            {t("destinationPath")}
          </label>
          <input
            id="move-input"
            type="text"
            class="input mono"
            data-autofocus
            value={moveValue}
            onInput={(e) => setMoveValue((e.target as HTMLInputElement).value)}
          />
        </div>
        {data?.active_host_locked ? (
          <label class="row-wrap field-hint">
            <input
              type="checkbox"
              class="checkbox"
              checked={forceOp}
              onChange={(e) => setForceOp((e.target as HTMLInputElement).checked)}
            />
            <span>{t("forceOverwrite")}</span>
          </label>
        ) : null}
      </Modal>

      {/* Single delete modal */}
      <Modal
        open={deleteTarget !== null}
        title={t("deleteFileTitle")}
        onClose={() => !modalBusy && setDeleteTarget(null)}
        footer={
          <>
            <button
              type="button"
              class="btn btn-secondary"
              onClick={() => setDeleteTarget(null)}
            >
              {t("cancel")}
            </button>
            <button
              type="button"
              class="btn btn-danger"
              disabled={modalBusy}
              onClick={() => void handleDelete()}
            >
              {modalBusy ? t("deleting") : t("delete")}
            </button>
          </>
        }
      >
        <p>{t("deleteFileDesc")}</p>
        <div class="code-block">{deleteTarget?.path}</div>
        {data?.active_host_locked ? (
          <label class="row-wrap field-hint">
            <input
              type="checkbox"
              class="checkbox"
              checked={forceOp}
              onChange={(e) => setForceOp((e.target as HTMLInputElement).checked)}
            />
            <span>{t("forceOverwrite")}</span>
          </label>
        ) : null}
      </Modal>

      {/* Bulk delete modal */}
      <Modal
        open={bulkDeleteOpen}
        title={`${t("deleteBulkTitle")} (${selected.size})`}
        onClose={() => !modalBusy && setBulkDeleteOpen(false)}
        footer={
          <>
            <button
              type="button"
              class="btn btn-secondary"
              onClick={() => setBulkDeleteOpen(false)}
            >
              {t("cancel")}
            </button>
            <button
              type="button"
              class="btn btn-danger"
              disabled={modalBusy}
              onClick={() => void handleBulkDelete()}
            >
              {modalBusy ? t("deleting") : t("delete")}
            </button>
          </>
        }
      >
        <p>{t("deleteBulkDesc")}</p>
        <div class="code-block">{Array.from(selected).join("\n")}</div>
        {data?.active_host_locked ? (
          <label class="row-wrap field-hint">
            <input
              type="checkbox"
              class="checkbox"
              checked={forceOp}
              onChange={(e) => setForceOp((e.target as HTMLInputElement).checked)}
            />
            <span>{t("forceOverwrite")}</span>
          </label>
        ) : null}
      </Modal>
    </div>
  );
}
