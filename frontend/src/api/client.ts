import {
  MUTABLE_SETTING_KEYS,
  type AddBannedIpRequest,
  type AddBannedPlayerRequest,
  type AddOpRequest,
  type AddWhitelistRequest,
  type AddonDeleteResponse,
  type AddonKind,
  type AddonListResponse,
  type AddonMutationResponse,
  type ApiErrorPayload,
  type AuditListResponse,
  type AuthSession,
  type ConsoleCommandResponse,
  type DeleteFileResponse,
  type FailoverResponse,
  type FileContentResponse,
  type FileListResponse,
  type GcRequest,
  type GcResponse,
  type HandoffRequest,
  type HandoffStatus,
  type LivePlayerActionResponse,
  type LivePlayersResponse,
  type LogoutResponse,
  type MutableSettings,
  type PlayerListName,
  type PlayerListResponse,
  type ReleaseLockRequest,
  type ReleaseLockResponse,
  type RenameOrMoveRequest,
  type RollbackSnapshotRequest,
  type RollbackSnapshotResponse,
  type SaveFileContentRequest,
  type SaveFileContentResponse,
  type SettingsResponse,
  type SnapshotDiffResponse,
  type SnapshotListResponse,
  type TelemetryResponse,
  type TriggerSnapshotResponse,
  type UploadChunkResponse,
  type UploadCompleteRequest,
  type UploadCompleteResponse,
  type UploadInitRequest,
  type UploadInitResponse,
} from "./types";

const API_BASE = "/admin/api";
export const CHUNK_SIZE_BYTES = 4 * 1024 * 1024; // 4 MiB chunk cap (#111/#113)
export const MAX_INLINE_EDIT_BYTES = 2 * 1024 * 1024; // 2 MiB inline editor cap
export const MAX_JAR_BYTES = 256 * 1024 * 1024; // 256 MiB addon cap

let csrfToken = "";
let onUnauthorized: (() => void) | null = null;

export function setCsrfToken(token: string): void {
  csrfToken = token;
}

export function clearCsrfToken(): void {
  csrfToken = "";
}

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  onUnauthorized = handler;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string | undefined;
  readonly line: number | null;
  readonly column: number | null;
  readonly currentEpoch: number | undefined;

  constructor(status: number, message: string, payload?: ApiErrorPayload) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = payload?.code;
    this.line = payload?.line ?? null;
    this.column = payload?.column ?? null;
    this.currentEpoch = payload?.current_epoch;
  }
}

interface RequestOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  json?: unknown;
  body?: BodyInit;
  headers?: Record<string, string>;
  skipCsrf?: boolean;
  skipAuthRedirect?: boolean;
  signal?: AbortSignal;
}

async function request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const method = opts.method ?? "GET";
  const headers: Record<string, string> = {
    Accept: "application/json",
    ...(opts.headers ?? {}),
  };

  const isMutation =
    method === "POST" ||
    method === "PUT" ||
    method === "PATCH" ||
    method === "DELETE";

  if (isMutation && !opts.skipCsrf && csrfToken) {
    headers["X-CSRF-Token"] = csrfToken;
  }

  let body: BodyInit | undefined = opts.body;
  if (opts.json !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(opts.json);
  }

  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      method,
      headers,
      body,
      credentials: "same-origin",
      signal: opts.signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw err;
    }
    throw new ApiError(0, "Cannot reach Coordinator Server. Check network connection and retry.");
  }

  if (res.status === 401 && !opts.skipAuthRedirect) {
    clearCsrfToken();
    onUnauthorized?.();
  }

  const contentType = res.headers.get("content-type") ?? "";
  let parsed: unknown = null;
  if (contentType.includes("application/json")) {
    try {
      parsed = await res.json();
    } catch {
      parsed = null;
    }
  }

  if (!res.ok) {
    const payload = (parsed && typeof parsed === "object" ? parsed : {}) as ApiErrorPayload;
    const msg =
      typeof payload.detail === "string" && payload.detail.trim()
        ? payload.detail
        : `Request failed (HTTP ${res.status}).`;
    throw new ApiError(res.status, msg, payload);
  }

  return parsed as T;
}

function encodeHeaderFilename(name: string): string {
  const stripped = name.replace(/[\r\n\0]/g, "");
  return encodeURIComponent(stripped);
}

export const api = {
  /* Auth */
  async login(adminKey: string): Promise<AuthSession> {
    const session = await request<AuthSession>("/auth/login", {
      method: "POST",
      json: { admin_key: adminKey },
      skipCsrf: true,
      skipAuthRedirect: true,
    });
    if (session.csrf_token) setCsrfToken(session.csrf_token);
    return session;
  },

  async logout(): Promise<LogoutResponse> {
    try {
      return await request<LogoutResponse>("/auth/logout", {
        method: "POST",
        skipAuthRedirect: true,
      });
    } finally {
      clearCsrfToken();
    }
  },

  async me(signal?: AbortSignal): Promise<AuthSession> {
    const session = await request<AuthSession>("/auth/me", {
      skipAuthRedirect: true,
      signal,
    });
    if (session.csrf_token) setCsrfToken(session.csrf_token);
    return session;
  },

  /* Telemetry */
  getTelemetry(signal?: AbortSignal): Promise<TelemetryResponse> {
    return request<TelemetryResponse>("/telemetry", { signal });
  },

  /* Failover */
  getFailover(signal?: AbortSignal): Promise<FailoverResponse> {
    return request<FailoverResponse>("/failover", { signal });
  },

  triggerHandoff(body: HandoffRequest): Promise<HandoffStatus> {
    return request<HandoffStatus>("/failover/handoff", {
      method: "POST",
      json: body,
    });
  },

  releaseLock(body: ReleaseLockRequest = {}): Promise<ReleaseLockResponse> {
    return request<ReleaseLockResponse>("/failover/release-lock", {
      method: "POST",
      json: body,
    });
  },

  /* Snapshots */
  getSnapshots(signal?: AbortSignal): Promise<SnapshotListResponse> {
    return request<SnapshotListResponse>("/snapshots", { signal });
  },

  diffSnapshots(revA: number, revB: number, signal?: AbortSignal): Promise<SnapshotDiffResponse> {
    return request<SnapshotDiffResponse>(`/snapshots/${revA}/diff/${revB}`, { signal });
  },

  triggerSnapshot(note?: string): Promise<TriggerSnapshotResponse> {
    return request<TriggerSnapshotResponse>("/snapshots/trigger", {
      method: "POST",
      json: note ? { note } : {},
    });
  },

  rollbackSnapshot(rev: number, body: RollbackSnapshotRequest): Promise<RollbackSnapshotResponse> {
    return request<RollbackSnapshotResponse>(`/snapshots/${rev}/rollback`, {
      method: "POST",
      json: body,
    });
  },

  snapshotArchiveUrl(rev: number): string {
    return `${API_BASE}/snapshots/${rev}/archive`;
  },

  runSnapshotGc(body: GcRequest): Promise<GcResponse> {
    return request<GcResponse>("/snapshots/gc", {
      method: "POST",
      json: body,
    });
  },

  /* Files */
  listFiles(path: string, signal?: AbortSignal): Promise<FileListResponse> {
    const qs = new URLSearchParams({ path });
    return request<FileListResponse>(`/files?${qs.toString()}`, { signal });
  },

  getFileContent(path: string, signal?: AbortSignal): Promise<FileContentResponse> {
    const qs = new URLSearchParams({ path });
    return request<FileContentResponse>(`/files/content?${qs.toString()}`, { signal });
  },

  saveFileContent(body: SaveFileContentRequest): Promise<SaveFileContentResponse> {
    return request<SaveFileContentResponse>("/files/content", {
      method: "PUT",
      json: body,
    });
  },

  mkdir(path: string): Promise<{ path: string }> {
    return request<{ path: string }>("/files/mkdir", {
      method: "POST",
      json: { path },
    });
  },

  renameFile(body: RenameOrMoveRequest): Promise<{ source: string; destination: string }> {
    return request<{ source: string; destination: string }>("/files/rename", {
      method: "POST",
      json: body,
    });
  },

  moveFile(body: RenameOrMoveRequest): Promise<{ source: string; destination: string }> {
    return request<{ source: string; destination: string }>("/files/move", {
      method: "POST",
      json: body,
    });
  },

  deleteFile(path: string, recursive = false, force = false): Promise<DeleteFileResponse> {
    const qs = new URLSearchParams({
      path,
      recursive: recursive ? "true" : "false",
    });
    if (force) qs.set("force", "true");
    return request<DeleteFileResponse>(`/files?${qs.toString()}`, {
      method: "DELETE",
    });
  },

  fileDownloadUrl(path: string): string {
    const qs = new URLSearchParams({ path });
    return `${API_BASE}/files/download?${qs.toString()}`;
  },

  uploadInit(body: UploadInitRequest, signal?: AbortSignal): Promise<UploadInitResponse> {
    return request<UploadInitResponse>("/files/upload/init", {
      method: "POST",
      json: body,
      signal,
    });
  },

  uploadChunk(
    uploadId: string,
    chunkIndex: number,
    chunk: Blob,
    signal?: AbortSignal,
  ): Promise<UploadChunkResponse> {
    return request<UploadChunkResponse>("/files/upload/chunk", {
      method: "POST",
      body: chunk,
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Upload-Id": uploadId,
        "X-Chunk-Index": String(chunkIndex),
      },
      signal,
    });
  },

  uploadComplete(
    body: UploadCompleteRequest,
    signal?: AbortSignal,
  ): Promise<UploadCompleteResponse> {
    return request<UploadCompleteResponse>("/files/upload/complete", {
      method: "POST",
      json: body,
      signal,
    });
  },

  /* Addons (plugins / mods) */
  listAddons(kind: AddonKind, signal?: AbortSignal): Promise<AddonListResponse> {
    return request<AddonListResponse>(`/addons/${kind}`, { signal });
  },

  uploadAddon(kind: AddonKind, file: File, signal?: AbortSignal): Promise<AddonMutationResponse> {
    return request<AddonMutationResponse>(`/addons/${kind}/upload`, {
      method: "POST",
      body: file,
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Filename": encodeHeaderFilename(file.name),
      },
      signal,
    });
  },

  toggleAddon(kind: AddonKind, filename: string, enabled?: boolean): Promise<AddonMutationResponse> {
    return request<AddonMutationResponse>(
      `/addons/${kind}/${encodeURIComponent(filename)}/toggle`,
      {
        method: "PATCH",
        json: enabled === undefined ? {} : { enabled },
      },
    );
  },

  deleteAddon(kind: AddonKind, filename: string): Promise<AddonDeleteResponse> {
    return request<AddonDeleteResponse>(`/addons/${kind}/${encodeURIComponent(filename)}`, {
      method: "DELETE",
    });
  },

  /* Players */
  getLivePlayers(signal?: AbortSignal): Promise<LivePlayersResponse> {
    return request<LivePlayersResponse>("/players/live", { signal });
  },

  movePlayerToLimbo(playerId: string, reason?: string): Promise<LivePlayerActionResponse> {
    return request<LivePlayerActionResponse>(
      `/players/live/${encodeURIComponent(playerId)}/limbo`,
      {
        method: "POST",
        json: reason ? { reason } : {},
      },
    );
  },

  kickPlayer(playerId: string, reason?: string): Promise<LivePlayerActionResponse> {
    return request<LivePlayerActionResponse>(
      `/players/live/${encodeURIComponent(playerId)}/kick`,
      {
        method: "POST",
        json: reason ? { reason } : {},
      },
    );
  },

  getPlayerList(listName: PlayerListName, signal?: AbortSignal): Promise<PlayerListResponse> {
    return request<PlayerListResponse>(`/players/${listName}`, { signal });
  },

  addPlayerListEntry(
    listName: PlayerListName,
    body: AddWhitelistRequest | AddOpRequest | AddBannedPlayerRequest | AddBannedIpRequest,
  ): Promise<PlayerListResponse> {
    return request<PlayerListResponse>(`/players/${listName}`, {
      method: "POST",
      json: body,
    });
  },

  deletePlayerListEntry(listName: PlayerListName, target: string): Promise<PlayerListResponse> {
    // Amendment #14: query param avoids breaking CIDR slashes (e.g. 10.0.0.0/8)
    const qs = new URLSearchParams({ target });
    return request<PlayerListResponse>(`/players/${listName}?${qs.toString()}`, {
      method: "DELETE",
    });
  },

  /* Settings — enforce exact 14 allowlisted keys client-side as defense-in-depth */
  getSettings(signal?: AbortSignal): Promise<SettingsResponse> {
    return request<SettingsResponse>("/settings", { signal });
  },

  patchSettings(patch: Partial<MutableSettings>): Promise<SettingsResponse> {
    const filtered: Partial<Record<keyof MutableSettings, unknown>> = {};
    for (const key of MUTABLE_SETTING_KEYS) {
      if (Object.prototype.hasOwnProperty.call(patch, key) && patch[key] !== undefined) {
        filtered[key] = patch[key];
      }
    }
    return request<SettingsResponse>("/settings", {
      method: "PATCH",
      json: filtered,
    });
  },

  /* Console & Audit */
  sendConsoleCommand(command: string): Promise<ConsoleCommandResponse> {
    return request<ConsoleCommandResponse>("/console/command", {
      method: "POST",
      json: { command },
    });
  },

  getAudit(
    params: { limit?: number; offset?: number; action?: string },
    signal?: AbortSignal,
  ): Promise<AuditListResponse> {
    const qs = new URLSearchParams();
    if (params.limit !== undefined) qs.set("limit", String(params.limit));
    if (params.offset !== undefined) qs.set("offset", String(params.offset));
    if (params.action) qs.set("action", params.action);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<AuditListResponse>(`/audit${suffix}`, { signal });
  },
};
