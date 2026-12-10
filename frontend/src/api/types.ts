/**
 * Canonical Frontend <-> Backend Admin API contract for PeerHost v3.0.0.
 *
 * All `/admin/api/*` requests use `credentials: "same-origin"` with the
 * HttpOnly `ph_admin` cookie (`SameSite=Strict; Path=/admin; Max-Age=28800`).
 * Every state-changing request (`POST`, `PUT`, `PATCH`, `DELETE`) except
 * `POST /admin/api/auth/login` attaches `X-CSRF-Token`.
 *
 * Binary uploads use `Content-Type: application/octet-stream` (no multipart):
 * - `POST /admin/api/files/upload/chunk`: headers `X-Upload-Id`, `X-Chunk-Index`
 * - `POST /admin/api/addons/{kind}/upload`: header `X-Filename` (URL-encoded if non-ASCII)
 *
 * Player list deletion uses query param `?target=` (`DELETE /admin/api/players/{list_name}?target=...`)
 * so `banned-ips` CIDRs such as `10.0.0.0/8` never break path routing.
 */

export interface ApiErrorPayload {
  detail?: string;
  code?: string;
  line?: number | null;
  column?: number | null;
  current_epoch?: number;
}

/* -------------------------------------------------------------------------- */
/* Auth                                                                       */
/* -------------------------------------------------------------------------- */

export interface LoginRequest {
  admin_key: string;
}

export interface AuthSession {
  authenticated: boolean;
  csrf_token: string;
  expires_at: string;
}

export interface LogoutResponse {
  authenticated: false;
}

/* -------------------------------------------------------------------------- */
/* Pinned SSE Event Names & Payloads (`GET /admin/api/events`)                */
/* -------------------------------------------------------------------------- */

export const SSE_EVENT_NAMES = [
  "snapshot_committed",
  "session_claimed",
  "session_released",
  "session_expired",
  "peer_suspect",
  "handoff_state",
  "standby_ranked",
  "console_line",
  "audit_event",
  "resync_required",
] as const;

export type SseEventName = (typeof SSE_EVENT_NAMES)[number];

export type ConsoleLevel = "INFO" | "WARN" | "ERROR" | "DEBUG";

export interface ConsoleLinePayload {
  ts: string;
  level: ConsoleLevel;
  source?: string;
  line: string;
  host_id?: string | null;
}

export interface AdminEventRecord {
  id: string;
  event: SseEventName;
  ts: string;
  summary: string;
  data: Record<string, unknown>;
}

/* -------------------------------------------------------------------------- */
/* Session, Failover, Standby Election & Telemetry                            */
/* -------------------------------------------------------------------------- */

export type HandoffState =
  | "IDLE"
  | "DRAINING"
  | "FLUSHING"
  | "PROMOTING"
  | "TRANSFERRING"
  | "COMPLETE"
  | "ABORT";

export type StandbyMode = "off" | "warm" | "hot_paper";

export type TunnelProvider = "cloudflared" | "rathole" | "frp" | "none";

export interface ActiveSessionSummary {
  is_locked: boolean;
  host_id: string | null;
  host_epoch: number;
  claimed_at: string | null;
  last_heartbeat_at: string | null;
  heartbeat_lag_ms: number | null;
  expires_in_seconds: number | null;
  ws_connected: boolean;
  slot_name: string | null;
  slot_port: number | null;
}

export interface StandbyScoreBreakdown {
  freshness: number; // weighted contribution 0..0.35 (or 0..1 normalized per backend)
  rtt: number;       // weighted contribution 0..0.20
  upload: number;    // weighted contribution 0..0.20
  ram: number;       // weighted contribution 0..0.15
  stability: number; // weighted contribution 0..0.10
}

export interface StandbyCandidate {
  rank: number;
  host_id: string;
  score: number; // 0..100 or 0..1; normalized automatically in UI helper
  eligible: boolean;
  reason: string | null;
  is_active: boolean;
  acked_rev: number;
  rtt_ms: number | null;
  upload_mbps: number | null;
  ram_free_mb: number | null;
  disk_free_mb: number | null;
  cooldown_remaining_seconds: number;
  standby_mode: StandbyMode;
  breakdown: StandbyScoreBreakdown;
}

export interface HandoffStatus {
  state: HandoffState;
  from_host_id: string | null;
  to_host_id: string | null;
  target_epoch: number | null;
  started_at: string | null;
  updated_at: string | null;
  message: string | null;
}

export interface ProxyStatus {
  enabled: boolean;
  healthy: boolean;
  limbo_ready: boolean;
  limbo_server: string | null;
  registered_slot: string | null;
  registered_address: string | null;
  online_players: number;
  detail: string | null;
}

export interface TunnelStatus {
  provider: TunnelProvider;
  hostname: string;
  local_port: number;
  active_slot: string | null;
  active_slot_port: number | null;
}

export interface TelemetryPoint {
  ts: string;
  cpu_percent: number;
  ram_percent: number;
  disk_percent: number;
  delta_saved_ratio: number; // 0..1
}

/** `GET /admin/api/telemetry` */
export interface TelemetryResponse {
  server_time: string;
  uptime_seconds: number;
  cpu_percent: number;
  ram_used_bytes: number;
  ram_total_bytes: number;
  ram_percent: number;
  disk_used_bytes: number;
  disk_total_bytes: number;
  disk_percent: number;
  world_bytes: number;
  world_files: number;
  max_world_bytes: number | null;
  max_world_files: number | null;
  blob_count: number;
  blob_bytes: number;
  orphan_blob_bytes: number;
  latest_rev: number;
  delta_saved_bytes: number;
  delta_raw_bytes: number;
  delta_saved_ratio: number; // 0..1
  online_players: number;
  proxy_enabled: boolean;
  session: ActiveSessionSummary;
  handoff: HandoffStatus;
  standby: StandbyCandidate[];
  recent_events: AdminEventRecord[];
  history?: TelemetryPoint[];
}

/** `GET /admin/api/failover` */
export interface FailoverResponse {
  session: ActiveSessionSummary;
  handoff: HandoffStatus;
  standby: StandbyCandidate[];
  proxy: ProxyStatus;
  tunnel: TunnelStatus;
  ws_clients: number;
}

/** `POST /admin/api/failover/handoff` */
export interface HandoffRequest {
  target_host_id?: string | null;
  reason?: string;
}

/** `POST /admin/api/failover/release-lock` */
export interface ReleaseLockRequest {
  reason?: string;
}

export interface ReleaseLockResponse {
  released: boolean;
  host_epoch: number;
  previous_host_id: string | null;
}

/* -------------------------------------------------------------------------- */
/* Snapshots                                                                  */
/* -------------------------------------------------------------------------- */

export interface SnapshotSummary {
  rev: number;
  parent_rev: number | null;
  host_epoch: number;
  host_id: string | null;
  actor: string;
  kind: string; // "auto" | "manual" | "handoff" | "rollback" | "admin"
  note: string | null;
  tree_digest: string;
  file_count: number;
  total_raw_bytes: number;
  raw_bytes_equivalent: number;
  uploaded_bytes: number;
  changed_files: number;
  changed_chunks?: number;
  deleted_files: number;
  created_at: string;
}

export interface SnapshotStoreStats {
  snapshot_count: number;
  blob_count: number;
  blob_bytes: number;
  orphan_blob_count: number;
  orphan_blob_bytes: number;
  total_saved_bytes: number;
  total_raw_equivalent_bytes: number;
}

/** `GET /admin/api/snapshots` */
export interface SnapshotListResponse {
  head_rev: number;
  snapshots: SnapshotSummary[];
  stats: SnapshotStoreStats;
}

export interface SnapshotDiffEntry {
  path: string;
  size_before?: number | null;
  size_after?: number | null;
  changed_chunks?: number | null;
}

/** `GET /admin/api/snapshots/{a}/diff/{b}` */
export interface SnapshotDiffResponse {
  from_rev: number;
  to_rev: number;
  added: SnapshotDiffEntry[];
  modified: SnapshotDiffEntry[];
  deleted: SnapshotDiffEntry[];
}

/** `POST /admin/api/snapshots/trigger` */
export interface TriggerSnapshotRequest {
  note?: string;
}

export interface TriggerSnapshotResponse {
  status: string;
  rev: number | null;
  message: string;
}

/** `POST /admin/api/snapshots/{rev}/rollback` */
export interface RollbackSnapshotRequest {
  confirm_rev: number;
  note?: string;
}

export interface RollbackSnapshotResponse {
  new_rev: number;
  restored_from_rev: number;
  tree_digest: string;
}

/** `POST /admin/api/snapshots/gc` */
export interface GcRequest {
  dry_run?: boolean;
  grace_seconds?: number;
}

export interface GcResponse {
  dry_run: boolean;
  reclaimable_blobs: number;
  reclaimable_bytes: number;
  deleted_blobs: number;
  deleted_bytes: number;
  skipped_pinned: boolean;
}

/* -------------------------------------------------------------------------- */
/* Files                                                                      */
/* -------------------------------------------------------------------------- */

export type FilePolicyKind = "mutable" | "readonly" | "restricted" | "ignored";

export type TextFileFormat = "properties" | "json" | "yaml" | "toml" | "text";

export interface FileEntry {
  name: string;
  path: string;
  is_dir: boolean;
  size_bytes: number;
  modified_at: string;
  mtime_ns: number;
  policy: FilePolicyKind;
  editable: boolean;
}

/** `GET /admin/api/files?path=` */
export interface FileListResponse {
  path: string;
  parent: string | null;
  entries: FileEntry[];
  world_bytes: number;
  world_files: number;
  max_world_bytes: number | null;
  max_world_files: number | null;
  active_host_locked: boolean;
}

/** `GET /admin/api/files/content?path=` */
export interface FileContentResponse {
  path: string;
  content: string;
  size_bytes: number;
  mtime_ns: number;
  mtime_ns_str?: string;
  encoding: string;
  policy: FilePolicyKind;
  format: TextFileFormat;
}

/** `PUT /admin/api/files/content` */
export interface SaveFileContentRequest {
  path: string;
  content: string;
  expected_mtime_ns?: string | number | null;
  force?: boolean;
}

export interface SaveFileContentResponse {
  path: string;
  size_bytes: number;
  mtime_ns: number;
  mtime_ns_str?: string;
  rev: number | null;
}

/** `POST /admin/api/files/mkdir` */
export interface MkdirRequest {
  path: string;
}

/** `POST /admin/api/files/rename` & `POST /admin/api/files/move` */
export interface RenameOrMoveRequest {
  source: string;
  destination: string;
  force?: boolean;
}

export interface DeleteFileResponse {
  deleted: string;
  count: number;
}

/** `POST /admin/api/files/upload/init` */
export interface UploadInitRequest {
  path: string;
  total_bytes: number;
  chunk_size: number;
  overwrite?: boolean;
  force?: boolean;
}

export interface UploadInitResponse {
  upload_id: string;
  chunk_size: number;
  expected_chunks: number;
}

/** `POST /admin/api/files/upload/chunk` */
export interface UploadChunkResponse {
  upload_id: string;
  chunk_index: number;
  received_bytes: number;
}

/** `POST /admin/api/files/upload/complete` */
export interface UploadCompleteRequest {
  upload_id: string;
  blake3_hex?: string;
}

export interface UploadCompleteResponse {
  path: string;
  size_bytes: number;
  rev: number | null;
}

/* -------------------------------------------------------------------------- */
/* Mods & Plugins (Addons)                                                    */
/* -------------------------------------------------------------------------- */

export type AddonKind = "plugins" | "mods";

export type AddonLoader =
  | "paper"
  | "spigot"
  | "bukkit"
  | "fabric"
  | "quilt"
  | "neoforge"
  | "forge"
  | "velocity"
  | "bungee"
  | "unknown";

export interface AddonItem {
  filename: string;
  enabled: boolean;
  size_bytes: number;
  modified_at: string;
  id: string | null;
  name: string;
  version: string | null;
  loader: AddonLoader;
  descriptor: string | null;
  description: string | null;
  authors: string[];
  api_version: string | null;
  license: string | null;
  dependencies: string[];
  homepage: string | null;
  source_url: string | null;
  environment: string | null; // "client" | "server" | "*" | null
  is_client_only: boolean;
  is_proxy_plugin: boolean;
  warnings: string[];
}

/** `GET /admin/api/addons/{kind}` */
export interface AddonListResponse {
  kind: AddonKind;
  items: AddonItem[];
  restart_note_required: boolean;
}

export interface AddonMutationResponse {
  item: AddonItem;
  rev: number | null;
}

export interface AddonDeleteResponse {
  deleted: string;
  rev: number | null;
}

/* -------------------------------------------------------------------------- */
/* Players                                                                    */
/* -------------------------------------------------------------------------- */

export type PlayerListName =
  | "whitelist"
  | "ops"
  | "banned-players"
  | "banned-ips";

export interface LivePlayer {
  id: string;
  uuid: string;
  name: string;
  server: string;
  in_limbo: boolean;
  ping_ms: number | null;
  connected_at: string | null;
}

/** `GET /admin/api/players/live` */
export interface LivePlayersResponse {
  proxy_enabled: boolean;
  proxy_healthy: boolean;
  limbo_server: string | null;
  players: LivePlayer[];
  message: string | null;
}

export interface LivePlayerActionRequest {
  reason?: string;
}

export interface LivePlayerActionResponse {
  ok: boolean;
  player_id: string;
}

export interface WhitelistEntry {
  uuid: string;
  name: string;
}

export interface OpEntry {
  uuid: string;
  name: string;
  level: number; // 1..4
  bypassesPlayerLimit: boolean;
}

export interface BannedPlayerEntry {
  uuid: string;
  name: string;
  created: string;
  source: string;
  expires: string;
  reason: string;
}

export interface BannedIpEntry {
  ip: string;
  created: string;
  source: string;
  expires: string;
  reason: string;
}

export type PlayerListEntry =
  | WhitelistEntry
  | OpEntry
  | BannedPlayerEntry
  | BannedIpEntry;

/** `GET /admin/api/players/{list_name}` */
export interface PlayerListResponse<T = PlayerListEntry> {
  list_name: PlayerListName;
  entries: T[];
}

export interface AddWhitelistRequest {
  name: string;
  uuid?: string;
}

export interface AddOpRequest {
  name: string;
  uuid?: string;
  level: number;
  bypassesPlayerLimit: boolean;
}

export interface AddBannedPlayerRequest {
  name: string;
  uuid?: string;
  reason?: string;
  expires?: string;
}

export interface AddBannedIpRequest {
  ip: string;
  reason?: string;
  expires?: string;
}

/* -------------------------------------------------------------------------- */
/* Settings — EXACT 14 safe allowlisted mutable fields (#115 amendment #1)    */
/* -------------------------------------------------------------------------- */

export const MUTABLE_SETTING_KEYS = [
  "mirror_sync",
  "heartbeat_interval",
  "lock_timeout",
  "max_upload_bytes",
  "max_world_bytes",
  "max_world_files",
  "jvm_min_memory",
  "jvm_max_memory",
  "java_version",
  "server_jar",
  "game_hostname",
  "game_local_port",
  "tunnel_provider",
  "snapshot_interval_seconds",
] as const;

export type MutableSettingKey = (typeof MUTABLE_SETTING_KEYS)[number];

export interface MutableSettings {
  mirror_sync: boolean;
  heartbeat_interval: number;
  lock_timeout: number;
  max_upload_bytes: number;
  max_world_bytes: number | null;
  max_world_files: number | null;
  jvm_min_memory: string;
  jvm_max_memory: string;
  java_version: string;
  server_jar: string;
  game_hostname: string;
  game_local_port: number;
  tunnel_provider: TunnelProvider;
  snapshot_interval_seconds: number;
}

export interface ReadonlyEnvStatus {
  key: string;
  configured: boolean;
  description: string;
}

/** `GET /admin/api/settings` & `PATCH /admin/api/settings` */
export interface SettingsResponse {
  mutable: MutableSettings;
  readonly_env: ReadonlyEnvStatus[];
  env_snippet: string;
}

/* -------------------------------------------------------------------------- */
/* Console & Audit                                                            */
/* -------------------------------------------------------------------------- */

/** `POST /admin/api/console/command` */
export interface ConsoleCommandRequest {
  command: string;
}

export interface ConsoleCommandResponse {
  ok: boolean;
  host_id: string | null;
  output: string;
  sent_at: string;
}

export interface AuditEntry {
  id: number;
  ts: string;
  actor: string;
  action: string;
  target: string;
  ip: string;
  result: string; // "ok" | "denied" | "error"
  detail: string | null;
}

/** `GET /admin/api/audit?limit=&offset=&action=` */
export interface AuditListResponse {
  items: AuditEntry[];
  total: number;
  limit: number;
  offset: number;
  actions: string[];
}
