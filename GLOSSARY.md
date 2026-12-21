# PeerHost

PeerHost coordinates shared, turn-based peer hosting of a single Minecraft **World** so any authorized player can take over as **Host** when nobody is actively hosting, without keeping a dedicated game server running full time.

## Language

### Roles & Infrastructure

**Coordinator Server**:
The always-on central authority that stores the canonical **World**, arbitrates the active **Session** and **Lease Lock**, publishes the **Sync Policy**, and serves **Client Distribution** bundles.
_Avoid_: Backend, master server, relay, API server

**Host**:
The single authorized peer currently holding the **Lease Lock**, running the game server locally, exposing gameplay through a **Tunnel**, and uploading **World** changes to the **Coordinator Server**.
_Avoid_: Owner, leader, primary node, active client

**Participant**:
A connected peer running the client while another player is **Host**, keeping its local copy of the **World** synchronized in read-only mode so it can assume hosting later.
_Avoid_: Follower, guest, passive client, viewer

**Standby**:
A **Participant** ranked by the **Coordinator Server**'s failover election (primary `#2`, fallback `#3`, or reserve `#4+`) where Top-K peers holding a **Sync Lease** continuously pull **Snapshot** deltas and optionally prewarm a local JVM (`warm` or `hot_paper` mode) for near-instant promotion.
_Avoid_: Hot spare, replica, backup host, shadow node

**Sync Lease**:
A **Coordinator Server**-assigned permit (`sync_lease`) granted to the active **Host** and at most the Top-K eligible **Standby** peers (`PEERHOST_STANDBY_MAX_SYNC_PEERS`, default `2`), authorizing periodic background delta synchronization while capping disk multiplication across large player groups; reserve peers with `sync_lease=False` keep their existing local cache and perform zero background blob downloads.
_Avoid_: Sync slot, replication quota, download lock, standby token

**Tunnel**:
A private outbound network conduit (`cloudflared`, `rathole`, or `frp`) that exposes either the **Coordinator Server** or the active **Host**'s game server at a stable address without opening inbound firewall ports.
_Avoid_: VPN, port forward, ingress

**Game Proxy**:
The always-on Minecraft Java protocol proxy (Minekube Gate paired with a PicoLimbo fallback lobby) running on the VPS that terminates player connections at a single address and transparently switches backends between the active **Host** and limbo during failover or **Handoff**.
_Avoid_: Load balancer, TCP tunnel, edge router, Bungee

**Admin Console**:
The optional, fail-closed web operator interface served by the **Coordinator Server** under `/admin` (static Preact SPA + `/admin/api/*`), gated behind `PEERHOST_ADMIN_KEY`, `HttpOnly` cookie sessions, `jti`-bound CSRF tokens, and an append-only audit log; returns HTTP `404` when unconfigured.
_Avoid_: Panel, CMS, dashboard API, backoffice

### World State & Synchronization

**World**:
The authoritative collection of game server save files, configuration, and runtime assets synchronized between the **Coordinator Server**, the active **Host**, and each **Participant**.
_Avoid_: Save, realm, map, project folder

**Session**:
A single bounded period during which a specific **Host** owns and runs the **World**, lasting from claim until explicit release, **Handoff**, or **Lease Lock** expiry.
_Avoid_: Active run, hosting window, shift

**Lease Lock**:
The exclusive, time-limited hosting claim granted by the **Coordinator Server** to one **Host** for the duration of a **Session**, preventing concurrent conflicting uploads to the **World**.
_Avoid_: Mutex, session lock, host token, write claim

**Host Epoch**:
A strictly monotonic integer counter (`host_epoch`, persisted across restarts via SQLite) incremented on every new **Host** claim and attached to mutations via `X-PeerHost-Epoch` or `expected_epoch` so stale or partitioned **Host** instances are fenced off with HTTP `409 EPOCH_STALE`.
_Avoid_: Term, generation id, lock version, sequence number

**Handoff**:
A coordinated transfer of the **Host** role (initiated via `/handoff` or the **Admin Console**) that drains players to limbo via the **Game Proxy**, quiesces and flushes a final **Snapshot**, promotes the target **Standby** at a new **Host Epoch**, and reconnects players without dropping their game session.
_Avoid_: Migration, takeover, swap, reboot

**Heartbeat**:
A periodic liveness proof (sent over HTTP or the persistent WebSocket control channel) used by the active **Host** to renew its **Lease Lock** before expiry.
_Avoid_: Ping, keepalive, health check, poll

**Manifest**:
An inventory of files in the **World** or in a **Client Distribution**, pairing each relative path with its content digest and size so peers can detect drift.
_Avoid_: File index, catalog, diff list

**Snapshot**:
An atomic, immutable, monotonically numbered **World** revision (`rev`) stored in SQLite WAL (`snapshots.db`, Schema v2 with deduplicated `file_versions`), mapping every managed path to its content-addressed **Blob** references (whole file, fixed 4 KiB or 64 KiB blocks, or Anvil `.mca` 1,024-slot chunk table) so peers always synchronize a crash-consistent state via delta or `manifest.zst` streams.
_Avoid_: Backup, checkpoint, commit, tar dump

**Blob**:
An immutable content-addressed byte chunk keyed by its lowercase 64-character BLAKE3 digest and stored either inside an immutable **Packfile** (`.phpack`, default) or as a legacy loose shard under `blobs/<hex[:2]>/<hex>`, representing an Anvil `.mca` chunk slot, a fixed 4 KiB / 64 KiB block, or a whole managed file (transmitted in `PHB1` batches or presigned HTTP `Range` downloads with selective `zstd` compression).
_Avoid_: Object, slice, fragment, packet

**Packfile**:
An immutable binary container (`{pack_id}.phpack`, `PHPK` v1 format, default target `16 MiB`) bundling multiple content-addressed **Blob** entries with a `zstd`-compressed JSON index footer (`PKFT`), stored locally under `blobs/packs/` (`PEERHOST_PACK_BACKEND=local`, zero external accounts) or offloaded to S3-compatible object storage (`PEERHOST_PACK_BACKEND=s3`) for presigned HTTP `Range` reads, automatic garbage collection, and background compaction.
_Avoid_: Archive, bundle, tarball, bucket chunk

**Canonical NBT Codec**:
An opt-in client-side chunk representation (`codec=1`, `PEERHOST_CANONICAL_NBT_COMPRESSION=true`) where the **Host** decodes Anvil chunk payloads locally, keys each chunk **Blob** by `BLAKE3(raw_nbt)`, and uploads/packs it with `zstd` while **Standby** peers restore standard Anvil ZLIB type `2` on disk — cutting storage by ~40–52% and achieving zero chunk re-uploads across different ZLIB encoders on failover without any server-side decompression.
_Avoid_: Re-compression, Linear format, Slime chunk, server transcoding

**World Pruner**:
The strictly offline, safety-guarded Anvil chunk pruner and `.mca` compactor (`peerhost-client prune-world`, read-only `--dry-run` by default) that removes uninhabited or low-activity exploration chunks across Vanilla, Paper, modded, and MC 26.1+ dimension layouts while protecting spawn radius, `/forceload` tickets, neighbor buffers, external `.mcc` chunks, negative `InhabitedTime` chunks, and player structures.
_Avoid_: Map trimmer, chunk wiper, world cleaner, live GC

**Sync Policy**:
The server-defined classification rules dividing **World** paths into mutable, read-only, restricted, and ignored sets (including mod/plugin bloat exclusions such as `DistantHorizons.sqlite*` and web map tiles), along with synchronization mode and runtime launch parameters.
_Avoid_: Filter list, ignore rules, upload config

### Client Delivery

**Client Distribution**:
The curated set of PeerHost client files published by the **Coordinator Server** for peers to verify and update against before starting a **Session** or joining as a **Participant**.
_Avoid_: Client bundle, release drop, app files

**Launcher**:
The self-updated desktop manager that provisions the required language and game runtimes, reconciles the local installation against the **Client Distribution**, and starts the PeerHost client.
_Avoid_: Updater, runner, wrapper

**Bootstrapper**:
The minimal standalone entry executable shipped to players once; it verifies a local runtime exists, retrieves the **Launcher** from the **Coordinator Server**, and hands off execution.
_Avoid_: Installer, stub, loader, entry exe
