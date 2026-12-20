# PeerHost v3 Security Hardening Implementation Plan (Waves 1–3)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task with TDD (`RED -> Verify RED -> GREEN -> Verify GREEN -> Commit`).

**Goal:** Remediate all 21 confirmed security findings (`F-01`–`F-21`) and 4 deployment validation items (`NV-01`–`NV-04`) across Coordinator, Client, Shared Policy, Launcher, and Setup without breaking existing v2/v3 functionality or adding third-party dependencies.

**Architecture:** Three ordered waves matching strict dependency order: Wave 1 fixes v3 dual-store split-brain, online-mode bans, DoS/OOM, `fixed_4k` integrity, auto-GC, and cold-clone verification; Wave 2 hardens `SyncPolicy`, adds per-peer RBAC (`meta/peers.db`), handoff reservation, non-blocking `maintenance_lock`, randomized slots + `frps` auth hook, durable snapshot pinning, and edge rate-limit/audit isolation; Wave 3 adds pure-Python bounded NBT auditing, peer security audit trails, `frp` CA enforcement, proxy loopback checks, and supply-chain hash pinning.

**Tech Stack:** Python 3.11+, FastAPI, Starlette ASGI, SQLite WAL, Pydantic v2, BLAKE3, zstd, stdlib `gzip`/`zlib`/`struct`, `pytest`, `ruff`, `mypy`, `bandit`.

**Spec:** `docs/superpowers/specs/2026-12-10-security-hardening-waves-1-2-3-design.md`

## Global Constraints

- Zero new third-party dependencies added to `pyproject.toml`.
- Keep base/launcher dependencies free of `blake3`, `zstandard`, `h2`, `pyyaml`.
- Maintain strict `ruff check`, `mypy`, `bandit`, and `pytest` compliance at every task boundary.
- Preserve existing v2/v3 compatibility defaults unless explicitly tightened for security (documenting any updated test expectations).

## Review Focus

1. **Unlocked Admin `snapshots/trigger` after a v3 Host commit (`F-02`):** Must NOT wipe v3-only mutable files absent from `world_dir`, while still detecting Admin deletions when `head_rev` was committed from `world_dir` (`kind="admin"`). -> Pinned in Task 1.
2. **Pre-auth malformed JSON vs streaming binary uploads (`F-06`):** Non-streaming JSON endpoints must run auth & rate-limit BEFORE `request.body()` and enforce 5s/15s timeouts, while streaming uploads (`/world/blobs/batch`, `/world/files/*`, `/admin/api/addons/*`, chunk uploads) must NOT hit the 15s total body timeout. -> Pinned in Task 2.
3. **Slow Host uploads during background Auto-GC (`F-09`):** `find_missing_blobs()` must touch `blobs.created_at` on existing orphan hits so in-flight uploads longer than 10 minutes are never reaped mid-commit. -> Pinned in Task 3.
4. **Honest Host picking up contraband planted by a prior rogue Host (`F-04`):** Default `nbt_audit_mode="alert_and_pin"` must never return `422` for item/enchant/ability anomalies; it must alert + pin `parent_rev` for 7 days. -> Pinned in Task 7.
5. **Admin rollback / file write while a Host holds the Lease Lock (`F-16`):** Non-blocking `maintenance_lock` must reject concurrent `POST /world/session` with `409 ADMIN_OPERATION_IN_PROGRESS` without blocking `GET /world/session` or holding `.session.lock` during disk materialization. -> Pinned in Task 5.

---

### Task 1 (Wave 1): Close v3 Dual-Store Split-Brain (`F-02`) & Online-Mode UUIDv4 Bans (`F-15`)
- **Files:** `src/peerhost/client/sync.py`, `src/peerhost/client/app.py`, `src/peerhost/server/api/admin.py`, `src/peerhost/server/admin_files.py`
- **Tests:** `tests/unit/test_v3_client_sync_app.py`, `tests/integration/test_v3_server_api.py`, `tests/unit/test_admin_core.py`

### Task 2 (Wave 1): Pre-Auth Body DoS Protection (`F-06`), `blobs/fetch` OOM Fix (`F-08`) & HSTS (`F-18`)
- **Files:** `src/peerhost/server/app.py`, `src/peerhost/server/api/deps.py`, `src/peerhost/server/api/session.py`, `src/peerhost/server/api/world.py`, `src/peerhost/server/api/admin.py`, `src/peerhost/server/snapshot_store.py`, `src/peerhost/server/config.py`, `deploy/Caddyfile.example`, `src/peerhost/setup/render.py`
- **Tests:** `tests/integration/test_v3_server_api.py`, `tests/unit/test_snapshot_store.py`, `tests/unit/test_setup_wizard.py`

### Task 3 (Wave 1): `fixed_4k` Streaming BLAKE3 Verification (`F-07`), Auto-GC (`F-09`) & Empty `.mca` Cold-Clone (`F-17`)
- **Files:** `src/peerhost/server/snapshot_store.py`, `src/peerhost/server/api/world.py`, `src/peerhost/server/app.py`, `src/peerhost/server/config.py`, `src/peerhost/client/sync.py`
- **Tests:** `tests/unit/test_snapshot_store.py`, `tests/integration/test_v3_server_api.py`, `tests/unit/test_v3_client_sync_app.py`

### Task 4 (Wave 2): Hardened `SyncPolicy` (`F-03`, `NV-01`) & Protected Delete Revert (`F-21`)
- **Files:** `src/peerhost/shared/policy.py`, `src/peerhost/server/config.py`, `src/peerhost/shared/protocol.py`, `src/peerhost/client/sync.py`
- **Tests:** `tests/unit/test_shared.py`, `tests/unit/test_v3_client_sync_app.py`

### Task 5 (Wave 2): Per-Peer Token Registry (`F-01`), Handoff Reservation, Non-Blocking `maintenance_lock` (`F-16`), Randomized Slots & `frps` Hook (`F-10`, `F-11`)
- **Files:** Create `src/peerhost/server/peer_registry.py`; modify `src/peerhost/server/session_store.py`, `src/peerhost/server/proxy.py`, `src/peerhost/server/ws_hub.py`, `src/peerhost/server/api/deps.py`, `src/peerhost/server/api/session.py`, `src/peerhost/server/api/world.py`, `src/peerhost/server/api/admin.py`, `src/peerhost/server/app.py`, `src/peerhost/server/config.py`, `src/peerhost/setup/render.py`, `deploy/frps.toml.example`
- **Tests:** Create `tests/unit/test_security_hardening.py`; update `tests/unit/test_failover_server.py`, `tests/unit/test_setup_wizard.py`

### Task 6 (Wave 2): Durable Snapshot Pinning (`F-05`), WS Pre-Auth (`F-12`), Audit Isolation (`F-13`), IPv6 `/64` + O(1) LRU + Split `revoked_jti` Limiter (`F-14`) & Persistent Admin Revocations (`F-19`)
- **Files:** `src/peerhost/server/snapshot_store.py`, `src/peerhost/server/api/world.py`, `src/peerhost/server/ws_hub.py`, `src/peerhost/client/ws_control.py`, `src/peerhost/server/admin_auth.py`, `src/peerhost/server/audit_log.py`, `src/peerhost/server/api/admin.py`, `src/peerhost/server/rate_limit.py`, `src/peerhost/server/api/deps.py`, `src/peerhost/server/app.py`, `src/peerhost/server/config.py`
- **Tests:** `tests/unit/test_security_hardening.py`, `tests/unit/test_snapshot_store.py`, `tests/unit/test_admin_core.py`, `tests/integration/test_v3_server_api.py`

### Task 7 (Wave 3): Coordinator Pure-Python Bounded NBT Auditor & Peer Security Audit Log (`F-04`)
- **Files:** Create `src/peerhost/server/nbt_audit.py`; modify `src/peerhost/server/api/world.py`, `src/peerhost/server/api/session.py`, `src/peerhost/server/api/admin.py`, `src/peerhost/server/app.py`, `src/peerhost/server/config.py`, `src/peerhost/server/audit_log.py`
- **Tests:** Create `tests/unit/test_nbt_audit.py`; expand `tests/integration/test_v3_server_api.py`

### Task 8 (Wave 3): Edge & Supply-Chain Hardening (`F-20`, `NV-02`, `NV-03`, `NV-04`)
- **Files:** `src/peerhost/client/config.py`, `src/peerhost/client/tunnel.py`, `src/peerhost/client/game_server.py`, `src/peerhost/client/app.py`, `src/peerhost/setup/render.py`, `src/peerhost/setup/apply.py`, `src/peerhost/server/config.py`, `client_launcher/bootstrap.py`, `src/peerhost/launcher/runtime.py`
- **Tests:** `tests/unit/test_security_hardening.py`, `tests/unit/test_v3_client_modules.py`, `tests/unit/test_setup_wizard.py`, `tests/unit/test_launcher.py`

### Task 9: Final Full-Suite Verification (`ruff`, `mypy`, `bandit`, `pytest`, launcher checks)
- Run all CI commands cleanly and confirm zero failures or regressions.
