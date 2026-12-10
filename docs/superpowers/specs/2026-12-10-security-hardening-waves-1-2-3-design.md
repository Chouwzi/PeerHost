# PeerHost v3 Security Hardening Design (Waves 1–3)

**Date:** 2026-12-10  
**Scope:** Remediate all 21 confirmed security findings (`F-01`–`F-21`) and 4 deployment-dependent validation items (`NV-01`–`NV-04`) verified from the 6-role adversarial audit (Black-Box, Gray-Box, White-Box, Red Team, Blue Team, Critic).

## 1. Intent & Verified Risk Baseline

Live verification on `main` (`5515c1f`, 1,658/1,658 baseline `pytest` passing) confirmed:
- **F-02 (Split-Brain):** v3 Host commits live only in `snapshots.db` (`world_dir/world/level.dat` is absent), clients with `head_rev >= 1` skip `sync_from_server()` so Admin edits (`ops.json`, `banned-players.json`, `server.properties`, addons) never reach v3 peers, and unlocked `POST /admin/api/snapshots/trigger` silently wiped `world/level.dat` (`files=[]`).
- **F-03 / NV-01 (`SyncPolicy` Gaps):** `SyncPolicy.can_upload()` allowed `*/datapacks/**`, `permissions.yml`, `*/paper-world.yml`, `pufferfish.yml`, `plugins/LuckPerms/**`, `plugins/Skript/**`, `plugins/Denizen/**`, `plugins/Essentials/config.yml`, `kubejs/**`, `scripts/**`, `config/**`, `defaultconfigs/**`, `*/serverconfig/**`, and script/dropper extensions.
- **F-05 (Rollback Erasure):** 5 empty Host commits wiped `rev 1` under `DEFAULT_RETAIN_SNAPSHOTS=5`.
- **F-06 (Pre-Auth Body Parsing):** Unauthenticated `POST /world/session` and `POST /world/blobs/fetch` with malformed JSON returned `422` instead of `401` (body read/parsed before auth & rate limiting).
- **F-07 (`fixed_4k` Integrity):** `SnapshotStore.commit_snapshot()` accepted a `fixed_4k` spec with forged `blake3_hex`.
- **F-08 (`blobs/fetch` OOM):** `iter_blobs_batch()` buffered up to 64 MiB in `prebuilt` RAM without a concurrency semaphore or `BoundedStreamingResponse`.
- **F-09 (Orphan `507` Brick):** `gc_unreferenced_blobs()` had zero background scheduler.
- **F-13 / F-14 (Audit & Rate-Limit Abuse):** Unauth `401` admin logins wrote to `audit_log`; IPv6 `/128` buckets & shared `auth_failure_limiter` evicted `revoked_jti` entries; full-table synchronous LRU scan.
- **F-15 (Offline Ban UUID):** `_validate_or_derive_uuid(None, "Griefer")` silently derived UUIDv3 offline even in online/Velocity proxy mode.
- **F-17 (Cold-Clone Bug):** Empty fragmented `.mca` (`size_bytes=16384`, `chunks=[]`) failed cold-clone verification with `IntegrityError`.
- **NV-02 / NV-03 / NV-04 / F-20:** `frp_tls_trusted_ca_file` defaulted to `""` without CA requirement; zero `server-ip=127.0.0.1` verification in proxy mode; `get_pip_sha256` & `launcher_sha256` unpinned in setup bundles.

## 2. Approaches Considered & Selected Design

1. **All-or-nothing strict world allowlist + hard-reject NBT (`422`):** Rejected. Breaks stateful Paper plugins (`Essentials/userdata`, `GriefPrevention`, `CoreProtect`), modpacks, and allows a malicious Host to plant contraband in a chest and frame the next honest Host with permanent `422` save lockouts.
2. **Selected — Layered Defense-in-Depth (`balanced` policy + `alert_and_pin` NBT + per-peer RBAC + split-brain closure):**
   - **Wave 1 (P0):** Fix v3 split-brain (`F-02`) and online UUIDv4 bans (`F-15`) first; eliminate pre-auth body DoS (`F-06`), `blobs/fetch` OOM (`F-08`), `fixed_4k` poisoning (`F-07`), permanent `507` orphan bricking (`F-09`), empty `.mca` cold-clone rejection (`F-17`), and missing HSTS (`F-18`).
   - **Wave 2 (P1):** Tighten `SyncPolicy` (`F-03`, `NV-01`, `balanced` default + `strict_world_allowlist` opt-in) and protected-delete revert (`F-21`); introduce per-peer token registry `meta/peers.db` with `host`/`participant` roles, handoff `reserved_host_id`, non-blocking `maintenance_lock`, randomized slots + `frps` hook (`F-01`, `F-10`, `F-11`, `F-16`); durable snapshot pinning with 24h TTL + 30 retention + empty-commit rejection (`F-05`); WS pre-auth hardening, audit separation, IPv6 `/64` + O(1) LRU + split `revoked_jti` limiter, and persistent admin revocations (`F-12`, `F-13`, `F-14`, `F-19`).
   - **Wave 3 (P2):** Pure-Python bounded Coordinator NBT auditor (`alert_and_pin` default + narrow non-frameable opt-in `enforce` + async `.mca`/`entities/*.mca` scan) + rate-limited peer security audit events (`F-04`); `frp` CA enforcement (`NV-02`), proxy `server-ip=127.0.0.1` guard (`NV-03`), and onboarding hash pinning / insecure-mode warnings (`F-20`, `NV-04`).

## 3. Global Constraints

- Python `>= 3.11`, zero new third-party dependencies in `pyproject.toml` (all NBT parsing, SQLite persistence, and crypto use stdlib + existing dependencies).
- Preserve backward compatibility for legacy `PEERHOST_API_KEY` deployments (`legacy_api_key_role="host"` default) while providing full enforcement for `phk_<id>.<secret>` per-peer tokens and configurable lockdown.
- Never hold `.session.lock` or `SnapshotStore._write_lock` across disk-heavy streaming `fixed_4k` hashing or `materialize_to_world_dir`.
- Pass all CI checks: `ruff check`, `mypy`, `bandit`, `pytest -v`, and launcher requirements validation.
