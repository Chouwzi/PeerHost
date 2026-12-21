# PeerHost Client & Server Logging + Remote Diagnostics Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task with strict TDD (`RED -> Verify RED -> GREEN -> Verify GREEN -> Commit`).

**Goal:** Add non-blocking structured JSONL logging, crash reporting with breadcrumbs, offline-resilient client-to-server log shipping, `X-Request-ID` correlation, isolated server SQLite storage (`meta/client_logs.db`), and Admin query/export APIs with zero new third-party dependencies.

**Architecture:** Shared stdlib redaction/JSONL/QueueListener utilities (`src/peerhost/shared/logging_utils.py`) feed both Coordinator (`logs/server.jsonl`, `_RequestIdMiddleware`, `ClientLogStore`, `POST /world/client-logs`, `GET /admin/api/client-logs*`) and Client (`ClientDiagnostics`, `logs/client.jsonl`, crash hooks, breadcrumb ring, disk-spooled batch shipper, `diag` command & zip export, plus `launcher.log`).

**Tech Stack:** Python 3.11+ stdlib (`logging`, `logging.handlers`, `queue`, `contextvars`, `sqlite3`, `zipfile`, `traceback`), FastAPI/Starlette ASGI, Pydantic v2, httpx, pytest, ruff, mypy, bandit.

**Spec:** `docs/superpowers/specs/2026-12-13-client-server-logging-design.md`

## Global Constraints

- Zero new third-party dependencies in `pyproject.toml`.
- Keep base/launcher dependencies free of `blake3`, `zstandard`, `h2`, `pyyaml`.
- Strict dual-layer secret redaction & ANSI/control-char sanitization (client + server).
- Never allow anonymous unauthenticated callers to `POST /world/client-logs`, even when `allow_anonymous_read=True`.
- Never write client diagnostic logs into `meta/audit.db`.
- Pass `ruff check`, `mypy`, `bandit`, full `pytest`, and launcher smoke check.

## Review Focus

1. **Infinite log-shipping recursion:** Failure while posting `POST /world/client-logs` MUST NOT re-enqueue itself into the remote log shipper. -> Pinned in Task 4.
2. **Peer impersonation & anonymous log flooding:** `POST /world/client-logs` MUST require authentication even when `allow_anonymous_read=True`, enforce `DRA-01` post-auth JSON parsing & per-peer rate limit, and override `peer_id` from authenticated `phk_` / Bearer identity. -> Pinned in Task 3.
3. **Secret leakage in tracebacks & nested context:** Redaction MUST scrub `Bearer`, `phk_<id>.<secret>` (preserving `<id>`), URL credentials, and key/value secrets inside messages, tracebacks, context dicts, and breadcrumbs. -> Pinned in Task 1 & Task 2.
4. **Symlink & disk exhaustion on local logs/spool:** Local JSONL log files, crash files, and `pending_logs.jsonl` spool MUST reject symlinks, use `0o600` permissions, and stay strictly size-bounded. -> Pinned in Task 1 & Task 4.
5. **Unhandled exceptions in background threads & asyncio tasks:** Crash capture MUST fire for `sys.excepthook`, `threading.excepthook`, and `loop.set_exception_handler`, chaining cleanly and restoring original hooks on close so pytest/host processes stay clean. -> Pinned in Task 4.

---

### Task 1: Shared Structured Logging, Redaction, QueueListener & Protocol Contracts
- **Files:** Create `src/peerhost/shared/logging_utils.py`; modify `src/peerhost/shared/protocol.py`
- **Test:** Create `tests/unit/test_client_server_logging.py` (Task 1 section)
- **Deliverables:** `redact_log_text`, `scrub_log_context`, `request_id_var`, `client_session_id_var`, `JsonlLogFormatter`, `NonBlockingJsonlLogWriter`, `ROUTE_WORLD_CLIENT_LOGS`, `REQUEST_ID_HEADER`, `ClientLogEntryIn`, `ClientLogBatchRequest`, `ClientLogBatchResponse`, `ClientLogRecordResponse`, `ClientLogListResponse`.

### Task 2: Server `ClientLogStore` (`meta/client_logs.db`) & Query/Export Engine
- **Files:** Create `src/peerhost/server/client_logs.py`
- **Test:** Expand `tests/unit/test_client_server_logging.py` (Task 2 section)
- **Deliverables:** Lazy SQLite WAL `ClientLogStore` (`mode=0o600`, batched `executemany` ingest, 20,000-row ring trim, server-side re-redaction/sanitization, indexed query by `peer_id`/`level`/`min_level`/`session_id`/`request_id`/`q`, `list_peers()`, streaming `iter_jsonl()`, rate-limited Admin SSE `client_log` notifications).

### Task 3: Server `_RequestIdMiddleware`, Server JSONL Log, `POST /world/client-logs` & Admin API
- **Files:** Modify `src/peerhost/server/config.py`, `src/peerhost/server/app.py`, `src/peerhost/server/api/deps.py`, `src/peerhost/server/api/world.py`, `src/peerhost/server/api/admin.py`
- **Test:** Expand `tests/unit/test_client_server_logging.py` (Task 3 section)
- **Deliverables:** Server-generated `X-Request-ID` header on every HTTP response, server rotated `logs/server.jsonl`, authenticated `DRA-01` `POST /world/client-logs` with per-peer rate limit and identity binding, `GET /admin/api/client-logs` + `GET /admin/api/client-logs/export`.

### Task 4: Client `ClientDiagnostics` (Local JSONL, Breadcrumbs, Crash Hooks, Offline Spool, Remote Shipper & Zip Bundle)
- **Files:** Create `src/peerhost/client/diagnostics.py`; modify `src/peerhost/client/config.py`, `src/peerhost/client/api_client.py`
- **Test:** Expand `tests/unit/test_client_server_logging.py` (Task 4 section)
- **Deliverables:** `ClientSettings` logging/remote-shipping fields, `CoordinatorError.request_id` + `CoordinatorClient.send_client_logs()`, `ClientDiagnostics` (local JSONL via `NonBlockingJsonlLogWriter`, 30-item breadcrumb deque, `sys`/`threading`/`asyncio` crash hooks -> redacted crash JSON + `CRITICAL` queue, bounded offline spool `cache/pending_logs.jsonl`, anti-recursion remote shipper with backoff, redacted `.zip` diagnostic bundle export).

### Task 5: Wire Diagnostics into `ClientUI`, `ClientApp`, Interactive `diag` Command & Launcher Log File
- **Files:** Modify `src/peerhost/client/ui.py`, `src/peerhost/client/app.py`, `src/peerhost/launcher/main.py`
- **Test:** Expand `tests/unit/test_client_server_logging.py` (Task 5 E2E client -> real FastAPI Coordinator -> Admin API roundtrip!)
- **Deliverables:** Automatic `ClientDiagnostics` attachment in `ClientUI`/`ClientApp`, interactive `diag` / `diag upload` commands + `--export-diagnostics` CLI flag, clean shutdown flush, and rotated `logs/launcher.log` in `peerhost.launcher.main`.

### Task 6: Final Full CI Verification (`ruff`, `mypy`, `bandit`, `pytest`, launcher checks)
- Run all CI gates fresh and confirm zero regressions.
