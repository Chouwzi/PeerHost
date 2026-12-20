# PeerHost Client & Server Structured Logging, Crash Reporting & Remote Ingestion Design

**Date:** 2026-12-13  
**Status:** Approved ("Thực hiện đi.")  
**Scope:** End-to-end client-side structured JSONL logging, crash capture with breadcrumbs, non-blocking remote error/log shipping, server-side `X-Request-ID` correlation, server JSONL logging, isolated SQLite WAL client-log storage (`meta/client_logs.db`), and Admin Console query/export/SSE APIs.

## 1. Intent & Why

PeerHost clients currently emit logs only to terminal stdout/stderr (`PeerHostRichHandler`), losing tracebacks and sync/failover timelines when a window closes or crashes. The Coordinator writes plain text via `logging.basicConfig`, lacks `X-Request-ID` correlation, and has no storage or Admin API for logs emitted by PeerHost clients. Adding structured local logging + resilient client-to-server log shipping makes remote troubleshooting fast without requiring users to manually screenshot terminals.

## 2. Approaches Considered & Selected Design

1. **Selected — Hybrid Smart Logging (Approach A):**
   - **Client local:** Record all levels (`DEBUG`..`CRITICAL`) into rotated JSONL files (`logs/client.jsonl`, `5 MiB x 5`, mode `0o600`) via non-blocking `QueueHandler`/`QueueListener`, plus global crash hooks (`sys.excepthook`, `threading.excepthook`, `asyncio` loop exception handler) writing crash reports with the last 30 breadcrumbs.
   - **Client -> Server:** Ship `WARNING+` & crashes (configurable down to `INFO`/`DEBUG`) with attached breadcrumbs, runtime state (`state`, `epoch`, `rev`, `request_id`), OS/Python/PeerHost versions in bounded batches to `POST /world/client-logs` with exponential backoff, anti-recursion guard, and bounded offline disk spool (`cache/pending_logs.jsonl`, `<= 512 KiB`). Also add interactive `diag` / `diag upload` and `--export-diagnostics` bundle export.
   - **Server:** Add server-generated `X-Request-ID` ASGI middleware + non-blocking rotated `logs/server.jsonl`; ingest client batches post-auth (`DRA-01`, `64 KiB` cap, per-peer rate limit, server-bound `peer_id`) into isolated SQLite WAL `meta/client_logs.db` (20,000-row ring buffer); expose `GET /admin/api/client-logs`, `GET /admin/api/client-logs/export`, and rate-limited Admin SSE `client_log` for `ERROR`/`CRITICAL` entries.
2. **Rejected — Always stream `INFO+` from all clients:** Excessive bandwidth and ring-buffer churn on 256 MiB VPS deployments.
3. **Rejected — Local-only + manual upload:** Loses diagnostics on abrupt crashes or non-technical players.

## 3. Global Constraints

- Python `>= 3.11`; **zero new third-party dependencies** in `pyproject.toml` (base/launcher free of `blake3`, `zstandard`, `h2`, `pyyaml`).
- Dual-layer OWASP CWE-117 sanitization & secret redaction (client-side before disk/wire AND server-side before SQLite insert); never log `Bearer`, `phk_` secrets, `api_key`, `admin_key`, `password`, `rcon.password`, cookies, or `velocity-forwarding.secret`.
- Isolate client logs in `meta/client_logs.db` (never write untrusted client logs into `meta/audit.db`).
- Non-blocking I/O on both client and server event loops; logging failures must never crash the client or Coordinator.
- Pass `ruff check`, `mypy`, `bandit`, full `pytest`, and launcher validation cleanly.
