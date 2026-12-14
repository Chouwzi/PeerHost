"""TDD test suite for client/server structured logging, crash reporting, and remote ingestion."""

from __future__ import annotations

import json
import logging
import os
import stat
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from peerhost.shared.logging_utils import (
    JsonlLogFormatter,
    NonBlockingJsonlLogWriter,
    client_session_id_var,
    redact_log_text,
    request_id_var,
    scrub_log_context,
)
from peerhost.shared.protocol import (
    REQUEST_ID_HEADER,
    ROUTE_WORLD_CLIENT_LOGS,
    SSE_EVENT_NAMES,
    ClientLogBatchRequest,
    ClientLogBatchResponse,
    ClientLogEntryIn,
    ClientLogListResponse,
    ClientLogRecordResponse,
)


class TestTask1SharedLoggingAndProtocol:
    """Task 1: Shared redaction, JSONL formatting, non-blocking rotation & protocol contracts."""

    def test_redact_log_text_scrubs_secrets_ansi_urls_and_preserves_peer_id(self) -> None:
        raw = (
            "\x1b[31mError\x1b[0m auth failed: "
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig "
            "key=phk_alice-pc.supersecretvalue987654 "
            "api_key=my_api_secret_123456 "
            'rcon.password="hunter2" '
            "url=https://admin:topsecret@coord.example.com:8443/world\r\nforged"
        )
        cleaned = redact_log_text(raw, allow_newlines=False)
        assert "\x1b" not in cleaned
        assert "\r" not in cleaned and "\n" not in cleaned
        assert "eyJhbGciOiJIUzI1NiJ9" not in cleaned
        assert "Bearer [REDACTED]" in cleaned
        assert "phk_alice-pc.[REDACTED]" in cleaned
        assert "supersecretvalue987654" not in cleaned
        assert "my_api_secret_123456" not in cleaned
        assert "hunter2" not in cleaned
        assert "topsecret" not in cleaned
        assert "https://[REDACTED]@coord.example.com:8443/world" in cleaned

        tb = "Traceback (most recent call last):\n  ValueError: token=abc123xyz\n"
        cleaned_tb = redact_log_text(tb, allow_newlines=True)
        assert "\n" in cleaned_tb
        assert "abc123xyz" not in cleaned_tb
        assert "[REDACTED]" in cleaned_tb

    def test_scrub_log_context_redacts_sensitive_keys_and_bounds_depth_and_size(self) -> None:
        nested: dict[str, Any] = {
            "peer_id": "bob",
            "api_key": "secret-key-val",
            "nested": {
                "authorization": "Bearer abc.def.ghi",
                "note": "phk_bob.mysecret",
                "deep": {"d3": {"d4": {"d5": {"too_deep": "val"}}}},
            },
            "long_str": "x" * 1000,
            "items": ["ok", "password=1234"],
        }
        for i in range(40):
            nested[f"k{i}"] = i

        scrubbed = scrub_log_context(nested)
        assert scrubbed["peer_id"] == "bob"
        assert scrubbed["api_key"] == "[REDACTED]"
        assert scrubbed["nested"]["authorization"] == "[REDACTED]"
        assert scrubbed["nested"]["note"] == "phk_bob.[REDACTED]"
        assert "1234" not in scrubbed["items"][1]
        assert len(scrubbed["long_str"]) <= 512
        assert len(scrubbed) <= 32

    def test_jsonl_formatter_binds_contextvars_and_redacts_exception(self) -> None:
        formatter = JsonlLogFormatter()
        tok_req = request_id_var.set("req-1234abcd")
        tok_sess = client_session_id_var.set("sess-9988")
        try:
            try:
                raise RuntimeError("boom with Bearer secret_jwt_token_123")
            except RuntimeError:
                import sys

                exc_info = sys.exc_info()
                record = logging.LogRecord(
                    name="peerhost.client.sync",
                    level=logging.ERROR,
                    pathname=__file__,
                    lineno=10,
                    msg="Sync failed for %s",
                    args=("world/level.dat",),
                    exc_info=exc_info,
                )
                record.log_context = {"rev": 7, "api_key": "should-redact"}
                line = formatter.format(record)
        finally:
            request_id_var.reset(tok_req)
            client_session_id_var.reset(tok_sess)

        assert "\n" not in line
        obj = json.loads(line)
        assert obj["level"] == "ERROR"
        assert obj["logger"] == "peerhost.client.sync"
        assert obj["message"] == "Sync failed for world/level.dat"
        assert obj["request_id"] == "req-1234abcd"
        assert obj["session_id"] == "sess-9988"
        assert obj["exc_type"] == "RuntimeError"
        assert "secret_jwt_token_123" not in obj["traceback"]
        assert "Bearer [REDACTED]" in obj["traceback"]
        assert obj["context"]["rev"] == 7
        assert obj["context"]["api_key"] == "[REDACTED]"

    def test_non_blocking_jsonl_writer_rotates_sets_0600_and_refuses_symlinks(
        self, tmp_path: Path
    ) -> None:
        log_path = tmp_path / "logs" / "client.jsonl"
        writer = NonBlockingJsonlLogWriter(log_path, max_bytes=1024, backup_count=2)
        test_logger = logging.getLogger("peerhost.test.nonblocking_writer")
        test_logger.setLevel(logging.DEBUG)
        test_logger.propagate = False
        test_logger.handlers.clear()
        test_logger.addHandler(writer.handler)
        try:
            for i in range(40):
                test_logger.info("log-entry-%02d %s", i, "A" * 60)
        finally:
            test_logger.removeHandler(writer.handler)
            writer.close()

        assert log_path.is_file()
        if os.name == "posix":
            assert stat.S_IMODE(log_path.stat().st_mode) == 0o600
        # Rotation must have created at least one backup file.
        assert (tmp_path / "logs" / "client.jsonl.1").is_file()
        lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert lines
        parsed = json.loads(lines[-1])
        assert parsed["level"] == "INFO"

        # Symlink target MUST be refused.
        outside = tmp_path / "outside.txt"
        outside.write_text("keep", encoding="utf-8")
        sym_log = tmp_path / "logs" / "sym.jsonl"
        sym_log.symlink_to(outside)
        with pytest.raises(ValueError, match="symlink"):
            NonBlockingJsonlLogWriter(sym_log)

    def test_protocol_models_for_client_logs(self) -> None:
        assert ROUTE_WORLD_CLIENT_LOGS == "/world/client-logs"
        assert REQUEST_ID_HEADER == "X-Request-ID"
        assert "client_log" in SSE_EVENT_NAMES

        entry = ClientLogEntryIn(
            ts="2026-12-13T12:00:00Z",
            level="ERROR",
            logger="peerhost.client.sync",
            message="Download timeout",
            session_id="sess1234",
            request_id="req5678",
            exc_type="NetworkError",
            traceback="Traceback...",
            state="PARTICIPANT",
            epoch=3,
            rev=12,
            context={"file": "world/level.dat"},
            breadcrumbs=[{"ts": "2026-12-13T11:59:59Z", "level": "INFO", "message": "starting"}],
        )
        batch = ClientLogBatchRequest(
            host_id="alice-pc",
            session_id="sess1234",
            client_version="3.0.0",
            os_info="Linux-6.8",
            python_version="3.12.16",
            entries=[entry],
        )
        assert len(batch.entries) == 1
        assert ClientLogBatchResponse(accepted=1).accepted == 1
        assert ClientLogRecordResponse(
            id=1,
            received_at="2026-12-13T12:00:01Z",
            client_ts="2026-12-13T12:00:00Z",
            peer_id="alice-pc",
            session_id="sess1234",
            level="ERROR",
            logger="peerhost.client.sync",
            message="Download timeout",
        ).id == 1
        assert ClientLogListResponse(items=[], total=0, limit=50, offset=0).total == 0

        # Empty entries or > 50 entries rejected; extra fields forbidden.
        with pytest.raises(ValidationError):
            ClientLogBatchRequest(session_id="s1", entries=[])
        with pytest.raises(ValidationError):
            ClientLogBatchRequest(session_id="s1", entries=[entry] * 51)
        with pytest.raises(ValidationError):
            ClientLogEntryIn(
                ts="2026-12-13T12:00:00Z",
                level="ERROR",
                logger="x",
                message="m",
                session_id="s1",
                extra_field="nope",  # type: ignore[call-arg]
            )


class TestTask2ClientLogStore:
    """Task 2: SQLite WAL ClientLogStore ring buffer, server re-redaction, query & export."""

    def test_lazy_init_redaction_ring_trim_and_filtering(self, tmp_path: Path) -> None:
        from peerhost.server.client_logs import ClientLogStore
        from peerhost.server.event_bus import EventBus

        db_path = tmp_path / "meta" / "client_logs.db"
        bus = EventBus()
        published: list[tuple[str, dict[str, Any], str]] = []
        orig_pub = bus.publish

        def _capture(
            event: str,
            data: Any,
            *,
            channel: Any = "world",
            priority_peer_id: str | None = None,
        ) -> int:
            published.append((event, dict(data), str(channel)))
            return orig_pub(event, data, channel=channel, priority_peer_id=priority_peer_id)

        bus.publish = _capture  # type: ignore[method-assign]

        store = ClientLogStore(db_path, max_rows=5, event_bus=bus)
        # Lazy init: zero filesystem I/O on construction.
        assert not db_path.exists()

        try:
            batch1 = ClientLogBatchRequest(
                host_id="alice",
                session_id="sess-a",
                client_version="3.0.0",
                os_info="Linux",
                python_version="3.12",
                entries=[
                    ClientLogEntryIn(
                        ts="2026-12-13T12:00:00Z",
                        level="WARNING",
                        logger="peerhost.client.sync",
                        message="Warn with Bearer secret_jwt_xyz and phk_alice.secret999",
                        session_id="sess-a",
                        request_id="req-111",
                        context={"api_key": "must-scrub", "path": "world/level.dat"},
                        breadcrumbs=[
                            {"ts": "t1", "level": "DEBUG", "message": "password=topsecret"}
                        ],
                    ),
                    ClientLogEntryIn(
                        ts="2026-12-13T12:00:01Z",
                        level="ERROR",
                        logger="peerhost.client.sync",
                        message="Sync crashed \x1b[31mred\x1b[0m",
                        session_id="sess-a",
                        request_id="req-222",
                        exc_type="NetworkError",
                        traceback="Traceback:\n  token=leakme\n",
                        state="HOST",
                        epoch=4,
                        rev=10,
                    ),
                ],
            )
            accepted = store.ingest_batch(
                batch1,
                peer_id="alice",
                client_ip="203.0.113.10",
            )
            assert accepted == 2
            assert db_path.is_file()
            if os.name == "posix":
                assert stat.S_IMODE(db_path.stat().st_mode) == 0o600

            # Only ERROR/CRITICAL publishes to admin SSE (WARNING does not).
            assert len(published) == 1
            assert published[0][0] == "client_log"
            assert published[0][2] == "admin"
            assert published[0][1]["peer_id"] == "alice"

            # Verify server-side re-redaction on message, traceback, context, breadcrumbs.
            items, total = store.query(peer_id="alice")
            assert total == 2
            err_row, warn_row = items[0], items[1]
            assert err_row.level == "ERROR"
            assert "\x1b" not in err_row.message
            assert "leakme" not in (err_row.traceback or "")
            assert err_row.epoch == 4 and err_row.rev == 10
            assert "secret_jwt_xyz" not in warn_row.message
            assert "phk_alice.[REDACTED]" in warn_row.message
            assert warn_row.context["api_key"] == "[REDACTED]"
            assert "topsecret" not in str(warn_row.breadcrumbs)

            # Ingest 5 more rows for bob -> ring-buffer trims to max_rows=5!
            batch2 = ClientLogBatchRequest(
                host_id="bob",
                session_id="sess-b",
                entries=[
                    ClientLogEntryIn(
                        ts=f"2026-12-13T12:01:0{i}Z",
                        level="CRITICAL" if i == 4 else "INFO",
                        logger="peerhost.client.ws",
                        message=f"bob msg {i} 100%_match",
                        session_id="sess-b",
                        request_id=f"req-b-{i}",
                    )
                    for i in range(5)
                ],
            )
            assert store.ingest_batch(batch2, peer_id="bob", client_ip="203.0.113.20") == 5
            all_items, all_total = store.query(limit=50)
            assert all_total == 5
            assert len(all_items) == 5
            assert store.list_peers() == ["bob"]

            # Query filters: min_level, request_id, literal '%' in q, and JSONL export.
            crit_items, crit_total = store.query(min_level="ERROR")
            assert crit_total == 1
            assert crit_items[0].level == "CRITICAL"

            req_items, req_total = store.query(request_id="req-b-2")
            assert req_total == 1
            assert req_items[0].request_id == "req-b-2"

            q_items, q_total = store.query(q="100%_match")
            assert q_total == 5

            jsonl_lines = list(store.iter_jsonl(peer_id="bob", min_level="CRITICAL"))
            assert len(jsonl_lines) == 1
            exported = json.loads(jsonl_lines[0])
            assert exported["peer_id"] == "bob"
            assert exported["level"] == "CRITICAL"
        finally:
            store.close()

