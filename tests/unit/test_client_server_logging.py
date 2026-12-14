"""TDD test suite for client/server structured logging, crash reporting, and remote ingestion."""

from __future__ import annotations

import json
import logging
import os
import stat
import sys
import threading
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


class TestTask3ServerClientLogsAndRequestId:
    """Task 3: X-Request-ID correlation, server.jsonl, POST /world/client-logs & Admin APIs."""

    @staticmethod
    def _make_settings(tmp_path: Path, **overrides: Any) -> Any:
        from peerhost.server.config import ServerSettings

        defaults: dict[str, Any] = {
            "secret_key": "s" * 48,
            "api_key": "k" * 32,
            "admin_key": "a" * 32,
            "storage_dir": tmp_path / "storage",
            "world_dir": tmp_path / "storage" / "world",
            "meta_dir": tmp_path / "storage" / "meta",
            "blobs_dir": tmp_path / "storage" / "blobs",
            "orphan_gc_interval_seconds": 0.0,
        }
        defaults.update(overrides)
        return ServerSettings(**defaults)

    @staticmethod
    def _admin_login(client: Any) -> dict[str, str]:
        from peerhost.shared.protocol import CSRF_HEADER, ROUTE_ADMIN_API_PREFIX

        r = client.post(
            f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
            json={"admin_key": "a" * 32},
            headers={"Origin": "https://testserver"},
        )
        assert r.status_code == 200, r.text
        csrf = r.json()["csrf_token"]
        return {"Origin": "https://testserver", CSRF_HEADER: csrf}

    def test_request_id_header_and_server_jsonl_file_logging(self, tmp_path: Path) -> None:
        from fastapi.testclient import TestClient

        from peerhost.server.app import create_app

        settings = self._make_settings(tmp_path)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            r1 = client.get("/health", headers={REQUEST_ID_HEADER: "attacker-spoofed-id"})
            assert r1.status_code == 200
            req_id = r1.headers.get(REQUEST_ID_HEADER)
            assert req_id is not None and len(req_id) == 16
            # Server MUST generate its own request_id and ignore untrusted client header.
            assert req_id != "attacker-spoofed-id"

            # Trigger a real request-scoped server log (failed admin login -> logger.warning)
            # and verify server.jsonl captures the EXACT X-Request-ID returned to the caller!
            r_bad = client.post(
                "/admin/api/auth/login",
                json={"admin_key": "wrong-key"},
                headers={"Origin": "https://testserver"},
            )
            assert r_bad.status_code == 401
            bad_req_id = r_bad.headers.get(REQUEST_ID_HEADER)
            assert bad_req_id is not None and len(bad_req_id) == 16

            # Emit a server log with a secret -> redacted in logs/server.jsonl.
            logging.getLogger("peerhost.server.test_probe").warning(
                "Server warning with Bearer secret_token_abc"
            )

        server_log = settings.resolved_log_dir / "server.jsonl"
        assert server_log.is_file()
        records = [
            json.loads(ln)
            for ln in server_log.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        assert any(
            "Server warning with Bearer [REDACTED]" in rec.get("message", "") for rec in records
        )
        assert all("secret_token_abc" not in json.dumps(rec) for rec in records)
        assert any(rec.get("request_id") == bad_req_id for rec in records)

    def test_client_log_ingestion_auth_identity_binding_isolation_and_admin_query_export(
        self, tmp_path: Path
    ) -> None:
        from fastapi.testclient import TestClient

        from peerhost.server.app import create_app
        from peerhost.shared.protocol import API_KEY_HEADER, ROUTE_ADMIN_API_PREFIX

        # Even with allow_anonymous_read=True, POST /world/client-logs MUST reject unauth callers!
        settings = self._make_settings(
            tmp_path,
            allow_anonymous_read=True,
            client_log_rate_limit_per_minute=2,
        )
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            # 1. Pre-auth malformed JSON MUST return 401 (DRA-01, never 422).
            r_unauth = client.post(
                ROUTE_WORLD_CLIENT_LOGS,
                content=b"{not-valid-json",
                headers={"Content-Type": "application/json"},
            )
            assert r_unauth.status_code == 401

            # 2. Create a per-peer 'participant' token for 'bob-pc' via Admin API.
            admin_hdr = self._admin_login(client)
            r_peer = client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/peers",
                json={"peer_id": "bob-pc", "role": "participant"},
                headers=admin_hdr,
            )
            assert r_peer.status_code == 201, r_peer.text
            bob_token = r_peer.json()["token"]

            # 3. Bob attempts to spoof host_id="alice-pc" -> server MUST force peer_id="bob-pc"!
            batch_payload = {
                "host_id": "alice-pc",
                "session_id": "sess-bob-1",
                "client_version": "3.0.0",
                "os_info": "Windows-11",
                "python_version": "3.12.16",
                "entries": [
                    {
                        "ts": "2026-12-13T12:00:00Z",
                        "level": "ERROR",
                        "logger": "peerhost.client.sync",
                        "message": "Cold clone failed with phk_bob-pc.supersecret",
                        "session_id": "sess-bob-1",
                        "request_id": "req-deadbeef1234",
                        "exc_type": "IntegrityError",
                        "traceback": "Traceback:\n  IntegrityError: mismatch\n",
                        "state": "PARTICIPANT",
                        "epoch": 2,
                        "rev": 5,
                        "breadcrumbs": [
                            {"ts": "2026-12-13T11:59:58Z", "level": "INFO", "message": "sync start"}
                        ],
                    }
                ],
            }
            r_ok1 = client.post(
                ROUTE_WORLD_CLIENT_LOGS,
                json=batch_payload,
                headers={API_KEY_HEADER: bob_token},
            )
            assert r_ok1.status_code == 202, r_ok1.text
            assert r_ok1.json()["accepted"] == 1

            # 4. Per-peer rate limit (2/min): 2nd succeeds, 3rd returns 429!
            r_ok2 = client.post(
                ROUTE_WORLD_CLIENT_LOGS,
                json=batch_payload,
                headers={API_KEY_HEADER: bob_token},
            )
            assert r_ok2.status_code == 202
            r_429 = client.post(
                ROUTE_WORLD_CLIENT_LOGS,
                json=batch_payload,
                headers={API_KEY_HEADER: bob_token},
            )
            assert r_429.status_code == 429

            # 5. Admin API queries persisted client logs with filters & verifies anti-spoofing!
            r_list = client.get(
                f"{ROUTE_ADMIN_API_PREFIX}/client-logs",
                params={"peer_id": "bob-pc", "request_id": "req-deadbeef1234"},
                headers=admin_hdr,
            )
            assert r_list.status_code == 200, r_list.text
            data = r_list.json()
            assert data["total"] == 2
            assert data["peers"] == ["bob-pc"]
            first = data["items"][0]
            assert first["peer_id"] == "bob-pc"
            assert "supersecret" not in first["message"]
            assert "phk_bob-pc.[REDACTED]" in first["message"]
            assert first["breadcrumbs"][0]["message"] == "sync start"

            # Invalid level filter returns clean 400 (never 500).
            r_bad_level = client.get(
                f"{ROUTE_ADMIN_API_PREFIX}/client-logs",
                params={"level": "BOGUS"},
                headers=admin_hdr,
            )
            assert r_bad_level.status_code == 400
            r_bad_export = client.get(
                f"{ROUTE_ADMIN_API_PREFIX}/client-logs/export",
                params={"min_level": "BOGUS"},
                headers=admin_hdr,
            )
            assert r_bad_export.status_code == 400

            # 6. Admin JSONL export downloads valid NDJSON.
            r_exp = client.get(
                f"{ROUTE_ADMIN_API_PREFIX}/client-logs/export",
                params={"peer_id": "bob-pc", "min_level": "ERROR"},
                headers=admin_hdr,
            )
            assert r_exp.status_code == 200, r_exp.text
            assert "attachment;" in r_exp.headers.get("content-disposition", "")
            exported_lines = [ln for ln in r_exp.text.splitlines() if ln.strip()]
            assert len(exported_lines) == 2
            assert json.loads(exported_lines[0])["peer_id"] == "bob-pc"

            # 7. Client logs MUST NOT pollute meta/audit.db!
            audit_rows, _ = app.state.audit_log.query(limit=50)
            assert all(row.action != "client_log" for row in audit_rows)


class TestTask4ClientDiagnosticsAndApiClient:
    """Task 4: ClientSettings, HttpxCoordinatorAdapter correlation & ClientDiagnostics."""

    def test_client_settings_logging_defaults_and_rejects_log_dir_inside_watch_dir(
        self, tmp_path: Path
    ) -> None:
        from peerhost.client.config import ClientSettings

        cfg = ClientSettings(
            server_url="https://coord.example.com",
            base_dir=tmp_path,
        )
        assert cfg.log_dir == (tmp_path / "logs").resolve()
        assert cfg.log_file == cfg.log_dir / "client.jsonl"
        assert cfg.pending_logs_file == cfg.cache_dir / "pending_logs.jsonl"
        assert cfg.log_file_enabled is True
        assert cfg.remote_log_enabled is True
        assert cfg.remote_log_level == "WARNING"
        assert cfg.remote_log_flush_interval == 5.0
        assert cfg.remote_log_batch_size == 25

        with pytest.raises(ValueError, match="watch_dir"):
            ClientSettings(
                server_url="https://coord.example.com",
                base_dir=tmp_path,
                log_dir=tmp_path / "world" / "logs",
            )

    def test_api_client_captures_request_id_and_sends_client_logs(self, tmp_path: Path) -> None:
        import asyncio

        import httpx

        from peerhost.client.api_client import HttpxCoordinatorAdapter, ServerError

        captured_bodies: list[dict[str, Any]] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/world/session":
                return httpx.Response(
                    500,
                    json={"detail": "boom"},
                    headers={REQUEST_ID_HEADER: "abc12345def67890"},
                )
            if request.url.path == ROUTE_WORLD_CLIENT_LOGS:
                captured_bodies.append(json.loads(request.content.decode("utf-8")))
                return httpx.Response(
                    202,
                    json={"accepted": 1, "dropped": 0},
                    headers={REQUEST_ID_HEADER: "ship-req-should-not-overwrite"},
                )
            return httpx.Response(404, json={"detail": "not found"})

        async def _run() -> None:
            adapter = HttpxCoordinatorAdapter(
                "https://coord.example.com",
                api_key="phk_alice.secret123",
                node_id="alice",
                transport=httpx.MockTransport(_handler),
            )
            async with adapter:
                with pytest.raises(ServerError) as exc_info:
                    await adapter.get_session_status()
                assert exc_info.value.request_id == "abc12345def67890"
                assert adapter.last_request_id == "abc12345def67890"

                batch = ClientLogBatchRequest(
                    host_id="alice",
                    session_id="sess-1",
                    entries=[
                        ClientLogEntryIn(
                            ts="2026-12-13T12:00:00Z",
                            level="ERROR",
                            logger="peerhost.client.sync",
                            message="Sync failed",
                            session_id="sess-1",
                            request_id="abc12345def67890",
                        )
                    ],
                )
                resp = await adapter.send_client_logs(batch)
                assert resp.accepted == 1
                # send_client_logs MUST NOT overwrite last_request_id from actual API calls.
                assert adapter.last_request_id == "abc12345def67890"

        asyncio.run(_run())
        assert len(captured_bodies) == 1
        assert captured_bodies[0]["entries"][0]["request_id"] == "abc12345def67890"

    def test_client_diagnostics_local_jsonl_breadcrumbs_anti_recursion_spool_and_bundle(
        self, tmp_path: Path
    ) -> None:
        import asyncio
        import zipfile

        from peerhost.client.api_client import NetworkError, ServerError
        from peerhost.client.config import ClientSettings
        from peerhost.client.diagnostics import ClientDiagnostics

        cfg = ClientSettings(
            server_url="https://coord.example.com",
            api_key="phk_alice.super_secret_key",
            rcon_password="rcon_ultra_secret_pw",
            host_id="alice-pc",
            base_dir=tmp_path,
            remote_log_level="WARNING",
        )
        # Create a fake Minecraft latest.log to ensure zip bundle redacts & includes it.
        mc_logs_dir = cfg.watch_dir / "logs"
        mc_logs_dir.mkdir(parents=True, exist_ok=True)
        (mc_logs_dir / "latest.log").write_text(
            "[12:00:00] Starting MC server with Bearer mc_leak_token\n",
            encoding="utf-8",
        )

        shipped: list[ClientLogBatchRequest] = []
        fail_first = {"should_fail": True}

        async def _fake_ship(
            batch: ClientLogBatchRequest, _token: str | None
        ) -> ClientLogBatchResponse:
            if fail_first["should_fail"]:
                fail_first["should_fail"] = False
                raise NetworkError("Coordinator offline")
            shipped.append(batch)
            return ClientLogBatchResponse(accepted=len(batch.entries), dropped=0)

        diag = ClientDiagnostics(
            cfg,
            ship_fn=_fake_ship,
            get_state=lambda: {
                "state": "HOST",
                "epoch": 4,
                "rev": 12,
                "request_id": "req-state-9999",
            },
        )
        test_logger = logging.getLogger("peerhost.client.test_diag")
        test_logger.setLevel(logging.DEBUG)
        test_logger.propagate = False
        test_logger.addHandler(diag.handler)

        shipper_logger = logging.getLogger("peerhost.client.diagnostics.shipper")
        shipper_logger.setLevel(logging.DEBUG)
        shipper_logger.propagate = False
        shipper_logger.addHandler(diag.handler)

        try:
            # 1. DEBUG & INFO go to local JSONL + breadcrumbs, NOT to remote queue.
            test_logger.debug("Preparing sync pass")
            test_logger.info("Connecting to https://user:pw123@coord.example.com")
            assert diag.pending_remote_count == 0

            # 2. ERROR with CoordinatorError(request_id=...) goes to remote queue with breadcrumbs.
            try:
                raise ServerError("500 internal", status_code=500, request_id="req-exc-1122")
            except ServerError:
                test_logger.exception("Commit failed with Bearer topsecret_jwt")

            assert diag.pending_remote_count == 1

            # 3. Anti-recursion: shipper errors or skip_remote_log MUST NOT enqueue remotely!
            shipper_logger.error("Failed to POST /world/client-logs")
            test_logger.error("Skipped remote error", extra={"skip_remote_log": True})
            assert diag.pending_remote_count == 1

            # 4. First flush fails (NetworkError) -> persists to offline spool!
            async def _test_spool_and_retry() -> None:
                sent1 = await diag.flush_once()
                assert sent1 == 0
                assert cfg.pending_logs_file.is_file()
                if os.name == "posix":
                    assert stat.S_IMODE(cfg.pending_logs_file.stat().st_mode) == 0o600

                # Second flush (after connectivity returns) succeeds and clears spool!
                sent2 = await diag.flush_once(force=True)
                assert sent2 == 1
                assert not cfg.pending_logs_file.exists()

            asyncio.run(_test_spool_and_retry())

            assert len(shipped) == 1
            entry = shipped[0].entries[0]
            assert entry.level == "ERROR"
            assert entry.request_id == "req-exc-1122"
            assert entry.state == "HOST"
            assert entry.epoch == 4
            assert entry.rev == 12
            assert "topsecret_jwt" not in entry.message
            assert "Bearer [REDACTED]" in entry.message
            assert len(entry.breadcrumbs) >= 2
            assert all("pw123" not in json.dumps(bc) for bc in entry.breadcrumbs)

            # 5. Crash hook writes redacted crash-*.json, enqueues CRITICAL & restores hook.
            orig_sys_hook = sys.excepthook
            orig_thread_hook = threading.excepthook
            diag.install_exception_hooks(chain_original=False)
            assert sys.excepthook is not orig_sys_hook
            try:
                raise RuntimeError("Unhandled boom with phk_alice.crashsecret")
            except RuntimeError as exc:
                sys.excepthook(type(exc), exc, exc.__traceback__)
            diag.uninstall_exception_hooks()
            assert sys.excepthook is orig_sys_hook
            assert threading.excepthook is orig_thread_hook

            crash_files = list(cfg.log_dir.glob("crash-*.json"))
            assert len(crash_files) == 1
            crash_text = crash_files[0].read_text(encoding="utf-8")
            assert "crashsecret" not in crash_text
            assert "phk_alice.[REDACTED]" in crash_text
            assert diag.pending_remote_count == 1

            # 6. Export redacted diagnostic .zip bundle with zero leaked secrets!
            bundle_path = diag.export_diagnostic_bundle()
            assert bundle_path.is_file()
            with zipfile.ZipFile(bundle_path, "r") as zf:
                names = set(zf.namelist())
                assert "summary.json" in names
                assert any(n.startswith("crash-") and n.endswith(".json") for n in names)
                assert "minecraft_latest.log" in names
                summary_raw = zf.read("summary.json").decode("utf-8")
                mc_raw = zf.read("minecraft_latest.log").decode("utf-8")
                assert "super_secret_key" not in summary_raw
                assert "rcon_ultra_secret_pw" not in summary_raw
                assert "mc_leak_token" not in mc_raw
        finally:
            test_logger.removeHandler(diag.handler)
            shipper_logger.removeHandler(diag.handler)
            diag.close()

        # Local JSONL captured DEBUG + INFO + ERROR, fully redacted!
        assert cfg.log_file.is_file()
        local_text = cfg.log_file.read_text(encoding="utf-8")
        assert "Preparing sync pass" in local_text
        assert "pw123" not in local_text
        assert "topsecret_jwt" not in local_text

    def test_diagnostics_asyncio_hook_and_spool_symlink_refusal(self, tmp_path: Path) -> None:
        import asyncio

        from peerhost.client.api_client import NetworkError
        from peerhost.client.config import ClientSettings
        from peerhost.client.diagnostics import ClientDiagnostics

        cfg = ClientSettings(
            server_url="https://coord.example.com",
            host_id="bob-pc",
            base_dir=tmp_path,
        )
        cfg.cache_dir.mkdir(parents=True, exist_ok=True)
        outside = tmp_path / "outside_victim.txt"
        outside.write_text("KEEP_ME", encoding="utf-8")
        if os.name == "posix":
            os.symlink(outside, cfg.pending_logs_file)

        async def _always_offline(
            _batch: ClientLogBatchRequest, _token: str | None
        ) -> ClientLogBatchResponse:
            raise NetworkError("offline")

        diag = ClientDiagnostics(cfg, ship_fn=_always_offline)
        try:

            async def _exercise_loop() -> None:
                loop = asyncio.get_running_loop()
                orig = loop.get_exception_handler()
                diag.install_asyncio_exception_handler(loop, chain_original=False)
                loop.call_exception_handler(
                    {
                        "message": "Unhandled task exception",
                        "exception": ValueError("Async crash Bearer async_secret_xyz"),
                    }
                )
                diag.uninstall_exception_hooks()
                assert loop.get_exception_handler() is orig
                # Attempt flush (fails -> tries to write spool -> MUST refuse symlink!)
                await diag.flush_once(force=True)

            asyncio.run(_exercise_loop())
            assert outside.read_text(encoding="utf-8") == "KEEP_ME"
            crash_files = list(cfg.log_dir.glob("crash-*.json"))
            assert len(crash_files) == 1
            crash_text = crash_files[0].read_text(encoding="utf-8")
            assert "async_secret_xyz" not in crash_text
            assert "Bearer [REDACTED]" in crash_text
        finally:
            diag.close()


class TestTask5ClientAppDiagnosticsAndE2E:
    """Task 5: ClientUI, ClientApp diag commands, CLI export, launcher.log & E2E roundtrip."""

    def test_client_ui_attach_detach_handler_captures_debug_without_terminal_noise(self) -> None:
        from io import StringIO

        from rich.console import Console

        from peerhost.client.ui import ClientUI

        buf = StringIO()
        ui = ClientUI(console=Console(file=buf, force_terminal=False, no_color=True), debug=False)
        log_before = ui.get_logger("peerhost.client.test_ui_before")

        captured: list[logging.LogRecord] = []

        class _MemHandler(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                captured.append(record)

        mem = _MemHandler(level=logging.DEBUG)
        ui.attach_handler(mem)
        log_after = ui.get_logger("peerhost.client.test_ui_after")

        try:
            log_before.debug("debug before message")
            log_after.debug("debug after message")
            log_after.info("info visible message")

            msgs = [r.getMessage() for r in captured]
            assert "debug before message" in msgs
            assert "debug after message" in msgs
            assert "info visible message" in msgs
            # Terminal output stayed INFO+ (no DEBUG noise in Rich console).
            console_out = buf.getvalue()
            assert "debug before message" not in console_out
            assert "info visible message" in console_out
        finally:
            ui.detach_handler(mem)

    def test_client_app_diag_commands_and_cli_export_diagnostics(self, tmp_path: Path) -> None:
        import asyncio
        import zipfile
        from io import StringIO

        from rich.console import Console

        from peerhost.client.app import ClientApp
        from peerhost.client.app import main as client_main
        from peerhost.client.config import ClientSettings
        from peerhost.client.ui import ClientUI

        shipped: list[ClientLogBatchRequest] = []

        class _StubCoordinator:
            last_request_id = "req-stub-4242"

            async def open(self) -> None:
                return None

            async def close(self) -> None:
                return None

            async def __aenter__(self) -> Any:
                return self

            async def __aexit__(self, *_a: Any) -> None:
                return None

            async def claim_session(self, host_id: str) -> Any:
                raise NotImplementedError

            async def heartbeat(self, token: str) -> Any:
                raise NotImplementedError

            async def get_session_status(self) -> Any:
                raise NotImplementedError

            async def release_session(self, token: str) -> None:
                return None

            async def get_world_config(self) -> Any:
                raise NotImplementedError

            async def get_world_manifest(self) -> Any:
                raise NotImplementedError

            async def download_world_file(self, *_a: Any, **_kw: Any) -> int:
                return 0

            async def upload_world_file(self, *_a: Any, **_kw: Any) -> Any:
                raise NotImplementedError

            async def send_client_logs(
                self,
                batch: ClientLogBatchRequest,
                *,
                token: str | None = None,
            ) -> ClientLogBatchResponse:
                _ = token
                shipped.append(batch)
                return ClientLogBatchResponse(accepted=len(batch.entries), dropped=0)

        cfg = ClientSettings(
            server_url="https://coord.example.com",
            api_key="phk_alice.cli_secret_value",
            host_id="alice-pc",
            base_dir=tmp_path,
        )
        ui = ClientUI(
            console=Console(file=StringIO(), force_terminal=False, no_color=True),
            debug=False,
        )
        app = ClientApp(
            cfg,
            coordinator=_StubCoordinator(),
            ui=ui,
            cleanup_orphans_on_start=False,
        )
        # Invariant: __init__ MUST NOT create logs/client.jsonl yet.
        assert not cfg.log_file.exists()

        async def _exercise() -> None:
            help_text = await app.handle_command("help")
            assert "diag" in help_text

            diag_reply = await app.handle_command("diag")
            assert ".zip" in diag_reply
            zips = list(cfg.log_dir.glob("peerhost-diag-*.zip"))
            assert len(zips) == 1
            with zipfile.ZipFile(zips[0], "r") as zf:
                assert "cli_secret_value" not in zf.read("summary.json").decode("utf-8")

            upload_reply = await app.handle_command("diag upload")
            assert "uploaded" in upload_reply.lower() or "sent" in upload_reply.lower()
            await app.stop()

        asyncio.run(_exercise())
        assert len(shipped) == 1
        assert shipped[0].entries[0].logger == "peerhost.client.diag"

        # CLI --export-diagnostics exports a bundle without starting the runtime loop.
        settings_json = tmp_path / "settings.json"
        settings_json.write_text(
            json.dumps(
                {
                    "server_url": "https://coord.example.com",
                    "api_key": "phk_alice.cli_secret_value",
                    "host_id": "alice-pc",
                }
            ),
            encoding="utf-8",
        )
        out_zip = tmp_path / "manual-export.zip"
        client_main(["--settings", str(settings_json), "--export-diagnostics", str(out_zip)])
        assert out_zip.is_file()
        with zipfile.ZipFile(out_zip, "r") as zf:
            assert "summary.json" in zf.namelist()
            assert "cli_secret_value" not in zf.read("summary.json").decode("utf-8")

    def test_end_to_end_client_to_real_coordinator_correlation_and_admin_query(
        self, tmp_path: Path
    ) -> None:
        import asyncio
        from io import StringIO

        import httpx
        from fastapi.responses import JSONResponse
        from rich.console import Console

        from peerhost.client.api_client import HttpxCoordinatorAdapter, ServerError
        from peerhost.client.app import ClientApp
        from peerhost.client.config import ClientSettings
        from peerhost.client.ui import ClientUI
        from peerhost.server.app import create_app
        from peerhost.server.config import ServerSettings
        from peerhost.shared.protocol import CSRF_HEADER, ROUTE_ADMIN_API_PREFIX

        server_settings = ServerSettings(
            secret_key="s" * 48,
            api_key="k" * 32,
            admin_key="a" * 32,
            storage_dir=tmp_path / "srv",
            world_dir=tmp_path / "srv" / "world",
            meta_dir=tmp_path / "srv" / "meta",
            blobs_dir=tmp_path / "srv" / "blobs",
            orphan_gc_interval_seconds=0.0,
        )
        server_app = create_app(server_settings)

        # Register a probe route that logs a server error under the active X-Request-ID
        # and returns HTTP 500, simulating a real Coordinator fault during a client call.
        @server_app.get("/world/_probe_500")
        async def _probe_500() -> JSONResponse:
            logging.getLogger("peerhost.server.e2e_probe").error(
                "Simulated coordinator fault during client call"
            )
            return JSONResponse(status_code=500, content={"detail": "simulated fault"})

        async def _run_e2e() -> str:
            async with server_app.router.lifespan_context(server_app):
                transport = httpx.ASGITransport(app=server_app)
                async with httpx.AsyncClient(
                    transport=transport, base_url="https://coord.test"
                ) as admin_http:
                    r_login = await admin_http.post(
                        f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
                        json={"admin_key": "a" * 32},
                        headers={"Origin": "https://coord.test"},
                    )
                    assert r_login.status_code == 200, r_login.text
                    csrf = r_login.json()["csrf_token"]
                    admin_hdr = {"Origin": "https://coord.test", CSRF_HEADER: csrf}

                    r_peer = await admin_http.post(
                        f"{ROUTE_ADMIN_API_PREFIX}/peers",
                        json={"peer_id": "alice-pc", "role": "host"},
                        headers=admin_hdr,
                    )
                    assert r_peer.status_code == 201, r_peer.text
                    alice_token = r_peer.json()["token"]

                    client_cfg = ClientSettings(
                        server_url="https://coord.test",
                        api_key=alice_token,
                        host_id="alice-pc",
                        base_dir=tmp_path / "cli",
                    )
                    adapter = HttpxCoordinatorAdapter.from_settings(
                        client_cfg,
                        transport=transport,
                    )
                    ui = ClientUI(
                        console=Console(file=StringIO(), force_terminal=False, no_color=True),
                        debug=False,
                    )
                    cli_app = ClientApp(
                        client_cfg,
                        coordinator=adapter,
                        ui=ui,
                        cleanup_orphans_on_start=False,
                    )
                    diag = cli_app.ensure_diagnostics()
                    await adapter.open()
                    await diag.start()
                    try:
                        cli_app._log.debug("Starting E2E operation breadcrumb")  # noqa: SLF001
                        with pytest.raises(ServerError) as exc_info:
                            await adapter._request(  # noqa: SLF001
                                "GET",
                                "/world/_probe_500",
                                action="Probe fault",
                                expected_statuses=(200,),
                            )
                        req_id = exc_info.value.request_id
                        assert req_id is not None and len(req_id) == 16
                        try:
                            raise exc_info.value
                        except ServerError:
                            cli_app._log.exception(  # noqa: SLF001
                                "Client hit coordinator fault with %s", alice_token
                            )

                        flushed = await diag.flush_all()
                        assert flushed == 1
                    finally:
                        await cli_app.stop()

                    # Admin queries /admin/api/client-logs by the EXACT X-Request-ID!
                    r_logs = await admin_http.get(
                        f"{ROUTE_ADMIN_API_PREFIX}/client-logs",
                        params={"request_id": req_id},
                        headers=admin_hdr,
                    )
                    assert r_logs.status_code == 200, r_logs.text
                    payload = r_logs.json()
                    assert payload["total"] == 1
                    rec = payload["items"][0]
                    assert rec["peer_id"] == "alice-pc"
                    assert rec["request_id"] == req_id
                    assert rec["exc_type"] == "ServerError"
                    assert "phk_alice-pc.[REDACTED]" in rec["message"]
                    assert alice_token not in rec["message"]
                    assert any(
                        "Starting E2E operation breadcrumb" in bc.get("message", "")
                        for bc in rec["breadcrumbs"]
                    )
                    return req_id

        correlated_req_id = asyncio.run(_run_e2e())

        # Verify server.jsonl ALSO logged the exact same X-Request-ID!
        server_log = server_settings.resolved_log_dir / "server.jsonl"
        assert server_log.is_file()
        server_records = [
            json.loads(ln)
            for ln in server_log.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        assert any(
            r.get("request_id") == correlated_req_id
            and "Simulated coordinator fault" in r.get("message", "")
            for r in server_records
        )

    def test_launcher_configure_logging_writes_redacted_private_log_file(
        self, tmp_path: Path
    ) -> None:
        from peerhost.launcher.main import _configure_logging

        log_path = tmp_path / "logs" / "launcher.log"
        file_handler = _configure_logging(verbose=True, log_file=log_path)
        assert file_handler is not None
        root = logging.getLogger()
        try:
            logging.getLogger("peerhost.launcher.test").warning(
                "Update \x1b[31merror\x1b[0m with Bearer launcher_secret_tok"
            )
            file_handler.flush()
        finally:
            root.removeHandler(file_handler)
            file_handler.close()

        assert log_path.is_file()
        if os.name == "posix":
            assert stat.S_IMODE(log_path.stat().st_mode) == 0o600
        content = log_path.read_text(encoding="utf-8")
        assert "\x1b" not in content
        assert "launcher_secret_tok" not in content
        assert "Bearer [REDACTED]" in content





