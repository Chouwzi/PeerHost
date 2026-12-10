# Changelog

All notable changes to **PeerHost** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.0.0] - 2026-12-10

Major feature release introducing real-time Anvil `.mca` chunk delta synchronization, zero-kick Host failover & handoff (Minekube Gate + PicoLimbo + Paper hot-standby), a minimalist Preact VPS Admin Web Console (`/admin`), and an interactive Linux VPS Setup Wizard (`./setup.sh` / `peerhost-setup`), backed by two Trail of Bits differential security reviews ([PR #7](https://github.com/Chouwzi/PeerHost/pull/7), [PR #8](https://github.com/Chouwzi/PeerHost/pull/8), [PR #9](https://github.com/Chouwzi/PeerHost/pull/9), [PR #10](https://github.com/Chouwzi/PeerHost/pull/10)).

### Breaking Changes

- **Default `tunnel_provider` changed to `frp`:** `ClientSettings.tunnel_provider` now defaults to `frp` (replacing legacy `cloudflared`) for lower latency, dynamic per-epoch failover ports, and CA-verified TLS/mTLS. Existing v2 deployments using Cloudflare Tunnel remain fully supported by setting `PEERHOST_TUNNEL_PROVIDER=cloudflared`.
- **New runtime dependencies for `[server]` and `[client]` extras:** Server and client environments now require `blake3>=1.0,<2`, `zstandard>=0.23,<1` (plus `cryptography>=42.0` and `pyyaml>=6.0,<7` on server; `h2>=4.1,<5` and `websockets>=13.0` on client). The standalone Windows launcher (`[launcher]` / `client_launcher/`) remains zero-bloat (`requests` only).
- **Onboarding credential files blocked by `SyncPolicy` & `DistributionPolicy`:** `host-settings.json`, `velocity-forwarding.secret`, `CONNECT_GUIDE.txt`, and `client-onboarding/*` are now excluded from world sync and client distribution manifests to prevent accidental secret leakage.

### Added

- **Real-Time Anvil `.mca` Delta Sync & Atomic Snapshots (`src/peerhost/shared/anvil.py`, `src/peerhost/server/snapshot_store.py`, `src/peerhost/client/sync.py`, `src/peerhost/client/snapshot.py`):**
  - Lossless Minecraft Anvil `.mca` chunk-slot chunker (`BLAKE3` 64-hex digests on 4 KiB sector boundaries without NBT decompression) and fixed 4 KiB chunking for large non-`.mca` files.
  - `PHB1` batched blob protocol with selective `zstd` compression (skips already-compressed GZIP/ZLIB chunks and `.dat` files).
  - Immutable monotonic Snapshot revisions (`rev`) committed atomically in SQLite WAL (`snapshots.db`) with sharded CAS blob storage (`app/storage/blobs/`), single-frame `zstd` tar cold-clone archives (`GET /world/snapshots/{rev}/archive`), garbage collection, and optional loopback Source RCON quiescing (`save-off` / `save-all flush` / `save-on`).
  - Streaming Server-Sent Events (`GET /world/events` with `Last-Event-ID` resume) and HTTP/2 client multiplexing (`h2`), with clean automatic fallback against v2 servers.
- **Zero-Kick Failover, Epoch Fencing, Pluggable Tunnels & Hot-Standby (`src/peerhost/server/{ws_hub,election,proxy}.py`, `src/peerhost/client/{ws_control,tunnel,standby}.py`, `plugins/peerhost-standby/`):**
  - Persistent WebSocket control channel (`WS /world/ws/control`, first-frame auth, browser `Origin` rejected) with asymmetric lease watchdog (`T_local = 4.0s < T_coord = 5.0s`), monotonic `host_epoch` fencing, and weighted anti-spoof Standby election.
  - Pluggable reverse tunnel manager supporting `frp` (forced TLS + CA verification, default), `rathole` (Noise X25519 pinned public key, ~3–5 MB VPS RAM), `cloudflared` (legacy compatibility), and `none`, with optional SHA-256 binary pinning (`PEERHOST_TUNNEL_BIN_SHA256`).
  - Minekube Gate ConnectRPC proxy adapter + PicoLimbo holding-room Docker Compose stack (`deploy/`) so players wait seamlessly in limbo instead of being kicked during Host crash or manual Handoff.
  - Paper 1.21+ Hot-Standby plugin (`plugins/peerhost-standby/`, `target/peerhost-standby-3.0.0.jar`) with loopback-only control server and pure-JDK-21 `SecuritySelfTest` in CI.
- **Minimalist VPS Admin Web Console (`/admin`, `frontend/`, `src/peerhost/server/{admin_auth,admin_files,audit_log,telemetry,api/admin}.py`):**
  - Preact 10 + TypeScript + Vite SPA committed prebuilt to `src/peerhost/server/static/` (under 100 KiB gzipped budget), strict CSP, WCAG 2.1 AA contrast, zero emojis, bilingual VI/EN, light/dark themes, and command palette.
  - Fail-closed `PEERHOST_ADMIN_KEY` authentication (`HttpOnly` + `SameSite=Strict` cookie + CSRF token), append-only SQLite WAL audit log, live telemetry, snapshot trigger/GC/rollback/diff, sandboxed file browser/editor/chunked uploader, mod/plugin JAR inspector, player CRUD, allowlisted runtime settings, and live console relay.
- **Interactive Linux VPS Setup Wizard (`setup.sh`, `src/peerhost/setup/`, `deploy/Caddyfile.example`):**
  - Single-command `./setup.sh` / `peerhost-setup` (interactive + `--non-interactive`, `--dry-run`, `--check`, bilingual VI/EN).
  - Auto-generates all 5 strong secrets plus Ed25519 FRP CA/server PKI (or X25519 Rathole Noise keypair), enables zero-kick failover (`Gate + PicoLimbo + frp/rathole`) by default, configures direct-to-VPS Caddy HTTPS (`domain`, `<ip>.sslip.io`, or `lan`), applies SSH-safe UFW rules, installs `systemd` service or fallback runner, and exports ready-to-use `deploy/generated/client-onboarding/` bundles.
- **Architecture & Tooling:**
  - Added [ADR 0002](docs/adr/0002-v3-anvil-delta-failover-admin.md) documenting v3 realtime sync, failover, standby, and admin console design decisions.
  - Expanded `.github/workflows/ci.yml` with three independent jobs: Python quality/security/tests, Node 22 Admin frontend design/typecheck/bundle-budget gate, and Java 21 Paper Standby `SecuritySelfTest`.
  - Vendored `frontend-design` (Apache-2.0) and `differential-review` (CC-BY-SA-4.0) skills under `.agents/skills/` (22 skills total with verified SHAs and licenses in `.agents/skills/SOURCES.md`).

### Security

- **First Differential Security Review ([PR #7](https://github.com/Chouwzi/PeerHost/pull/7), `145db44`):** Hardened snapshot archive extraction, `frp` forced TLS + CA verification, `rathole` Noise key validation, WS first-frame auth & `Origin` rejection, Admin CSRF/CSP/cookie security, sandboxed file manager & JAR zip-bomb guards, ANSI ESC stripping in console output, and loopback-only binding for Gate, PicoLimbo, RCON, and standby control ports.
- **Second Differential Security Review ([PR #10](https://github.com/Chouwzi/PeerHost/pull/10), `DR2-01`–`DR2-07`):**
  - Added `src/peerhost/setup/_fs.py` with `O_NOFOLLOW` directory/file guards and pre-`os.replace` `fchmod`/`fchown` on temp file descriptors, plus in-memory `ca.crt` handoff (`DR2-01`).
  - Dropped privileges in `setup.sh` before executing non-root `.venv/bin/peerhost-setup` and rejected `--repo-root` overrides under `root` (`DR2-02`).
  - Blocked onboarding credential artifacts in `SyncPolicy` and `DistributionPolicy` (`DR2-03`).
  - Eliminated wide-window TOCTOU in `setup/apply.py` by piping Compose YAML over `docker compose --project-directory ... -f -` stdin and atomically staging `/etc/systemd/system/peerhost-coordinator.service` via root-owned temp file (`DR2-04`).
  - Restricted plaintext `PEERHOST_ADMIN_KEY` stdout output strictly to interactive fresh/rotated TTY setup runs (`DR2-05`).
  - Fixed `systemd.exec(5)` path/environment quoting, enforced `0o700` on `deploy/runtime` & `gate_cache`, and hardened `_plan_from_existing_env` (`DR2-06`).
  - Split `PEERHOST_VELOCITY_SECRET` out of `CONNECT_GUIDE.txt` into `0o600` `velocity-forwarding.secret` and added explicit `server-ip=127.0.0.1` guidance alongside `online-mode=false` (`DR2-07`).

### Fixed

- Preserved 64-bit nanosecond file `mtime_ns` precision as an ASCII-digit string (`mtime_ns_str` / `expected_mtime_ns`) between backend and browser editor to eliminate IEEE-754 double rounding HTTP 409 false conflicts ([PR #8](https://github.com/Chouwzi/PeerHost/pull/8)).
- Used `None` sentinel instead of `0.0` for world config cache invalidation on low-uptime hosts (`891a70d`).
- Normalized Windows `frp_tls_trusted_ca_file` paths via `PurePath.as_posix()` and guarded relative CA paths against `watch_dir` containment (`320d5f3`).

### Migration Guide (`v2.0.0` -> `v3.0.0`)

1. **Back up existing state:** Copy `deploy/.env` (or `.env`), `app/storage/`, `app/settings.json`, and `client/settings.json` before upgrading.
2. **Reinstall dependencies:**
   ```bash
   pip install -e ".[server]"  # on Coordinator VPS (or .[all] / .[client] on peers)
   ```
3. **Choose your tunnel provider:**
   - **Recommended (new v3 default):** Run `./setup.sh` on your Linux VPS to auto-generate secrets, FRP Ed25519 PKI (or Rathole X25519 keypair), Gate + PicoLimbo failover stack, Caddy HTTPS, and `deploy/generated/client-onboarding/`.
   - **Keep existing Cloudflare Tunnel:** Explicitly set `PEERHOST_TUNNEL_PROVIDER=cloudflared` in peer configuration; all v2 HTTP sync routes remain compatible.
4. **Enable optional VPS Admin Console:** Set a strong `PEERHOST_ADMIN_KEY` (`>= 24` chars, distinct from `PEERHOST_SECRET_KEY` and `PEERHOST_API_KEY`; auto-generated by `./setup.sh`), then access `/admin` over HTTPS. Leave `PEERHOST_ADMIN_KEY` unset or blank to keep `/admin` fail-closed (`404`).

## [2.0.0] - 2026-12-07

> [!CAUTION]
> **Security Notice — Rotate Previously Deployed `secret_key` Immediately:**
> Historical commit `f3adfc0` recorded a signed session JWT in `app/storage/meta/session.json` prior to standard JWT `exp` claim enforcement. If you previously deployed a Coordinator Server using an older `secret_key`, **rotate `PEERHOST_SECRET_KEY` immediately** before starting `v2.0.0`.

Major architectural modernization ([PR #3](https://github.com/Chouwzi/PeerHost/pull/3)) and pre-release security hardening ([PR #4](https://github.com/Chouwzi/PeerHost/pull/4)), verified with **1,155 passing tests**, `ruff`, `mypy`, and `bandit`.

### Breaking Changes

- **Fail-fast secret & API key requirements:**
  - `PEERHOST_SECRET_KEY` is now **required** at server startup with a minimum of **32 characters**; empty, short, or placeholder values cause an immediate fail-fast exit.
  - `PEERHOST_API_KEY` is required by default (`PEERHOST_REQUIRE_API_KEY=true`) with a minimum of **24 characters** and placeholder rejection in `ServerSettings.validate_runtime()` (breaking for operators upgrading from short keys or unauthenticated deployments).
- **Mandatory `X-API-Key` authentication:** All protected coordinator endpoints require `X-API-Key` (and active Host mutation endpoints require `Authorization: Bearer <jwt>`). Only `GET /health` is anonymous by default.
- **`src/peerhost` package layout:** Adopted a PEP 621 / `hatchling` package layout under `src/peerhost/{shared,server,client,launcher}`. Thin backward-compatible shims remain at `app/main.py` (`uvicorn app.main:app`) and `client/client.py` (`python client/client.py`).
- **Runtime files untracked from git:** `.env`, `app/settings.json`, `client/settings.json`, and `app/storage/meta/session.json` are no longer tracked; initialize from `.env.example`, `app/settings.example.json`, and `client/settings.example.json`.
- **Cloudflare tunnel credentials excluded from `world_data`:** `cert.pem`, `config.yaml`, `*.key`, `<tunnel-uuid>.json`, `*.p12`, `*.pfx`, `*.jks`, `.cloudflared/*`, `api_config.yml`, and `.env*` are blocked from manifests, uploads, and downloads. Supply host tunnel tokens out-of-band via `PEERHOST_TUNNEL_TOKEN` or store tunnel config files outside `world_dir`.
- **`cloudflared` world-directory isolation (`allow_world_cloudflared=False`):** Clients no longer execute `cloudflared` binaries synced from `world_dir` by default or apply POSIX `chmod +x` to them during sync. Resolution priority is now explicit `cloudflared_path` → `runtime_dir` → system `PATH` → opt-in `world_dir` (`PEERHOST_ALLOW_WORLD_CLOUDFLARED=true`).
- **HTTPS enforced by default:** `PEERHOST_SERVER_URL` rejects plain `http://` for non-localhost hosts unless `PEERHOST_ALLOW_INSECURE_HTTP=true` is explicitly set.
- **Hardcoded legacy domain removed:** Clients and launchers no longer fall back to a hardcoded legacy host URL; operators must explicitly configure `PEERHOST_SERVER_URL`.
- **Legacy dependency & dead module removals:** Dropped unused `sqlmodel`, `python_nbt`, `python-multipart`, and dead `worlds` / `file_index` modules; replaced unmaintained `python-jose` with `PyJWT` (pinned `HS256` with `exp`/`iat`/`jti`); replaced `requests` + `aiohttp` in the client with pooled async `httpx`.
- **Structured JVM launch by default:** Arbitrary shell `start_command` strings are disabled on clients unless `PEERHOST_ALLOW_LEGACY_START_COMMAND=true` is explicitly enabled; use `jvm_min_memory`, `jvm_max_memory`, and `server_jar`.

### Security

#### Architecture Modernization Hardening ([PR #3](https://github.com/Chouwzi/PeerHost/pull/3): `C1`–`C4`, `H1`–`H6`, `M1`–`M7`, `L1`–`L9`, `B1`–`B4`)

- **Critical (`C1`–`C4`):**
  - Closed unauthenticated arbitrary file read via `resolve_within()` enforcement and mandatory route auth (`C1`).
  - Isolated Cloudflare origin certificates and tunnel credentials outside `world_data`, passing host-only `PEERHOST_TUNNEL_TOKEN` via environment variable instead of CLI args (`C2`).
  - Enforced server-side restricted/read-only upload blocking, SHA-256 verification before atomic `os.replace`, allowlisted structured JVM flags, and optional launcher hash/signature verification (`C3`).
  - Replaced legacy auth with `X-API-Key` + fail-fast secret + `PyJWT` `HS256` (`exp`/`iat`/`jti`) + `0o600` SHA-256 active-token digests verified with `hmac.compare_digest` (`C4`).
- **High (`H1`–`H6`):**
  - Case-folded `SyncPolicy` matching (`H1`).
  - Used `Path.is_relative_to()` to block sibling-prefix bypasses such as `client` vs `client_launcher` (`H2`).
  - Allowlisted Adoptium JDK major versions (`17`, `21`) with v3 SHA-256 verification, pinned embedded Windows Python 3.11.9 SHA-256, and safe zip/tar extraction (`H3`).
  - Removed dead `world_service` `shutil.rmtree` path (`H4`).
  - Migrated `python-jose` → `PyJWT` (`H5`).
  - Unified `ClientDistributionStore` exclusions across manifest and serving and rejected in-tree/root symlinks (`H6`).
- **Medium & Low (`M1`–`M7`, `L1`–`L9`):**
  - Removed `shell=True` and `os.system("cls")`, blocked leading `-` flag injection in tunnel names, added streaming 64 KiB downloads and `PEERHOST_MAX_UPLOAD_BYTES` (HTTP 413), added bounded sliding-window rate limiting (HTTP 429), sanitized HTTP 500 errors, gated OpenAPI docs off by default (`PEERHOST_ENABLE_DOCS=false`), mapped `jwt.InvalidTokenError` to HTTP 401, enforced `0o600` token files with zero debug token logging, added HTTPS enforcement with explicit timeouts and URL path quoting, added `create_time` PID-reuse guards, escaped Rich markup, switched to atomic `os.replace`, handled `request.client is None`, eliminated bare `except:`, and drained both `stdout` and `stderr`.
- **Verifier Blocking Fixes (`B1`–`B4`):**
  - Reset `sys.argv` and scoped env propagation (`PEERHOST_SERVER_URL`, `PEERHOST_API_KEY`, `PEERHOST_ALLOW_INSECURE_HTTP`, `PEERHOST_RUNTIME_DIR`) in `try/finally` during launcher → client handoff (`B1`).
  - Rejected leading `@`/`-` and control characters in `server_jar` and inserted OpenJDK `--disable-@files` before `-jar` to defeat `@argfile` expansion (`B2`).
  - Hardened `safe_extract_tar_gz` with unresolved symlink-ancestor checks, bounded hop-by-hop symlink resolution, post-extraction verification, hardened hardlinks, and rollback (`B3`).
  - Propagated `PEERHOST_RUNTIME_DIR` with client sibling `../runtime` fallback for `<base>/{client,runtime}` bundles (`B4`).

#### Pre-Release Security Audit Hardening ([PR #4](https://github.com/Chouwzi/PeerHost/pull/4): `F-01`–`F-21`, `NV-02`, `NV-03`, `HN-01`, `HN-02`)

- **Dynamic `server_jar` & executable restriction (`F-01`):** Restricted `*.jar`, `*.war`, `*.class`, `*.exe`, `*.dll`, `*.so`, `*.dylib`, `*.sh`, `*.bat`, `*.cmd`, `*.ps1`, `fabric-server-launcher.properties`, `user_jvm_args.txt`, `cache/*`, `.env`, and `.env.*` from active-Host uploads while preserving `plugins/` and `mods/` data files; dynamically appended `server_jar` (and legacy `start_command` `-jar` target) in server and client `SyncPolicy`.
- **Cross-platform NTFS path normalization (`F-02`, `NV-03`):** Hardened `normalize_rel_path` across `shared/paths.py`, `client_launcher/launcher.py`, and `client_launcher/bootstrap.py` to reject trailing `.` or `' '`, NTFS-illegal characters `<>:"|?*` (eliminating `::$DATA` alternate data streams), C0/C1 controls (`0x00–0x1f`, `0x7f–0x9f`), invalid surrogates, and Windows DOS reserved device stems (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).
- **`cloudflared` isolation & optional SHA-256 pinning (`F-03`):** Rejected symlinks in executable resolution, reordered priority (`cloudflared_path` → `runtime_dir` → system `PATH` → opt-in `world_dir`), defaulted `PEERHOST_ALLOW_WORLD_CLOUDFLARED=false`, gated POSIX `chmod +x` and `INIT` sync, and added optional `PEERHOST_CLOUDFLARED_SHA256` verification before spawn.
- **Strict `requirements.txt` validation (`F-05`):** Enforced parity validation in both `src/peerhost/launcher/updater.py` and standalone `client_launcher/launcher.py`, permitting PEP 508 version/marker specs and optional `--hash=sha256:<64hex>` (auto-enabling `--require-hashes` when all entries are hashed) with `--only-binary=:all: --disable-pip-version-check`. Blocks CLI flags, URLs, VCS specs, local paths, `${VAR}` expansions, all 12 `pip` archive extensions (`.tar`, `.tbz`, `.tlz`, `.tar.lz`, `.tar.lzma`, `.whl`, `.zip`, etc.), `.egg`/`.py`, `U+2028`/`U+2029` Unicode line-separator split-comment bypasses, and PEP-263 `# coding:` cookies on lines 1–2 across both raw bytes and decoded text (64/64 adversarial payloads blocked).
- **Redirect & credential leak protection (`F-06`):** Set `allow_redirects=False` and explicitly rejected HTTP `3xx` responses across all Coordinator HTTP calls (preventing `X-API-Key` cross-origin leakage and TLS downgrade); added bounded manual HTTPS-only redirect loop (`max_redirects=5`, auth headers stripped) for runtime CDN downloads.
- **Subprocess environment scrubbing (`F-07`):** Added `sanitized_subprocess_env()` stripping `PEERHOST_*` and `TUNNEL_TOKEN` (plus `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, and `CLASSPATH` for `java`) across all server, client, launcher, and bootstrapper child processes; injects `TUNNEL_TOKEN` exclusively for Host-mode `cloudflared`.
- **Mid-stream byte & manifest caps (`F-08`):** Enforced in-loop byte caps (`PEERHOST_MAX_DOWNLOAD_BYTES`), `Content-Length` pre-checks, 64-hex SHA-256 pre-validation, and manifest entry/payload caps (`PEERHOST_MAX_MANIFEST_ENTRIES`, `PEERHOST_MAX_MANIFEST_BYTES`, 5 MiB `launcher.py`, 8 KiB error excerpts).
- **In-tree symlink bypass defense (`F-09`):** Added `has_symlink_component()` and opt-in `resolve_within(..., reject_symlinks=True)` operating on unresolved candidate paths, re-checked immediately before `mkstemp` and atomic `os.replace`.
- **JDK `Contents/Home` unwrap symlink defense (`F-10`):** Rejected symlinks on unwrap path components (`entry`, `Contents`, `Home`, `bin`, `java_dir`), disallowed `prefix == resolved_dest` during symlink target resolution, and validated every symlink stays strictly inside the extracted tree both before and after `shutil.move`.
- **Terminal escape sanitization (`F-11`):** Added `sanitize_terminal_text()` stripping ANSI, OSC (including OSC 52), DCS, CSI, RIS, C0, and C1 escape sequences across Rich UI (`escape_markup` preserves `\n` for the ASCII banner), HTTP error detail extraction, and launcher/bootstrapper log formatters; validated `SessionStatusResponse.host_id`.
- **Atomic upload lease-expiry commit guard (`F-12`):** Added `SessionStore.run_if_active_host(token, fn)` re-verifying the JWT and `session.json` under `asyncio.Lock` + `fcntl.flock` before `WorldStore.save_stream()` commits `os.replace` (returning HTTP 401 and unlinking `.tmp` if a lease expired or was superseded mid-upload).
- **Reverse-proxy CIDR validation & post-auth `jti` rate limiting (`F-13`):** Added `PEERHOST_TRUSTED_PROXY_IPS` (default `127.0.0.1,::1`) and opt-in `PEERHOST_TRUST_CF_CONNECTING_IP=false`, right-to-left multi-header `X-Forwarded-For` parsing with `ipaddress` validation, `proxy_headers` passthrough to `uvicorn.run`, isolated `auth_failure` and revoked-`jti` buckets, post-auth `jti`-keyed heartbeat/upload throttling, and expired-bucket-first eviction in `RateLimiter`.
- **Linear policy matching & path bounds (`F-14`):** Capped normalized relative path length (`<=4096`), depth (`<=64`), and UTF-8 segment bytes (`<=255`); replaced quadratic suffix slicing in `_matches_any` with linear `fnmatchcase`.
- **Offline fallback `.sig` verification & CLI abbreviation guard (`F-15`, `HN-01`):** Persisted detached `launcher.py.sig` in `bootstrap.py` and refused offline fallback when a signature `verifier` is supplied unless `launcher.py.sig` verifies; fixed whitespace env-var pin masking in `bootstrap.py`; set `allow_abbrev=False` across all 3 launcher/bootstrapper `argparse` parsers and blocked `--ap` passthrough in `bootstrap.py`.
- **Hardened zip & streaming tar extractors (`F-16`):** Counted directory entries toward `max_files` upfront, rejected negative/`bool` limits and case-insensitive duplicate zip entries, added partial-extraction rollback, and switched `safe_extract_tar_gz` from eager `getmembers()` to streaming `archive.next()`.
- **Download ignore policy & expanded credential rules (`F-17`):** Enforced `should_include_in_manifest()` in `WorldStore.open_download()` (HTTP 403 for ignored files such as `logs/*`, `crash-reports/*`, `*.bak`, `*.tmp`) and expanded `DEFAULT_HOST_CREDENTIAL_PATTERNS`.
- **Complete route rate limiting, `api_key` floor & security headers (`F-18`):** Throttled all 6 previously unthrottled routes (using a separate higher download quota `max(rate_limit_requests * 5, 600)`), enforced `MIN_API_KEY_LENGTH = 24` + placeholder rejection in `ServerSettings.validate_runtime()`, and added `X-Content-Type-Options: nosniff` and `Cache-Control: no-store` headers.
- **Shielded cancellation cleanup (`F-19`):** Wrapped async temp-file cleanup in `anyio.CancelScope(shield=True)` in both `world_store.py` and `client/sync.py`, closed raw descriptors on `os.fdopen` failure, and added startup sweeping of stale `.ph-*.tmp` files.
- **Upload concurrency, chunk timeout & storage quotas (`F-20`):** Added `PEERHOST_MAX_CONCURRENT_UPLOADS` (`16`), `PEERHOST_UPLOAD_CHUNK_TIMEOUT_SECONDS` (`60.0`, HTTP 408), optional `PEERHOST_MAX_WORLD_BYTES` / `PEERHOST_MAX_WORLD_FILES` (HTTP 507), and `PEERHOST_MAX_CONCURRENT_CONNECTIONS` (`256`).
- **Safe shell `PATH` quoting (`F-21`):** Switched `.agents/environment.json` `PATH` export to `printf -v ... %q` quoting.
- **Defense-in-depth sync guards (`HN-02`):** Guarded `SyncEngine.revert_file`, `upload_file`, `_resolve_expected_hash`, and `scan_and_upload` against excluded and credential paths.
- **Bounded fixed-chunk stream draining (`NV-02`):** Rewrote `shared/process.py:drain_stream` using fixed 8 KiB reads and a 64 KiB line truncation cap to prevent `asyncio.StreamReader.readline()` `ValueError` pipe deadlocks.

### Added

- PEP 621 `pyproject.toml` (`hatchling>=1.27`, PEP 639 `MIT`, Python `>=3.11`) with dynamic versioning sourced from `src/peerhost/__init__.py`, optional extras (`[server]`, `[client]`, `[launcher]`, `[all]`, `[dev]`), and console scripts (`peerhost-server`, `peerhost-client`, `peerhost-launcher`).
- Deep-module package architecture under `src/peerhost/{shared,server,client,launcher}` with explicit testability seams (`CoordinatorPort`, `ProgressSink`, `HttpGetter`).
- Anonymous `GET /health` endpoint (`{"status": "ok"}`).
- Configuration templates: `.env.example`, `app/settings.example.json`, and `client/settings.example.json`.
- Gitflow governance and CI automation: `CONTRIBUTING.md`, `.github/PULL_REQUEST_TEMPLATE.md`, and `.github/workflows/ci.yml` (`ruff`, `mypy`, `bandit`, `pytest -v` on Python 3.12).
- Documentation artifacts: `GLOSSARY.md`, `docs/adr/0001-src-deep-module-architecture.md`, `CHANGELOG.md`, and empirical system requirements in bilingual `README.md` / `README.vi.md`.
- 20 vendored MIT-licensed agent skills under `.agents/skills/` (real copied files, zero symlinks, pinned upstream SHAs and verbatim licenses in `.agents/skills/SOURCES.md`).
- Automated regression suite totaling **1,155 passing tests** across unit, integration, E2E, and security/adversarial matrices.

### Changed

- Consolidated shared security validators and helpers (`has_symlink_component`, `validate_server_url`, `validate_server_jar`, `validate_jvm_memory`, `validate_hostname`, `unlink_quietly`, `is_valid_sha256`, `sanitize_terminal_text`, `sanitized_subprocess_env`) into `peerhost.shared` (`P1`).
- Switched `pyproject.toml` to `dynamic = ["version"]` pointing at `src/peerhost/__init__.py` as the single source of truth (`P2`).
- Aligned `CoordinatorPort.download_world_file` signature, added `ClientDistributionStore.open_file() -> (Path, int)`, wired `PEERHOST_ENABLE_DOCS` in `create_app(None)`, and synced flat `requirements.txt` and `client/requirements.txt` with `pyproject.toml` (`P3`).
- Standardized temp-file prefix to `.ph-` to avoid `ENAMETOOLONG` near 255-byte path segments.
- Aligned standalone `client_launcher/{launcher,bootstrap}.py` timeouts, retry handling, JSON error handling, `Content-Length` pre-checks, and zip limit validations with `src/peerhost/launcher/` (`P4`).

### Fixed

- Preserved `hosting_lost` / exit flags in `ClientState` state machine after HTTP 401 during `start_hosting_services` (`P3`).
- Replaced disallowed Aikar JVM flags in `app/settings.example.json` so the example template satisfies `game_server.py`'s allowlist (`P1`).
- Rejected non-finite `create_time` (`NaN`/`Inf`) and `bool` PIDs in `ProcessTracker` / `terminate_process_tree`, using identity-matched removal in `cleanup_orphans`.
- Fixed whitespace env-var masking of `launcher.json` SHA-256 pins in `client_launcher/bootstrap.py`.
- Eliminated unshielded temp-file leaks on cancelled async uploads/downloads (`F-19`) and `>64 KiB` newline-free subprocess pipe deadlocks (`NV-02`).

### Removed

- Unused dependencies: `python-jose`, `sqlmodel`, `python_nbt`, `python-multipart` (and `aiohttp` / legacy client `requests` usage).
- Dead legacy `worlds` and `file_index` modules and dead `world_service` `shutil.rmtree` helper.
- Unreferenced internal symbols: `SessionNotFoundError`, `get_token_service`, and `ErrorResponse` (`P3`).
- Tracked runtime/secret artifacts (`app/settings.json`, `client/settings.json`, `app/storage/meta/session.json`) and hardcoded legacy server domain.

### Migration Guide (`v1.0.0` → `v2.0.0`)

1. **Back up existing state:** Copy your existing `app/storage/world_data/`, `app/settings.json`, and `client/settings.json` before upgrading.
2. **Reinstall with Python 3.11+:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -e ".[all]"  # or .[server], .[client], .[launcher]
   ```
3. **Create `.env` and rotate secrets:**
   ```bash
   cp .env.example .env
   cp app/settings.example.json app/settings.json
   cp client/settings.example.json client/settings.json
   openssl rand -hex 32  # PEERHOST_SECRET_KEY (min 32 chars — MUST rotate if upgraded from v1.x)
   openssl rand -hex 32  # PEERHOST_API_KEY    (min 24 chars)
   ```
4. **Move Cloudflare credentials out of `world_data/`:** Relocate any `cert.pem`, `config.yaml`, `*.key`, or `<tunnel-uuid>.json` out of `app/storage/world_data/`. Store server API tunnel credentials under `app/storage/server_tunnel/` and supply active Hosts with a scoped `PEERHOST_TUNNEL_TOKEN` (or `PEERHOST_TUNNEL_CONFIG_FILE` outside `watch_dir`).
5. **Install `cloudflared` locally on peers:** Place `cloudflared` in `./runtime/` or on system `PATH` (or explicitly opt in to legacy world-synced binaries with `PEERHOST_ALLOW_WORLD_CLOUDFLARED=true` and strongly consider pinning `PEERHOST_CLOUDFLARED_SHA256`).
6. **Configure explicit HTTPS URLs & reverse proxy settings:** Set `PEERHOST_SERVER_URL=https://...` on all clients and launchers (or `PEERHOST_ALLOW_INSECURE_HTTP=true` for trusted local LANs). If running behind a reverse proxy or Cloudflare, configure `PEERHOST_TRUSTED_PROXY_HEADERS`, `PEERHOST_TRUSTED_PROXY_IPS`, and (only when applicable) `PEERHOST_TRUST_CF_CONNECTING_IP`.
7. **Switch JVM config to structured settings:** Set `jvm_min_memory`, `jvm_max_memory`, and `server_jar` in server config rather than raw `start_command` strings.
8. **Clear stale session file & restart:** Remove any legacy `app/storage/meta/session.json` so the Coordinator creates a fresh `0o600` SHA-256 digest record on the next host lease, then start via `peerhost-server` (or `uvicorn app.main:app --host 0.0.0.0 --port 8000`) and verify `GET /health`.

### Known External Trust Decisions & Roadmap

The following items require external release-engineering or key-custody decisions beyond offline code changes and are intentionally deferred past `v2.0.0`:

- **`F-04` — Offline Ed25519 manifest & launcher signing:** Generate and manage an offline Ed25519 signing keypair, sign `/client/manifest` and `/launcher/source` artifacts in CI/release pipelines, and embed the pinned public key in `PeerHost.exe` / `launcher.json`.
- **`HN-01` — Immutable versioned `get-pip.py`:** Replace the floating `https://bootstrap.pypa.io/get-pip.py` download URL with a commit-pinned `pypa/get-pip` URL (or bundled `pip` wheel) paired with an externally verified SHA-256 checksum.
- **`F-03` — Auto-provisioned pinned `cloudflared`:** Select target release versions and maintain verified per-OS/architecture SHA-256 checksums for automatic installation into `runtime_dir`.
- **`F-05` — Full hashed cross-platform wheel lockfile:** Publish PyPI wheel SHA-256 hashes (`--hash=sha256:...`) across Windows, Linux, and macOS in `client/requirements.txt` so `--require-hashes` activates automatically.

Post-`v2.0.0` architectural consolidation candidates (from internal review):

- **`D1` (Top priority, `ADR-0002`):** Eliminate hand-maintained Launcher/Bootstrapper duplication (`client_launcher/{launcher,bootstrap}.py`) via a pure-stdlib core, direct PyInstaller import, and deterministic amalgamated `launcher.py` generation (hybrid path toward a unified manifest in a future `v3.0`).
- **`D2` (`ADR-0003`):** Extract deep `SessionLease` (with typed `LeaseLossReason`) and `client/cli.py` from `ClientApp`, narrowing `ClientContext` and expanding direct `ClientApp` tests across `CoordinatorPort`.
- **`D3`:** Unify `stream_atomic_write` (with `max_bytes` + symlink guards) and `walk_safe_files` in `shared/files.py`.
- **`D4`:** Introduce `ManagedSubprocess` in `shared/process.py` (spawn, dual `drain_stream`, env scrubbing, cancellation, tree kill, `ProcessTracker`) and expand `server/tunnel.py` coverage.
- **`D5` (`ADR-0004`):** Harmonize CLI flags (`--settings-file` / `--settings` / `--config`), move `pydantic`/`anyio` into `[server,client]` extras, align Glossary identifiers, and pair with `F-04` Ed25519 `ManifestVerifier` adoption.

## [1.0.0] - 2026-07-20

Initial baseline release of PeerHost featuring a FastAPI Coordinator Server, Minecraft peer hosting client with delta world synchronization, Cloudflare Tunnel integration, standalone Windows launcher/bootstrapper, and bilingual English/Vietnamese documentation.

[3.0.0]: https://github.com/Chouwzi/PeerHost/compare/v2.0.0...v3.0.0
[2.0.0]: https://github.com/Chouwzi/PeerHost/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/Chouwzi/PeerHost/releases/tag/v1.0.0
