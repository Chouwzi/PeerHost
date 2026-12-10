# PeerHost Linux Interactive Setup Wizard Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a one-command Linux interactive setup wizard (`./setup.sh` -> `peerhost-setup`) that auto-generates all cryptographic secrets and tunnel PKI, enables zero-kick failover (`Gate + PicoLimbo + frp/rathole`) by default, configures high-speed direct-to-VPS public HTTPS via Caddy (for both custom domains and IP-only `<ip>.sslip.io` plus LAN fallback), and exports a cross-platform client onboarding bundle.

**Architecture:** A thin POSIX/Bash bootstrap script (`setup.sh`) checks/installs minimal Linux prerequisites, provisions `.venv` with `.[server]`, and `exec`s a modular Python CLI (`src/peerhost/setup/`). The wizard probes system state, generates secrets/certs using Python `secrets` + `cryptography`, writes a dedicated `deploy/docker-compose.generated.yml` alongside `0600` runtime configs (leaving the manual `deploy/docker-compose.yml` untouched), validates rendered configs against `ServerSettings` and `ClientSettings`, optionally configures `systemd` and safe `ufw` rules, and verifies live health endpoints.

**Tech Stack:** Python 3.11+, Pydantic v2 (`ServerSettings`/`ClientSettings`), `cryptography` (Ed25519 X.509 & X25519), PyYAML, `tomllib`, Docker Compose v2 (`Gate`, `PicoLimbo`, `frps`/`rathole`, `caddy:2-alpine`), systemd, UFW, POSIX/Bash, `pytest`.

**Spec:** `docs/superpowers/specs/2026-12-09-linux-interactive-setup-design.md`

## Global Constraints

- Python `>= 3.11`; VPS installation uses `.[server]` only (no new third-party Python dependencies added to `pyproject.toml`).
- Zero emoji characters anywhere in `setup.sh`, `src/peerhost/setup/`, `deploy/Caddyfile.example`, generated configs, or CLI output.
- All generated secret files (`deploy/.env`, `deploy/gate.yml`, `deploy/picolimbo.toml`, `deploy/frps.toml`, `deploy/rathole-server.toml`, `deploy/certs/server.key`, `deploy/secrets/ca.key`, `deploy/generated/client-onboarding/host-settings.json`, `CONNECT_GUIDE.txt`) must be written atomically with `0600` permissions; `deploy/secrets/` and `deploy/generated/` use `0700`.
- `ca.key` must live strictly in `deploy/secrets/ca.key` and never inside `deploy/certs/` (which mounts into `frps`).
- Zero secret files may ever be written into `app/storage/world_data/` or any git-tracked path.
- Loopback invariants: Gate ConnectRPC API (`127.0.0.1:8080`), PicoLimbo (`127.0.0.1:25570`), forwarded tunnel slots (`127.0.0.1:25600-25631`), and Caddy-proxied Coordinator (`127.0.0.1:<port>`) never bind `0.0.0.0`.
- Direct `root` invocation (no `SUDO_USER`) warns concisely and installs in-place using `UID=0`/`GID=0` without relocating the repository.
- Manual `deploy/docker-compose.yml` remains unmodified; wizard generates `deploy/docker-compose.generated.yml`.
- All code must pass `ruff check`, `mypy`, `bandit`, `bash -n setup.sh`, and `pytest`.

## Review Focus

1. **Corrupted or partial existing `deploy/.env` on re-run:** If `deploy/.env` contains malformed lines, comments, quoted values, or placeholder/short secrets, `probe.py` and `crypto.py` must parse safely without crashing and replace only invalid secrets when `rotate=False` (preserving valid ones). -> Pinned in Task 2 & Task 3 tests.
2. **Existing `frp` server certificate with stale SANs after domain/IP change:** Re-running setup after switching from `ip_sslip` to `domain` (or changing VPS IP) with `rotate=False` must preserve `ca.crt`/`ca.key` and secrets while regenerating `server.crt`/`server.key` with the updated SANs. -> Pinned in Task 3 tests.
3. **Host PC running `peerhost-client` from an arbitrary working directory or Windows path with `"./ca.crt"`:** `ClientSettings` must resolve relative `frp_tls_trusted_ca_file` against `base_dir` (and reject paths inside `watch_dir`), and `ClientTunnelManager` must pass POSIX slashes (`Path.as_posix()`) into `render_frpc_toml` while still rejecting literal injection backslashes in raw config strings. -> Pinned in Task 1 tests.
4. **UFW lockout prevention when SSH runs on a non-standard port (e.g., `2222`):** `apply.py` must parse `$SSH_CONNECTION` or `sshd_config`, allow the active SSH port *before* calling `ufw --force enable`, and never emit allow rules for loopback ports (`8080`, `25570`, `25600-25631`, or `8000` in Caddy mode). -> Pinned in Task 5 tests.
5. **Re-running setup to disable anti-kick or switch tunnel (`frp` <-> `rathole`):** `docker-compose.generated.yml` must emit only the active services with `--remove-orphans`, and `deploy/.env` must not leak stale `PEERHOST_PROXY_ENABLED=true` or unset required secrets so `ServerSettings.validate_runtime()` always passes. -> Pinned in Task 4 & Task 5 tests.

---

### Task 1: Client Compatibility Fixes, Packaging & Ignore Scaffolding

**Files:**
- Modify: `src/peerhost/client/__init__.py:1-74`
- Modify: `src/peerhost/client/config.py:459-509`
- Modify: `src/peerhost/client/tunnel.py:970-1015`
- Modify: `pyproject.toml:90-95`
- Modify: `.gitignore:18-27`
- Create: `deploy/Caddyfile.example`
- Test: `tests/unit/test_setup_wizard.py`

**Interfaces:**
- Consumes: `ClientSettings`, `ClientTunnelManager`, `render_frpc_toml` in `src/peerhost/client/`.
- Produces:
  - Lazy PEP 562 `__getattr__` in `peerhost.client` allowing `from peerhost.client.config import ClientSettings` without `watchfiles`/`rich`.
  - `ClientSettings.frp_tls_trusted_ca_file` resolved against `base_dir` (POSIX string) and validated strictly outside `watch_dir`.
  - `ClientTunnelManager` passing `Path.as_posix()` to `render_frpc_toml` for Windows `WindowsPath` compatibility.
  - `peerhost-setup = "peerhost.setup.cli:main"` console script entrypoint in `pyproject.toml`.

- [ ] **Step 1: Write failing tests in `tests/unit/test_setup_wizard.py`**

```python
def test_client_config_importable_without_client_only_deps() -> None:
    # Subprocess blocks watchfiles & rich imports and imports ClientSettings cleanly.
    ...

def test_client_settings_resolves_relative_frp_ca_against_base_dir_and_rejects_world_dir(tmp_path: Path) -> None:
    # "./ca.crt" resolves to (base_dir / "ca.crt").as_posix(); "./world/ca.crt" raises ValueError.
    ...

def test_render_frpc_toml_accepts_posix_path_from_windows_purepath() -> None:
    # PureWindowsPath("C:\\Users\\alice\\peerhost\\ca.crt").as_posix() -> "C:/Users/alice/peerhost/ca.crt"
    # and ClientTunnelManager passes .as_posix() when calling render_frpc_toml; raw "ca\\bad.pem" still raises ValueError.
    ...
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/pytest tests/unit/test_setup_wizard.py -v`
Expected: FAIL (eager import fails without `watchfiles`/`rich`; relative `frp_tls_trusted_ca_file` is not resolved against `base_dir`).

- [ ] **Step 3: Implement Task 1 changes**

1. Convert `src/peerhost/client/__init__.py` to PEP 562 `_EXPORT_MAP: dict[str, tuple[str, str]]` + `__getattr__(name: str)` + `__dir__()` preserving the exact `__all__` list (with `TYPE_CHECKING` imports for `mypy`).
2. In `src/peerhost/client/config.py` inside `_validate_url_and_resolve_paths`: when `self.frp_tls_trusted_ca_file` is non-empty, anchor relative paths against `resolved_base` via `_anchor_unresolved(Path(self.frp_tls_trusted_ca_file))`, reject if equal to or relative to `resolved_watch` (both unresolved and resolved), and store `.as_posix()`.
3. In `src/peerhost/client/tunnel.py`: where `ClientTunnelManager` calls `render_frpc_toml(..., trusted_ca_file=...)`, pass `resolved_ca.as_posix()` (keeping `_validate_frpc_scalar` strict against raw `\` strings).
4. Add `peerhost-setup = "peerhost.setup.cli:main"` to `[project.scripts]` in `pyproject.toml`.
5. Add `deploy/Caddyfile`, `deploy/docker-compose.generated.yml`, `deploy/certs/`, `deploy/secrets/`, `deploy/runtime/`, `deploy/generated/`, `deploy/peerhost-coordinator.service`, `deploy/run-coordinator.sh` to `.gitignore`.
6. Create `deploy/Caddyfile.example` with high-speed HTTP/2+3 reverse proxy config (`admin off`, `encode zstd gzip`, `reverse_proxy 127.0.0.1:8000` with `flush_interval -1`, `read_timeout 0`, `write_timeout 0`).

- [ ] **Step 4: Run tests (new + existing client tests) to verify they pass**

Run: `.venv/bin/pytest tests/unit/test_setup_wizard.py tests/unit/test_v3_client_modules.py -q`
Expected: PASS (all new + all existing tests pass with zero regressions).

- [ ] **Step 5: Commit**

```bash
git add docs/superpowers/specs/2026-12-09-linux-interactive-setup-design.md docs/superpowers/plans/2026-12-09-linux-interactive-setup.md src/peerhost/client/__init__.py src/peerhost/client/config.py src/peerhost/client/tunnel.py pyproject.toml .gitignore deploy/Caddyfile.example tests/unit/test_setup_wizard.py
git commit -m "feat(setup): add spec, plan, packaging scaffolding, and client CA path fixes"
```

---

### Task 2: Setup Data Models, System Probe & Bilingual Catalog

**Files:**
- Create: `src/peerhost/setup/__init__.py`
- Create: `src/peerhost/setup/models.py`
- Create: `src/peerhost/setup/probe.py`
- Create: `src/peerhost/setup/i18n.py`
- Test: `tests/unit/test_setup_wizard.py`

**Interfaces:**
- Consumes: `validate_hostname` from `peerhost.shared.paths`.
- Produces:
  - `models.py`:
    - `PublicMode = Literal["domain", "ip_sslip", "lan"]`
    - `TunnelChoice = Literal["frp", "rathole", "none"]`
    - `BackendKind = Literal["velocity", "vanilla"]`
    - `CoordinatorRuntime = Literal["systemd", "manual"]`
    - `Language = Literal["vi", "en"]`
    - `LOW_RAM_THRESHOLD_MIB = 600`
    - `ipv4_to_sslip_hostname(ip: str) -> str`
    - `SetupPlan` (Pydantic model with validated ports, domain/IP rules, derived `public_api_host`, `public_api_url`, `game_hostname`, `tunnel_host`, `needs_caddy`, `needs_docker`, `required_ufw_ports(ssh_port: int)`)
    - `SystemProbe` (frozen dataclass: `total_ram_mib`, `target_uid`, `target_gid`, `target_user`, `target_group`, `is_direct_root`, `has_docker`, `has_docker_compose`, `docker_needs_sudo`, `has_systemd`, `has_ufw`, `ssh_port`, `existing_env_path`, `existing_env`, `detected_public_ipv4`, plus `recommended_tunnel` property)
    - `GeneratedSecrets` (frozen dataclass with `repr=False` on secret fields)
  - `probe.py`:
    - `parse_env_file(path: Path) -> dict[str, str]`
    - `parse_meminfo_mib(text: str) -> int | None`
    - `detect_ssh_port(ssh_connection: str | None = None, sshd_config: Path | None = None) -> int`
    - `detect_public_ipv4(timeout: float = 3.0) -> str | None`
    - `probe_system(repo_root: Path, *, detect_ip: bool = False) -> SystemProbe`
  - `i18n.py`:
    - `tr(key: str, lang: Language = "vi", **kwargs: object) -> str`

- [ ] **Step 1: Write failing tests for models, probe, and i18n**

Add unit tests covering:
- `ipv4_to_sslip_hostname("203.0.113.42") == "203-0-113-42.sslip.io"` and rejection of invalid/private-non-IP strings.
- `SetupPlan` validation and derived URLs/ports for `domain`, `ip_sslip`, and `lan` modes (including `required_ufw_ports(2222)` never including `8080`, `25570`, `25600`, or `8000` in Caddy mode).
- `parse_meminfo_mib` and `recommended_tunnel` (`512` MiB -> `"rathole"`, `1024` MiB -> `"frp"`).
- `parse_env_file` handling comments, blank lines, `export KEY=...`, single/double-quoted values, and ignoring malformed lines safely (Review Focus #1).
- `detect_ssh_port` parsing `$SSH_CONNECTION="1.2.3.4 51234 5.6.7.8 2222"` -> `2222`, falling back to `sshd_config` `Port`, then `22`.
- `tr()` parity between `"vi"` and `"en"` catalogs + zero emoji characters across every translated string.

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/pytest tests/unit/test_setup_wizard.py -k "setup_models or probe or i18n" -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'peerhost.setup'`).

- [ ] **Step 3: Implement `models.py`, `probe.py`, `i18n.py`, and `__init__.py`**

Implement clean, typed modules using only stdlib + Pydantic + `httpx` (already in `.[server]`).

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/pytest tests/unit/test_setup_wizard.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/peerhost/setup/__init__.py src/peerhost/setup/models.py src/peerhost/setup/probe.py src/peerhost/setup/i18n.py tests/unit/test_setup_wizard.py
git commit -m "feat(setup): add setup models, system prober, and bilingual VI/EN catalog"
```

---

### Task 3: Cryptographic Secrets, Ed25519 FRP PKI & X25519 Rathole Keypair

**Files:**
- Create: `src/peerhost/setup/crypto.py`
- Test: `tests/unit/test_setup_wizard.py`

**Interfaces:**
- Consumes: `SetupPlan`, `GeneratedSecrets` from `peerhost.setup.models`; `atomic_write_bytes` from `peerhost.shared.files`; `MIN_SECRET_KEY_LENGTH`, `MIN_API_KEY_LENGTH`, `_is_placeholder_secret` from `peerhost.server.config`.
- Produces:
  - `FrpPkiResult` (frozen dataclass: `ca_key_path`, `ca_cert_path`, `server_cert_path`, `server_key_path`, `regenerated_ca`, `regenerated_server_cert`)
  - `generate_secrets(plan: SetupPlan, existing: Mapping[str, str] | None = None, *, rotate: bool = False) -> GeneratedSecrets`
  - `generate_rathole_keypair() -> tuple[str, str]`
  - `ensure_frp_pki(certs_dir: Path, secrets_dir: Path, *, dns_names: Sequence[str], ip_addrs: Sequence[str], force: bool = False) -> FrpPkiResult`
  - `read_cert_sans(cert_path: Path) -> tuple[frozenset[str], frozenset[str]]`

- [ ] **Step 1: Write failing tests for secret generation, FRP PKI, and Rathole X25519**

Add unit tests covering:
- `generate_secrets`: generates 64-hex keys (`secret_key`, `api_key`, `admin_key`, `tunnel_token`) and 48-hex `velocity_secret`, all pairwise distinct; omits `admin_key` when `enable_admin=False` and `velocity_secret` when `vanilla` or `anti_kick=False`.
- Idempotent reuse vs rotation + partial/placeholder existing `.env`: valid existing keys are preserved when `rotate=False`, placeholder/too-short keys are replaced cleanly, and `rotate=True` rotates all keys (Review Focus #1).
- `generate_rathole_keypair`: decodes base64 to exact 32-byte raw X25519 private and public keys, and `X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(...) == pub`.
- `ensure_frp_pki`: writes `ca.key` strictly in `secrets_dir` (`0600`) and NEVER in `certs_dir`; writes `ca.crt` (`0644`), `server.crt` (`0644`), `server.key` (`0600`) in `certs_dir`; server cert verifies against CA public key and contains expected DNS + IPv4 SANs (`mc.example.com`, `localhost`, `203.0.113.42`, `127.0.0.1`); re-run with identical SANs reuses existing cert (`regenerated_server_cert is False`); re-run with a new domain preserves CA while regenerating `server.crt` with the new SAN (`regenerated_ca is False`, `regenerated_server_cert is True`) (Review Focus #2).

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/pytest tests/unit/test_setup_wizard.py -k "crypto or pki or rathole_keypair or secrets" -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'peerhost.setup.crypto'`).

- [ ] **Step 3: Implement `src/peerhost/setup/crypto.py`**

Use `secrets.token_hex`, `cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey`, `cryptography.hazmat.primitives.asymmetric.x25519.X25519PrivateKey`, `cryptography.x509`, and `atomic_write_bytes(..., mode=0o600)`. Ensure `secrets_dir` gets `0o700`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/pytest tests/unit/test_setup_wizard.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/peerhost/setup/crypto.py tests/unit/test_setup_wizard.py
git commit -m "feat(setup): implement secret generator, Ed25519 FRP PKI, and X25519 keypair"
```

---

### Task 4: Configuration Renderers, Generated Compose, Client Onboarding & Validation

**Files:**
- Create: `src/peerhost/setup/render.py`
- Test: `tests/unit/test_setup_wizard.py`

**Interfaces:**
- Consumes: `SetupPlan`, `GeneratedSecrets`, `Language` (`models.py`), `ensure_frp_pki` (`crypto.py`), `tr` (`i18n.py`), `atomic_write_bytes` / `atomic_write_json` (`peerhost.shared.files`), `ServerSettings` (`peerhost.server.config`), `ClientSettings` (`peerhost.client.config`).
- Produces:
  - `RenderedSetup` (frozen dataclass: `env_map`, `written_files`, `compose_path`, `service_path`, `run_script_path`, `onboarding_dir`, `pki_result`)
  - Pure text renderers: `render_env_file`, `render_docker_compose`, `render_gate_yml`, `render_picolimbo_toml`, `render_frps_toml`, `render_rathole_server_toml`, `render_caddyfile`, `render_systemd_unit`, `render_run_coordinator_script`, `render_client_settings_payload`, `render_connect_guide`
  - `validate_rendered_configs(plan: SetupPlan, env_map: Mapping[str, str], client_payload: Mapping[str, Any], repo_root: Path) -> None`
  - `write_setup_files(repo_root: Path, plan: SetupPlan, secrets: GeneratedSecrets, *, rotate_pki: bool = False) -> RenderedSetup`

- [ ] **Step 1: Write failing tests for renderers, Compose generation, onboarding bundle & schema validation**

Add parametrized tests across matrix (`domain`, `ip_sslip`, `lan`) x (`frp`, `rathole`, `none`) x (`velocity`, `vanilla`) x (`systemd`, `manual`) x (`uid=1000`, `uid=0`):
- `deploy/docker-compose.generated.yml` parses cleanly with `yaml.safe_load`, includes ONLY enabled services (no `frps` under `rathole`, no `caddy` under `lan`, `compose_path is None` when `lan` + `anti_kick=False`), sets `user: "${PEERHOST_UID}:${PEERHOST_GID}"` on `gate`/`picolimbo`/`frps`/`rathole`, mounts `./runtime/gate_cache:/var/cache/gate:rw` on `gate`, mounts `./certs:/etc/frp/certs:ro` on `frps` (never `secrets/`), and never uses `${PEERHOST_VELOCITY_SECRET:?...}` in `vanilla` mode (Review Focus #5).
- `gate.yml` (`yaml.safe_load`), `picolimbo.toml` / `frps.toml` / `rathole-server.toml` (`tomllib.loads`), and `host-settings.json` (`json.loads`) all parse cleanly with zero unexpanded `${...}` placeholders in `gate.yml`/`rathole-server.toml`, and preserve loopback invariants (`127.0.0.1:8080`, `127.0.0.1:25570`, `127.0.0.1:25600..25631`).
- `write_setup_files` passes both `ServerSettings.validate_runtime()` and `ClientSettings.model_validate()`, enforces `0600` on all secret files and `0700` on `deploy/secrets/` & `deploy/generated/`, copies `ca.crt` into `deploy/generated/client-onboarding/` for `frp`, creates `deploy/runtime/gate_cache`, and writes zero files inside `app/storage/world_data/`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/pytest tests/unit/test_setup_wizard.py -k "render or compose or onboarding" -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'peerhost.setup.render'`).

- [ ] **Step 3: Implement `src/peerhost/setup/render.py`**

Implement all pure renderers, `validate_rendered_configs`, and `write_setup_files` using `atomic_write_bytes` / `atomic_write_json` with explicit POSIX permissions.

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/pytest tests/unit/test_setup_wizard.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/peerhost/setup/render.py tests/unit/test_setup_wizard.py
git commit -m "feat(setup): add config renderers, generated compose, onboarding bundle, and validation"
```

---

### Task 5: Runtime Applier (Docker Compose, Systemd, Safe UFW, Port & Health Checks)

**Files:**
- Create: `src/peerhost/setup/apply.py`
- Test: `tests/unit/test_setup_wizard.py`

**Interfaces:**
- Consumes: `SetupPlan`, `SystemProbe` (`models.py`), `RenderedSetup` (`render.py`).
- Produces:
  - `CommandRunner = Callable[[Sequence[str], Path | None], subprocess.CompletedProcess[str]]`
  - `HealthCheckResult` (frozen dataclass: `coordinator_ok`, `gate_ok`, `public_https_ok`, `details`)
  - `ApplyReport` (frozen dataclass: `commands_planned`, `commands_executed`, `port_conflicts`, `health`, `warnings`)
  - `detect_port_conflicts(ports: Sequence[int]) -> list[int]`
  - `build_ufw_commands(plan: SetupPlan, ssh_port: int, *, use_sudo: bool) -> list[list[str]]`
  - `build_docker_compose_command(rendered: RenderedSetup, *, use_sudo: bool) -> list[str] | None`
  - `build_systemd_commands(rendered: RenderedSetup, *, use_sudo: bool) -> list[list[str]]`
  - `probe_health(plan: SetupPlan, *, timeout: float = 3.0) -> HealthCheckResult`
  - `apply_setup(repo_root: Path, plan: SetupPlan, probe: SystemProbe, rendered: RenderedSetup, *, dry_run: bool = False, runner: CommandRunner | None = None, health_probe: Callable[[SetupPlan], HealthCheckResult] | None = None) -> ApplyReport`

- [ ] **Step 1: Write failing tests for apply orchestration, safe UFW, sudo fallback, and health checks**

Add unit tests covering:
- `build_ufw_commands`: puts `ufw allow <ssh_port>/tcp` BEFORE `ufw --force enable` (even for non-standard SSH port `2222`), allows only required public ports (`80/tcp`, `443/tcp`, `443/udp`, `25565/tcp`, `7000/tcp` or `2333/tcp`), and NEVER allows `8080`, `25570`, `25600-25631`, or `8000` in Caddy mode (Review Focus #4).
- `build_docker_compose_command`: returns `None` when `rendered.compose_path is None`; prepends `sudo` when `docker_needs_sudo=True` and not root; uses `docker compose -f <generated> --env-file <env> up -d --remove-orphans` (Review Focus #5).
- `apply_setup(..., dry_run=True)`: executes zero subprocess commands while returning all planned commands cleanly.
- `apply_setup(..., dry_run=False)` with fake `runner` & fake `health_probe`: executes compose, systemd install/restart, and UFW commands in safe order and returns populated `ApplyReport`.
- `detect_port_conflicts`: detects an already-bound local TCP socket and reports its port number.

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/pytest tests/unit/test_setup_wizard.py -k "apply or ufw or port_conflict" -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'peerhost.setup.apply'`).

- [ ] **Step 3: Implement `src/peerhost/setup/apply.py`**

Use explicit list argv commands (`shell=False` everywhere for `bandit` B602/B603 cleanliness), `httpx` for local health probes (`127.0.0.1:<port>/health`, `127.0.0.1:8080/minekube.gate.v1.GateService/ListPlayers`), and clear warning messages on partial failures.

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/pytest tests/unit/test_setup_wizard.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/peerhost/setup/apply.py tests/unit/test_setup_wizard.py
git commit -m "feat(setup): add Docker, systemd, safe UFW applier, and health probes"
```

---

### Task 6: Interactive/Non-Interactive CLI (`peerhost-setup`), `setup.sh` Bootstrap & Docs

**Files:**
- Create: `src/peerhost/setup/cli.py`
- Create: `setup.sh` (executable `0755`)
- Modify: `README.md` (add concise Quick Linux Setup section pointing to `./setup.sh`)
- Modify: `README.vi.md` (add concise Vietnamese Quick Linux Setup section pointing to `./setup.sh`)
- Modify: `deploy/README.md` (add top note mentioning `./setup.sh` automated alternative)
- Test: `tests/unit/test_setup_wizard.py`

**Interfaces:**
- Consumes: `models.py`, `probe.py`, `crypto.py`, `render.py`, `apply.py`, `i18n.py`.
- Produces:
  - `build_arg_parser() -> argparse.ArgumentParser`
  - `main(argv: Sequence[str] | None = None, *, input_fn: Callable[[str], str] | None = None, print_fn: Callable[[str], None] | None = None) -> int`
  - Executable `./setup.sh` at repository root.

- [ ] **Step 1: Write failing tests for CLI interactive flow, non-interactive dry-run, re-run menu, `--check`, `setup.sh` syntax, and zero-emoji check**

Add unit/integration tests covering:
- `main(["--non-interactive", "--dry-run", "--mode", "ip_sslip", "--ip", "203.0.113.42", "--repo-root", str(tmp_repo)])`: exits `0`, writes `deploy/.env` (`0600`), `deploy/docker-compose.generated.yml`, `deploy/gate.yml`, `deploy/picolimbo.toml`, `deploy/frps.toml`, `deploy/Caddyfile`, `deploy/certs/server.crt`, `deploy/secrets/ca.key`, `deploy/generated/client-onboarding/host-settings.json`, `ca.crt`, `CONNECT_GUIDE.txt`, and leaves `world_data/` untouched.
- Interactive scripted `input_fn` test (Vietnamese default + Enter defaults + `ip_sslip` + `frp` + `velocity` + confirm `Y`) runs end-to-end with `--dry-run`, exits `0`, displays review summary and final join info.
- Re-run detection test: second interactive run detects existing `deploy/.env`, offers existing-install menu (`[1]` keep secrets, `[2]` rotate, `[3]` show summary, `[4]` check), and option `[1]` preserves `PEERHOST_SECRET_KEY`/`PEERHOST_API_KEY`/`PEERHOST_ADMIN_KEY`.
- Direct-root notice test: when `probe.is_direct_root=True`, output contains the short security warning and proceeds in-place with `PEERHOST_UID=0`.
- `bash -n setup.sh` exits `0`, `setup.sh` is executable (`os.access(..., os.X_OK)`), and zero emoji characters exist across `setup.sh`, `src/peerhost/setup/*.py`, and `deploy/Caddyfile.example`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/pytest tests/unit/test_setup_wizard.py -k "cli or setup_sh or emoji" -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'peerhost.setup.cli'`).

- [ ] **Step 3: Implement `src/peerhost/setup/cli.py`, `setup.sh`, and update docs**

1. Implement `cli.py` with clean numbered menu prompts, Enter-to-accept defaults, existing-install action menu, review summary confirmation screen, `--non-interactive`, `--dry-run`, `--check`, `--rotate-secrets`, `--lang vi|en`, and `--repo-root`.
2. Create `setup.sh` (`chmod 755`): thin POSIX/Bash bootstrap verifying Linux, resolving `SUDO_USER` vs direct-root, checking Python `>= 3.11` / `venv` / `docker` + `docker compose` (offering apt install on Debian/Ubuntu with `[Y/n]` prompt), creating `.venv` & installing `-e ".[server]"`, and `exec`ing `.venv/bin/peerhost-setup "$@"`.
3. Add short, practical Quick Setup snippets to `README.md`, `README.vi.md`, and `deploy/README.md`.

- [ ] **Step 4: Run full verification suite (tests, lint, type-check, security scan, bash syntax)**

Run:
- `.venv/bin/pytest -q`
- `.venv/bin/ruff check src tests`
- `.venv/bin/mypy src`
- `.venv/bin/bandit -q -r src`
- `bash -n setup.sh`
Expected: ALL PASS with 0 errors and 0 warnings in new code.

- [ ] **Step 5: Commit**

```bash
git add src/peerhost/setup/cli.py setup.sh README.md README.vi.md deploy/README.md tests/unit/test_setup_wizard.py
git commit -m "feat(setup): add peerhost-setup interactive CLI, setup.sh bootstrap, and docs"
```

---

## Self-Review Checklist

- **Spec coverage:** Every section of `docs/superpowers/specs/2026-12-09-linux-interactive-setup-design.md` maps cleanly to Tasks 1–6 (client compat fixes -> Task 1; models/probe/i18n -> Task 2; secrets/Ed25519 PKI/X25519 -> Task 3; renderers/generated compose/onboarding/validation -> Task 4; Docker/systemd/UFW/health -> Task 5; CLI/`setup.sh`/docs -> Task 6).
- **Type consistency:** `SetupPlan`, `SystemProbe`, `GeneratedSecrets`, `FrpPkiResult`, `RenderedSetup`, `HealthCheckResult`, `ApplyReport` signatures match verbatim across `Consumes`/`Produces` blocks.
- **Review Focus coverage:** All 5 high-risk edge cases (partial `.env`, SAN-drift cert regen, Windows/non-CWD `./ca.crt`, non-standard SSH UFW ordering, switching tunnel/anti-kick with `--remove-orphans`) have explicit pinned tests in their owning tasks.
