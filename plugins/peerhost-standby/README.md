# PeerHostStandby (Paper 1.21+ / 26.x Hot-Standby Plugin)

`PeerHostStandby` enables **Tier 3b hot-standby failover** (~2-5s world promotion instead of ~8-15s cold JVM boot) for Paper 1.21+ and 26.x Minecraft hosts (Java 21 / 25 LTS) managed by PeerHost v3.

While a standby PC is ranked `#2` or `#3`, PeerHost keeps a Paper JVM running with an empty void primary world (`VoidChunkGenerator`). On promotion, the local PeerHost client signs an HMAC-SHA256 loopback HTTP request (`POST /load-world`) to load the synced survival world (supporting both legacy `<world>`, `<world>_nether`, `<world>_the_end` siblings and Minecraft `26.1+` unified `<world>/dimensions/minecraft/{overworld,the_nether,the_end}` layouts) without restarting the JVM.

> **When to use:** Only opt in (`standby_mode = "hot_paper"`) on Paper 1.21+ hosts with ~400-700 MB spare idle RAM. For Fabric, NeoForge, Forge, Vanilla, or zero idle RAM, use `standby_mode = "warm"` (Tier 3a).

## Build

Requires **Java 21+ (21 LTS or 25 LTS)** and **Maven 3.9+** (with access to `https://repo.papermc.io/repository/maven-public/`):

```bash
cd plugins/peerhost-standby
mvn -B clean package
```

The built plugin JAR is written to `target/peerhost-standby-3.0.0.jar`.

### Run Standalone Pure-JDK Security Tests (Offline-Safe)

`ControlAction`, `PathGuards`, and `LocalControlServer` have **zero Bukkit/Paper imports**, so the full security test suite compiles and runs directly with `javac` + `java` without Maven network access:

```bash
OUT=$(mktemp -d)
javac --release 21 -Xlint:all -d "$OUT" \
  src/main/java/io/peerhost/standby/ControlAction.java \
  src/main/java/io/peerhost/standby/PathGuards.java \
  src/main/java/io/peerhost/standby/LocalControlServer.java \
  src/test/java/io/peerhost/standby/SecuritySelfTest.java
java -cp "$OUT" io.peerhost.standby.SecuritySelfTest
rm -rf "$OUT"
```

## Install in Paper 1.21+

1. Copy `target/peerhost-standby-3.0.0.jar` into the standby Paper server's `plugins/` folder.
2. Configure `bukkit.yml` so the standby void dummy world (`peerhost_void_standby` by default) uses the empty void generator:

```yaml
worlds:
  peerhost_void_standby:
    generator: PeerHostStandby
```

3. Keep `server.properties` pointing at your real synced survival world (`level-name=world`, `online-mode=false` behind Minekube Gate, `server-ip=127.0.0.1`, `spawn-protection=0`, and keep `rcon.password` local/ephemeral, never synced). During standby idle prewarm, PeerHost automatically launches Paper with `--world <PEERHOST_STANDBY_DUMMY_WORLD>` so Paper opens only the empty void world and never locks the synced `world/` directory while delta sync writes snapshots into it.
4. Configure Velocity modern forwarding in `config/paper-global.yml` (kept **outside** synced peer manifests).
5. Enable `standby_mode = "hot_paper"` in the PeerHost client config. PeerHost automatically generates an ephemeral 32-byte random `PEERHOST_STANDBY_SECRET` in the child JVM's environment (never passed on CLI argv or saved inside `world_dir`).

## Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `PEERHOST_STANDBY_SECRET` | Yes* | *(none)* | Shared HMAC-SHA256 secret (`>= 32` chars, non-placeholder, `>= 8` distinct chars). Plugin fails closed and refuses to open any socket if invalid. |
| `PEERHOST_STANDBY_SECRET_FILE` | Alt* | *(none)* | Optional path to a `0o600` regular non-symlink file located strictly **outside** `world_dir`. Used only if `PEERHOST_STANDBY_SECRET` is unset. |
| `PEERHOST_STANDBY_PORT` | No | `25590` | Loopback port (`1024..65535`). Bound strictly to `127.0.0.1`. |
| `PEERHOST_STANDBY_WORLD_ROOT` | No | Paper world container | Canonical non-symlink directory confining `rel_path` / `source_rel_path`. |
| `PEERHOST_STANDBY_DUMMY_WORLD` | No | `peerhost_void_standby` | Primary void world name protected from unloading (must differ from survival `level-name`). |
| `PEERHOST_STANDBY_SYNC_TIMEOUT_SECONDS` | No | `30` | Main-thread `callSyncMethod` timeout (`5..120`). |

## Loopback Wire Contract

- **Bind address:** `127.0.0.1:<port>` (`jdk.httpserver.maxConnections=32`, `sun.net.httpserver.idleInterval=5`, `maxIdleConnections=16`, `maxReqTime=5`, `maxRspTime >= max(40, syncTimeoutSeconds + 10)`, `maxReqHeaders=32`, `maxReqHeaderSize=8192`, `drainAmount=0`, bounded `ThreadPoolExecutor(2, 4, 30s, ArrayBlockingQueue(8))`, max 4 concurrent requests).
- **Required `Host` header:** exact `127.0.0.1:<port>` or `localhost:<port>` (`403` otherwise — blocks DNS rebinding).
- **Forbidden `Origin` header:** ANY `Origin` header returns `403` (blocks localhost browser CSRF).
- **Max request body:** `16,384` bytes (`16 KiB`; `413` otherwise; method, route, query, `Host`, `Origin`, and `X-PeerHost-*` header format are all validated before reading the body).
- **Query strings:** rejected (`400`).
- **HMAC headers** (verified with constant-time `MessageDigest.isEqual`; signature checked *before* nonce insertion to prevent replay-cache poisoning):
  - `X-PeerHost-Timestamp`: Unix epoch seconds (`|now - ts| <= 30s`).
  - `X-PeerHost-Nonce`: `^[A-Za-z0-9._-]{16,64}$` (single-use; 2,048-entry / 60s replay cache, fails closed with `503` when saturated with unexpired entries).
  - `X-PeerHost-Signature`: lowercase 64-hex `HMAC-SHA256` over:
    ```text
    METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256_HEX(body)
    ```

| Method & Path | Request JSON (flat string/boolean) | Success (`200 OK`) |
| --- | --- | --- |
| `GET /status` | *(empty body)* | `{"ok":true,"action":"STATUS","state":"idle"\|"active","dummy_world":"...","active_world":"..."\|null,"world_root":"...","loaded_worlds":[...],"uptime_seconds":N}` |
| `POST /load-world` | `{"world_name":"...","rel_path":"<opt>","sync_playerdata":false}` | `{"ok":true,"action":"LOAD_WORLD","world_name":"...","dimensions":[...],"elapsed_ms":N}` |
| `POST /unload-world` | `{"world_name":"...","save":true}` | `{"ok":true,"action":"UNLOAD_WORLD","world_name":"...","saved":true,"unloaded_dimensions":[...]}` |
| `POST /save-flush` | `{}` or `{"world_name":"<opt>"}` | `{"ok":true,"action":"SAVE_FLUSH","saved_worlds":[...],"elapsed_ms":N}` |
| `POST /sync-playerdata` | `{"source_rel_path":"...","world_name":"<opt>"}` | `{"ok":true,"action":"SYNC_PLAYERDATA","target_world":"...","copied":N,"skipped":N,"total_bytes":N}` |

Errors always return `{"ok":false,"error":"<machine_code>","detail":"<safe message>"}`.

## Security Design Notes

- Zero `Bukkit.dispatchCommand`, reflection, or `Runtime.exec`.
- Canonical `Path.toRealPath().startsWith(allowedRoot.toRealPath())` using `java.nio.file.Path#startsWith(Path)` (never `String#startsWith`), per-segment `LinkOption.NOFOLLOW_LINKS` checks, Windows reserved DOS name & trailing dot/space rejection, and max relative depth of 16 segments.
- `safeCopyPlayerData` copies strictly lowercase UUID `.dat` / `.dat_old` regular non-symlink files (`<= 16 MiB` each, `<= 10,000` files, `<= 256 MiB` cumulative) via sibling temp file + atomic `Files.move(..., ATOMIC_MOVE, REPLACE_EXISTING)`.
- Secret files under `plugins/peerhost-standby/` are never required; secrets live strictly in `PEERHOST_STANDBY_SECRET` or a `0o600` file outside `world_dir`.
