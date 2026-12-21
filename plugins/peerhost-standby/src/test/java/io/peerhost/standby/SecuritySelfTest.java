package io.peerhost.standby;

import io.peerhost.standby.LocalControlServer.JsonBuilder;
import io.peerhost.standby.LocalControlServer.Response;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Standalone pure-JDK-21 security and unit test runner for {@code PeerHostStandby}.
 *
 * <p>Compiles and executes directly with {@code javac} + {@code java} with zero external
 * dependencies (no Bukkit/Paper API or JUnit required).
 */
public final class SecuritySelfTest {

    private static final String DUMMY_WORLD = "world";
    private static final SecureRandom RNG = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of();

    private static int passed = 0;
    private static int failed = 0;

    private SecuritySelfTest() {
    }

    public static void main(String[] args) {
        String validSecret = randomHex(32); // 64 lowercase hex chars

        run("secret_short_refused", () -> {
            expectThrows(IllegalArgumentException.class, () ->
                    new LocalControlServer(0, "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p", (a, p) -> Response.okJson("{}")));
            expectThrows(IllegalArgumentException.class, () ->
                    LocalControlServer.validateSecret(null));
            expectThrows(IllegalArgumentException.class, () ->
                    LocalControlServer.validateSecret(""));
            expectThrows(IllegalArgumentException.class, () ->
                    LocalControlServer.validateSecret("   "));
        });

        run("secret_placeholder_and_low_entropy_refused", () -> {
            expectThrows(IllegalArgumentException.class, () ->
                    LocalControlServer.validateSecret("CHANGE_THIS_TO_A_REAL_SECRET_1234567890"));
            expectThrows(IllegalArgumentException.class, () ->
                    LocalControlServer.validateSecret("secret"));
            expectThrows(IllegalArgumentException.class, () ->
                    LocalControlServer.validateSecret("secretsecretsecretsecretsecretsecret"));
            expectThrows(IllegalArgumentException.class, () ->
                    LocalControlServer.validateSecret("your-secret-value-goes-right-here-1234"));
            expectThrows(IllegalArgumentException.class, () ->
                    LocalControlServer.validateSecret("a".repeat(64)));
            expectThrows(IllegalArgumentException.class, () ->
                    LocalControlServer.validateSecret("1234".repeat(16)));
            expectThrows(IllegalArgumentException.class, () ->
                    LocalControlServer.validateSecret(validSecret + "\n"));
        });

        run("secret_file_permissions_and_confinement", () -> {
            Path tmp = Files.createTempDirectory("ph-secret-test-");
            try {
                Path worldDir = Files.createDirectory(tmp.resolve("world"));
                Path insideWorld = worldDir.resolve("standby.secret");
                Files.writeString(insideWorld, validSecret, StandardCharsets.UTF_8);
                setMode(insideWorld, EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
                expectThrows(SecurityException.class, () ->
                        LocalControlServer.readSecretFile(insideWorld, worldDir));

                Path outsideWorld = tmp.resolve("standby.secret");
                Files.writeString(outsideWorld, validSecret + "\n", StandardCharsets.UTF_8);
                if (Files.getFileAttributeView(outsideWorld, PosixFileAttributeView.class) != null) {
                    setMode(outsideWorld, EnumSet.of(
                            PosixFilePermission.OWNER_READ,
                            PosixFilePermission.OWNER_WRITE,
                            PosixFilePermission.GROUP_READ));
                    expectThrows(SecurityException.class, () ->
                            LocalControlServer.readSecretFile(outsideWorld, worldDir));
                }
                setMode(outsideWorld, EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
                assertEquals(validSecret, LocalControlServer.readSecretFile(outsideWorld, worldDir), "loaded secret");

                Path symlinkSecret = tmp.resolve("link.secret");
                Files.createSymbolicLink(symlinkSecret, outsideWorld);
                expectThrows(SecurityException.class, () ->
                        LocalControlServer.readSecretFile(symlinkSecret, worldDir));
            } finally {
                deleteRecursive(tmp);
            }
        });

        run("port_range_guard", () -> {
            expectThrows(IllegalArgumentException.class, () ->
                    new LocalControlServer(80, validSecret, (a, p) -> Response.okJson("{}")));
            expectThrows(IllegalArgumentException.class, () ->
                    new LocalControlServer(-1, validSecret, (a, p) -> Response.okJson("{}")));
            expectThrows(IllegalArgumentException.class, () ->
                    new LocalControlServer(70000, validSecret, (a, p) -> Response.okJson("{}")));
        });

        run("http_security_and_hmac_wire_contract", () -> {
            Instant fixedNow = Instant.ofEpochSecond(1_796_726_400L);
            Clock fixedClock = Clock.fixed(fixedNow, ZoneOffset.UTC);

            LocalControlServer server = new LocalControlServer(0, validSecret, (action, params) -> {
                if (action == ControlAction.UNLOAD_WORLD) {
                    String wn = params.get("world_name");
                    try {
                        PathGuards.validateWorldName(wn);
                    } catch (IllegalArgumentException e) {
                        return Response.error(400, "invalid_world_name", e.getMessage());
                    }
                    try {
                        PathGuards.assertNotDummyWorld(wn, DUMMY_WORLD);
                    } catch (IllegalArgumentException e) {
                        return Response.error(400, "dummy_world_protected", e.getMessage());
                    }
                }
                return Response.okJson(new JsonBuilder()
                        .put("ok", true)
                        .put("action", action.name())
                        .put("world_name", params.get("world_name"))
                        .build());
            }, fixedClock);

            server.start();
            try {
                int port = server.getPort();
                assertTrue(server.getAddress().getAddress().isLoopbackAddress(), "must bind loopback");
                assertEquals("127.0.0.1", server.getAddress().getAddress().getHostAddress(), "must bind 127.0.0.1");

                // Verify jdk/sun.net.httpserver properties set safely before HttpServer.create
                assertEquals("32", System.getProperty("jdk.httpserver.maxConnections"), "maxConnections");
                assertEquals("5", System.getProperty("sun.net.httpserver.idleInterval"), "idleInterval");
                assertEquals("16", System.getProperty("sun.net.httpserver.maxIdleConnections"), "maxIdleConnections");
                assertEquals("5", System.getProperty("sun.net.httpserver.maxReqTime"), "maxReqTime");
                assertEquals("40", System.getProperty("sun.net.httpserver.maxRspTime"), "maxRspTime");
                assertEquals("32", System.getProperty("sun.net.httpserver.maxReqHeaders"), "maxReqHeaders");
                assertEquals("8192", System.getProperty("sun.net.httpserver.maxReqHeaderSize"), "maxReqHeaderSize");
                assertEquals("0", System.getProperty("sun.net.httpserver.drainAmount"), "drainAmount");

                // 1. Missing HMAC headers -> 401
                HttpResult missingAuth = sendRaw(port, "GET", "/status",
                        mapOf("Host", "127.0.0.1:" + port), new byte[0]);
                assertEquals(401, missingAuth.status, "missing HMAC must return 401");

                // 2. Valid signed GET /status -> 200 + security headers
                String tsNow = String.valueOf(fixedNow.getEpochSecond());
                String nonce1 = "nonce-" + randomHex(12);
                HttpResult okStatus = sendSigned(port, validSecret, "GET", "/status",
                        "127.0.0.1:" + port, tsNow, nonce1, new byte[0], null);
                assertEquals(200, okStatus.status, "valid GET /status must return 200");
                assertTrue(okStatus.body.contains("\"action\":\"STATUS\""), "status body action");
                assertEquals("no-store", okStatus.headers.get("cache-control"), "Cache-Control");
                assertEquals("nosniff", okStatus.headers.get("x-content-type-options"), "X-Content-Type-Options");
                assertEquals("DENY", okStatus.headers.get("x-frame-options"), "X-Frame-Options");

                // 3. Valid Host: localhost:<port> -> 200
                HttpResult okLocalhost = sendSigned(port, validSecret, "GET", "/status",
                        "localhost:" + port, tsNow, "nonce-" + randomHex(12), new byte[0], null);
                assertEquals(200, okLocalhost.status, "localhost:<port> must return 200");

                // 4. Nonce replay -> 401
                HttpResult replay = sendSigned(port, validSecret, "GET", "/status",
                        "127.0.0.1:" + port, tsNow, nonce1, new byte[0], null);
                assertEquals(401, replay.status, "replayed nonce must return 401");
                assertTrue(replay.body.contains("nonce_replayed"), "replay error code");

                // 5. Bad HMAC signature -> 401 AND does NOT poison replay cache!
                String poisonNonce = "poison-" + randomHex(12);
                String realSig = LocalControlServer.signRequest(
                        validSecret, "GET", "/status", tsNow, poisonNonce, new byte[0]);
                String flippedSig = flipLastHexNibble(realSig);
                Map<String, String> badSigHeaders = new LinkedHashMap<>();
                badSigHeaders.put("Host", "127.0.0.1:" + port);
                badSigHeaders.put(LocalControlServer.HEADER_TIMESTAMP, tsNow);
                badSigHeaders.put(LocalControlServer.HEADER_NONCE, poisonNonce);
                badSigHeaders.put(LocalControlServer.HEADER_SIGNATURE, flippedSig);
                assertEquals(401, sendRaw(port, "GET", "/status", badSigHeaders, new byte[0]).status,
                        "1-bit flipped HMAC must return 401");

                // Uppercase hex signature must also be rejected (canonical lowercase required)
                badSigHeaders.put(LocalControlServer.HEADER_SIGNATURE, realSig.toUpperCase(Locale.ROOT));
                assertEquals(401, sendRaw(port, "GET", "/status", badSigHeaders, new byte[0]).status,
                        "uppercase HMAC must return 401");

                // Same nonce with valid signature MUST still succeed (no cache poisoning!)
                HttpResult afterPoison = sendSigned(port, validSecret, "GET", "/status",
                        "127.0.0.1:" + port, tsNow, poisonNonce, new byte[0], null);
                assertEquals(200, afterPoison.status, "invalid sig must not poison nonce cache");

                // 6. Expired timestamps (-31s and +31s -> 401; -30s and +30s -> 200)
                String expiredPast = String.valueOf(fixedNow.getEpochSecond() - 31L);
                String expiredFuture = String.valueOf(fixedNow.getEpochSecond() + 31L);
                assertEquals(401, sendSigned(port, validSecret, "GET", "/status",
                        "127.0.0.1:" + port, expiredPast, "exp1-" + randomHex(12), new byte[0], null).status,
                        "past -31s timestamp must return 401");
                assertEquals(401, sendSigned(port, validSecret, "GET", "/status",
                        "127.0.0.1:" + port, expiredFuture, "exp2-" + randomHex(12), new byte[0], null).status,
                        "future +31s timestamp must return 401");
                String edgePast = String.valueOf(fixedNow.getEpochSecond() - 30L);
                assertEquals(200, sendSigned(port, validSecret, "GET", "/status",
                        "127.0.0.1:" + port, edgePast, "edge-" + randomHex(12), new byte[0], null).status,
                        "boundary -30s timestamp must return 200");

                // 7. Invalid nonce format -> 401
                assertEquals(401, sendSigned(port, validSecret, "GET", "/status",
                        "127.0.0.1:" + port, tsNow, "short", new byte[0], null).status,
                        "short nonce must return 401");
                assertEquals(401, sendSigned(port, validSecret, "GET", "/status",
                        "127.0.0.1:" + port, tsNow, "bad/nonce/characters/1234", new byte[0], null).status,
                        "slash nonce must return 401");

                // 8. Origin header present -> 403 (even with valid HMAC)
                for (String origin : new String[]{"http://evil.example", "http://127.0.0.1:" + port, "null"}) {
                    Map<String, String> extra = mapOf("Origin", origin);
                    HttpResult res = sendSigned(port, validSecret, "GET", "/status",
                            "127.0.0.1:" + port, tsNow, "orig-" + randomHex(12), new byte[0], extra);
                    assertEquals(403, res.status, "Origin header '" + origin + "' must return 403");
                }

                // 9. DNS rebinding / bad Host header -> 403
                for (String badHost : new String[]{
                        "evil.example:" + port,
                        "localhost.evil:" + port,
                        "127.0.0.1:" + (port == 25590 ? 25591 : 25590),
                        "127.0.0.1",
                        "localhost.",
                        "[::1]:" + port
                }) {
                    HttpResult res = sendSigned(port, validSecret, "GET", "/status",
                            badHost, tsNow, "host-" + randomHex(12), new byte[0], null);
                    assertEquals(403, res.status, "bad Host '" + badHost + "' must return 403");
                }

                // 10. Request body > 16 KiB -> 413 (declared Content-Length AND chunked)
                byte[] oversized = new byte[LocalControlServer.MAX_BODY_BYTES + 1];
                Arrays.fill(oversized, (byte) 'a');
                HttpResult tooBig = sendSigned(port, validSecret, "POST", "/load-world",
                        "127.0.0.1:" + port, tsNow, "big1-" + randomHex(12), oversized,
                        mapOf("Content-Type", "application/json"));
                assertEquals(413, tooBig.status, "oversized Content-Length body must return 413");

                HttpResult unauthChunked = sendRawChunked(port, "POST", "/load-world",
                        "127.0.0.1:" + port, null, oversized);
                assertEquals(401, unauthChunked.status,
                        "unauthenticated oversized chunked body must fail 401 before body read");

                String chunkNonce = "bigc-" + randomHex(12);
                String chunkSig = LocalControlServer.signRequest(
                        validSecret, "POST", "/load-world", tsNow, chunkNonce, oversized);
                Map<String, String> chunkAuthHeaders = new LinkedHashMap<>();
                chunkAuthHeaders.put(LocalControlServer.HEADER_TIMESTAMP, tsNow);
                chunkAuthHeaders.put(LocalControlServer.HEADER_NONCE, chunkNonce);
                chunkAuthHeaders.put(LocalControlServer.HEADER_SIGNATURE, chunkSig);
                HttpResult tooBigChunked = sendRawChunked(port, "POST", "/load-world",
                        "127.0.0.1:" + port, chunkAuthHeaders, oversized);
                assertEquals(413, tooBigChunked.status, "authenticated oversized chunked body must return 413");

                // 11. Valid POST endpoints + dummy void world unload refusal
                byte[] loadBody = "{\"world_name\":\"survival_main\",\"sync_playerdata\":true}"
                        .getBytes(StandardCharsets.UTF_8);
                HttpResult loadRes = sendSigned(port, validSecret, "POST", "/load-world",
                        "127.0.0.1:" + port, tsNow, "load-" + randomHex(12), loadBody,
                        mapOf("Content-Type", "application/json; charset=utf-8"));
                assertEquals(200, loadRes.status, "POST /load-world must return 200");
                assertTrue(loadRes.body.contains("\"world_name\":\"survival_main\""), "load-world echo");

                for (String dummyTarget : new String[]{"world", "WORLD", "world_nether", "world_the_end"}) {
                    byte[] unloadDummy = ("{\"world_name\":\"" + dummyTarget + "\",\"save\":false}")
                            .getBytes(StandardCharsets.UTF_8);
                    HttpResult unloadRes = sendSigned(port, validSecret, "POST", "/unload-world",
                            "127.0.0.1:" + port, tsNow, "dum-" + randomHex(12), unloadDummy,
                            mapOf("Content-Type", "application/json"));
                    assertEquals(400, unloadRes.status, "unloading dummy '" + dummyTarget + "' must return 400");
                    assertTrue(unloadRes.body.contains("dummy_world_protected"), "dummy error code");
                }

                // 12. Valid unload of non-dummy world -> 200
                byte[] unloadSurvival = "{\"world_name\":\"survival_main\",\"save\":true}"
                        .getBytes(StandardCharsets.UTF_8);
                assertEquals(200, sendSigned(port, validSecret, "POST", "/unload-world",
                        "127.0.0.1:" + port, tsNow, "unl-" + randomHex(12), unloadSurvival,
                        mapOf("Content-Type", "application/json")).status, "valid unload must return 200");

                // 13. Empty POST /save-flush -> 200
                assertEquals(200, sendSigned(port, validSecret, "POST", "/save-flush",
                        "127.0.0.1:" + port, tsNow, "sav-" + randomHex(12), new byte[0], null).status,
                        "empty POST /save-flush must return 200");

                // 14. Route / method / Content-Type / query / JSON edge guards
                assertEquals(405, sendSigned(port, validSecret, "GET", "/load-world",
                        "127.0.0.1:" + port, tsNow, "mth-" + randomHex(12), new byte[0], null).status,
                        "wrong method must return 405");
                assertEquals(404, sendSigned(port, validSecret, "POST", "/exec",
                        "127.0.0.1:" + port, tsNow, "nf-" + randomHex(12), new byte[0], null).status,
                        "unknown route must return 404");
                assertEquals(415, sendSigned(port, validSecret, "POST", "/load-world",
                        "127.0.0.1:" + port, tsNow, "ct-" + randomHex(12), loadBody,
                        mapOf("Content-Type", "text/plain")).status, "non-JSON Content-Type must return 415");
                assertEquals(400, sendSigned(port, validSecret, "GET", "/status",
                        "127.0.0.1:" + port, tsNow, "qry-" + randomHex(12), new byte[0], null, "?token=leak").status,
                        "query string must return 400");

                for (String badJson : new String[]{
                        "{\"a\":{\"nested\":\"no\"}}",
                        "{\"a\":[1,2]}",
                        "{\"a\":123}",
                        "{\"a\":\"x\",\"a\":\"y\"}",
                        "{\"a\":\"bad\\u0000null\"}",
                        "{\"a\":\"ok\"} trailing"
                }) {
                    byte[] jb = badJson.getBytes(StandardCharsets.UTF_8);
                    HttpResult jr = sendSigned(port, validSecret, "POST", "/load-world",
                            "127.0.0.1:" + port, tsNow, "js-" + randomHex(12), jb,
                            mapOf("Content-Type", "application/json"));
                    assertEquals(400, jr.status, "bad JSON must return 400: " + badJson);
                }
            } finally {
                server.stop(0);
            }
        });

        run("world_name_validation_and_dummy_guard", () -> {
            assertEquals("survival_1.21-main", PathGuards.validateWorldName("survival_1.21-main"), "valid name");
            for (String bad : new String[]{
                    null, "", ".", "..", "-leading", "a/b", "a\\b", "bad name", "bad\u0000name",
                    "bad\nname", "w".repeat(65), "semi;colon", "dollar$name"
            }) {
                expectThrows(IllegalArgumentException.class, () -> PathGuards.validateWorldName(bad));
            }
            expectThrows(IllegalArgumentException.class, () -> PathGuards.assertNotDummyWorld("world", "world"));
            expectThrows(IllegalArgumentException.class, () -> PathGuards.assertNotDummyWorld("world_nether", "world"));
            expectThrows(IllegalArgumentException.class, () -> PathGuards.assertNotDummyWorld("world_the_end", "world"));
            PathGuards.assertNotDummyWorld("world2", "world");
        });

        run("path_guards_sibling_prefix_and_symlink_escape", () -> {
            Path base = Files.createTempDirectory("ph-path-test-");
            try {
                Path allowedRoot = Files.createDirectory(base.resolve("worlds"));
                Path siblingEvil = Files.createDirectory(base.resolve("worlds_evil"));
                Path validWorld = Files.createDirectory(allowedRoot.resolve("survival"));
                Path validNested = Files.createDirectory(validWorld.resolve("playerdata"));

                // Valid paths resolve cleanly
                assertEquals(validWorld.toRealPath(),
                        PathGuards.resolveSafeDirectory(allowedRoot, "survival"), "valid child");
                assertEquals(validNested.toRealPath(),
                        PathGuards.resolveSafeDirectory(allowedRoot, "survival/playerdata"), "valid nested");

                // Sibling-prefix traversal attack (catches String.startsWith bug!)
                expectThrows(IllegalArgumentException.class, () ->
                        PathGuards.resolveSafeDirectory(allowedRoot, "../worlds_evil"));
                expectThrows(IllegalArgumentException.class, () ->
                        PathGuards.resolveSafeDirectory(allowedRoot, "survival/../../worlds_evil"));

                // Root self-reference rejected
                expectThrows(IllegalArgumentException.class, () ->
                        PathGuards.resolveSafeDirectory(allowedRoot, "."));
                expectThrows(IllegalArgumentException.class, () ->
                        PathGuards.resolveSafeDirectory(allowedRoot, ""));
                expectThrows(IllegalArgumentException.class, () ->
                        PathGuards.resolveSafeDirectory(allowedRoot, "/"));

                // Null bytes, absolute paths, backslashes, Windows drives rejected
                expectThrows(IllegalArgumentException.class, () ->
                        PathGuards.resolveSafeDirectory(allowedRoot, "survival\u0000evil"));
                expectThrows(IllegalArgumentException.class, () ->
                        PathGuards.resolveSafeDirectory(allowedRoot, "/etc"));
                expectThrows(IllegalArgumentException.class, () ->
                        PathGuards.resolveSafeDirectory(allowedRoot, "survival\\playerdata"));
                expectThrows(IllegalArgumentException.class, () ->
                        PathGuards.resolveSafeDirectory(allowedRoot, "C:/worlds/survival"));
                expectThrows(IllegalArgumentException.class, () ->
                        PathGuards.resolveSafeDirectory(allowedRoot, "D:survival"));

                // Direct symlink escaping to sibling-prefix directory
                Files.createSymbolicLink(allowedRoot.resolve("escape_link"), siblingEvil);
                expectThrows(SecurityException.class, () ->
                        PathGuards.resolveSafeDirectory(allowedRoot, "escape_link"));

                // Intermediate segment symlink escaping to sibling directory
                Path nestedSub = Files.createDirectory(siblingEvil.resolve("playerdata"));
                assertTrue(Files.isDirectory(nestedSub), "nested sub created");
                expectThrows(SecurityException.class, () ->
                        PathGuards.resolveSafeDirectory(allowedRoot, "escape_link/playerdata"));

                // Symlink staying inside allowedRoot is ALSO rejected (NOFOLLOW_LINKS)
                Files.createSymbolicLink(allowedRoot.resolve("internal_link"), validWorld);
                expectThrows(SecurityException.class, () ->
                        PathGuards.resolveSafeDirectory(allowedRoot, "internal_link"));

                // Symlinked allowedRoot rejected
                Path rootLink = base.resolve("worlds_link");
                Files.createSymbolicLink(rootLink, allowedRoot);
                expectThrows(SecurityException.class, () ->
                        PathGuards.resolveSafeDirectory(rootLink, "survival"));
            } finally {
                deleteRecursive(base);
            }
        });

        run("safe_copy_playerdata_uuid_filter_symlink_and_atomic_move", () -> {
            Path base = Files.createTempDirectory("ph-pd-test-");
            try {
                Path src = Files.createDirectory(base.resolve("src_pd"));
                Path dst = Files.createDirectory(base.resolve("dst_pd"));
                Path outside = Files.writeString(base.resolve("secret.txt"), "top-secret", StandardCharsets.UTF_8);

                String uuid1 = UUID.randomUUID().toString().toLowerCase(Locale.ROOT);
                String uuid2 = UUID.randomUUID().toString().toLowerCase(Locale.ROOT);
                String uuid3 = UUID.randomUUID().toString().toLowerCase(Locale.ROOT);
                while (uuid3.equals(uuid1) || uuid3.equals(uuid2)) {
                    uuid3 = UUID.randomUUID().toString().toLowerCase(Locale.ROOT);
                }
                byte[] payload1 = "nbt-player-1-data-v2".getBytes(StandardCharsets.UTF_8);
                byte[] payload2 = "nbt-player-2-old".getBytes(StandardCharsets.UTF_8);

                Files.write(src.resolve(uuid1 + ".dat"), payload1);
                Files.write(src.resolve(uuid2 + ".dat_old"), payload2);
                // Pre-existing target file should be atomically overwritten
                Files.writeString(dst.resolve(uuid1 + ".dat"), "stale-data", StandardCharsets.UTF_8);

                // Non-UUID files MUST be skipped cleanly (distinct uuid3 avoids NTFS case collision)
                Files.writeString(src.resolve("level.dat"), "skip", StandardCharsets.UTF_8);
                Files.writeString(src.resolve(uuid3.toUpperCase(Locale.ROOT) + ".dat"), "skip-upper", StandardCharsets.UTF_8);
                Files.writeString(src.resolve("evil.yml"), "skip", StandardCharsets.UTF_8);
                Files.writeString(src.resolve(".hidden.dat"), "skip", StandardCharsets.UTF_8);

                PathGuards.CopyResult res = PathGuards.safeCopyPlayerData(src, dst);
                assertEquals(2, res.copied(), "copied count");
                assertEquals(4, res.skipped(), "skipped count");
                assertEquals((long) (payload1.length + payload2.length), res.totalBytes(), "total bytes");
                assertTrue(Arrays.equals(payload1, Files.readAllBytes(dst.resolve(uuid1 + ".dat"))), "uuid1 bytes");
                assertTrue(Arrays.equals(payload2, Files.readAllBytes(dst.resolve(uuid2 + ".dat_old"))), "uuid2 bytes");
                assertTrue(!Files.exists(dst.resolve("level.dat")), "level.dat must not be copied");
                assertTrue(!Files.exists(dst.resolve("evil.yml")), "evil.yml must not be copied");

                // Self-copy rejected
                expectThrows(IllegalArgumentException.class, () -> PathGuards.safeCopyPlayerData(src, src));

                // UUID-named symlink in source rejected
                String uuidSym = UUID.randomUUID().toString().toLowerCase(Locale.ROOT);
                Path symInSrc = Files.createSymbolicLink(src.resolve(uuidSym + ".dat"), outside);
                expectThrows(SecurityException.class, () -> PathGuards.safeCopyPlayerData(src, dst));
                Files.delete(symInSrc);

                // UUID-named symlink in destination rejected (prevents clobbering arbitrary file)
                Path dstSym = Files.createSymbolicLink(dst.resolve(uuidSym + ".dat"), outside);
                Files.writeString(src.resolve(uuidSym + ".dat"), "overwrite-attempt", StandardCharsets.UTF_8);
                expectThrows(SecurityException.class, () -> PathGuards.safeCopyPlayerData(src, dst));
                assertEquals("top-secret", Files.readString(outside, StandardCharsets.UTF_8), "outside intact");
                Files.delete(dstSym);
                Files.delete(src.resolve(uuidSym + ".dat"));

                // Oversized playerdata file rejected (using package-private helper to test quickly + 16 MiB constant)
                assertEquals(16L * 1024L * 1024L, PathGuards.MAX_PLAYERDATA_FILE_BYTES, "16 MiB cap");
                assertEquals(10_000, PathGuards.MAX_PLAYERDATA_FILE_COUNT, "10000 count cap");
                expectThrows(IOException.class, () -> PathGuards.safeCopyPlayerData(src, dst, 8L, 100));
                expectThrows(IOException.class, () -> PathGuards.safeCopyPlayerData(src, dst, 1024L, 1));

                // Symlinked directory rejected
                Path srcLink = Files.createSymbolicLink(base.resolve("src_link"), src);
                expectThrows(SecurityException.class, () -> PathGuards.safeCopyPlayerData(srcLink, dst));
            } finally {
                deleteRecursive(base);
            }
        });

        run("http_server_max_rsp_time_follows_sync_timeout", () -> {
            assertEquals(40L, LocalControlServer.computeMaxRspTimeSeconds(5L), "5s -> 40s floor");
            assertEquals(40L, LocalControlServer.computeMaxRspTimeSeconds(30L), "30s -> 40s");
            assertEquals(70L, LocalControlServer.computeMaxRspTimeSeconds(60L), "60s -> 70s");
            assertEquals(130L, LocalControlServer.computeMaxRspTimeSeconds(120L), "120s -> 130s");

            String prev = System.getProperty("sun.net.httpserver.maxRspTime");
            try {
                System.setProperty("sun.net.httpserver.maxRspTime", "5");
                LocalControlServer srv = new LocalControlServer(
                        0, validSecret, (a, p) -> Response.okJson("{}"), Clock.systemUTC(), 120L);
                try {
                    assertEquals("130", System.getProperty("sun.net.httpserver.maxRspTime"),
                            "maxRspTime raised to syncTimeoutSeconds + 10");
                } finally {
                    srv.stop(0);
                }

                // Preserve higher explicit operator override
                System.setProperty("sun.net.httpserver.maxRspTime", "240");
                LocalControlServer.applyHttpServerHardeningProperties(60L);
                assertEquals("240", System.getProperty("sun.net.httpserver.maxRspTime"),
                        "higher operator override preserved");

                // Invalid non-negative check
                expectThrows(IllegalArgumentException.class, () ->
                        new LocalControlServer(0, validSecret, (a, p) -> Response.okJson("{}"), -5L));
            } finally {
                if (prev != null) {
                    System.setProperty("sun.net.httpserver.maxRspTime", prev);
                } else {
                    System.clearProperty("sun.net.httpserver.maxRspTime");
                }
            }
        });

        run("header_validation_before_slow_post_body", () -> {
            Instant fixedNow = Instant.ofEpochSecond(1_796_726_400L);
            Clock fixedClock = Clock.fixed(fixedNow, ZoneOffset.UTC);
            String tsNow = String.valueOf(fixedNow.getEpochSecond());
            LocalControlServer server = new LocalControlServer(
                    0, validSecret, (a, p) -> Response.okJson("{\"ok\":true}"), fixedClock);
            server.start();
            List<Socket> heldSockets = new ArrayList<>();
            try {
                int port = server.getPort();
                // Open 6 (> MAX_CONCURRENT_REQUESTS=4) unauthenticated slow-POST sockets that declare
                // Content-Length: 4096 and NEVER send body bytes. All must be rejected immediately
                // without calling readBoundedBody() or stalling the 4 worker threads.
                for (int i = 0; i < 6; i++) {
                    Socket s = new Socket("127.0.0.1", port);
                    s.setSoTimeout(1500);
                    heldSockets.add(s);
                    String head = "POST /load-world HTTP/1.1\r\n"
                            + "Host: 127.0.0.1:" + port + "\r\n"
                            + "Content-Type: application/json\r\n"
                            + "Content-Length: 4096\r\n"
                            + "Connection: close\r\n\r\n";
                    OutputStream out = s.getOutputStream();
                    out.write(head.getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    HttpResult res = readHttpResponse(s.getInputStream());
                    assertEquals(401, res.status, "slow unauth POST #" + i + " rejected before body read");
                }

                // Malformed auth headers, expired timestamp, bad route/method, empty/disallowed query,
                // Origin, and bad Host must ALL fail immediately without sending body bytes.
                assertEquals(401, sendSlowHeadersOnly(port, "POST", "/load-world",
                        "127.0.0.1:" + port, Map.of(
                                LocalControlServer.HEADER_TIMESTAMP, tsNow,
                                LocalControlServer.HEADER_NONCE, "short",
                                LocalControlServer.HEADER_SIGNATURE, "0".repeat(64)
                        ), 4096).status, "slow POST bad nonce -> 401");
                assertEquals(401, sendSlowHeadersOnly(port, "POST", "/load-world",
                        "127.0.0.1:" + port, Map.of(
                                LocalControlServer.HEADER_TIMESTAMP, String.valueOf(fixedNow.getEpochSecond() - 60),
                                LocalControlServer.HEADER_NONCE, "slow-" + randomHex(12),
                                LocalControlServer.HEADER_SIGNATURE, "0".repeat(64)
                        ), 4096).status, "slow POST expired ts -> 401");
                assertEquals(401, sendSlowHeadersOnly(port, "POST", "/load-world",
                        "127.0.0.1:" + port, Map.of(
                                LocalControlServer.HEADER_TIMESTAMP, tsNow,
                                LocalControlServer.HEADER_NONCE, "slow-" + randomHex(12),
                                LocalControlServer.HEADER_SIGNATURE, "not-hex"
                        ), 4096).status, "slow POST bad sig format -> 401");
                assertEquals(404, sendSlowHeadersOnly(port, "POST", "/unknown",
                        "127.0.0.1:" + port, Map.of(), 4096).status, "slow POST unknown route -> 404");
                assertEquals(405, sendSlowHeadersOnly(port, "GET", "/load-world",
                        "127.0.0.1:" + port, Map.of(), 4096).status, "slow GET on POST route -> 405");
                assertEquals(400, sendSlowHeadersOnly(port, "POST", "/load-world?",
                        "127.0.0.1:" + port, Map.of(), 4096).status, "slow POST empty query -> 400");
                assertEquals(400, sendSlowHeadersOnly(port, "POST", "/load-world?x=1",
                        "127.0.0.1:" + port, Map.of(), 4096).status, "slow POST query string -> 400");
                assertEquals(403, sendSlowHeadersOnly(port, "POST", "/load-world",
                        "127.0.0.1:" + port, Map.of("Origin", "http://evil.example"), 4096).status,
                        "slow POST Origin -> 403");
                assertEquals(403, sendSlowHeadersOnly(port, "POST", "/load-world",
                        "evil.example:" + port, Map.of(), 4096).status, "slow POST bad Host -> 403");

                // Legitimate authenticated request immediately succeeds (workers were not held).
                HttpResult ok = sendSigned(port, validSecret, "GET", "/status",
                        "127.0.0.1:" + port, tsNow, "ok-" + randomHex(12), new byte[0], null);
                assertEquals(200, ok.status, "legitimate GET /status succeeds after slow-POST flood");
            } finally {
                for (Socket s : heldSockets) {
                    try {
                        s.close();
                    } catch (IOException ignored) {
                    }
                }
                server.stop(0);
            }
        });

        run("nonce_cache_saturation_fails_closed_503_without_eviction", () -> {
            assertEquals(2048, LocalControlServer.MAX_NONCE_CACHE_SIZE, "default max nonce cache size");
            MutableClock clock = new MutableClock(Instant.ofEpochSecond(1_800_000_000L));
            LocalControlServer server = new LocalControlServer(
                    0, validSecret, (a, p) -> Response.okJson("{\"ok\":true}"),
                    clock, LocalControlServer.DEFAULT_SYNC_TIMEOUT_SECONDS, 4);
            server.start();
            try {
                int port = server.getPort();
                String ts0 = String.valueOf(clock.instant().getEpochSecond());
                List<String> used = new ArrayList<>();
                for (int i = 0; i < 4; i++) {
                    String n = "sat-" + i + "-" + randomHex(10);
                    used.add(n);
                    HttpResult res = sendSigned(port, validSecret, "GET", "/status",
                            "127.0.0.1:" + port, ts0, n, new byte[0], null);
                    assertEquals(200, res.status, "fill nonce #" + i);
                }

                // 5th fresh authenticated nonce while all 4 are unexpired MUST fail closed with 503.
                String overflowNonce = "sat-overflow-" + randomHex(10);
                HttpResult satRes = sendSigned(port, validSecret, "GET", "/status",
                        "127.0.0.1:" + port, ts0, overflowNonce, new byte[0], null);
                assertEquals(503, satRes.status, "saturated nonce cache must return 503");
                assertTrue(satRes.body.contains("nonce_cache_full"), "503 error code nonce_cache_full");

                // Oldest active nonce MUST NOT have been evicted (replay still rejected with 401).
                HttpResult replayOldest = sendSigned(port, validSecret, "GET", "/status",
                        "127.0.0.1:" + port, ts0, used.get(0), new byte[0], null);
                assertEquals(401, replayOldest.status, "oldest unexpired nonce must remain protected");
                assertTrue(replayOldest.body.contains("nonce_replayed"), "replay error code");

                // Advance clock past NONCE_TTL_SECONDS (60s): expired nonces prune and overflowNonce works.
                clock.set(Instant.ofEpochSecond(1_800_000_061L));
                String ts1 = String.valueOf(clock.instant().getEpochSecond());
                HttpResult recovered = sendSigned(port, validSecret, "GET", "/status",
                        "127.0.0.1:" + port, ts1, overflowNonce, new byte[0], null);
                assertEquals(200, recovered.status, "nonce cache recovers after TTL expiry");
            } finally {
                server.stop(0);
            }
        });

        run("nonce_cache_backward_clock_skew_pruning", () -> {
            MutableClock clock = new MutableClock(Instant.ofEpochSecond(1_800_000_000L));
            LocalControlServer server = new LocalControlServer(
                    0, validSecret, (a, p) -> Response.okJson("{\"ok\":true}"),
                    clock, LocalControlServer.DEFAULT_SYNC_TIMEOUT_SECONDS, 3);
            server.start();
            try {
                int port = server.getPort();
                String nonceA = "ntp-a-" + randomHex(10);
                String nonceB = "ntp-b-" + randomHex(10);
                String nonceC = "ntp-c-" + randomHex(10);
                String nonceD = "ntp-d-" + randomHex(10);

                // Record A at t=0, B at t=+10
                assertEquals(200, sendSigned(port, validSecret, "GET", "/status",
                        "127.0.0.1:" + port, "1800000000", nonceA, new byte[0], null).status, "nonceA");
                clock.set(Instant.ofEpochSecond(1_800_000_010L));
                assertEquals(200, sendSigned(port, validSecret, "GET", "/status",
                        "127.0.0.1:" + port, "1800000010", nonceB, new byte[0], null).status, "nonceB");

                // Simulate backward NTP clock jump to t=-100; record C (inserted AFTER higher-ts A & B).
                clock.set(Instant.ofEpochSecond(1_799_999_900L));
                assertEquals(200, sendSigned(port, validSecret, "GET", "/status",
                        "127.0.0.1:" + port, "1799999900", nonceC, new byte[0], null).status, "nonceC");

                // At t=-50 (C age 50s <= 60s), cache is still full (3/3) -> 503.
                clock.set(Instant.ofEpochSecond(1_799_999_950L));
                assertEquals(503, sendSigned(port, validSecret, "GET", "/status",
                        "127.0.0.1:" + port, "1799999950", nonceD, new byte[0], null).status,
                        "full before C expires");

                // At t=-39 (cutoff = -99): A (0) and B (+10) are >= cutoff, while C (-100) is expired
                // AFTER A and B in insertion order. Without monotonic early break, C MUST be pruned!
                clock.set(Instant.ofEpochSecond(1_799_999_961L));
                assertEquals(200, sendSigned(port, validSecret, "GET", "/status",
                        "127.0.0.1:" + port, "1799999961", nonceD, new byte[0], null).status,
                        "C pruned despite earlier higher-timestamp entries A & B");

                // Stepping forward to t=+5: A must still be retained and rejected on replay.
                clock.set(Instant.ofEpochSecond(1_800_000_005L));
                assertEquals(401, sendSigned(port, validSecret, "GET", "/status",
                        "127.0.0.1:" + port, "1800000000", nonceA, new byte[0], null).status,
                        "nonceA still retained across backward/forward skew");
            } finally {
                server.stop(0);
            }
        });

        run("stop_waits_for_inflight_request_before_zeroing_secret", () -> {
            Instant fixedNow = Instant.ofEpochSecond(1_796_726_400L);
            Clock fixedClock = Clock.fixed(fixedNow, ZoneOffset.UTC);
            CountDownLatch entered = new CountDownLatch(1);
            LocalControlServer server = new LocalControlServer(0, validSecret, (a, p) -> {
                entered.countDown();
                try {
                    Thread.sleep(150L);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return Response.okJson("{\"ok\":true,\"done\":true}");
            }, fixedClock);
            server.start();
            int port = server.getPort();
            String tsNow = String.valueOf(fixedNow.getEpochSecond());
            AtomicReference<HttpResult> resultRef = new AtomicReference<>();
            AtomicReference<Throwable> errRef = new AtomicReference<>();
            Thread client = new Thread(() -> {
                try {
                    resultRef.set(sendSigned(port, validSecret, "GET", "/status",
                            "127.0.0.1:" + port, tsNow, "stop-" + randomHex(12), new byte[0], null));
                } catch (Throwable t) {
                    errRef.set(t);
                }
            });
            client.start();
            assertTrue(entered.await(3, TimeUnit.SECONDS), "handler entered");
            server.stop(1);
            client.join(3000);
            assertTrue(errRef.get() == null, "in-flight request error: " + errRef.get());
            assertTrue(resultRef.get() != null, "in-flight request returned response");
            assertEquals(200, resultRef.get().status, "in-flight authenticated request completed cleanly");
        });

        run("path_guards_windows_dos_names_trailing_dot_space_and_depth_cap", () -> {
            // Trailing dot and space rejected in world names and path segments
            for (String badWorld : new String[]{
                    "world.", "world..", "CON", "con", "PRN", "aux", "NUL", "nul.dat",
                    "COM1", "com9", "LPT1", "lpt9.world"
            }) {
                expectThrows(IllegalArgumentException.class, () -> PathGuards.validateWorldName(badWorld));
            }
            for (String okWorld : new String[]{"console", "nullify", "com0", "com10", "lpt0", "lpt10", "world.1"}) {
                assertEquals(okWorld, PathGuards.validateWorldName(okWorld), "valid lookalike world: " + okWorld);
            }

            // All Windows reserved DOS device names (bare, lowercase, with extensions, nested)
            for (String dev : new String[]{
                    "CON", "PRN", "AUX", "NUL",
                    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
                    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
            }) {
                expectThrows(IllegalArgumentException.class, () -> PathGuards.splitSafeRelativePath(dev));
                expectThrows(IllegalArgumentException.class,
                        () -> PathGuards.splitSafeRelativePath(dev.toLowerCase(Locale.ROOT)));
                expectThrows(IllegalArgumentException.class,
                        () -> PathGuards.splitSafeRelativePath("sub/" + dev + ".txt"));
                expectThrows(IllegalArgumentException.class,
                        () -> PathGuards.splitSafeRelativePath(dev.toLowerCase(Locale.ROOT) + ".tar.gz"));
                expectThrows(IllegalArgumentException.class,
                        () -> PathGuards.splitSafeRelativePath(dev + " .txt"));
            }

            // Trailing dot or space in leaf or intermediate segments
            for (String badSeg : new String[]{
                    "survival.", "survival...", "dir./child", "dir /child", "a/b /c", "a/b./c"
            }) {
                expectThrows(IllegalArgumentException.class, () -> PathGuards.splitSafeRelativePath(badSeg));
            }

            // Valid lookalikes accepted
            assertEquals(List.of("console", "com10", "lpt0", "nullify.1"),
                    PathGuards.splitSafeRelativePath("console/com10/lpt0/nullify.1"), "valid lookalike segments");

            // Depth cap: 16 allowed, 17 rejected
            assertEquals(16, PathGuards.MAX_RELATIVE_PATH_DEPTH, "depth cap constant");
            String depth16 = String.join("/", java.util.Collections.nCopies(16, "d"));
            String depth17 = String.join("/", java.util.Collections.nCopies(17, "d"));
            assertEquals(16, PathGuards.splitSafeRelativePath(depth16).size(), "depth 16 accepted");
            expectThrows(IllegalArgumentException.class, () -> PathGuards.splitSafeRelativePath(depth17));
        });

        run("safe_copy_playerdata_cumulative_byte_cap", () -> {
            assertEquals(256L * 1024L * 1024L, PathGuards.MAX_PLAYERDATA_TOTAL_BYTES, "256 MiB cumulative cap");
            Path base = Files.createTempDirectory("ph-pd-cap-");
            try {
                Path src = Files.createDirectory(base.resolve("src"));
                Path dst = Files.createDirectory(base.resolve("dst"));
                byte[] chunk = new byte[100];
                Arrays.fill(chunk, (byte) 0x42);
                for (int i = 0; i < 3; i++) {
                    String u = UUID.randomUUID().toString().toLowerCase(Locale.ROOT);
                    Files.write(src.resolve(u + ".dat"), chunk);
                }

                // Each file (100 B) <= maxFileBytes (200 B), count (3) <= maxFileCount (10),
                // but cumulative size (300 B) > maxTotalBytes (250 B) -> must throw IOException.
                expectThrows(IOException.class, () -> PathGuards.safeCopyPlayerData(src, dst, 200L, 10, 250L));
                try (var list = Files.list(dst)) {
                    boolean hasTemp = list.anyMatch(p -> p.getFileName().toString().startsWith(".ph-pd-"));
                    assertTrue(!hasTemp, "no stray temp files left after cumulative cap failure");
                }

                // Exact boundary (300 B) succeeds cleanly.
                Path dstExact = Files.createDirectory(base.resolve("dst_exact"));
                PathGuards.CopyResult ok = PathGuards.safeCopyPlayerData(src, dstExact, 200L, 10, 300L);
                assertEquals(3, ok.copied(), "exact boundary copied count");
                assertEquals(300L, ok.totalBytes(), "exact boundary total bytes");
            } finally {
                deleteRecursive(base);
            }
        });

        run("standby_idle_login_guard_present", () -> {
            Path candidateA = Path.of("src/main/java/io/peerhost/standby/PeerHostStandbyPlugin.java");
            Path candidateB = Path.of(
                    "plugins/peerhost-standby/src/main/java/io/peerhost/standby/PeerHostStandbyPlugin.java");
            Path pluginSrc = Files.isRegularFile(candidateA)
                    ? candidateA
                    : (Files.isRegularFile(candidateB) ? candidateB : null);
            assertTrue(pluginSrc != null, "PeerHostStandbyPlugin.java source must be locatable");
            String source = Files.readString(pluginSrc, StandardCharsets.UTF_8);
            assertTrue(source.contains("import org.bukkit.event.player.PlayerLoginEvent;"),
                    "must import PlayerLoginEvent");
            assertTrue(source.contains("public void onPlayerLogin(PlayerLoginEvent event)"),
                    "must define onPlayerLogin(PlayerLoginEvent) handler");
            assertTrue(source.contains("if (this.activeWorldName == null)"),
                    "must guard on activeWorldName == null");
            assertTrue(source.contains("PlayerLoginEvent.Result.KICK_OTHER"),
                    "must disallow login with KICK_OTHER when idle");
            assertTrue(source.contains("PeerHost standby is idle and not accepting players."),
                    "must include clear standby idle kick message");
        });

        run("discover_dimensions_legacy_and_mc26_unified_layout_and_symlink_guards", () -> {
            Path base = Files.createTempDirectory("ph-dim-test-");
            try {
                Path container = Files.createDirectory(base.resolve("worlds"));
                Path outside = Files.createDirectory(base.resolve("outside"));

                // 1. Overworld-only world
                Files.createDirectory(container.resolve("solo"));
                PathGuards.DimensionLayout solo = PathGuards.discoverDimensions(container, "solo");
                assertTrue(!solo.hasNether(), "solo has no nether");
                assertTrue(!solo.hasEnd(), "solo has no end");
                assertTrue(!solo.unifiedLayout(), "solo not unified");

                // 2. Legacy Paper/Bukkit sibling layout (<world>_nether, <world>_the_end)
                Files.createDirectory(container.resolve("legacy"));
                Files.createDirectory(container.resolve("legacy_nether"));
                Files.createDirectory(container.resolve("legacy_the_end"));
                PathGuards.DimensionLayout legacy = PathGuards.discoverDimensions(container, "legacy");
                assertTrue(legacy.hasNether(), "legacy detects sibling nether");
                assertTrue(legacy.hasEnd(), "legacy detects sibling end");
                assertTrue(legacy.hasLegacyNether(), "legacy reports hasLegacyNether");
                assertTrue(legacy.hasLegacyEnd(), "legacy reports hasLegacyEnd");
                assertTrue(!legacy.hasUnifiedNether(), "legacy has no unified nether");
                assertTrue(!legacy.unifiedLayout(), "legacy not unified");

                // 3. Minecraft 26.1+ unified layout (<world>/dimensions/minecraft/{overworld,the_nether,the_end})
                Path mc26Dims = Files.createDirectories(container.resolve("mc26").resolve("dimensions").resolve("minecraft"));
                Files.createDirectory(mc26Dims.resolve("overworld"));
                Files.createDirectory(mc26Dims.resolve("the_nether"));
                Files.createDirectory(mc26Dims.resolve("the_end"));
                PathGuards.DimensionLayout mc26 = PathGuards.discoverDimensions(container, "mc26");
                assertTrue(mc26.hasNether(), "mc26 detects unified nether");
                assertTrue(mc26.hasEnd(), "mc26 detects unified end");
                assertTrue(!mc26.hasLegacyNether(), "mc26 must NOT report legacy sibling nether");
                assertTrue(!mc26.hasLegacyEnd(), "mc26 must NOT report legacy sibling end");
                assertTrue(mc26.hasUnifiedNether(), "mc26 reports hasUnifiedNether");
                assertTrue(mc26.hasUnifiedEnd(), "mc26 reports hasUnifiedEnd");
                assertTrue(mc26.unifiedLayout(), "mc26 flagged unified");

                // Verify plugin gates sibling WorldCreator calls on hasLegacyNether/hasLegacyEnd
                Path pluginCandidateA = Path.of("src/main/java/io/peerhost/standby/PeerHostStandbyPlugin.java");
                Path pluginCandidateB = Path.of(
                        "plugins/peerhost-standby/src/main/java/io/peerhost/standby/PeerHostStandbyPlugin.java");
                Path pluginFile = Files.isRegularFile(pluginCandidateA) ? pluginCandidateA : pluginCandidateB;
                String pluginSrc = Files.readString(pluginFile, StandardCharsets.UTF_8);
                assertTrue(pluginSrc.contains("layout.hasLegacyNether()"),
                        "plugin must gate sibling nether WorldCreator on hasLegacyNether()");
                assertTrue(pluginSrc.contains("layout.hasLegacyEnd()"),
                        "plugin must gate sibling end WorldCreator on hasLegacyEnd()");

                // 4. Partial MC 26.1+ layout (only the_nether present)
                Path partialDims = Files.createDirectories(container.resolve("mc26_part").resolve("dimensions").resolve("minecraft"));
                Files.createDirectory(partialDims.resolve("the_nether"));
                PathGuards.DimensionLayout partial = PathGuards.discoverDimensions(container, "mc26_part");
                assertTrue(partial.hasNether(), "partial detects unified nether");
                assertTrue(!partial.hasEnd(), "partial has no end");
                assertTrue(partial.unifiedLayout(), "partial flagged unified");

                // 5. Symlink rejections on legacy sibling and MC 26.1+ nested segments
                Files.createDirectory(container.resolve("sym_legacy"));
                Files.createSymbolicLink(container.resolve("sym_legacy_nether"), outside);
                expectThrows(SecurityException.class, () ->
                        PathGuards.discoverDimensions(container, "sym_legacy"));

                Path symDimsWorld = Files.createDirectory(container.resolve("sym_dims"));
                Files.createSymbolicLink(symDimsWorld.resolve("dimensions"), outside);
                expectThrows(SecurityException.class, () ->
                        PathGuards.discoverDimensions(container, "sym_dims"));

                Path symNetherRoot = Files.createDirectories(
                        container.resolve("sym_nether").resolve("dimensions").resolve("minecraft"));
                Files.createSymbolicLink(symNetherRoot.resolve("the_nether"), outside);
                expectThrows(SecurityException.class, () ->
                        PathGuards.discoverDimensions(container, "sym_nether"));
            } finally {
                deleteRecursive(base);
            }
        });

        System.out.printf("SecuritySelfTest summary: %d passed, %d failed%n", passed, failed);
        if (failed > 0) {
            System.exit(1);
        }
    }

    // -------------------------------------------------------------------------
    // Raw TCP HTTP test helpers (allows arbitrary Host/Origin headers without
    // java.net.http.HttpClient restricting forbidden headers!)
    // -------------------------------------------------------------------------

    private static final class MutableClock extends Clock {
        private final AtomicReference<Instant> current;

        MutableClock(Instant initial) {
            this.current = new AtomicReference<>(initial);
        }

        void set(Instant next) {
            this.current.set(next);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return current.get();
        }
    }

    private record HttpResult(int status, Map<String, String> headers, String body) {
    }

    private static HttpResult sendSigned(
            int port,
            String secret,
            String method,
            String path,
            String hostHeader,
            String timestamp,
            String nonce,
            byte[] body,
            Map<String, String> extraHeaders
    ) throws IOException {
        return sendSigned(port, secret, method, path, hostHeader, timestamp, nonce, body, extraHeaders, "");
    }

    private static HttpResult sendSigned(
            int port,
            String secret,
            String method,
            String path,
            String hostHeader,
            String timestamp,
            String nonce,
            byte[] body,
            Map<String, String> extraHeaders,
            String rawQuerySuffix
    ) throws IOException {
        String sig = LocalControlServer.signRequest(secret, method, path, timestamp, nonce, body);
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Host", hostHeader);
        headers.put(LocalControlServer.HEADER_TIMESTAMP, timestamp);
        headers.put(LocalControlServer.HEADER_NONCE, nonce);
        headers.put(LocalControlServer.HEADER_SIGNATURE, sig);
        if (extraHeaders != null) {
            headers.putAll(extraHeaders);
        }
        return sendRaw(port, method, path + rawQuerySuffix, headers, body);
    }

    private static HttpResult sendSlowHeadersOnly(
            int port,
            String method,
            String requestTarget,
            String hostHeader,
            Map<String, String> extraHeaders,
            int declaredContentLength
    ) throws IOException {
        try (Socket socket = new Socket("127.0.0.1", port)) {
            socket.setSoTimeout(1500);
            OutputStream out = socket.getOutputStream();
            StringBuilder req = new StringBuilder();
            req.append(method).append(' ').append(requestTarget).append(" HTTP/1.1\r\n");
            req.append("Host: ").append(hostHeader).append("\r\n");
            for (Map.Entry<String, String> entry : extraHeaders.entrySet()) {
                req.append(entry.getKey()).append(": ").append(entry.getValue()).append("\r\n");
            }
            req.append("Content-Length: ").append(declaredContentLength).append("\r\n");
            req.append("Connection: close\r\n\r\n");
            out.write(req.toString().getBytes(StandardCharsets.US_ASCII));
            out.flush();
            // Intentionally send zero body bytes to verify pre-body header validation.
            return readHttpResponse(socket.getInputStream());
        }
    }

    private static HttpResult sendRaw(
            int port,
            String method,
            String requestTarget,
            Map<String, String> headers,
            byte[] body
    ) throws IOException {
        try (Socket socket = new Socket("127.0.0.1", port)) {
            socket.setSoTimeout(5000);
            OutputStream out = socket.getOutputStream();
            StringBuilder req = new StringBuilder();
            req.append(method).append(' ').append(requestTarget).append(" HTTP/1.1\r\n");
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                req.append(entry.getKey()).append(": ").append(entry.getValue()).append("\r\n");
            }
            if (body.length > 0 || "POST".equals(method)) {
                req.append("Content-Length: ").append(body.length).append("\r\n");
            }
            req.append("Connection: close\r\n\r\n");
            out.write(req.toString().getBytes(StandardCharsets.US_ASCII));
            if (body.length > 0) {
                out.write(body);
            }
            out.flush();
            return readHttpResponse(socket.getInputStream());
        }
    }

    private static HttpResult sendRawChunked(
            int port,
            String method,
            String path,
            String hostHeader,
            Map<String, String> extraHeaders,
            byte[] body
    ) throws IOException {
        try (Socket socket = new Socket("127.0.0.1", port)) {
            socket.setSoTimeout(5000);
            OutputStream out = socket.getOutputStream();
            StringBuilder head = new StringBuilder();
            head.append(method).append(' ').append(path).append(" HTTP/1.1\r\n")
                    .append("Host: ").append(hostHeader).append("\r\n")
                    .append("Content-Type: application/json\r\n");
            if (extraHeaders != null) {
                for (Map.Entry<String, String> entry : extraHeaders.entrySet()) {
                    head.append(entry.getKey()).append(": ").append(entry.getValue()).append("\r\n");
                }
            }
            head.append("Transfer-Encoding: chunked\r\n")
                    .append("Connection: close\r\n\r\n");
            out.write(head.toString().getBytes(StandardCharsets.US_ASCII));
            try {
                String chunkSize = Integer.toHexString(body.length) + "\r\n";
                out.write(chunkSize.getBytes(StandardCharsets.US_ASCII));
                out.write(body);
                out.write("\r\n0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                out.flush();
            } catch (IOException ignored) {
                // Server may reject and close immediately on header/size errors before body completes.
            }
            return readHttpResponse(socket.getInputStream());
        }
    }

    private static HttpResult readHttpResponse(InputStream in) throws IOException {
        ByteArrayOutputStream raw = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        try {
            while ((n = in.read(buf)) != -1) {
                raw.write(buf, 0, n);
            }
        } catch (IOException e) {
            if (raw.size() == 0) {
                throw e;
            }
        }
        String text = raw.toString(StandardCharsets.UTF_8);
        int split = text.indexOf("\r\n\r\n");
        if (split < 0) {
            throw new IOException("Malformed HTTP response: " + text);
        }
        String headerBlock = text.substring(0, split);
        String body = text.substring(split + 4);
        String[] lines = headerBlock.split("\r\n");
        String[] statusParts = lines[0].split(" ", 3);
        int status = Integer.parseInt(statusParts[1]);
        Map<String, String> headers = new LinkedHashMap<>();
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon > 0) {
                headers.put(
                        lines[i].substring(0, colon).trim().toLowerCase(Locale.ROOT),
                        lines[i].substring(colon + 1).trim());
            }
        }
        return new HttpResult(status, headers, body);
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static void run(String name, ThrowingRunnable test) {
        try {
            test.run();
            passed++;
            System.out.println("[PASS] " + name);
        } catch (Throwable t) {
            failed++;
            System.err.println("[FAIL] " + name + ": " + t.getClass().getSimpleName() + ": " + t.getMessage());
            t.printStackTrace(System.err);
        }
    }

    private static void expectThrows(Class<? extends Throwable> expected, ThrowingRunnable action) {
        try {
            action.run();
        } catch (Throwable t) {
            if (expected.isInstance(t)) {
                return;
            }
            throw new AssertionError("Expected " + expected.getSimpleName()
                    + " but got " + t.getClass().getSimpleName() + ": " + t.getMessage(), t);
        }
        throw new AssertionError("Expected " + expected.getSimpleName() + " to be thrown");
    }

    private static void assertEquals(Object expected, Object actual, String label) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError(label + ": expected <" + expected + "> but got <" + actual + ">");
        }
    }

    private static void assertTrue(boolean condition, String label) {
        if (!condition) {
            throw new AssertionError("Assertion failed: " + label);
        }
    }

    private static Map<String, String> mapOf(String k, String v) {
        Map<String, String> m = new LinkedHashMap<>();
        m.put(k, v);
        return m;
    }

    private static String randomHex(int numBytes) {
        byte[] bytes = new byte[numBytes];
        RNG.nextBytes(bytes);
        return HEX.formatHex(bytes);
    }

    private static String flipLastHexNibble(String hex) {
        char last = hex.charAt(hex.length() - 1);
        char replacement = last == 'a' ? 'b' : 'a';
        return hex.substring(0, hex.length() - 1) + replacement;
    }

    private static void setMode(Path path, EnumSet<PosixFilePermission> perms) throws IOException {
        PosixFileAttributeView view = Files.getFileAttributeView(path, PosixFileAttributeView.class);
        if (view != null) {
            view.setPermissions(perms);
        }
    }

    private static void deleteRecursive(Path root) throws IOException {
        if (!Files.exists(root)) {
            return;
        }
        try (var walk = Files.walk(root)) {
            walk.sorted((a, b) -> b.compareTo(a)).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                }
            });
        }
    }
}
