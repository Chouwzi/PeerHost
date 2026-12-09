package io.peerhost.standby;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.Arrays;
import java.util.Collections;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

/**
 * Hardened loopback-only HMAC-SHA256 HTTP control server for {@code PeerHostStandby}.
 *
 * <p>Pure JDK 21 — zero Bukkit imports so all security invariants can be compiled and tested
 * directly via {@code javac} + {@code java} without external dependencies.
 *
 * <h3>Wire Contract</h3>
 * <ul>
 *   <li>Bind address: {@code 127.0.0.1:<port>} (default {@code 25590}).</li>
 *   <li>Forbidden header: any {@code Origin} header is rejected with HTTP {@code 403}.</li>
 *   <li>Required {@code Host} header: exact {@code 127.0.0.1:<port>} or {@code localhost:<port>}
 *       (DNS rebinding guard; otherwise HTTP {@code 403}).</li>
 *   <li>Max body size: {@value #MAX_BODY_BYTES} bytes (16 KiB; otherwise HTTP {@code 413}).</li>
 *   <li>Auth headers:
 *     <ul>
 *       <li>{@code X-PeerHost-Timestamp}: Unix epoch seconds ({@code |now - ts| <= 30s}).</li>
 *       <li>{@code X-PeerHost-Nonce}: {@code ^[A-Za-z0-9._-]{16,64}$} (single-use; bounded replay cache).</li>
 *       <li>{@code X-PeerHost-Signature}: lowercase 64-hex {@code HMAC-SHA256} over
 *           {@code METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + NONCE + "\n" + SHA256_HEX(body)}
 *           verified in constant time with {@link MessageDigest#isEqual(byte[], byte[])}.</li>
 *     </ul>
 *   </li>
 *   <li>Routes: {@code GET /status}, {@code POST /load-world}, {@code POST /unload-world},
 *       {@code POST /save-flush}, {@code POST /sync-playerdata}.</li>
 * </ul>
 */
public final class LocalControlServer {

    public static final int DEFAULT_PORT = 25590;
    public static final int MIN_SECRET_LENGTH = 32;
    public static final int MIN_SECRET_DISTINCT_CHARS = 8;
    public static final int MAX_BODY_BYTES = 16 * 1024; // 16 KiB
    public static final long MAX_CLOCK_SKEW_SECONDS = 30L;
    public static final long NONCE_TTL_SECONDS = 60L;
    public static final int MAX_NONCE_CACHE_SIZE = 2048;
    public static final int MAX_CONCURRENT_REQUESTS = 4;
    public static final int EXECUTOR_QUEUE_CAPACITY = 8;
    public static final int LISTEN_BACKLOG = 16;
    public static final long DEFAULT_SYNC_TIMEOUT_SECONDS = 30L;
    public static final long MIN_MAX_RSP_TIME_SECONDS = 40L;
    public static final long RSP_TIME_HEADROOM_SECONDS = 10L;
    private static final long MAX_CONFIGURABLE_SYNC_TIMEOUT_SECONDS = 86_400L;

    public static final String HEADER_TIMESTAMP = "X-PeerHost-Timestamp";
    public static final String HEADER_NONCE = "X-PeerHost-Nonce";
    public static final String HEADER_SIGNATURE = "X-PeerHost-Signature";

    private static final HexFormat HEX_LOWER = HexFormat.of();
    private static final Pattern TIMESTAMP_PATTERN = Pattern.compile("^[0-9]{1,19}$");
    private static final Pattern NONCE_PATTERN = Pattern.compile("^[A-Za-z0-9._-]{16,64}$");
    private static final Pattern HEX64_LOWER_PATTERN = Pattern.compile("^[0-9a-f]{64}$");

    private static final List<String> PLACEHOLDER_SUBSTRINGS = List.of(
            "change_this",
            "change-this",
            "changeme",
            "change-me",
            "replace_me",
            "replace-me",
            "your_secret",
            "your-secret",
            "placeholder",
            "insecure",
            "example_secret",
            "example-secret",
            "dummy_secret",
            "dummy-secret",
            "default_secret",
            "default-secret",
            "test_secret_only"
    );

    private static final Set<String> EXACT_WEAK_WORDS = Set.of(
            "secret",
            "password",
            "changeme",
            "default",
            "example",
            "admin",
            "token",
            "todo"
    );

    static {
        applyHttpServerHardeningProperties();
    }

    /**
     * Hardcoded dispatch target implemented by {@code PeerHostStandbyPlugin} (or unit tests).
     */
    public interface ControlHandler {
        Response handle(ControlAction action, Map<String, String> params);
    }

    /**
     * Immutable JSON HTTP response produced by a {@link ControlHandler}.
     */
    public record Response(int statusCode, String jsonBody) {
        public static Response okJson(String jsonBody) {
            return new Response(200, jsonBody);
        }

        public static Response error(int statusCode, String code, String detail) {
            String body = new JsonBuilder()
                    .put("ok", false)
                    .put("error", code)
                    .put("detail", detail)
                    .build();
            return new Response(statusCode, body);
        }
    }

    private final HttpServer server;
    private final ThreadPoolExecutor executor;
    private final Semaphore concurrencyGuard;
    private final Object secretLock = new Object();
    private final byte[] secretBytes;
    private final ControlHandler handler;
    private final Clock clock;
    private final int boundPort;
    private final String expectedHostIp;
    private final String expectedHostName;
    private final int maxNonces;
    private final Map<String, Long> nonceCache;
    private volatile boolean stopped;

    public LocalControlServer(int port, String secret, ControlHandler handler) throws IOException {
        this(port, secret, handler, Clock.systemUTC(), DEFAULT_SYNC_TIMEOUT_SECONDS, MAX_NONCE_CACHE_SIZE);
    }

    public LocalControlServer(int port, String secret, ControlHandler handler, long syncTimeoutSeconds) throws IOException {
        this(port, secret, handler, Clock.systemUTC(), syncTimeoutSeconds, MAX_NONCE_CACHE_SIZE);
    }

    public LocalControlServer(int port, String secret, ControlHandler handler, Clock clock) throws IOException {
        this(port, secret, handler, clock, DEFAULT_SYNC_TIMEOUT_SECONDS, MAX_NONCE_CACHE_SIZE);
    }

    public LocalControlServer(
            int port,
            String secret,
            ControlHandler handler,
            Clock clock,
            long syncTimeoutSeconds
    ) throws IOException {
        this(port, secret, handler, clock, syncTimeoutSeconds, MAX_NONCE_CACHE_SIZE);
    }

    LocalControlServer(
            int port,
            String secret,
            ControlHandler handler,
            Clock clock,
            long syncTimeoutSeconds,
            int maxNonces
    ) throws IOException {
        if (port != 0 && (port < 1024 || port > 65535)) {
            throw new IllegalArgumentException("Port must be 0 (ephemeral) or in range 1024..65535");
        }
        if (syncTimeoutSeconds < 0L) {
            throw new IllegalArgumentException("syncTimeoutSeconds must be non-negative");
        }
        if (maxNonces < 1) {
            throw new IllegalArgumentException("maxNonces must be at least 1");
        }
        validateSecret(secret);
        Objects.requireNonNull(handler, "ControlHandler must not be null");
        Objects.requireNonNull(clock, "Clock must not be null");

        applyHttpServerHardeningProperties(syncTimeoutSeconds);

        this.secretBytes = secret.getBytes(StandardCharsets.UTF_8);
        this.handler = handler;
        this.clock = clock;
        this.concurrencyGuard = new Semaphore(MAX_CONCURRENT_REQUESTS);
        this.maxNonces = maxNonces;
        this.nonceCache = new LinkedHashMap<>(Math.min(256, maxNonces), 0.75f, false);

        // Bind strictly to 127.0.0.1 literal address (never wildcard or DNS lookup).
        InetAddress loopback = InetAddress.getByAddress("127.0.0.1", new byte[]{127, 0, 0, 1});
        InetSocketAddress bindAddress = new InetSocketAddress(loopback, port);
        this.server = HttpServer.create(bindAddress, LISTEN_BACKLOG);
        this.boundPort = this.server.getAddress().getPort();
        this.expectedHostIp = "127.0.0.1:" + this.boundPort;
        this.expectedHostName = "localhost:" + this.boundPort;

        AtomicInteger threadSeq = new AtomicInteger(1);
        ThreadFactory threadFactory = runnable -> {
            Thread t = new Thread(runnable, "peerhost-standby-ctrl-" + threadSeq.getAndIncrement());
            t.setDaemon(true);
            return t;
        };
        // Bounded executor required by amendment #12 (never setExecutor(null)).
        this.executor = new ThreadPoolExecutor(
                2,
                MAX_CONCURRENT_REQUESTS,
                30L,
                TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(EXECUTOR_QUEUE_CAPACITY),
                threadFactory,
                new ThreadPoolExecutor.AbortPolicy()
        );
        this.server.setExecutor(this.executor);
        this.server.createContext("/", this::handleExchange);
    }

    /**
     * Computes the minimum safe {@code sun.net.httpserver.maxRspTime} (seconds) so legitimate
     * synchronous world loads/flushes are never aborted mid-flight.
     */
    public static long computeMaxRspTimeSeconds(long syncTimeoutSeconds) {
        long clamped = Math.max(0L, Math.min(syncTimeoutSeconds, MAX_CONFIGURABLE_SYNC_TIMEOUT_SECONDS));
        return Math.max(MIN_MAX_RSP_TIME_SECONDS, clamped + RSP_TIME_HEADROOM_SECONDS);
    }

    /**
     * Configures {@code com.sun.net.httpserver} limits safely (when unset) using default sync timeout.
     */
    public static void applyHttpServerHardeningProperties() {
        applyHttpServerHardeningProperties(DEFAULT_SYNC_TIMEOUT_SECONDS);
    }

    /**
     * Configures {@code com.sun.net.httpserver} limits before socket creation, preserving
     * caller-provided overrides while guaranteeing {@code sun.net.httpserver.maxRspTime} is at
     * least {@code Math.max(40, syncTimeoutSeconds + 10)} seconds.
     */
    public static void applyHttpServerHardeningProperties(long syncTimeoutSeconds) {
        setPropertyIfUnset("jdk.httpserver.maxConnections", "32");
        setPropertyIfUnset("sun.net.httpserver.idleInterval", "5");
        setPropertyIfUnset("sun.net.httpserver.maxIdleConnections", "16");
        setPropertyIfUnset("sun.net.httpserver.maxReqTime", "5");
        setPropertyIfUnset("sun.net.httpserver.maxReqHeaders", "32");
        setPropertyIfUnset("sun.net.httpserver.maxReqHeaderSize", "8192");
        setPropertyIfUnset("sun.net.httpserver.drainAmount", "0");
        setPropertyIfUnset("sun.net.httpserver.nodelay", "true");

        long requiredRspTime = computeMaxRspTimeSeconds(syncTimeoutSeconds);
        String existingRsp = System.getProperty("sun.net.httpserver.maxRspTime");
        boolean shouldSetRsp = true;
        if (existingRsp != null && !existingRsp.isBlank()) {
            try {
                long parsed = Long.parseLong(existingRsp.trim());
                if (parsed >= requiredRspTime) {
                    shouldSetRsp = false;
                }
            } catch (NumberFormatException ignored) {
                shouldSetRsp = true;
            }
        }
        if (shouldSetRsp) {
            System.setProperty("sun.net.httpserver.maxRspTime", Long.toString(requiredRspTime));
        }
    }

    private static void setPropertyIfUnset(String key, String defaultValue) {
        String existing = System.getProperty(key);
        if (existing == null || existing.isBlank()) {
            System.setProperty(key, defaultValue);
        }
    }

    /**
     * Validates that the shared HMAC secret is at least {@value #MIN_SECRET_LENGTH} characters,
     * contains no control characters or surrounding whitespace, is not a placeholder value,
     * and meets a minimal character diversity floor.
     */
    public static void validateSecret(String secret) {
        if (secret == null || secret.isEmpty()) {
            throw new IllegalArgumentException("PEERHOST_STANDBY_SECRET is required");
        }
        for (int i = 0; i < secret.length(); i++) {
            char c = secret.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                throw new IllegalArgumentException("PEERHOST_STANDBY_SECRET must not contain control characters");
            }
        }
        if (!secret.equals(secret.trim())) {
            throw new IllegalArgumentException("PEERHOST_STANDBY_SECRET must not have leading or trailing whitespace");
        }
        if (secret.length() < MIN_SECRET_LENGTH) {
            throw new IllegalArgumentException(
                    "PEERHOST_STANDBY_SECRET must be at least " + MIN_SECRET_LENGTH + " characters");
        }
        String lower = secret.toLowerCase(Locale.ROOT);
        for (String bad : PLACEHOLDER_SUBSTRINGS) {
            if (lower.contains(bad)) {
                throw new IllegalArgumentException("PEERHOST_STANDBY_SECRET must not use a placeholder value");
            }
        }
        for (String weak : EXACT_WEAK_WORDS) {
            if (lower.equals(weak) || isRepetitionOf(lower, weak)) {
                throw new IllegalArgumentException("PEERHOST_STANDBY_SECRET must not use a weak word or repetition");
            }
        }
        long distinctChars = secret.chars().distinct().count();
        if (distinctChars < MIN_SECRET_DISTINCT_CHARS) {
            throw new IllegalArgumentException("PEERHOST_STANDBY_SECRET has insufficient character diversity");
        }
    }

    /**
     * Loads a secret from an optional {@code 0o600} file located strictly outside {@code forbiddenRoot}.
     */
    public static String readSecretFile(Path secretFile, Path forbiddenRoot) throws IOException {
        Objects.requireNonNull(secretFile, "Secret file path must not be null");
        if (!Files.exists(secretFile, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Standby secret file does not exist");
        }
        BasicFileAttributes attrs = Files.readAttributes(
                secretFile, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (attrs.isSymbolicLink() || !attrs.isRegularFile()) {
            throw new SecurityException("Standby secret file must be a regular non-symlink file");
        }
        if (attrs.size() > 4096L) {
            throw new IOException("Standby secret file exceeds 4 KiB maximum");
        }
        Path realFile = secretFile.toRealPath();
        if (forbiddenRoot != null && Files.exists(forbiddenRoot)) {
            Path realForbidden = forbiddenRoot.toRealPath();
            if (realFile.startsWith(realForbidden)) {
                throw new SecurityException("Standby secret file must reside outside the Minecraft world root");
            }
        }
        PosixFileAttributeView posixView = Files.getFileAttributeView(
                realFile, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (posixView != null) {
            Set<PosixFilePermission> perms = posixView.readAttributes().permissions();
            if (perms.contains(PosixFilePermission.GROUP_READ)
                    || perms.contains(PosixFilePermission.GROUP_WRITE)
                    || perms.contains(PosixFilePermission.GROUP_EXECUTE)
                    || perms.contains(PosixFilePermission.OTHERS_READ)
                    || perms.contains(PosixFilePermission.OTHERS_WRITE)
                    || perms.contains(PosixFilePermission.OTHERS_EXECUTE)) {
                throw new SecurityException("Standby secret file must not be accessible by group or others (chmod 600)");
            }
        }
        String raw = Files.readString(realFile, StandardCharsets.UTF_8);
        String stripped = raw.replaceAll("[\\r\\n]+$", "");
        validateSecret(stripped);
        return stripped;
    }

    public void start() {
        if (stopped) {
            throw new IllegalStateException("LocalControlServer has already been stopped");
        }
        server.start();
    }

    public void stop(int delaySeconds) {
        stopped = true;
        int safeDelay = Math.max(0, delaySeconds);
        try {
            server.stop(safeDelay);
        } finally {
            executor.shutdown();
            boolean interrupted = false;
            try {
                long waitSeconds = Math.max(1L, safeDelay);
                if (!executor.awaitTermination(waitSeconds, TimeUnit.SECONDS)) {
                    executor.shutdownNow();
                    executor.awaitTermination(5L, TimeUnit.SECONDS);
                }
            } catch (InterruptedException e) {
                interrupted = true;
                executor.shutdownNow();
                try {
                    executor.awaitTermination(1L, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {
                    // Restore interrupt flag in finally.
                }
            } finally {
                synchronized (secretLock) {
                    Arrays.fill(secretBytes, (byte) 0);
                }
                synchronized (nonceCache) {
                    nonceCache.clear();
                }
                if (interrupted) {
                    Thread.currentThread().interrupt();
                }
            }
        }
    }

    public InetSocketAddress getAddress() {
        return server.getAddress();
    }

    public int getPort() {
        return boundPort;
    }

    /**
     * Computes lowercase 64-hex SHA-256 over {@code data}.
     */
    public static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(data == null ? new byte[0] : data);
            return HEX_LOWER.formatHex(digest);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 unavailable in JDK", e);
        }
    }

    /**
     * Computes the lowercase 64-hex HMAC-SHA256 request signature matching the wire contract:
     * {@code METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + NONCE + "\n" + SHA256_HEX(body)}.
     */
    public static String signRequest(
            String secret,
            String method,
            String path,
            String timestamp,
            String nonce,
            byte[] body
    ) {
        byte[] key = secret.getBytes(StandardCharsets.UTF_8);
        try {
            return HEX_LOWER.formatHex(computeHmacBytes(key, method, path, timestamp, nonce, sha256Hex(body)));
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    private static byte[] computeHmacBytes(
            byte[] keyBytes,
            String method,
            String path,
            String timestamp,
            String nonce,
            String bodySha256Hex
    ) {
        String canonical = method + "\n" + path + "\n" + timestamp + "\n" + nonce + "\n" + bodySha256Hex;
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(keyBytes, "HmacSHA256"));
            return mac.doFinal(canonical.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable in JDK", e);
        }
    }

    private void handleExchange(HttpExchange exchange) {
        boolean acquired = concurrencyGuard.tryAcquire();
        if (!acquired) {
            sendResponse(exchange, Response.error(503, "server_busy", "Too many concurrent control requests"));
            return;
        }
        try {
            Response response = processExchange(exchange);
            sendResponse(exchange, response);
        } catch (PayloadTooLargeException e) {
            sendResponse(exchange, Response.error(413, "payload_too_large", "Request body exceeds 16 KiB limit"));
        } catch (BadJsonException e) {
            sendResponse(exchange, Response.error(400, "invalid_json", e.getMessage()));
        } catch (Exception e) {
            sendResponse(exchange, Response.error(500, "internal_error", "Internal control server error"));
        } finally {
            concurrencyGuard.release();
        }
    }

    private Response processExchange(HttpExchange exchange) throws IOException, PayloadTooLargeException, BadJsonException {
        if (stopped) {
            return Response.error(503, "server_stopping", "Control server is shutting down");
        }

        Headers reqHeaders = exchange.getRequestHeaders();

        // 1. Reject ANY Origin header (blocks cross-origin browser requests / localhost CSRF).
        if (hasHeader(reqHeaders, "Origin")) {
            return Response.error(403, "origin_rejected", "Origin header is not allowed");
        }

        // 2. Enforce exact loopback Host header with bound port (blocks DNS rebinding).
        String host = getSingleHeader(reqHeaders, "Host");
        if (host == null) {
            return Response.error(403, "invalid_host", "Missing or duplicate Host header");
        }
        String normalizedHost = host.trim().toLowerCase(Locale.ROOT);
        if (!expectedHostIp.equals(normalizedHost) && !expectedHostName.equals(normalizedHost)) {
            return Response.error(403, "invalid_host", "Host header must match loopback address and port");
        }

        // 3. Validate HTTP method, canonical ASCII route path, and absence of query strings
        // BEFORE reading the request body (prevents unauthenticated slow-POST worker exhaustion).
        String method = exchange.getRequestMethod();
        if (method == null || method.isEmpty()) {
            return Response.error(400, "invalid_method", "Missing HTTP method");
        }
        String upperMethod = method.toUpperCase(Locale.ROOT);

        String rawPath = exchange.getRequestURI().getRawPath();
        if (rawPath == null || rawPath.isEmpty() || !isCanonicalAsciiPath(rawPath)) {
            return Response.error(400, "invalid_path", "Malformed request path");
        }

        String rawQuery = exchange.getRequestURI().getRawQuery();
        if (rawQuery != null) {
            return Response.error(400, "query_not_allowed", "Query parameters are not permitted");
        }

        // Dispatch strictly to hardcoded ControlAction enum before buffering any body bytes.
        Optional<ControlAction> actionOpt = ControlAction.fromRoute(upperMethod, rawPath);
        if (actionOpt.isEmpty()) {
            if (ControlAction.isKnownPath(rawPath)) {
                return Response.error(405, "method_not_allowed", "HTTP method not allowed for this endpoint");
            }
            return Response.error(404, "not_found", "Unknown control endpoint");
        }
        ControlAction action = actionOpt.get();

        // 4. Validate presence, format, and skew of X-PeerHost-* auth headers BEFORE reading body.
        AuthHeaderParseResult authParse = parseAuthHeaders(reqHeaders);
        if (authParse.error() != null) {
            return authParse.error();
        }
        ParsedAuthHeaders auth = authParse.headers();

        // 5. Enforce hard 16 KiB request body cap before hashing or JSON parsing.
        String contentLengthHeader = getSingleHeader(reqHeaders, "Content-Length");
        if (contentLengthHeader != null) {
            long declaredLength;
            try {
                declaredLength = Long.parseLong(contentLengthHeader.trim());
            } catch (NumberFormatException e) {
                return Response.error(400, "invalid_content_length", "Invalid Content-Length header");
            }
            if (declaredLength < 0) {
                return Response.error(400, "invalid_content_length", "Negative Content-Length header");
            }
            if (declaredLength > MAX_BODY_BYTES) {
                throw new PayloadTooLargeException();
            }
        } else if (hasHeader(reqHeaders, "Content-Length")) {
            return Response.error(400, "invalid_content_length", "Duplicate Content-Length header");
        }

        byte[] body = readBoundedBody(exchange.getRequestBody(), MAX_BODY_BYTES);

        // 6. Authenticate request with constant-time HMAC-SHA256 and single-use nonce cache.
        Response authError = verifyHmacAndRecordNonce(auth, upperMethod, rawPath, body);
        if (authError != null) {
            return authError;
        }

        // 7. Parse flat JSON request payload (if present).
        Map<String, String> params;
        if (action == ControlAction.STATUS) {
            if (body.length > 0) {
                return Response.error(400, "unexpected_body", "GET /status must not include a request body");
            }
            params = Collections.emptyMap();
        } else if (body.length == 0) {
            params = Collections.emptyMap();
        } else {
            String contentType = getSingleHeader(reqHeaders, "Content-Type");
            if (contentType == null || !isJsonContentType(contentType)) {
                return Response.error(415, "unsupported_media_type", "Content-Type must be application/json");
            }
            String text = new String(body, StandardCharsets.UTF_8);
            params = parseFlatJsonObject(text);
        }

        return handler.handle(action, params);
    }

    private record ParsedAuthHeaders(String tsStr, String nonce, byte[] providedSig, long now) {
    }

    private record AuthHeaderParseResult(ParsedAuthHeaders headers, Response error) {
    }

    private enum NonceStatus {
        ACCEPTED,
        REPLAYED,
        CACHE_FULL
    }

    private AuthHeaderParseResult parseAuthHeaders(Headers headers) {
        if (stopped) {
            return new AuthHeaderParseResult(null, Response.error(503, "server_stopping", "Control server is shutting down"));
        }
        String tsHeader = getSingleHeader(headers, HEADER_TIMESTAMP);
        String nonceHeader = getSingleHeader(headers, HEADER_NONCE);
        String sigHeader = getSingleHeader(headers, HEADER_SIGNATURE);

        if (tsHeader == null || nonceHeader == null || sigHeader == null) {
            return new AuthHeaderParseResult(null, Response.error(401, "missing_auth", "Missing required HMAC authentication headers"));
        }
        String tsStr = tsHeader.trim();
        String nonce = nonceHeader.trim();
        String sigHex = sigHeader.trim();

        if (!TIMESTAMP_PATTERN.matcher(tsStr).matches()) {
            return new AuthHeaderParseResult(null, Response.error(401, "invalid_timestamp", "Invalid X-PeerHost-Timestamp format"));
        }
        long timestamp;
        try {
            timestamp = Long.parseLong(tsStr);
        } catch (NumberFormatException e) {
            return new AuthHeaderParseResult(null, Response.error(401, "invalid_timestamp", "X-PeerHost-Timestamp out of range"));
        }

        long now = clock.instant().getEpochSecond();
        long minAllowed = now > Long.MIN_VALUE + MAX_CLOCK_SKEW_SECONDS
                ? now - MAX_CLOCK_SKEW_SECONDS
                : Long.MIN_VALUE;
        long maxAllowed = now < Long.MAX_VALUE - MAX_CLOCK_SKEW_SECONDS
                ? now + MAX_CLOCK_SKEW_SECONDS
                : Long.MAX_VALUE;
        if (timestamp < minAllowed || timestamp > maxAllowed) {
            return new AuthHeaderParseResult(null, Response.error(401, "timestamp_expired", "Request timestamp outside allowed +/-30s window"));
        }

        if (!NONCE_PATTERN.matcher(nonce).matches()) {
            return new AuthHeaderParseResult(null, Response.error(401, "invalid_nonce", "Invalid X-PeerHost-Nonce format"));
        }

        if (!HEX64_LOWER_PATTERN.matcher(sigHex).matches()) {
            return new AuthHeaderParseResult(null, Response.error(401, "invalid_signature", "Invalid X-PeerHost-Signature format"));
        }

        byte[] providedSig = HEX_LOWER.parseHex(sigHex);
        return new AuthHeaderParseResult(new ParsedAuthHeaders(tsStr, nonce, providedSig, now), null);
    }

    private Response verifyHmacAndRecordNonce(ParsedAuthHeaders auth, String method, String path, byte[] body) {
        // Verify signature BEFORE inserting nonce into replay cache so unauthenticated
        // callers cannot poison or saturate legitimate nonces.
        String bodySha256 = sha256Hex(body);
        byte[] expectedSig;
        synchronized (secretLock) {
            if (stopped) {
                return Response.error(503, "server_stopping", "Control server is shutting down");
            }
            expectedSig = computeHmacBytes(secretBytes, method, path, auth.tsStr(), auth.nonce(), bodySha256);
        }
        if (!MessageDigest.isEqual(expectedSig, auth.providedSig())) {
            return Response.error(401, "invalid_signature", "HMAC signature verification failed");
        }

        // Atomically check and record single-use nonce inside synchronized TTL cache.
        NonceStatus status = recordNonceIfFresh(auth.nonce(), auth.now());
        if (status == NonceStatus.REPLAYED) {
            return Response.error(401, "nonce_replayed", "Request nonce has already been used");
        }
        if (status == NonceStatus.CACHE_FULL) {
            return Response.error(503, "nonce_cache_full", "Nonce replay cache is saturated; retry shortly");
        }

        return null;
    }

    private NonceStatus recordNonceIfFresh(String nonce, long nowEpochSeconds) {
        synchronized (nonceCache) {
            long cutoff = nowEpochSeconds > Long.MIN_VALUE + NONCE_TTL_SECONDS
                    ? nowEpochSeconds - NONCE_TTL_SECONDS
                    : Long.MIN_VALUE;
            // Scan the entire map without monotonic early break so expired entries remain
            // reclaimable even after backward NTP clock steps.
            Iterator<Map.Entry<String, Long>> it = nonceCache.entrySet().iterator();
            while (it.hasNext()) {
                if (it.next().getValue() < cutoff) {
                    it.remove();
                }
            }
            if (nonceCache.containsKey(nonce)) {
                return NonceStatus.REPLAYED;
            }
            // Fail closed when full of unexpired active nonces rather than evicting them.
            if (nonceCache.size() >= maxNonces) {
                return NonceStatus.CACHE_FULL;
            }
            nonceCache.put(nonce, nowEpochSeconds);
            return NonceStatus.ACCEPTED;
        }
    }

    private static byte[] readBoundedBody(InputStream in, int maxBytes) throws IOException, PayloadTooLargeException {
        if (in == null) {
            return new byte[0];
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int total = 0;
        int read;
        while ((read = in.read(buf)) != -1) {
            total += read;
            if (total > maxBytes) {
                throw new PayloadTooLargeException();
            }
            out.write(buf, 0, read);
        }
        return out.toByteArray();
    }

    private static void sendResponse(HttpExchange exchange, Response response) {
        try {
            byte[] payload = response.jsonBody().getBytes(StandardCharsets.UTF_8);
            Headers resHeaders = exchange.getResponseHeaders();
            resHeaders.set("Content-Type", "application/json; charset=utf-8");
            resHeaders.set("Cache-Control", "no-store");
            resHeaders.set("X-Content-Type-Options", "nosniff");
            resHeaders.set("X-Frame-Options", "DENY");
            resHeaders.set("Connection", "close");
            exchange.sendResponseHeaders(response.statusCode(), payload.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(payload);
            }
        } catch (IOException ignored) {
            // Client disconnected while writing response.
        } finally {
            exchange.close();
        }
    }

    private static boolean hasHeader(Headers headers, String name) {
        List<String> values = headers.get(name);
        return values != null && !values.isEmpty();
    }

    private static String getSingleHeader(Headers headers, String name) {
        List<String> values = headers.get(name);
        if (values == null || values.size() != 1) {
            return null;
        }
        return values.get(0);
    }

    private static boolean isJsonContentType(String contentType) {
        String base = contentType.split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
        return "application/json".equals(base);
    }

    private static boolean isCanonicalAsciiPath(String path) {
        if (!path.startsWith("/") || path.length() > 128) {
            return false;
        }
        if (path.contains("//") || path.contains("..") || path.indexOf('%') >= 0 || path.indexOf('\\') >= 0) {
            return false;
        }
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (c < 0x21 || c > 0x7E) {
                return false;
            }
        }
        return true;
    }

    private static boolean isRepetitionOf(String value, String unit) {
        if (unit.isEmpty()) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) != unit.charAt(i % unit.length())) {
                return false;
            }
        }
        return true;
    }

    /**
     * Minimal strict JSON parser accepting flat objects with string or boolean values only.
     *
     * <p>Rejects nested objects/arrays, numbers, null bytes ({@code \u0000}), unescaped control
     * characters, duplicate keys, trailing garbage, > 16 keys, key length > 64, value length > 4096.
     */
    static Map<String, String> parseFlatJsonObject(String input) throws BadJsonException {
        FlatJsonParser parser = new FlatJsonParser(input);
        return parser.parseObject();
    }

    private static final class FlatJsonParser {
        private static final int MAX_KEYS = 16;
        private static final int MAX_KEY_LEN = 64;
        private static final int MAX_VALUE_LEN = 4096;

        private final String src;
        private int pos;

        FlatJsonParser(String src) {
            this.src = src;
        }

        Map<String, String> parseObject() throws BadJsonException {
            skipWhitespace();
            expect('{');
            skipWhitespace();
            Map<String, String> result = new LinkedHashMap<>();
            if (peek() == '}') {
                pos++;
                skipWhitespace();
                if (pos != src.length()) {
                    throw new BadJsonException("Trailing characters after JSON object");
                }
                return Collections.unmodifiableMap(result);
            }
            while (true) {
                if (result.size() >= MAX_KEYS) {
                    throw new BadJsonException("Too many keys in JSON object");
                }
                skipWhitespace();
                String key = parseString(MAX_KEY_LEN);
                if (key.isEmpty()) {
                    throw new BadJsonException("Empty JSON key is not allowed");
                }
                if (result.containsKey(key)) {
                    throw new BadJsonException("Duplicate JSON key: " + key);
                }
                skipWhitespace();
                expect(':');
                skipWhitespace();
                String value = parseScalarValue();
                result.put(key, value);
                skipWhitespace();
                char next = peek();
                if (next == ',') {
                    pos++;
                } else if (next == '}') {
                    pos++;
                    break;
                } else {
                    throw new BadJsonException("Expected ',' or '}' in JSON object");
                }
            }
            skipWhitespace();
            if (pos != src.length()) {
                throw new BadJsonException("Trailing characters after JSON object");
            }
            return Collections.unmodifiableMap(result);
        }

        private String parseScalarValue() throws BadJsonException {
            char c = peek();
            if (c == '"') {
                return parseString(MAX_VALUE_LEN);
            }
            if (src.startsWith("true", pos)) {
                pos += 4;
                return "true";
            }
            if (src.startsWith("false", pos)) {
                pos += 5;
                return "false";
            }
            throw new BadJsonException("Only flat string or boolean JSON values are allowed");
        }

        private String parseString(int maxLen) throws BadJsonException {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (pos < src.length()) {
                char c = src.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c < 0x20) {
                    throw new BadJsonException("Unescaped control character in JSON string");
                }
                if (c == '\\') {
                    if (pos >= src.length()) {
                        throw new BadJsonException("Unterminated escape sequence in JSON string");
                    }
                    char esc = src.charAt(pos++);
                    switch (esc) {
                        case '"' -> sb.append('"');
                        case '\\' -> sb.append('\\');
                        case '/' -> sb.append('/');
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            if (pos + 4 > src.length()) {
                                throw new BadJsonException("Incomplete unicode escape in JSON string");
                            }
                            String hex = src.substring(pos, pos + 4);
                            pos += 4;
                            int code;
                            try {
                                code = Integer.parseInt(hex, 16);
                            } catch (NumberFormatException e) {
                                throw new BadJsonException("Invalid unicode escape in JSON string");
                            }
                            if (code == 0) {
                                throw new BadJsonException("Null character is not allowed in JSON string");
                            }
                            sb.append((char) code);
                        }
                        default -> throw new BadJsonException("Unsupported JSON escape sequence");
                    }
                } else {
                    sb.append(c);
                }
                if (sb.length() > maxLen) {
                    throw new BadJsonException("JSON string exceeds maximum length");
                }
            }
            throw new BadJsonException("Unterminated JSON string");
        }

        private void skipWhitespace() {
            while (pos < src.length()) {
                char c = src.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        private void expect(char expected) throws BadJsonException {
            if (pos >= src.length() || src.charAt(pos) != expected) {
                throw new BadJsonException("Expected '" + expected + "' in JSON payload");
            }
            pos++;
        }

        private char peek() throws BadJsonException {
            if (pos >= src.length()) {
                throw new BadJsonException("Unexpected end of JSON payload");
            }
            return src.charAt(pos);
        }
    }

    /**
     * Minimal dependency-free JSON object serializer with full string escaping.
     */
    public static final class JsonBuilder {
        private final StringBuilder sb = new StringBuilder("{");
        private boolean first = true;

        public JsonBuilder put(String key, String value) {
            appendKey(key);
            if (value == null) {
                sb.append("null");
            } else {
                appendEscapedString(sb, value);
            }
            return this;
        }

        public JsonBuilder put(String key, boolean value) {
            appendKey(key);
            sb.append(value ? "true" : "false");
            return this;
        }

        public JsonBuilder put(String key, long value) {
            appendKey(key);
            sb.append(value);
            return this;
        }

        public JsonBuilder putStringList(String key, List<String> values) {
            appendKey(key);
            sb.append('[');
            if (values != null) {
                for (int i = 0; i < values.size(); i++) {
                    if (i > 0) {
                        sb.append(',');
                    }
                    appendEscapedString(sb, values.get(i));
                }
            }
            sb.append(']');
            return this;
        }

        public String build() {
            return sb.append('}').toString();
        }

        private void appendKey(String key) {
            if (!first) {
                sb.append(',');
            }
            first = false;
            appendEscapedString(sb, key);
            sb.append(':');
        }

        private static void appendEscapedString(StringBuilder target, String s) {
            target.append('"');
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '"' -> target.append("\\\"");
                    case '\\' -> target.append("\\\\");
                    case '\b' -> target.append("\\b");
                    case '\f' -> target.append("\\f");
                    case '\n' -> target.append("\\n");
                    case '\r' -> target.append("\\r");
                    case '\t' -> target.append("\\t");
                    default -> {
                        if (c < 0x20 || c == 0x7F) {
                            target.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                        } else {
                            target.append(c);
                        }
                    }
                }
            }
            target.append('"');
        }
    }

    private static final class PayloadTooLargeException extends Exception {
        private static final long serialVersionUID = 1L;
    }

    private static final class BadJsonException extends Exception {
        private static final long serialVersionUID = 1L;

        BadJsonException(String message) {
            super(message);
        }
    }
}
