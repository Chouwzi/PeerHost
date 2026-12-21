package io.peerhost.standby;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Pure JDK 21 filesystem and identifier safety guards for {@code PeerHostStandby}.
 *
 * <p>Enforces canonical {@link Path#startsWith(Path)} confinement (never {@link String#startsWith}),
 * per-segment {@link LinkOption#NOFOLLOW_LINKS} symlink rejection, strict world name validation,
 * Windows reserved device name &amp; trailing dot/space rejection, relative path depth cap,
 * dummy void world unload protection, and bounded atomic UUID {@code playerdata} copying.
 */
public final class PathGuards {

    public static final long MAX_PLAYERDATA_FILE_BYTES = 16L * 1024L * 1024L; // 16 MiB
    public static final long MAX_PLAYERDATA_TOTAL_BYTES = 256L * 1024L * 1024L; // 256 MiB
    public static final int MAX_PLAYERDATA_FILE_COUNT = 10_000;
    public static final int MAX_RELATIVE_PATH_DEPTH = 16;
    private static final int COPY_BUFFER_SIZE = 64 * 1024;

    private static final Pattern WORLD_NAME_PATTERN =
            Pattern.compile("^[A-Za-z0-9._-]{1,64}$");

    private static final Pattern WINDOWS_DRIVE_PREFIX =
            Pattern.compile("^[A-Za-z]:.*");

    private static final Pattern UUID_PLAYERDATA_PATTERN =
            Pattern.compile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\.dat(_old)?$");

    private static final Set<String> RESERVED_WINDOWS_NAMES = Set.of(
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    );

    private PathGuards() {
    }

    /**
     * Summary returned by {@link #safeCopyPlayerData(Path, Path)}.
     */
    public record CopyResult(int copied, int skipped, long totalBytes) {
    }

    /**
     * Discovered dimension presence for a world across both legacy Bukkit/Paper sibling folders
     * ({@code <world>_nether}, {@code <world>_the_end}) and Minecraft 26.1+ unified layout
     * ({@code <world>/dimensions/minecraft/{overworld,the_nether,the_end}}).
     */
    public record DimensionLayout(
            boolean hasLegacyNether,
            boolean hasLegacyEnd,
            boolean hasUnifiedNether,
            boolean hasUnifiedEnd,
            boolean unifiedLayout
    ) {
        public boolean hasNether() {
            return hasLegacyNether || hasUnifiedNether;
        }

        public boolean hasEnd() {
            return hasLegacyEnd || hasUnifiedEnd;
        }
    }

    /**
     * Validates a Minecraft world identifier strictly against {@code ^[A-Za-z0-9._-]{1,64}$},
     * rejecting {@code .}, {@code ..}, leading {@code -}, trailing {@code .}/space,
     * reserved Windows DOS device names, null bytes, and control characters.
     */
    public static String validateWorldName(String name) {
        if (name == null || name.isEmpty()) {
            throw new IllegalArgumentException("World name must not be empty");
        }
        if (containsControlOrNull(name)) {
            throw new IllegalArgumentException("World name contains illegal control characters");
        }
        if (".".equals(name) || "..".equals(name)) {
            throw new IllegalArgumentException("World name must not be '.' or '..'");
        }
        if (name.startsWith("-")) {
            throw new IllegalArgumentException("World name must not start with '-'");
        }
        if (!WORLD_NAME_PATTERN.matcher(name).matches()) {
            throw new IllegalArgumentException("World name must match ^[A-Za-z0-9._-]{1,64}$");
        }
        char last = name.charAt(name.length() - 1);
        if (last == '.' || last == ' ') {
            throw new IllegalArgumentException("World name must not end with '.' or space");
        }
        if (isReservedWindowsName(name)) {
            throw new IllegalArgumentException("World name must not use a reserved Windows device name");
        }
        return name;
    }

    /**
     * Refuses operations targeting the protected primary dummy void world (or its Nether/End siblings).
     */
    public static void assertNotDummyWorld(String requestedWorldName, String dummyWorldName) {
        String safeReq = validateWorldName(requestedWorldName);
        String safeDummy = validateWorldName(dummyWorldName);
        String reqLower = safeReq.toLowerCase(Locale.ROOT);
        String dummyLower = safeDummy.toLowerCase(Locale.ROOT);
        if (reqLower.equals(dummyLower)
                || reqLower.equals(dummyLower + "_nether")
                || reqLower.equals(dummyLower + "_the_end")) {
            throw new IllegalArgumentException("Cannot unload or overwrite protected dummy void world");
        }
    }

    /**
     * Parses and validates a forward-slash relative path, rejecting null bytes, control chars,
     * backslashes, absolute paths, Windows drive prefixes, empty segments, {@code .}, {@code ..},
     * colons, Windows trailing {@code .}/space, reserved DOS device names, and depths exceeding
     * {@value #MAX_RELATIVE_PATH_DEPTH} segments.
     */
    public static List<String> splitSafeRelativePath(String relPath) {
        if (relPath == null || relPath.isEmpty()) {
            throw new IllegalArgumentException("Relative path must not be empty");
        }
        if (containsControlOrNull(relPath)) {
            throw new IllegalArgumentException("Relative path contains illegal control characters");
        }
        if (relPath.indexOf('\\') >= 0) {
            throw new IllegalArgumentException("Backslashes are not permitted in relative paths");
        }
        if (relPath.startsWith("/")) {
            throw new IllegalArgumentException("Absolute paths are not permitted");
        }
        if (WINDOWS_DRIVE_PREFIX.matcher(relPath).matches()) {
            throw new IllegalArgumentException("Windows drive prefixes are not permitted");
        }
        if (!relPath.equals(relPath.trim())) {
            throw new IllegalArgumentException("Relative path must not have leading or trailing whitespace");
        }
        String trimmed = relPath.endsWith("/") ? relPath.substring(0, relPath.length() - 1) : relPath;
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("Relative path must not resolve to root");
        }

        String[] rawParts = trimmed.split("/", -1);
        if (rawParts.length > MAX_RELATIVE_PATH_DEPTH) {
            throw new IllegalArgumentException(
                    "Relative path exceeds maximum depth of " + MAX_RELATIVE_PATH_DEPTH + " segments");
        }
        List<String> segments = new ArrayList<>(rawParts.length);
        for (String part : rawParts) {
            if (part.isEmpty() || ".".equals(part) || "..".equals(part)) {
                throw new IllegalArgumentException("Relative path contains forbidden segment");
            }
            if (part.indexOf(':') >= 0) {
                throw new IllegalArgumentException("Colon is not permitted in relative path segment");
            }
            char last = part.charAt(part.length() - 1);
            if (last == '.' || last == ' ') {
                throw new IllegalArgumentException("Relative path segment must not end with '.' or space");
            }
            if (isReservedWindowsName(part)) {
                throw new IllegalArgumentException("Relative path segment uses a reserved Windows device name");
            }
            segments.add(part);
        }
        return segments;
    }

    /**
     * Resolves {@code relPath} strictly beneath {@code allowedRoot}, verifying:
     * <ol>
     *   <li>{@code allowedRoot} exists and is a real non-symlink directory.</li>
     *   <li>Every traversed segment of {@code relPath} is NOT a symbolic link
     *       ({@link LinkOption#NOFOLLOW_LINKS}) and is an existing directory.</li>
     *   <li>{@code target.toRealPath().startsWith(allowedRoot.toRealPath())} using
     *       {@link Path#startsWith(Path)} (never {@link String#startsWith}).</li>
     *   <li>{@code !target.equals(allowedRoot)}.</li>
     * </ol>
     *
     * @throws IllegalArgumentException if {@code relPath} syntax is invalid
     * @throws SecurityException        if a symlink or root-escape attempt is detected
     * @throws NoSuchFileException      if {@code allowedRoot} or any path segment does not exist
     * @throws IOException              on other filesystem errors
     */
    public static Path resolveSafeDirectory(Path allowedRoot, String relPath) throws IOException {
        if (allowedRoot == null) {
            throw new IllegalArgumentException("Allowed root must not be null");
        }
        List<String> segments = splitSafeRelativePath(relPath);

        if (!Files.exists(allowedRoot, LinkOption.NOFOLLOW_LINKS)) {
            throw new NoSuchFileException("Allowed root directory does not exist");
        }
        BasicFileAttributes rootAttrs = Files.readAttributes(
                allowedRoot, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (rootAttrs.isSymbolicLink()) {
            throw new SecurityException("Allowed root must not be a symbolic link");
        }
        if (!rootAttrs.isDirectory()) {
            throw new IOException("Allowed root is not a directory");
        }

        Path realRoot = allowedRoot.toRealPath();
        Path cur = realRoot;

        for (String segment : segments) {
            cur = cur.resolve(segment);
            if (!Files.exists(cur, LinkOption.NOFOLLOW_LINKS)) {
                throw new NoSuchFileException("Directory not found: " + segment);
            }
            if (Files.isSymbolicLink(cur)) {
                throw new SecurityException("Symbolic link rejected in path traversal check");
            }
            BasicFileAttributes segAttrs = Files.readAttributes(
                    cur, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (segAttrs.isSymbolicLink()) {
                throw new SecurityException("Symbolic link rejected in path traversal check");
            }
            if (!segAttrs.isDirectory()) {
                throw new IOException("Path component is not a directory");
            }
        }

        Path realTarget = cur.toRealPath();
        if (!realTarget.startsWith(realRoot)) {
            throw new SecurityException("Resolved path escapes allowed root");
        }
        if (realTarget.equals(realRoot)) {
            throw new SecurityException("Resolved path must not equal allowed root");
        }
        return realTarget;
    }

    /**
     * Copies Minecraft playerdata files from {@code sourceDir} to {@code destDir} safely:
     * <ul>
     *   <li>Rejects symbolic links on both directories and on any UUID-named source/destination file.</li>
     *   <li>Accepts ONLY lowercase UUID {@code .dat} and {@code .dat_old} filenames; skips others.</li>
     *   <li>Verifies {@code isRegularFile()} via {@link LinkOption#NOFOLLOW_LINKS}.</li>
     *   <li>Enforces hard {@value #MAX_PLAYERDATA_FILE_BYTES} byte per-file size cap (both stat and
     *       streaming), {@value #MAX_PLAYERDATA_FILE_COUNT} file count cap, and
     *       {@value #MAX_PLAYERDATA_TOTAL_BYTES} byte cumulative copied size cap.</li>
     *   <li>Writes to a sibling temporary file in {@code destDir} and atomically moves into place
     *       with safe cross-device fallback to {@link StandardCopyOption#REPLACE_EXISTING}.</li>
     * </ul>
     */
    public static CopyResult safeCopyPlayerData(Path sourceDir, Path destDir) throws IOException {
        return safeCopyPlayerData(
                sourceDir,
                destDir,
                MAX_PLAYERDATA_FILE_BYTES,
                MAX_PLAYERDATA_FILE_COUNT,
                MAX_PLAYERDATA_TOTAL_BYTES
        );
    }

    static CopyResult safeCopyPlayerData(
            Path sourceDir,
            Path destDir,
            long maxFileBytes,
            int maxFileCount
    ) throws IOException {
        return safeCopyPlayerData(sourceDir, destDir, maxFileBytes, maxFileCount, MAX_PLAYERDATA_TOTAL_BYTES);
    }

    static CopyResult safeCopyPlayerData(
            Path sourceDir,
            Path destDir,
            long maxFileBytes,
            int maxFileCount,
            long maxTotalBytes
    ) throws IOException {
        if (sourceDir == null || destDir == null) {
            throw new IllegalArgumentException("Source and destination directories must not be null");
        }
        if (maxFileBytes < 0L || maxFileCount < 0 || maxTotalBytes < 0L) {
            throw new IllegalArgumentException("Copy limits must be non-negative");
        }
        Path realSource = requireRealNonSymlinkDirectory(sourceDir, "Source directory");
        Path realDest = requireRealNonSymlinkDirectory(destDir, "Destination directory");
        if (realSource.equals(realDest)) {
            throw new IllegalArgumentException("Source and destination directories must be distinct");
        }

        int copied = 0;
        int skipped = 0;
        long totalBytes = 0L;
        byte[] buffer = new byte[COPY_BUFFER_SIZE];

        try (DirectoryStream<Path> stream = Files.newDirectoryStream(realSource)) {
            for (Path entry : stream) {
                Path fileNamePath = entry.getFileName();
                if (fileNamePath == null) {
                    skipped++;
                    continue;
                }
                String fileName = fileNamePath.toString();
                if (!UUID_PLAYERDATA_PATTERN.matcher(fileName).matches()) {
                    skipped++;
                    continue;
                }

                BasicFileAttributes attrs = Files.readAttributes(
                        entry, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (attrs.isSymbolicLink() || !attrs.isRegularFile()) {
                    throw new SecurityException("Rejected non-regular or symbolic link playerdata entry");
                }
                if (attrs.size() > maxFileBytes) {
                    throw new IOException("Playerdata file exceeds maximum allowed size of " + maxFileBytes + " bytes");
                }
                if (copied >= maxFileCount) {
                    throw new IOException("Playerdata file count exceeds maximum limit of " + maxFileCount);
                }
                long remainingTotalBytes = maxTotalBytes - totalBytes;
                if (attrs.size() > remainingTotalBytes) {
                    throw new IOException(
                            "Cumulative playerdata size exceeds maximum limit of " + maxTotalBytes + " bytes");
                }

                Path destFile = realDest.resolve(fileName);
                if (!realDest.equals(destFile.getParent())) {
                    throw new SecurityException("Destination filename escaped target directory");
                }
                if (Files.exists(destFile, LinkOption.NOFOLLOW_LINKS)) {
                    BasicFileAttributes dstAttrs = Files.readAttributes(
                            destFile, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                    if (dstAttrs.isSymbolicLink() || !dstAttrs.isRegularFile()) {
                        throw new SecurityException("Refusing to overwrite non-regular or symlink destination file");
                    }
                }

                long effectiveLimit = Math.min(maxFileBytes, remainingTotalBytes);
                long written = atomicCopyBounded(entry, realDest, destFile, effectiveLimit, buffer);
                copied++;
                totalBytes += written;
            }
        }

        return new CopyResult(copied, skipped, totalBytes);
    }

    /**
     * Discovers optional Nether/End dimension directories for {@code worldName} inside
     * {@code worldContainer}, supporting both legacy sibling directories
     * ({@code <world>_nether}, {@code <world>_the_end}) and Minecraft 26.1+ unified layout
     * ({@code <world>/dimensions/minecraft/{overworld,the_nether,the_end}}) while strictly
     * confining every segment inside {@code worldContainer} and rejecting symlinks.
     */
    public static DimensionLayout discoverDimensions(Path worldContainer, String worldName)
            throws IOException {
        String safeWorld = validateWorldName(worldName);
        resolveSafeDirectory(worldContainer, safeWorld);

        boolean legacyNether = existsAsSafeDirectory(worldContainer, safeWorld + "_nether");
        boolean legacyEnd = existsAsSafeDirectory(worldContainer, safeWorld + "_the_end");

        boolean unifiedOverworld = false;
        boolean unifiedNether = false;
        boolean unifiedEnd = false;

        if (existsAsSafeDirectory(worldContainer, safeWorld + "/dimensions")) {
            if (existsAsSafeDirectory(worldContainer, safeWorld + "/dimensions/minecraft")) {
                unifiedOverworld = existsAsSafeDirectory(
                        worldContainer, safeWorld + "/dimensions/minecraft/overworld");
                unifiedNether = existsAsSafeDirectory(
                        worldContainer, safeWorld + "/dimensions/minecraft/the_nether");
                unifiedEnd = existsAsSafeDirectory(
                        worldContainer, safeWorld + "/dimensions/minecraft/the_end");
            }
        }

        boolean unified = unifiedOverworld || unifiedNether || unifiedEnd;
        return new DimensionLayout(legacyNether, legacyEnd, unifiedNether, unifiedEnd, unified);
    }

    /**
     * Returns {@code true} if {@code relPath} exists under {@code allowedRoot} as a safe,
     * non-symlink directory confined within {@code allowedRoot}; returns {@code false} if
     * it does not exist, and throws {@link SecurityException} if any segment is a symlink
     * or escapes {@code allowedRoot}.
     */
    public static boolean existsAsSafeDirectory(Path allowedRoot, String relPath) throws IOException {
        List<String> segments = splitSafeRelativePath(relPath);
        Path realRoot = requireRealNonSymlinkDirectory(allowedRoot, "Allowed root");
        Path candidate = realRoot;
        for (String segment : segments) {
            candidate = candidate.resolve(segment);
            if (!Files.exists(candidate, LinkOption.NOFOLLOW_LINKS)) {
                return false;
            }
            if (Files.isSymbolicLink(candidate)) {
                throw new SecurityException("Symbolic link rejected in path traversal check");
            }
        }
        resolveSafeDirectory(allowedRoot, relPath);
        return true;
    }

    /**
     * Checks whether a filename matches the strict lowercase UUID {@code .dat} / {@code .dat_old} pattern.
     */
    public static boolean isValidPlayerDataFilename(String fileName) {
        return fileName != null && UUID_PLAYERDATA_PATTERN.matcher(fileName).matches();
    }

    private static Path requireRealNonSymlinkDirectory(Path dir, String label) throws IOException {
        if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
            throw new NoSuchFileException(label + " does not exist");
        }
        BasicFileAttributes attrs = Files.readAttributes(
                dir, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (attrs.isSymbolicLink()) {
            throw new SecurityException(label + " must not be a symbolic link");
        }
        if (!attrs.isDirectory()) {
            throw new IOException(label + " is not a directory");
        }
        return dir.toRealPath();
    }

    private static long atomicCopyBounded(
            Path sourceFile,
            Path destDir,
            Path destFile,
            long maxBytes,
            byte[] buffer
    ) throws IOException {
        Path tmp = Files.createTempFile(destDir, ".ph-pd-", ".tmp");
        boolean moved = false;
        long total = 0L;
        try {
            try (InputStream in = Files.newInputStream(sourceFile, LinkOption.NOFOLLOW_LINKS);
                 OutputStream out = Files.newOutputStream(tmp)) {
                int read;
                while ((read = in.read(buffer)) != -1) {
                    if (read > maxBytes - total) {
                        throw new IOException("Playerdata stream exceeded maximum size of " + maxBytes + " bytes");
                    }
                    total += read;
                    out.write(buffer, 0, read);
                }
                out.flush();
            }
            try {
                Files.move(tmp, destFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException ignored) {
                Files.move(tmp, destFile, StandardCopyOption.REPLACE_EXISTING);
            }
            moved = true;
            return total;
        } finally {
            if (!moved) {
                Files.deleteIfExists(tmp);
            }
        }
    }

    private static boolean isReservedWindowsName(String segment) {
        int dot = segment.indexOf('.');
        String base = (dot >= 0 ? segment.substring(0, dot) : segment).trim();
        return RESERVED_WINDOWS_NAMES.contains(base.toUpperCase(Locale.ROOT));
    }

    private static boolean containsControlOrNull(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                return true;
            }
        }
        return false;
    }
}
