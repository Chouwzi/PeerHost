package io.peerhost.standby;

import io.peerhost.standby.LocalControlServer.ControlHandler;
import io.peerhost.standby.LocalControlServer.JsonBuilder;
import io.peerhost.standby.LocalControlServer.Response;
import org.bukkit.Bukkit;
import org.bukkit.Location;
import org.bukkit.World;
import org.bukkit.WorldBorder;
import org.bukkit.WorldCreator;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerLoginEvent;
import org.bukkit.event.player.PlayerPortalEvent;
import org.bukkit.event.player.PlayerRespawnEvent;
import org.bukkit.event.player.PlayerTeleportEvent;
import org.bukkit.generator.ChunkGenerator;
import org.bukkit.plugin.java.JavaPlugin;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Paper 1.21+ / 26.x hot-standby plugin for PeerHost v3 (Java 21 / 25 LTS).
 *
 * <p>Keeps a lightweight empty void world loaded while idling as a standby host, then accepts
 * HMAC-SHA256 authenticated loopback requests on {@code 127.0.0.1:<port>} (default {@code 25590})
 * to load/unload/flush the real survival world and safely copy UUID {@code playerdata} files.
 *
 * <p>Security invariants:
 * <ul>
 *   <li>Hardcoded {@link ControlAction} enum dispatch only — zero {@code Bukkit.dispatchCommand},
 *       zero reflection, zero process execution.</li>
 *   <li>Refuses to start the HTTP listener if {@code PEERHOST_STANDBY_SECRET} (or optional
 *       {@code 0o600} {@code PEERHOST_STANDBY_SECRET_FILE} outside {@code worldRoot}) is missing,
 *       short (&lt; 32 chars), or a placeholder.</li>
 *   <li>All Bukkit world mutations execute on the main server thread via
 *       {@link org.bukkit.scheduler.BukkitScheduler#callSyncMethod} with a strict timeout.</li>
 *   <li>Never unloads the primary dummy void world.</li>
 * </ul>
 */
public final class PeerHostStandbyPlugin extends JavaPlugin implements Listener, ControlHandler {

    private static final String ENV_SECRET = "PEERHOST_STANDBY_SECRET";
    private static final String ENV_SECRET_FILE = "PEERHOST_STANDBY_SECRET_FILE";
    private static final String ENV_PORT = "PEERHOST_STANDBY_PORT";
    private static final String ENV_WORLD_ROOT = "PEERHOST_STANDBY_WORLD_ROOT";
    private static final String ENV_DUMMY_WORLD = "PEERHOST_STANDBY_DUMMY_WORLD";
    private static final String ENV_SYNC_TIMEOUT = "PEERHOST_STANDBY_SYNC_TIMEOUT_SECONDS";

    private static final long DEFAULT_SYNC_TIMEOUT_SECONDS = 30L;
    private static final long MIN_SYNC_TIMEOUT_SECONDS = 5L;
    private static final long MAX_SYNC_TIMEOUT_SECONDS = 120L;

    private static final Set<String> LOAD_WORLD_KEYS = Set.of("world_name", "rel_path", "sync_playerdata");
    private static final Set<String> UNLOAD_WORLD_KEYS = Set.of("world_name", "save");
    private static final Set<String> SAVE_FLUSH_KEYS = Set.of("world_name");
    private static final Set<String> SYNC_PLAYERDATA_KEYS = Set.of("source_rel_path", "world_name");

    private final ReentrantLock operationLock = new ReentrantLock();
    private final Instant startedAt = Instant.now();

    private LocalControlServer controlServer;
    private Path worldRoot;
    private Path worldContainerReal;
    private volatile String dummyWorldName = "peerhost_void_standby";
    private volatile String activeWorldName;
    private long syncTimeoutSeconds = DEFAULT_SYNC_TIMEOUT_SECONDS;

    @Override
    public ChunkGenerator getDefaultWorldGenerator(String worldName, String id) {
        return new VoidChunkGenerator();
    }

    @Override
    public void onEnable() {
        try {
            this.worldContainerReal = getServer().getWorldContainer().toPath().toRealPath();
            this.worldRoot = resolveConfiguredWorldRoot(this.worldContainerReal);
            this.dummyWorldName = resolveDummyWorldName();
            this.syncTimeoutSeconds = parseSyncTimeoutSeconds();
            int port = parseControlPort();
            String secret = loadAndValidateSecret(this.worldRoot, this.worldContainerReal);

            this.controlServer = new LocalControlServer(port, secret, this, this.syncTimeoutSeconds);
            this.controlServer.start();
            getServer().getPluginManager().registerEvents(this, this);

            getLogger().info("PeerHostStandby enabled: listening on 127.0.0.1:"
                    + this.controlServer.getPort()
                    + " (dummy_world=" + this.dummyWorldName
                    + ", world_root=" + this.worldRoot + ")");
        } catch (Exception e) {
            getLogger().severe("PeerHostStandby failed to start control listener (fail-closed): " + e.getMessage());
            getServer().getPluginManager().disablePlugin(this);
        }
    }

    @Override
    public void onDisable() {
        LocalControlServer srv = this.controlServer;
        this.controlServer = null;
        if (srv != null) {
            srv.stop(1);
            getLogger().info("PeerHostStandby control listener stopped.");
        }
    }

    @Override
    public Response handle(ControlAction action, Map<String, String> params) {
        return switch (action) {
            case STATUS -> handleStatus();
            case LOAD_WORLD -> handleLoadWorld(params);
            case UNLOAD_WORLD -> handleUnloadWorld(params);
            case SAVE_FLUSH -> handleSaveFlush(params);
            case SYNC_PLAYERDATA -> handleSyncPlayerData(params);
        };
    }

    private Response handleStatus() {
        try {
            List<String> loadedWorlds = runOnMainThread(() -> {
                List<String> names = new ArrayList<>();
                for (World w : Bukkit.getWorlds()) {
                    names.add(w.getName());
                }
                return names;
            });
            String active = this.activeWorldName;
            long uptime = Math.max(0L, Instant.now().getEpochSecond() - startedAt.getEpochSecond());
            String json = new JsonBuilder()
                    .put("ok", true)
                    .put("action", ControlAction.STATUS.name())
                    .put("state", active == null ? "idle" : "active")
                    .put("dummy_world", this.dummyWorldName)
                    .put("active_world", active)
                    .put("world_root", this.worldRoot.toString())
                    .putStringList("loaded_worlds", loadedWorlds)
                    .put("uptime_seconds", uptime)
                    .build();
            return Response.okJson(json);
        } catch (TimeoutException e) {
            return Response.error(504, "main_thread_timeout", "Timed out querying server thread");
        } catch (Exception e) {
            return Response.error(500, "status_failed", "Failed to read standby status");
        }
    }

    private Response handleLoadWorld(Map<String, String> params) {
        Response keyErr = rejectUnknownKeys(params, LOAD_WORLD_KEYS);
        if (keyErr != null) {
            return keyErr;
        }
        String rawWorldName = params.get("world_name");
        String worldName;
        try {
            worldName = PathGuards.validateWorldName(rawWorldName);
            PathGuards.assertNotDummyWorld(worldName, this.dummyWorldName);
        } catch (IllegalArgumentException e) {
            return Response.error(400, "invalid_world_name", e.getMessage());
        }

        String relPath = params.getOrDefault("rel_path", worldName);
        Boolean syncPlayerData = parseOptionalBoolean(params.get("sync_playerdata"), false);
        if (syncPlayerData == null) {
            return Response.error(400, "invalid_parameter", "sync_playerdata must be 'true' or 'false'");
        }

        if (!operationLock.tryLock()) {
            return Response.error(409, "operation_in_progress", "Another world operation is already running");
        }
        long startNanos = System.nanoTime();
        try {
            Path resolvedDir = PathGuards.resolveSafeDirectory(this.worldRoot, relPath);
            Path expectedBukkitDir = this.worldContainerReal.resolve(worldName);
            if (!resolvedDir.equals(expectedBukkitDir)) {
                return Response.error(
                        400,
                        "world_path_mismatch",
                        "Target world directory must match <world_container>/<world_name>"
                );
            }

            // Validate optional Nether/End dimensions under Bukkit's world container, supporting
            // both legacy sibling dirs (<world>_nether, <world>_the_end) and Minecraft 26.1+
            // unified layout (<world>/dimensions/minecraft/{overworld,the_nether,the_end}),
            // strictly rejecting symlinks and path escapes.
            // Only load sibling <world>_nether / <world>_the_end via WorldCreator when those
            // legacy sibling directories actually exist — on MC 26.1+ unified layouts, calling
            // WorldCreator(<world>_nether) would create a bogus empty legacy folder.
            PathGuards.DimensionLayout layout = PathGuards.discoverDimensions(
                    this.worldContainerReal, worldName);
            boolean loadLegacyNether = layout.hasLegacyNether();
            boolean loadLegacyEnd = layout.hasLegacyEnd();
            if (layout.unifiedLayout()) {
                getLogger().info("Detected MC 26.1+ unified dimensions/minecraft layout for '"
                        + worldName + "' (nether=" + layout.hasUnifiedNether()
                        + ", end=" + layout.hasUnifiedEnd() + ")");
            }

            PathGuards.CopyResult copiedPlayerData = null;
            if (syncPlayerData) {
                Path srcPlayerData = resolvedDir.resolve("playerdata");
                if (Files.exists(srcPlayerData, LinkOption.NOFOLLOW_LINKS)) {
                    Path safeSrc = PathGuards.resolveSafeDirectory(this.worldRoot, relPath + "/playerdata");
                    Path safeDest = resolveOrCreatePlayerDataDir(this.dummyWorldName);
                    copiedPlayerData = PathGuards.safeCopyPlayerData(safeSrc, safeDest);
                }
            }

            final boolean loadNether = loadLegacyNether;
            final boolean loadEnd = loadLegacyEnd;
            List<String> dimensions = runOnMainThread(() -> {
                List<String> loaded = new ArrayList<>();
                World main = loadOrGetWorld(worldName, World.Environment.NORMAL);
                if (main == null) {
                    throw new IllegalStateException("Paper returned null when loading overworld");
                }
                loaded.add(main.getName());

                if (loadNether) {
                    World nether = loadOrGetWorld(worldName + "_nether", World.Environment.NETHER);
                    if (nether != null) {
                        loaded.add(nether.getName());
                    }
                }
                if (loadEnd) {
                    World end = loadOrGetWorld(worldName + "_the_end", World.Environment.THE_END);
                    if (end != null) {
                        loaded.add(end.getName());
                    }
                }
                if (layout.unifiedLayout()) {
                    if (layout.hasUnifiedNether() && !loaded.contains(worldName + "_nether")) {
                        World existingNether = Bukkit.getWorld(worldName + "_nether");
                        if (existingNether != null) {
                            loaded.add(existingNether.getName());
                        }
                    }
                    if (layout.hasUnifiedEnd() && !loaded.contains(worldName + "_the_end")) {
                        World existingEnd = Bukkit.getWorld(worldName + "_the_end");
                        if (existingEnd != null) {
                            loaded.add(existingEnd.getName());
                        }
                    }
                }

                this.activeWorldName = worldName;

                // Move any connected players currently parked in the dummy void world.
                World dummy = Bukkit.getWorld(this.dummyWorldName);
                if (dummy != null) {
                    Location targetSpawn = main.getSpawnLocation();
                    for (Player player : new ArrayList<>(dummy.getPlayers())) {
                        player.teleport(targetSpawn);
                    }
                }
                return loaded;
            });

            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);
            JsonBuilder jb = new JsonBuilder()
                    .put("ok", true)
                    .put("action", ControlAction.LOAD_WORLD.name())
                    .put("world_name", worldName)
                    .putStringList("dimensions", dimensions)
                    .put("elapsed_ms", elapsedMs);
            if (copiedPlayerData != null) {
                jb.put("playerdata_copied", copiedPlayerData.copied());
                jb.put("playerdata_skipped", copiedPlayerData.skipped());
            }
            return Response.okJson(jb.build());
        } catch (SecurityException e) {
            return Response.error(403, "path_rejected", e.getMessage());
        } catch (NoSuchFileException e) {
            return Response.error(404, "world_not_found", "Requested world directory was not found");
        } catch (IllegalArgumentException e) {
            return Response.error(400, "invalid_path", e.getMessage());
        } catch (TimeoutException e) {
            return Response.error(504, "main_thread_timeout", "Timed out waiting for world load on main thread");
        } catch (Exception e) {
            getLogger().warning("LOAD_WORLD failed for " + worldName + ": " + e.getMessage());
            return Response.error(500, "load_world_failed", "Failed to load requested world");
        } finally {
            operationLock.unlock();
        }
    }

    private Response handleUnloadWorld(Map<String, String> params) {
        Response keyErr = rejectUnknownKeys(params, UNLOAD_WORLD_KEYS);
        if (keyErr != null) {
            return keyErr;
        }
        String worldName;
        try {
            worldName = PathGuards.validateWorldName(params.get("world_name"));
        } catch (IllegalArgumentException e) {
            return Response.error(400, "invalid_world_name", e.getMessage());
        }
        try {
            PathGuards.assertNotDummyWorld(worldName, this.dummyWorldName);
        } catch (IllegalArgumentException e) {
            return Response.error(400, "dummy_world_protected", e.getMessage());
        }

        Boolean saveFlag = parseOptionalBoolean(params.get("save"), true);
        if (saveFlag == null) {
            return Response.error(400, "invalid_parameter", "save must be 'true' or 'false'");
        }

        if (!operationLock.tryLock()) {
            return Response.error(409, "operation_in_progress", "Another world operation is already running");
        }
        try {
            final boolean save = saveFlag;
            List<String> unloaded = runOnMainThread(() -> {
                World dummy = Bukkit.getWorld(this.dummyWorldName);
                Location fallbackSpawn = dummy != null ? dummy.getSpawnLocation() : null;
                List<String> targets = List.of(worldName + "_the_end", worldName + "_nether", worldName);
                List<String> removed = new ArrayList<>();

                if (save) {
                    Bukkit.savePlayers();
                }

                for (String targetName : targets) {
                    World w = Bukkit.getWorld(targetName);
                    if (w == null) {
                        continue;
                    }
                    if (fallbackSpawn != null) {
                        for (Player player : new ArrayList<>(w.getPlayers())) {
                            player.teleport(fallbackSpawn);
                        }
                    }
                    if (!Bukkit.unloadWorld(w, save)) {
                        throw new IllegalStateException("Bukkit refused to unload world: " + targetName);
                    }
                    removed.add(targetName);
                }

                if (worldName.equals(this.activeWorldName)) {
                    this.activeWorldName = null;
                }
                return removed;
            });

            if (unloaded.isEmpty()) {
                return Response.error(404, "world_not_loaded", "Target world is not currently loaded");
            }
            String json = new JsonBuilder()
                    .put("ok", true)
                    .put("action", ControlAction.UNLOAD_WORLD.name())
                    .put("world_name", worldName)
                    .put("saved", save)
                    .putStringList("unloaded_dimensions", unloaded)
                    .build();
            return Response.okJson(json);
        } catch (TimeoutException e) {
            return Response.error(504, "main_thread_timeout", "Timed out waiting for world unload on main thread");
        } catch (Exception e) {
            getLogger().warning("UNLOAD_WORLD failed for " + worldName + ": " + e.getMessage());
            return Response.error(500, "unload_world_failed", "Failed to unload requested world");
        } finally {
            operationLock.unlock();
        }
    }

    private Response handleSaveFlush(Map<String, String> params) {
        Response keyErr = rejectUnknownKeys(params, SAVE_FLUSH_KEYS);
        if (keyErr != null) {
            return keyErr;
        }
        String requested = params.get("world_name");
        String targetBase;
        if (requested != null) {
            try {
                targetBase = PathGuards.validateWorldName(requested);
            } catch (IllegalArgumentException e) {
                return Response.error(400, "invalid_world_name", e.getMessage());
            }
        } else {
            targetBase = this.activeWorldName;
        }

        if (!operationLock.tryLock()) {
            return Response.error(409, "operation_in_progress", "Another world operation is already running");
        }
        long startNanos = System.nanoTime();
        try {
            List<String> savedWorlds = runOnMainThread(() -> {
                Bukkit.savePlayers();
                List<String> saved = new ArrayList<>();
                if (targetBase != null) {
                    for (String name : List.of(targetBase, targetBase + "_nether", targetBase + "_the_end")) {
                        World w = Bukkit.getWorld(name);
                        if (w != null) {
                            w.save();
                            saved.add(w.getName());
                        }
                    }
                } else {
                    for (World w : Bukkit.getWorlds()) {
                        w.save();
                        saved.add(w.getName());
                    }
                }
                return saved;
            });

            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);
            String json = new JsonBuilder()
                    .put("ok", true)
                    .put("action", ControlAction.SAVE_FLUSH.name())
                    .putStringList("saved_worlds", savedWorlds)
                    .put("elapsed_ms", elapsedMs)
                    .build();
            return Response.okJson(json);
        } catch (TimeoutException e) {
            return Response.error(504, "main_thread_timeout", "Timed out flushing worlds on main thread");
        } catch (Exception e) {
            getLogger().warning("SAVE_FLUSH failed: " + e.getMessage());
            return Response.error(500, "save_flush_failed", "Failed to flush world data");
        } finally {
            operationLock.unlock();
        }
    }

    private Response handleSyncPlayerData(Map<String, String> params) {
        Response keyErr = rejectUnknownKeys(params, SYNC_PLAYERDATA_KEYS);
        if (keyErr != null) {
            return keyErr;
        }
        String sourceRelPath = params.get("source_rel_path");
        if (sourceRelPath == null || sourceRelPath.isEmpty()) {
            return Response.error(400, "missing_parameter", "source_rel_path is required");
        }
        String targetWorld = params.getOrDefault("world_name", this.dummyWorldName);
        try {
            targetWorld = PathGuards.validateWorldName(targetWorld);
        } catch (IllegalArgumentException e) {
            return Response.error(400, "invalid_world_name", e.getMessage());
        }

        if (!operationLock.tryLock()) {
            return Response.error(409, "operation_in_progress", "Another world operation is already running");
        }
        try {
            Path sourceDir = PathGuards.resolveSafeDirectory(this.worldRoot, sourceRelPath);
            Path destDir = resolveOrCreatePlayerDataDir(targetWorld);
            PathGuards.CopyResult result = PathGuards.safeCopyPlayerData(sourceDir, destDir);

            String json = new JsonBuilder()
                    .put("ok", true)
                    .put("action", ControlAction.SYNC_PLAYERDATA.name())
                    .put("target_world", targetWorld)
                    .put("copied", result.copied())
                    .put("skipped", result.skipped())
                    .put("total_bytes", result.totalBytes())
                    .build();
            return Response.okJson(json);
        } catch (SecurityException e) {
            return Response.error(403, "path_rejected", e.getMessage());
        } catch (NoSuchFileException e) {
            return Response.error(404, "directory_not_found", "Playerdata directory was not found");
        } catch (IllegalArgumentException e) {
            return Response.error(400, "invalid_path", e.getMessage());
        } catch (IOException e) {
            return Response.error(400, "copy_failed", e.getMessage());
        } finally {
            operationLock.unlock();
        }
    }

    // -------------------------------------------------------------------------
    // Portal / Respawn / Login / Join redirect hooks for hot-loaded survival worlds
    // -------------------------------------------------------------------------

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onPlayerLogin(PlayerLoginEvent event) {
        if (this.activeWorldName == null) {
            event.disallow(
                    PlayerLoginEvent.Result.KICK_OTHER,
                    "PeerHost standby is idle and not accepting players."
            );
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onPlayerJoin(PlayerJoinEvent event) {
        String active = this.activeWorldName;
        if (active == null) {
            return;
        }
        Player player = event.getPlayer();
        if (player.getWorld().getName().equals(this.dummyWorldName)) {
            World target = Bukkit.getWorld(active);
            if (target != null) {
                player.teleport(target.getSpawnLocation());
            }
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onPlayerRespawn(PlayerRespawnEvent event) {
        String active = this.activeWorldName;
        if (active == null) {
            return;
        }
        Location respawn = event.getRespawnLocation();
        World respawnWorld = respawn.getWorld();
        if (respawnWorld == null || respawnWorld.getName().equals(this.dummyWorldName)) {
            World target = Bukkit.getWorld(active);
            if (target != null) {
                event.setRespawnLocation(target.getSpawnLocation());
            }
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onPlayerPortal(PlayerPortalEvent event) {
        String active = this.activeWorldName;
        if (active == null) {
            return;
        }
        Location from = event.getFrom();
        World fromWorld = from.getWorld();
        if (fromWorld == null) {
            return;
        }
        String fromName = fromWorld.getName();
        PlayerTeleportEvent.TeleportCause cause = event.getCause();

        if (cause == PlayerTeleportEvent.TeleportCause.NETHER_PORTAL) {
            if (fromName.equals(active)) {
                World nether = Bukkit.getWorld(active + "_nether");
                if (nether != null) {
                    event.setTo(scalePortalLocation(from, nether, 1.0 / 8.0));
                }
            } else if (fromName.equals(active + "_nether")) {
                World overworld = Bukkit.getWorld(active);
                if (overworld != null) {
                    event.setTo(scalePortalLocation(from, overworld, 8.0));
                }
            }
        } else if (cause == PlayerTeleportEvent.TeleportCause.END_PORTAL) {
            if (fromName.equals(active)) {
                World end = Bukkit.getWorld(active + "_the_end");
                if (end != null) {
                    event.setTo(new Location(end, 100.5, 49.0, 0.5, 90.0f, 0.0f));
                }
            } else if (fromName.equals(active + "_the_end")) {
                World overworld = Bukkit.getWorld(active);
                if (overworld != null) {
                    Location respawn = event.getPlayer().getRespawnLocation();
                    if (respawn != null && respawn.getWorld() != null
                            && respawn.getWorld().getName().equals(active)) {
                        event.setTo(respawn);
                    } else {
                        event.setTo(overworld.getSpawnLocation());
                    }
                }
            }
        }
    }

    private static Location scalePortalLocation(Location from, World target, double scale) {
        double rawX = from.getX() * scale;
        double rawZ = from.getZ() * scale;
        WorldBorder border = target.getWorldBorder();
        Location center = border.getCenter();
        double half = Math.max(1.0, (border.getSize() / 2.0) - 16.0);
        double clampedX = Math.max(center.getX() - half, Math.min(center.getX() + half, rawX));
        double clampedZ = Math.max(center.getZ() - half, Math.min(center.getZ() + half, rawZ));
        double minY = target.getMinHeight() + 1.0;
        double maxY = target.getEnvironment() == World.Environment.NETHER
                ? Math.min(126.0, target.getMaxHeight() - 2.0)
                : target.getMaxHeight() - 2.0;
        double clampedY = Math.max(minY, Math.min(maxY, from.getY()));
        return new Location(target, clampedX, clampedY, clampedZ, from.getYaw(), from.getPitch());
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private World loadOrGetWorld(String name, World.Environment environment) {
        World existing = Bukkit.getWorld(name);
        if (existing != null) {
            return existing;
        }
        return Bukkit.createWorld(new WorldCreator(name).environment(environment));
    }

    private Path resolveOrCreatePlayerDataDir(String targetWorldName) throws IOException {
        Path targetWorldDir = PathGuards.resolveSafeDirectory(this.worldContainerReal, targetWorldName);
        Path playerDataDir = targetWorldDir.resolve("playerdata");
        if (!Files.exists(playerDataDir, LinkOption.NOFOLLOW_LINKS)) {
            Files.createDirectory(playerDataDir);
        }
        return PathGuards.resolveSafeDirectory(this.worldContainerReal, targetWorldName + "/playerdata");
    }

    private <T> T runOnMainThread(Callable<T> task) throws Exception {
        if (Bukkit.isPrimaryThread()) {
            return task.call();
        }
        Future<T> future = Bukkit.getScheduler().callSyncMethod(this, task);
        try {
            return future.get(this.syncTimeoutSeconds, TimeUnit.SECONDS);
        } catch (TimeoutException e) {
            future.cancel(false);
            throw e;
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof Exception ex) {
                throw ex;
            }
            throw new IllegalStateException("Main thread execution error", cause);
        }
    }

    private Path resolveConfiguredWorldRoot(Path defaultContainer) throws IOException {
        String configured = System.getenv(ENV_WORLD_ROOT);
        if (configured == null || configured.isBlank()) {
            return defaultContainer;
        }
        Path path = Path.of(configured.trim());
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)
                || Files.isSymbolicLink(path)
                || !Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException(ENV_WORLD_ROOT + " must point to an existing non-symlink directory");
        }
        return path.toRealPath();
    }

    private String resolveDummyWorldName() {
        String envDummy = System.getenv(ENV_DUMMY_WORLD);
        if (envDummy != null && !envDummy.isBlank()) {
            return PathGuards.validateWorldName(envDummy.trim());
        }
        List<World> worlds = Bukkit.getWorlds();
        if (!worlds.isEmpty()) {
            return PathGuards.validateWorldName(worlds.get(0).getName());
        }
        return "peerhost_void_standby";
    }

    private int parseControlPort() {
        String raw = System.getenv(ENV_PORT);
        if (raw == null || raw.isBlank()) {
            return LocalControlServer.DEFAULT_PORT;
        }
        int port;
        try {
            port = Integer.parseInt(raw.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(ENV_PORT + " must be an integer between 1024 and 65535");
        }
        if (port < 1024 || port > 65535) {
            throw new IllegalArgumentException(ENV_PORT + " must be between 1024 and 65535");
        }
        return port;
    }

    private long parseSyncTimeoutSeconds() {
        String raw = System.getenv(ENV_SYNC_TIMEOUT);
        if (raw == null || raw.isBlank()) {
            return DEFAULT_SYNC_TIMEOUT_SECONDS;
        }
        try {
            long parsed = Long.parseLong(raw.trim());
            return Math.max(MIN_SYNC_TIMEOUT_SECONDS, Math.min(MAX_SYNC_TIMEOUT_SECONDS, parsed));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(ENV_SYNC_TIMEOUT + " must be an integer");
        }
    }

    private static String loadAndValidateSecret(Path worldRoot, Path worldContainer) throws IOException {
        String envSecret = System.getenv(ENV_SECRET);
        if (envSecret != null && !envSecret.isEmpty()) {
            LocalControlServer.validateSecret(envSecret);
            return envSecret;
        }
        String secretFileEnv = System.getenv(ENV_SECRET_FILE);
        if (secretFileEnv != null && !secretFileEnv.isBlank()) {
            Path file = Path.of(secretFileEnv.trim());
            // Ensure file resides strictly outside both worldRoot and Paper's world container.
            String loaded = LocalControlServer.readSecretFile(file, worldRoot);
            if (!worldRoot.equals(worldContainer)) {
                LocalControlServer.readSecretFile(file, worldContainer);
            }
            return loaded;
        }
        throw new IllegalArgumentException(
                ENV_SECRET + " (or " + ENV_SECRET_FILE + " outside world directory) is required");
    }

    private static Response rejectUnknownKeys(Map<String, String> params, Set<String> allowed) {
        for (String key : params.keySet()) {
            if (!allowed.contains(key)) {
                return Response.error(400, "unknown_parameter", "Unsupported JSON key: " + key);
            }
        }
        return null;
    }

    private static Boolean parseOptionalBoolean(String raw, boolean defaultValue) {
        if (raw == null) {
            return defaultValue;
        }
        if ("true".equals(raw)) {
            return Boolean.TRUE;
        }
        if ("false".equals(raw)) {
            return Boolean.FALSE;
        }
        return null;
    }
}
