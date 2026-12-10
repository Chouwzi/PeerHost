package io.peerhost.standby;

import java.util.Optional;

/**
 * Hardcoded allowlist of control actions accepted by {@link LocalControlServer}.
 *
 * <p>Pure JDK 21 — zero Bukkit imports. No dynamic command dispatch, reflection,
 * or shell execution is permitted.
 */
public enum ControlAction {
    STATUS("GET", "/status"),
    LOAD_WORLD("POST", "/load-world"),
    UNLOAD_WORLD("POST", "/unload-world"),
    SAVE_FLUSH("POST", "/save-flush"),
    SYNC_PLAYERDATA("POST", "/sync-playerdata");

    private final String httpMethod;
    private final String path;

    ControlAction(String httpMethod, String path) {
        this.httpMethod = httpMethod;
        this.path = path;
    }

    public String httpMethod() {
        return httpMethod;
    }

    public String path() {
        return path;
    }

    /**
     * Resolves an exact (HTTP method, raw request path) pair to a hardcoded action.
     */
    public static Optional<ControlAction> fromRoute(String method, String path) {
        if (method == null || path == null) {
            return Optional.empty();
        }
        for (ControlAction action : values()) {
            if (action.httpMethod.equals(method) && action.path.equals(path)) {
                return Optional.of(action);
            }
        }
        return Optional.empty();
    }

    /**
     * Returns true if {@code path} matches any defined control endpoint regardless of HTTP method.
     */
    public static boolean isKnownPath(String path) {
        if (path == null) {
            return false;
        }
        for (ControlAction action : values()) {
            if (action.path.equals(path)) {
                return true;
            }
        }
        return false;
    }
}
