package com.sap.adt.mcp.preferences;

import com.sap.adt.mcp.server.ServerMode;

/**
 * Mode, port and auto-start of the local endpoint, free of Eclipse types so a harness can test them. The user's own
 * value wins over an administrator preset ({@code plugin_customization.ini}); {@code local.allowed} is separate (see
 * {@link PermissionsModel#localAllowed}) because the administrator lock applies to it.
 */
public final class LocalEndpointSettings {
    /** {@code relay} or {@code local}. Unset: relay if this workspace has a relay profile, otherwise local. */
    public static final String KEY_MODE = "mode";
    public static final String KEY_PORT = "local.port";
    /** "true" starts the endpoint when the view opens with a still-valid project. Default false. */
    public static final String KEY_AUTO_START = "local.autoStart";
    public static final int DEFAULT_PORT = 47_827;
    public static final int MIN_PORT = 1024;
    public static final int MAX_PORT = 65_535;

    private final PermissionsModel.Backend backend;

    public LocalEndpointSettings(PermissionsModel.Backend backend) {
        this.backend = backend;
    }

    private String value(String key) {
        try {
            String user = backend.user(key);
            if (user != null && !user.isBlank()) return user.strip();
            String admin = backend.admin(key);
            return admin == null || admin.isBlank() ? null : admin.strip();
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** The stored mode, or the default for a store without one. An unknown value counts as unset. */
    public ServerMode mode(boolean relayProfileExists) {
        ServerMode stored = ServerMode.parse(value(KEY_MODE));
        if (stored != null) return stored;
        return relayProfileExists ? ServerMode.RELAY : ServerMode.LOCAL;
    }

    public void saveMode(ServerMode mode) {
        backend.putUser(KEY_MODE, mode.key());
    }

    /** The configured port; anything unreadable or out of range is {@link #DEFAULT_PORT}. */
    public int port() {
        String text = value(KEY_PORT);
        if (text == null) return DEFAULT_PORT;
        try {
            int port = Integer.parseInt(text);
            return validPort(port) ? port : DEFAULT_PORT;
        } catch (NumberFormatException e) {
            return DEFAULT_PORT;
        }
    }

    public static boolean validPort(int port) {
        return port >= MIN_PORT && port <= MAX_PORT;
    }

    /** @throws IllegalArgumentException for a port outside 1024 to 65535 */
    public void savePort(int port) {
        if (!validPort(port)) {
            throw new IllegalArgumentException("The port must be between " + MIN_PORT + " and " + MAX_PORT + ".");
        }
        backend.putUser(KEY_PORT, Integer.toString(port));
    }

    public boolean autoStart() {
        return "true".equalsIgnoreCase(String.valueOf(value(KEY_AUTO_START)));
    }

    public void saveAutoStart(boolean enabled) {
        backend.putUser(KEY_AUTO_START, Boolean.toString(enabled));
    }
}
