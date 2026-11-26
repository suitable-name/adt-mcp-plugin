package com.sap.adt.mcp.server;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

import com.sap.adt.mcp.server.e2e.KeyStorage;

/**
 * The bearer token of the local endpoint (B6): 32 random bytes from {@link SecureRandom}, Base64url without padding,
 * kept in the storage the plugin gives it (Eclipse secure storage in the product). It is created on first use and
 * replaced by {@link #rotate}, which invalidates the old one at once. The token is never logged.
 */
public final class LocalToken {
    private static final int BYTES = 32;
    private final KeyStorage storage;
    private final SecureRandom random;
    private String cached;

    public LocalToken(KeyStorage storage) {
        this(storage, new SecureRandom());
    }

    LocalToken(KeyStorage storage, SecureRandom random) {
        this.storage = storage;
        this.random = random;
    }

    /** The current token, created and stored on first use. @throws IOException if the storage fails */
    public synchronized String current() throws IOException {
        if (cached != null) return cached;
        byte[] stored = storage.read();
        if (stored != null) {
            String text = new String(stored, StandardCharsets.UTF_8);
            if (valid(text)) {
                cached = text;
                return text;
            }
        }
        return rotate();
    }

    /** A new token, stored and in force from now on. The old one stops working at once. */
    public synchronized String rotate() throws IOException {
        byte[] bytes = new byte[BYTES];
        random.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        storage.write(token.getBytes(StandardCharsets.UTF_8));
        cached = token;
        return token;
    }

    /** The token for the request check: null when the storage fails, which refuses every request. */
    public String currentOrNull() {
        try {
            return current();
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    static boolean valid(String token) {
        return token.length() == 43 && token.chars().allMatch(c -> c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
                || c >= '0' && c <= '9' || c == '-' || c == '_');
    }

    /** The command the view copies for Claude Code (B7) when the token is required. */
    public static String claudeCodeCommand(int port, String token) {
        return claudeCodeCommand(port) + " --header \"Authorization: Bearer " + token + "\"";
    }

    /** The command when {@code local.requireToken} is off: no header, so no token ends up in the shell history. */
    public static String claudeCodeCommand(int port) {
        return "claude mcp add --scope user --transport http sap-adt http://127.0.0.1:" + port + "/mcp";
    }
}
