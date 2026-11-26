package com.sap.adt.mcp.preferences;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import com.sap.adt.mcp.server.ErrorDetail;
import com.sap.adt.mcp.server.LocalPolicy;

/**
 * The storage rules for this Eclipse's local permissions, free of Eclipse types so a standalone harness can test them.
 *
 * <p>The user's own values live in the instance scope ({@link Backend#user}). Administrator presets and the lock
 * come from {@link Backend#admin}. When {@code permissions.locked} is true the user's values are ignored and
 * nothing can be saved.</p>
 */
public final class PermissionsModel {
    public static final String KEY_READ_ONLY = "permissions.readOnly";
    /** A comma-separated list of tool names, or {@link #ALL_TOOLS}. */
    public static final String KEY_ALLOWED_TOOLS = "permissions.allowedTools";
    /** A comma-separated list of package patterns. Empty means no local package restriction. */
    public static final String KEY_PACKAGE_PATTERNS = "permissions.packagePatterns";
    public static final String KEY_LOCKED = "permissions.locked";
    public static final String ALL_TOOLS = "*";
    /**
     * Whether this Eclipse still answers legacy (unencrypted) {@code tools/list} and {@code tools/call} from the
     * relay. "true" (the default in this version) or "false". Lockable with {@link #KEY_LOCKED}.
     */
    public static final String KEY_ALLOW_UNENCRYPTED = "relay.allowUnencrypted";
    /**
     * How much of a SAP error a tool result carries in Local mode and on encrypted streams: "none", "sap" or "full"
     * (see {@link ErrorDetail}). Unset means "sap". Lockable with {@link #KEY_LOCKED}. Legacy (unencrypted) relay
     * calls are not affected: see {@link #KEY_ERROR_DETAIL_UNENCRYPTED}.
     */
    public static final String KEY_ERROR_DETAIL = "errors.detail";
    /**
     * The same levels for legacy (unencrypted) relay calls, whose content the relay can read. Unset means "none".
     * Lockable with {@link #KEY_LOCKED}.
     */
    public static final String KEY_ERROR_DETAIL_UNENCRYPTED = "errors.detail.unencrypted";
    /**
     * Whether Local mode (the local MCP endpoint) may be used: "true" (the default) or "false". With
     * {@link #KEY_LOCKED} an administrator can forbid it.
     */
    public static final String KEY_LOCAL_ALLOWED = "local.allowed";
    /**
     * Whether the local endpoint demands a bearer token: "true" (the default) or "false". Lockable with
     * {@link #KEY_LOCKED} exactly like {@link #KEY_LOCAL_ALLOWED}. Anything but "false" counts as true.
     */
    public static final String KEY_LOCAL_REQUIRE_TOKEN = "local.requireToken";
    /** The key segment of the Local endpoint profile. A desktop key fingerprint is hex, so it can never equal this. */
    public static final String LOCAL_PROFILE = "local";

    /** Where the values come from. A null result means the key is not set in that layer. */
    public interface Backend {
        /** Administrator presets (plugin_customization.ini and the configuration scope). */
        String admin(String key);

        /** The user's instance-scope values. */
        String user(String key);

        void putUser(String key, String value);

        void removeUser(String key);
    }

    /** Per-desktop keys are {@code permissions.desktop.<key fingerprint>.<setting>} (D4). */
    public static final String DESKTOP_PREFIX = "permissions.desktop.";

    private final Backend backend;
    private final String readOnlyKey;
    private final String toolsKey;
    private final String patternsKey;
    /** What an unset read-only value means: false for the global permissions, true for the Local endpoint profile. */
    private final boolean readOnlyDefault;

    public PermissionsModel(Backend backend) {
        this(backend, KEY_READ_ONLY, KEY_ALLOWED_TOOLS, KEY_PACKAGE_PATTERNS, false);
    }

    private PermissionsModel(Backend backend, String readOnlyKey, String toolsKey, String patternsKey,
            boolean readOnlyDefault) {
        this.backend = backend;
        this.readOnlyKey = readOnlyKey;
        this.toolsKey = toolsKey;
        this.patternsKey = patternsKey;
        this.readOnlyDefault = readOnlyDefault;
    }

    /**
     * The same three settings for one paired desktop. Unset values mean "same as global": no read-only, all tools,
     * no patterns, so the desktop's policy adds no restriction of its own. The lock flag stays the global
     * {@link #KEY_LOCKED}.
     *
     * @param keyFingerprint the desktop's inner-key fingerprint, 64 lowercase hex characters
     * @throws IllegalArgumentException for anything else, so a value can never reshape a preference key
     */
    public PermissionsModel forDesktop(String keyFingerprint) {
        if (keyFingerprint == null || keyFingerprint.length() != 64
                || !keyFingerprint.chars().allMatch(c -> (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            throw new IllegalArgumentException("Invalid desktop key fingerprint.");
        }
        String prefix = DESKTOP_PREFIX + keyFingerprint + ".";
        return new PermissionsModel(backend, prefix + "readOnly", prefix + "allowedTools", prefix + "packagePatterns",
                false);
    }

    /**
     * The same three settings for the Local endpoint (Local mode), keyed {@code local} like a desktop. Unlike a
     * desktop, a profile that was never saved is read-only (D5): Local mode has no relay rule layer above it, so
     * writes must be switched on deliberately. The lock flag stays the global {@link #KEY_LOCKED}.
     */
    public PermissionsModel forLocalEndpoint() {
        String prefix = DESKTOP_PREFIX + LOCAL_PROFILE + ".";
        return new PermissionsModel(backend, prefix + "readOnly", prefix + "allowedTools", prefix + "packagePatterns",
                true);
    }

    /**
     * The policy for a call on the local endpoint: the global permissions combined with the Local endpoint profile.
     * Unreadable values refuse everything.
     */
    public LocalPolicy effectiveLocal() {
        LocalPolicy global = load();
        try {
            return global.intersect(forLocalEndpoint().load());
        } catch (RuntimeException e) {
            return LocalPolicy.blocked(global.locked());
        }
    }

    /**
     * Whether Local mode may be used. Unset means true. When the permissions are locked the value comes from the
     * administrator layers only. A value other than "true" or "false", or an unreadable store, counts as false.
     */
    public boolean localAllowed() {
        try {
            return "true".equalsIgnoreCase(value(locked(), KEY_LOCAL_ALLOWED, "true").strip());
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * Whether the local endpoint requires its bearer token, read on every request. Unset means true. When the
     * permissions are locked the value comes from the administrator layers only. Only the value "false" turns the
     * token off; any other value or an unreadable store fails closed to true.
     */
    public boolean localRequireToken() {
        try {
            return !"false".equalsIgnoreCase(value(locked(), KEY_LOCAL_REQUIRE_TOKEN, "true").strip());
        } catch (RuntimeException e) {
            return true;
        }
    }

    /** @throws IllegalStateException when the administrator locked the permissions */
    public void saveLocalRequireToken(boolean required) {
        if (locked()) throw new IllegalStateException("Locked by your administrator.");
        backend.putUser(KEY_LOCAL_REQUIRE_TOKEN, Boolean.toString(required));
    }

    /** @throws IllegalStateException when the administrator locked the permissions */
    public void saveLocalAllowed(boolean allowed) {
        if (locked()) throw new IllegalStateException("Locked by your administrator.");
        backend.putUser(KEY_LOCAL_ALLOWED, Boolean.toString(allowed));
    }

    /**
     * The policy for a call from one desktop: the global permissions combined with the desktop's own. A malformed
     * fingerprint or unreadable values refuse everything.
     */
    public LocalPolicy effectiveFor(String keyFingerprint) {
        LocalPolicy global = load();
        try {
            return global.intersect(forDesktop(keyFingerprint).load());
        } catch (RuntimeException e) {
            return LocalPolicy.blocked(global.locked());
        }
    }

    public boolean locked() {
        return "true".equalsIgnoreCase(String.valueOf(backend.admin(KEY_LOCKED)).strip());
    }

    private String value(boolean locked, String key, String fallback) {
        String user = locked ? null : backend.user(key);
        if (user != null) return user;
        String admin = backend.admin(key);
        return admin != null ? admin : fallback;
    }

    /** Read on every call, so a change applies to the next request. Unreadable values refuse everything. */
    public LocalPolicy load() {
        boolean locked = false;
        try {
            locked = locked();
            boolean readOnly = "true".equalsIgnoreCase(value(locked, readOnlyKey, Boolean.toString(readOnlyDefault)).strip());
            Set<String> tools = parseTools(value(locked, toolsKey, ALL_TOOLS));
            List<String> patterns = LocalPolicy.parsePatterns(value(locked, patternsKey, ""));
            return LocalPolicy.of(readOnly, tools, patterns, locked);
        } catch (RuntimeException e) {
            return LocalPolicy.blocked(locked);
        }
    }

    /**
     * Whether unencrypted relay calls are allowed, read on every call. Unset means true. When the permissions are
     * locked the value comes from the administrator layers only. Any value other than "true" or "false", or a
     * store that cannot be read, counts as false (fail closed).
     */
    public boolean allowUnencrypted() {
        try {
            String text = value(locked(), KEY_ALLOW_UNENCRYPTED, "true").strip();
            return "true".equalsIgnoreCase(text);
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** @throws IllegalStateException when the administrator locked the permissions */
    public void saveAllowUnencrypted(boolean allowed) {
        if (locked()) throw new IllegalStateException("Locked by your administrator.");
        backend.putUser(KEY_ALLOW_UNENCRYPTED, Boolean.toString(allowed));
    }

    /** Removes the user's own value, so the default (allowed) or the administrator's preset applies. */
    public void resetAllowUnencrypted() {
        if (locked()) throw new IllegalStateException("Locked by your administrator.");
        backend.removeUser(KEY_ALLOW_UNENCRYPTED);
    }

    /**
     * The error detail level of Local mode and encrypted streams, read on every call. Unset (or blank) means
     * {@code pathDefault}, which is {@link ErrorDetail#ENCRYPTED_DEFAULT} or {@link ErrorDetail#LOCAL_DEFAULT}. Legacy
     * relay calls do not read this key ({@link #unencryptedErrorDetail()}). When the permissions are locked the value comes from the
     * administrator layers only. An unknown value or a store that cannot be read counts as {@link ErrorDetail#NONE}
     * (fail closed).
     */
    public ErrorDetail errorDetail(ErrorDetail pathDefault) {
        ErrorDetail configured = configuredErrorDetail();
        return configured == null ? pathDefault : configured;
    }

    /** The configured level for Local mode and encrypted streams, or null when unset (then the default applies). */
    public ErrorDetail configuredErrorDetail() {
        return configured(KEY_ERROR_DETAIL);
    }

    private ErrorDetail configured(String key) {
        try {
            String text = value(locked(), key, "").strip();
            if (text.isEmpty()) return null;
            ErrorDetail level = ErrorDetail.parse(text);
            return level == null ? ErrorDetail.NONE : level;
        } catch (RuntimeException e) {
            return ErrorDetail.NONE;
        }
    }

    /**
     * The level of legacy (unencrypted) relay calls, read on every call: {@link ErrorDetail#LEGACY_DEFAULT} unless
     * {@link #KEY_ERROR_DETAIL_UNENCRYPTED} is set. Fails closed like {@link #errorDetail}.
     */
    public ErrorDetail unencryptedErrorDetail() {
        ErrorDetail configured = configuredUnencryptedErrorDetail();
        return configured == null ? ErrorDetail.LEGACY_DEFAULT : configured;
    }

    /** The configured level of legacy relay calls, or null when unset. */
    public ErrorDetail configuredUnencryptedErrorDetail() {
        return configured(KEY_ERROR_DETAIL_UNENCRYPTED);
    }

    /** @throws IllegalStateException when the administrator locked the permissions */
    public void saveUnencryptedErrorDetail(ErrorDetail level) {
        if (locked()) throw new IllegalStateException("Locked by your administrator.");
        backend.putUser(KEY_ERROR_DETAIL_UNENCRYPTED, level.key());
    }

    /** Removes the user's own value, so none or the administrator's preset applies. */
    public void resetUnencryptedErrorDetail() {
        if (locked()) throw new IllegalStateException("Locked by your administrator.");
        backend.removeUser(KEY_ERROR_DETAIL_UNENCRYPTED);
    }

    /** One line for the view, for example "SAP error detail: sap (unencrypted relay calls: none)". */
    public String errorDetailSummary() {
        ErrorDetail configured = configuredErrorDetail();
        return "SAP error detail: " + (configured == null ? ErrorDetail.ENCRYPTED_DEFAULT : configured).key()
                + " (unencrypted relay calls: " + unencryptedErrorDetail().key() + ")";
    }

    /** @throws IllegalStateException when the administrator locked the permissions */
    public void saveErrorDetail(ErrorDetail level) {
        if (locked()) throw new IllegalStateException("Locked by your administrator.");
        backend.putUser(KEY_ERROR_DETAIL, level.key());
    }

    /** Removes the user's own value, so the default of each call path or the administrator's preset applies. */
    public void resetErrorDetail() {
        if (locked()) throw new IllegalStateException("Locked by your administrator.");
        backend.removeUser(KEY_ERROR_DETAIL);
    }

    /** Null means all tools. */
    static Set<String> parseTools(String text) {
        String trimmed = text.strip();
        if (trimmed.equals(ALL_TOOLS)) return null;
        Set<String> names = new LinkedHashSet<>();
        for (String name : trimmed.split("[,;\\s]+")) {
            if (!name.isEmpty()) names.add(name);
        }
        return names;
    }

    /**
     * @param allowedTools tool names, or null for all
     * @throws IllegalStateException when the administrator locked the permissions
     * @throws IllegalArgumentException for an invalid pattern list
     */
    public void save(boolean readOnly, Set<String> allowedTools, List<String> patterns) {
        if (locked()) throw new IllegalStateException("Locked by your administrator.");
        LocalPolicy.of(readOnly, allowedTools, patterns, false); // validates before anything is written
        backend.putUser(readOnlyKey, Boolean.toString(readOnly));
        backend.putUser(toolsKey, allowedTools == null ? ALL_TOOLS : String.join(",", new TreeSet<>(allowedTools)));
        backend.putUser(patternsKey, String.join(",", patterns));
    }

    /** Removes the user's own values, so the defaults or the administrator's presets apply. */
    public void reset() {
        if (locked()) throw new IllegalStateException("Locked by your administrator.");
        backend.removeUser(readOnlyKey);
        backend.removeUser(toolsKey);
        backend.removeUser(patternsKey);
    }
}
