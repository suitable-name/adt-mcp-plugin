package com.sap.adt.mcp.server;

import java.util.Locale;

/**
 * How much of a SAP error a tool result carries (settings {@code errors.detail} and
 * {@code errors.detail.unencrypted}).
 *
 * <ul>
 * <li>{@link #NONE}: today's fixed text. Nothing from SAP.</li>
 * <li>{@link #SAP}: SAP's message, exception type, T100 key, HTTP status and the outcome.</li>
 * <li>{@link #FULL}: {@link #SAP} plus the stripped excerpt of a body that is not an ADT exception.</li>
 * </ul>
 *
 * <p>{@code errors.detail} applies to the local endpoint and to encrypted streams (default {@link #SAP}).
 * Legacy (unencrypted) relay calls use {@code errors.detail.unencrypted} (default {@link #NONE}), because the relay
 * can read those texts; {@code errors.detail} does not change them.</p>
 */
public enum ErrorDetail {
    NONE("none"),
    SAP("sap"),
    FULL("full");

    /** Default of {@code errors.detail.unencrypted}: legacy (unencrypted) relay calls. */
    public static final ErrorDetail LEGACY_DEFAULT = NONE;
    /** Default for encrypted streams from paired desktops. */
    public static final ErrorDetail ENCRYPTED_DEFAULT = SAP;
    /** Default for the local endpoint (Local mode). */
    public static final ErrorDetail LOCAL_DEFAULT = SAP;

    private final String key;

    ErrorDetail(String key) {
        this.key = key;
    }

    /** The stored value: {@code none}, {@code sap} or {@code full}. */
    public String key() {
        return key;
    }

    /** Whether the result carries anything from SAP. */
    public boolean passesSapText() {
        return this != NONE;
    }

    /** The level for a stored value, or null for anything else (callers fail closed to {@link #NONE}). */
    public static ErrorDetail parse(String value) {
        if (value == null) return null;
        String text = value.strip().toLowerCase(Locale.ROOT);
        for (ErrorDetail level : values()) {
            if (level.key.equals(text)) return level;
        }
        return null;
    }
}
