package com.sap.adt.mcp.server;

import java.util.Locale;

/** Which side of the SAP ADT Relay view is active. The two modes are exclusive (D1). */
public enum ServerMode {
    RELAY("relay"),
    LOCAL("local");

    private final String key;

    ServerMode(String key) {
        this.key = key;
    }

    /** The stored value: {@code relay} or {@code local}. */
    public String key() {
        return key;
    }

    /** The mode for a stored value, or null for anything else. */
    public static ServerMode parse(String value) {
        if (value == null) return null;
        String text = value.strip().toLowerCase(Locale.ROOT);
        for (ServerMode mode : values()) {
            if (mode.key.equals(text)) return mode;
        }
        return null;
    }
}
