package com.sap.adt.mcp.server;

/** What a failed call left behind in SAP, as reported in the error result. */
public enum ErrorOutcome {
    /** The failure came before any write. */
    NOT_CHANGED("not_changed"),
    /** A write had started or the tool cannot tell. Check SAP before retrying. */
    UNKNOWN("unknown"),
    /** The tool undid its own change after a failure (reserved for tools that restore). */
    RESTORED("restored");

    private final String key;

    ErrorOutcome(String key) {
        this.key = key;
    }

    public String key() {
        return key;
    }
}
