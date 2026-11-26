package com.sap.adt.mcp.server;

/** The local endpoint could not start. The message is safe to show to the user. */
public final class LocalEndpointException extends Exception {
    private static final long serialVersionUID = 1L;

    /** Why the start failed. */
    public enum Reason {
        /** Another process (a second Eclipse, for example) holds the port. */
        PORT_IN_USE,
        /** The JRE has no {@code jdk.httpserver} module. */
        NO_HTTP_SERVER,
        OTHER
    }

    private final Reason reason;

    public LocalEndpointException(Reason reason, String message) {
        super(message);
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
