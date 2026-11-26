package com.sap.adt.mcp.server;

/**
 * The local MCP endpoint as the mode controller and the view see it. The only implementation, {@link LocalMcpServer},
 * needs {@code com.sun.net.httpserver}; this interface keeps every caller free of that package, so a JRE without
 * the module still loads them.
 */
public interface LocalEndpoint {
    /**
     * Binds 127.0.0.1 and starts serving.
     *
     * @return the bound port
     * @throws LocalEndpointException with a user-readable message if the endpoint cannot start
     */
    int start() throws LocalEndpointException;

    /** Stops serving at once and interrupts running calls. Safe to call more than once. */
    void stop();

    boolean running();

    /** The port while running, otherwise 0. */
    int port();
}
