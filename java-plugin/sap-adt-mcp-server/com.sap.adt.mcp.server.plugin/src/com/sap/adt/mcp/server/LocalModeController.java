package com.sap.adt.mcp.server;

/**
 * The mode and lifecycle rules of the SAP ADT Relay view, without any UI: which side is active, switching, starting
 * and stopping the local endpoint, and stopping it when the project is lost. The view supplies a {@link Host} and
 * shows the {@link Result} messages. Everything runs on the UI thread.
 *
 * <p>The modes are exclusive (D1): switching stops the running side first, and the endpoint never runs in Relay
 * mode.</p>
 */
public final class LocalModeController {
    /** What the view provides. */
    public interface Host {
        /** Whether {@code local.allowed} is true (administrator-lockable). Read on every use. */
        boolean localAllowed();

        /** The configured port. */
        int port();

        /** Whether the selected ABAP project is open and logged in, so tools could run. */
        boolean projectReady();

        /** Disconnects the relay and retires the ADT client, so the project can be used by the other mode. */
        void stopRelay();

        /** Releases the ADT client after the endpoint stopped; the project selection stays. */
        void retireClient();

        /** Creates the endpoint; may throw a {@link LinkageError} on a JRE without {@code jdk.httpserver}. */
        LocalEndpoint newEndpoint(int port);

        void persistMode(ServerMode mode);
    }

    /** The outcome of a command, with a line for the output area. */
    public record Result(boolean ok, String message) {
    }

    private final Host host;
    private ServerMode mode;
    private volatile LocalEndpoint endpoint;

    public LocalModeController(Host host, ServerMode initial) {
        this.host = host;
        this.mode = initial == ServerMode.LOCAL && !host.localAllowed() ? ServerMode.RELAY : initial;
    }

    /** The active mode. Local counts as Relay while {@code local.allowed} is false. */
    public ServerMode mode() {
        if (mode == ServerMode.LOCAL && !host.localAllowed()) {
            stopLocal();
            mode = ServerMode.RELAY;
        }
        return mode;
    }

    public boolean running() {
        return endpoint != null && endpoint.running();
    }

    /** The bound port while running, otherwise 0. */
    public int port() {
        return running() ? endpoint.port() : 0;
    }

    /**
     * Makes {@code target} the active mode after stopping the other side (disconnect the relay, or stop the
     * endpoint, then retire the ADT client). Switching to Local is refused when {@code local.allowed} is false.
     */
    public Result switchTo(ServerMode target) {
        if (target == mode()) return new Result(true, "");
        if (target == ServerMode.LOCAL && !host.localAllowed()) {
            return new Result(false, "Local mode is disabled by your administrator.");
        }
        if (target == ServerMode.LOCAL) {
            host.stopRelay();
        } else {
            stopLocal();
            host.retireClient();
        }
        mode = target;
        host.persistMode(target);
        return new Result(true, target == ServerMode.LOCAL ? "Switched to Local mode." : "Switched to Relay mode.");
    }

    /** Starts the endpoint in Local mode. The caller has selected the project and logged it on. */
    public Result startLocal() {
        if (mode() != ServerMode.LOCAL) return new Result(false, "Switch to Local mode first.");
        if (!host.localAllowed()) return new Result(false, "Local mode is disabled by your administrator.");
        if (running()) return new Result(true, "");
        if (!host.projectReady()) return new Result(false, "Select an ABAP project first.");
        LocalEndpoint created;
        try {
            created = host.newEndpoint(host.port());
        } catch (LinkageError e) {
            return new Result(false, "Local mode needs a JRE with jdk.httpserver.");
        }
        try {
            int port = created.start();
            endpoint = created;
            return new Result(true, "Local endpoint listening on http://127.0.0.1:" + port + "/mcp.");
        } catch (LocalEndpointException e) {
            created.stop();
            return new Result(false, e.getMessage());
        } catch (LinkageError e) {
            return new Result(false, "Local mode needs a JRE with jdk.httpserver.");
        }
    }

    /** Stops the endpoint if it runs. @return whether it was running */
    public boolean stopLocal() {
        LocalEndpoint stopping = endpoint;
        endpoint = null;
        if (stopping == null) return false;
        boolean was = stopping.running();
        stopping.stop();
        return was;
    }

    /**
     * Called every second by the view. Stops the endpoint when the project was closed or lost its login.
     *
     * @return the line for the output area, or null when nothing changed
     */
    public String projectCheck(boolean projectLost) {
        if (projectLost && stopLocal()) {
            return "The selected ADT project was closed or its login changed. The local endpoint was stopped.";
        }
        return null;
    }

    /**
     * Whether the view should start the endpoint when it opens ({@code local.autoStart}) with a project that is
     * still selected and open; starting then logs the project on (ADT may show its logon dialog).
     */
    public boolean shouldAutoStart(boolean autoStartSetting, boolean projectSelected) {
        return autoStartSetting && mode() == ServerMode.LOCAL && !running() && projectSelected;
    }
}
