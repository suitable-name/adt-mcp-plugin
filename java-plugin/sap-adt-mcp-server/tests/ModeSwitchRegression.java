package com.sap.adt.mcp.server;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.sap.adt.mcp.preferences.LocalEndpointSettings;
import com.sap.adt.mcp.preferences.PermissionsModel;
import com.sap.adt.mcp.server.e2e.KeyStorage;

/**
 * Harness for the Relay | Local switch (B5), the Local endpoint permissions profile (B4, D5), the mode settings and
 * the token (B6). The view's UI code is not covered here; its decisions live in {@link LocalModeController}.
 */
public final class ModeSwitchRegression {
    public static void main(String[] args) throws Exception {
        switchingStopsTheOtherSide();
        endpointStopsWhenTheProjectIsLost();
        localAllowedFalseBlocksTheStart();
        startFailures();
        autoStart();
        settings();
        localProfileStartsReadOnly();
        tokenRules();
        System.out.println("ModeSwitchRegression passed.");
    }

    private static void switchingStopsTheOtherSide() {
        FakeHost host = new FakeHost();
        LocalModeController controller = new LocalModeController(host, ServerMode.RELAY);
        requireTrue(controller.mode() == ServerMode.RELAY, "starts in relay");
        requireTrue(!controller.startLocal().ok(), "no start in relay mode");
        requireTrue(controller.switchTo(ServerMode.LOCAL).ok(), "switch to local");
        requireTrue(host.calls.equals(List.of("stopRelay", "persist:LOCAL")), "relay stopped first: " + host.calls);
        requireTrue(host.stored == ServerMode.LOCAL, "mode persisted");
        LocalModeController.Result started = controller.startLocal();
        requireTrue(started.ok() && controller.running() && controller.port() == 4711, "started: " + started.message());
        requireTrue(started.message().contains("http://127.0.0.1:4711/mcp"), "message names the URL");
        FakeEndpoint endpoint = host.created.get(0);
        host.calls.clear();
        requireTrue(controller.switchTo(ServerMode.RELAY).ok(), "switch back");
        requireTrue(endpoint.stopped && !controller.running(), "endpoint stopped when switching to relay");
        requireTrue(host.calls.equals(List.of("retireClient", "persist:RELAY")), "client retired: " + host.calls);
        // Back and forth without a restart.
        host.calls.clear();
        requireTrue(controller.switchTo(ServerMode.LOCAL).ok() && controller.startLocal().ok(), "local again");
        requireTrue(host.created.size() == 2 && controller.running(), "a fresh endpoint");
        // Switching to the active mode does nothing.
        host.calls.clear();
        requireTrue(controller.switchTo(ServerMode.LOCAL).ok() && host.calls.isEmpty(), "no-op switch");
        // Stop is idempotent.
        requireTrue(controller.stopLocal() && !controller.stopLocal(), "stop twice");
    }

    private static void endpointStopsWhenTheProjectIsLost() {
        FakeHost host = new FakeHost();
        LocalModeController controller = new LocalModeController(host, ServerMode.LOCAL);
        requireTrue(controller.startLocal().ok(), "start");
        requireTrue(controller.projectCheck(false) == null && controller.running(), "healthy project");
        String line = controller.projectCheck(true);
        requireTrue(line != null && line.contains("local endpoint was stopped"), "stopped on loss: " + line);
        requireTrue(!controller.running() && host.created.get(0).stopped, "not running");
        requireTrue(controller.projectCheck(true) == null, "nothing more to report");
        host.ready = false;
        requireTrue(!controller.startLocal().ok(), "no start without a project");
        requireTrue(host.created.size() == 1, "no endpoint created without a project");
    }

    private static void localAllowedFalseBlocksTheStart() {
        FakeHost host = new FakeHost();
        host.allowed = false;
        LocalModeController controller = new LocalModeController(host, ServerMode.LOCAL);
        requireTrue(controller.mode() == ServerMode.RELAY, "a stored local mode falls back to relay");
        requireTrue(!controller.switchTo(ServerMode.LOCAL).ok(), "switch refused");
        requireTrue(!controller.startLocal().ok() && host.created.isEmpty(), "start refused");
        // The administrator turns it off while the endpoint runs: it stops.
        host.allowed = true;
        LocalModeController running = new LocalModeController(host, ServerMode.LOCAL);
        requireTrue(running.startLocal().ok() && running.running(), "running");
        host.allowed = false;
        requireTrue(running.mode() == ServerMode.RELAY && !running.running(), "stopped when no longer allowed");

        // The setting itself: unset is allowed; locked means the administrator's value only.
        MapBackend backend = new MapBackend();
        PermissionsModel model = new PermissionsModel(backend);
        requireTrue(model.localAllowed(), "default allowed");
        model.saveLocalAllowed(false);
        requireTrue(!model.localAllowed(), "user can turn it off");
        backend.admin.put(PermissionsModel.KEY_LOCKED, "true");
        backend.admin.put(PermissionsModel.KEY_LOCAL_ALLOWED, "false");
        backend.user.put(PermissionsModel.KEY_LOCAL_ALLOWED, "true");
        requireTrue(!model.localAllowed(), "locked: the user's value is ignored");
        backend.admin.put(PermissionsModel.KEY_LOCAL_ALLOWED, "maybe");
        requireTrue(!model.localAllowed(), "garbage fails closed");
        try {
            model.saveLocalAllowed(true);
            throw new AssertionError("locked store accepted a save");
        } catch (IllegalStateException expected) {
            // locked
        }

        localRequireToken();
    }

    /** local.requireToken: default true, user can turn it off, administrator lock, garbage fails closed to true. */
    private static void localRequireToken() {
        MapBackend backend = new MapBackend();
        PermissionsModel model = new PermissionsModel(backend);
        requireTrue(model.localRequireToken(), "token required by default");
        model.saveLocalRequireToken(false);
        requireTrue(!model.localRequireToken(), "user can turn the token off");
        model.saveLocalRequireToken(true);
        requireTrue(model.localRequireToken(), "and on again");
        for (String garbage : new String[] {"maybe", "", " ", "0", "no", "off", "fals", "tru"}) {
            backend.user.put(PermissionsModel.KEY_LOCAL_REQUIRE_TOKEN, garbage);
            requireTrue(model.localRequireToken(), "unparsable user value '" + garbage + "' fails closed to true");
        }
        backend.user.put(PermissionsModel.KEY_LOCAL_REQUIRE_TOKEN, " FALSE ");
        requireTrue(!model.localRequireToken(), "false is case-insensitive and trimmed");
        // An administrator preset applies when the user set nothing, and the user's value wins while unlocked.
        backend.user.clear();
        backend.admin.put(PermissionsModel.KEY_LOCAL_REQUIRE_TOKEN, "false");
        requireTrue(!model.localRequireToken(), "administrator preset");
        backend.user.put(PermissionsModel.KEY_LOCAL_REQUIRE_TOKEN, "true");
        requireTrue(model.localRequireToken(), "unlocked: the user's value wins");
        // Locked: the administrator's value only, and no save.
        backend.admin.put(PermissionsModel.KEY_LOCKED, "true");
        backend.admin.put(PermissionsModel.KEY_LOCAL_REQUIRE_TOKEN, "true");
        backend.user.put(PermissionsModel.KEY_LOCAL_REQUIRE_TOKEN, "false");
        requireTrue(model.localRequireToken(), "locked: the user's false is ignored");
        backend.admin.remove(PermissionsModel.KEY_LOCAL_REQUIRE_TOKEN);
        requireTrue(model.localRequireToken(), "locked and unset: default true");
        backend.admin.put(PermissionsModel.KEY_LOCAL_REQUIRE_TOKEN, "false");
        requireTrue(!model.localRequireToken(), "locked: the administrator can turn it off");
        backend.admin.put(PermissionsModel.KEY_LOCAL_REQUIRE_TOKEN, "garbage");
        requireTrue(model.localRequireToken(), "locked: garbage fails closed");
        try {
            model.saveLocalRequireToken(false);
            throw new AssertionError("locked store accepted a save");
        } catch (IllegalStateException expected) {
            // locked
        }
        // An unreadable store fails closed to true.
        PermissionsModel broken = new PermissionsModel(new PermissionsModel.Backend() {
            @Override public String admin(String key) { throw new IllegalStateException("unreadable"); }
            @Override public String user(String key) { throw new IllegalStateException("unreadable"); }
            @Override public void putUser(String key, String value) { }
            @Override public void removeUser(String key) { }
        });
        requireTrue(broken.localRequireToken(), "unreadable store: true");
    }

    private static void startFailures() {
        FakeHost host = new FakeHost();
        host.startError = new LocalEndpointException(LocalEndpointException.Reason.PORT_IN_USE, "Port 4711 is already in use.");
        LocalModeController controller = new LocalModeController(host, ServerMode.LOCAL);
        LocalModeController.Result result = controller.startLocal();
        requireTrue(!result.ok() && result.message().contains("4711") && !controller.running(), "port in use");
        requireTrue(host.created.get(0).stopped, "the failed endpoint is released");
        host.startError = null;
        host.linkageError = true;
        LocalModeController.Result missing = new LocalModeController(host, ServerMode.LOCAL).startLocal();
        requireTrue(!missing.ok() && missing.message().contains("jdk.httpserver"), "missing module: " + missing.message());
    }

    private static void autoStart() {
        FakeHost host = new FakeHost();
        LocalModeController controller = new LocalModeController(host, ServerMode.LOCAL);
        requireTrue(!controller.shouldAutoStart(false, true), "off by default");
        requireTrue(controller.shouldAutoStart(true, true), "on with a selected project");
        requireTrue(!controller.shouldAutoStart(true, false), "not without a project");
        requireTrue(!new LocalModeController(new FakeHost(), ServerMode.RELAY).shouldAutoStart(true, true), "not in relay mode");
        controller.startLocal();
        requireTrue(!controller.shouldAutoStart(true, true), "not when already running");
    }

    private static void settings() {
        MapBackend backend = new MapBackend();
        LocalEndpointSettings settings = new LocalEndpointSettings(backend);
        requireTrue(settings.mode(true) == ServerMode.RELAY && settings.mode(false) == ServerMode.LOCAL,
                "default mode depends on a relay profile");
        settings.saveMode(ServerMode.LOCAL);
        requireTrue(settings.mode(true) == ServerMode.LOCAL, "stored mode wins");
        backend.user.put(LocalEndpointSettings.KEY_MODE, "garbage");
        requireTrue(settings.mode(true) == ServerMode.RELAY, "garbage counts as unset");
        requireTrue(settings.port() == 47_827, "default port");
        settings.savePort(50_000);
        requireTrue(settings.port() == 50_000, "saved port");
        for (String bad : List.of("0", "80", "70000", "abc", "-1", "")) {
            backend.user.put(LocalEndpointSettings.KEY_PORT, bad);
            requireTrue(settings.port() == 47_827, "bad port '" + bad + "'");
        }
        try {
            settings.savePort(80);
            throw new AssertionError("saved a privileged port");
        } catch (IllegalArgumentException expected) {
            // refused
        }
        backend.user.remove(LocalEndpointSettings.KEY_PORT);
        backend.admin.put(LocalEndpointSettings.KEY_PORT, "48000");
        requireTrue(settings.port() == 48_000, "administrator preset");
        requireTrue(!settings.autoStart(), "auto-start off by default");
        settings.saveAutoStart(true);
        requireTrue(settings.autoStart(), "auto-start on");
    }

    private static void localProfileStartsReadOnly() {
        MapBackend backend = new MapBackend();
        PermissionsModel model = new PermissionsModel(backend);
        // A new profile is read-only (D5); the relay desktop profile of the same shape is not.
        requireTrue(model.forLocalEndpoint().load().readOnly(), "local profile starts read-only");
        requireTrue(model.effectiveLocal().readOnly(), "effective local policy is read-only at first");
        String desktop = "a".repeat(64);
        requireTrue(!model.forDesktop(desktop).load().readOnly(), "a desktop profile is not");
        requireTrue(!model.load().readOnly(), "the global default is not read-only");
        // Writes are switched on deliberately; the global permissions still apply on top.
        model.forLocalEndpoint().save(false, null, List.of("Z*"));
        LocalPolicy local = model.effectiveLocal();
        requireTrue(!local.readOnly() && local.packagePatterns().equals(List.of("Z*")), "read-write limited to Z*");
        model.save(true, null, List.of());
        requireTrue(model.effectiveLocal().readOnly(), "global read-only wins");
        model.save(false, Set.of("sap_get_source"), List.of());
        requireTrue(model.effectiveLocal().allowedTools().equals(Set.of("sap_get_source")), "tool lists intersect");
        model.forLocalEndpoint().reset();
        requireTrue(model.forLocalEndpoint().load().readOnly(), "reset returns to read-only");
        // The profile has its own keys: it does not touch a desktop or the global values.
        for (String key : backend.user.keySet()) {
            requireTrue(!key.startsWith(PermissionsModel.DESKTOP_PREFIX + desktop), "keys " + key);
        }
        // A locked store ignores the user's profile values.
        model.forLocalEndpoint().save(false, null, List.of());
        backend.admin.put(PermissionsModel.KEY_LOCKED, "true");
        requireTrue(model.effectiveLocal().readOnly(), "locked: the user's profile is ignored");
    }

    private static void tokenRules() throws IOException {
        MemoryStorage storage = new MemoryStorage();
        LocalToken token = new LocalToken(storage);
        String first = token.current();
        requireTrue(LocalToken.valid(first) && first.length() == 43, "32 bytes, Base64url without padding");
        requireTrue(token.current().equals(first) && new LocalToken(storage).current().equals(first), "stored across starts");
        String second = token.rotate();
        requireTrue(!second.equals(first) && token.current().equals(second), "rotate replaces the token");
        requireTrue(new LocalToken(storage).current().equals(second), "the new token is stored");
        requireTrue(!new String(storage.blob, java.nio.charset.StandardCharsets.UTF_8).equals(first), "old token gone");
        // Damaged storage content is replaced, not used.
        storage.blob = "short".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        requireTrue(LocalToken.valid(new LocalToken(storage).current()), "invalid stored value is replaced");
        // A failing storage refuses requests instead of serving without a token.
        LocalToken broken = new LocalToken(new KeyStorage() {
            @Override public byte[] read() throws IOException { throw new IOException("x"); }
            @Override public void write(byte[] blob) throws IOException { throw new IOException("x"); }
        });
        requireTrue(broken.currentOrNull() == null, "storage failure gives no token");
        requireTrue(LocalToken.claudeCodeCommand(47_827, "TOKEN").equals("claude mcp add --scope user --transport http "
                + "sap-adt http://127.0.0.1:47827/mcp --header \"Authorization: Bearer TOKEN\""), "B7 command");
        requireTrue(LocalToken.claudeCodeCommand(47_827).equals("claude mcp add --scope user --transport http "
                + "sap-adt http://127.0.0.1:47827/mcp"), "B7 command without a token");
    }

    private static void requireTrue(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static final class MemoryStorage implements KeyStorage {
        byte[] blob;

        @Override public byte[] read() { return blob; }
        @Override public void write(byte[] value) { blob = value; }
    }

    private static final class MapBackend implements PermissionsModel.Backend {
        final Map<String, String> admin = new HashMap<>();
        final Map<String, String> user = new HashMap<>();

        @Override public String admin(String key) { return admin.get(key); }
        @Override public String user(String key) { return user.get(key); }
        @Override public void putUser(String key, String value) { user.put(key, value); }
        @Override public void removeUser(String key) { user.remove(key); }
    }

    private static final class FakeEndpoint implements LocalEndpoint {
        boolean running;
        boolean stopped;
        final LocalEndpointException error;

        FakeEndpoint(LocalEndpointException error) {
            this.error = error;
        }

        @Override
        public int start() throws LocalEndpointException {
            if (error != null) throw error;
            running = true;
            return 4711;
        }

        @Override public void stop() { running = false; stopped = true; }
        @Override public boolean running() { return running; }
        @Override public int port() { return running ? 4711 : 0; }
    }

    private static final class FakeHost implements LocalModeController.Host {
        final List<String> calls = new ArrayList<>();
        final List<FakeEndpoint> created = new ArrayList<>();
        boolean allowed = true;
        boolean ready = true;
        boolean linkageError;
        LocalEndpointException startError;
        ServerMode stored;

        @Override public boolean localAllowed() { return allowed; }
        @Override public int port() { return 4711; }
        @Override public boolean projectReady() { return ready; }
        @Override public void stopRelay() { calls.add("stopRelay"); }
        @Override public void retireClient() { calls.add("retireClient"); }
        @Override public void persistMode(ServerMode mode) { stored = mode; calls.add("persist:" + mode); }

        @Override
        public LocalEndpoint newEndpoint(int port) {
            if (linkageError) throw new NoClassDefFoundError("com/sun/net/httpserver/HttpServer");
            FakeEndpoint endpoint = new FakeEndpoint(startError);
            created.add(endpoint);
            return endpoint;
        }
    }
}
