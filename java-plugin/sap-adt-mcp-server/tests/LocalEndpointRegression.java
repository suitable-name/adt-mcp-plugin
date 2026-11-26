package com.sap.adt.mcp.server;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sap.adt.mcp.sap.AdtRestClient;
import com.sap.adt.mcp.tools.McpTool;
import com.sap.adt.mcp.tools.ToolCatalog;
import com.sap.adt.mcp.tools.ToolClass;

/**
 * Harness for the local MCP endpoint (B1 to B4): every request check of B2 in order, every row of the protocol table
 * of B3, the token limiter, the port rule, cancel, deadline and client disconnect, and the busy rule of
 * {@code ToolExecutor.callLocal}. Real sockets on an ephemeral loopback port; raw requests, because the JDK HTTP
 * client forbids headers such as Host. No network beyond loopback, no SAP.
 */
public final class LocalEndpointRegression {
    private static final String TOKEN = "t".repeat(43);
    private static final AtomicLong NOW = new AtomicLong(1_000_000);
    private static final List<String> LOG = new CopyOnWriteArrayList<>();
    private static final List<Throwable> UNCAUGHT = new CopyOnWriteArrayList<>();
    private static final AtomicReference<String> TOKEN_NOW = new AtomicReference<>(TOKEN);
    private static final AtomicBoolean REQUIRE_TOKEN = new AtomicBoolean(true);
    private static final CountDownLatch BLOCK_STARTED = new CountDownLatch(1);
    private static final AtomicBoolean BLOCK_INTERRUPTED = new AtomicBoolean();
    private static final AtomicBoolean SLOW_RELEASE = new AtomicBoolean();
    private static final Object SLOW_LOCK = new Object();
    private static final List<String> SEEN = new CopyOnWriteArrayList<>();

    public static void main(String[] args) throws Exception {
        Thread.setDefaultUncaughtExceptionHandler((thread, error) -> {
            if ("main".equals(thread.getName())) {
                // A failure of the harness itself must fail the run, not vanish into the list below.
                error.printStackTrace();
                System.exit(1);
            }
            UNCAUGHT.add(error);
        });
        LocalEndpoint endpoint = LocalMcpServer.create(config(0, Duration.ofSeconds(30)));
        int port = endpoint.start();
        currentPort = port;
        try {
            loopbackOnly(port);
            pathAndMethod(port);
            hostAndOrigin(port);
            tokenAndLimiter(port);
            tokenNotRequired(port);
            contentTypeAndSize(port);
            legacyEra(port);
            modernEra(port);
            eraRules(port);
            envelopeErrors(port);
            callLogAndClasses(port);
            cancelInterruptsTheCall(port);
            clientDisconnectIsDiscarded(port);
            requireTrue(UNCAUGHT.isEmpty(), "uncaught exception in the server: " + UNCAUGHT);
        } finally {
            endpoint.stop();
        }
        requireTrue(!endpoint.running() && endpoint.port() == 0, "stop");
        portInUse();
        deadlineInterruptsTheCall();
        callLocalBusy();
        noTokenRefusesEverything();
        stalledConnectionsDoNotStarveTheServer();
        controlPlaneStaysFreeWhileCallsWait();
        fullQueueAnswersInsteadOfHanging();
        System.out.println("LocalEndpointRegression passed.");
    }

    // ---- configuration and fake dispatch

    private static LocalEndpointConfig config(int port, Duration deadline) {
        LocalDispatch dispatch = new LocalDispatch() {
            @Override
            public JsonObject listLocal(JsonElement id, LocalPolicy policy) {
                JsonObject tool = new JsonObject();
                tool.addProperty("name", "echo");
                JsonArray tools = new JsonArray();
                tools.add(tool);
                JsonObject result = new JsonObject();
                result.add("tools", tools);
                return ToolExecutor.success(id, result);
            }

            @Override
            public JsonObject callLocal(JsonElement id, JsonObject params, LocalPolicy policy, ErrorDetail detail) {
                String name = ToolExecutor.string(params.get("name"));
                SEEN.add(name + ":" + detail.key());
                if ("block".equals(name)) {
                    BLOCK_STARTED.countDown();
                    try {
                        Thread.sleep(60_000);
                    } catch (InterruptedException e) {
                        BLOCK_INTERRUPTED.set(true);
                        Thread.currentThread().interrupt();
                        return text(id, "interrupted", true);
                    }
                }
                if ("slow".equals(name)) {
                    synchronized (SLOW_LOCK) {
                        while (!SLOW_RELEASE.get()) {
                            try {
                                SLOW_LOCK.wait(100);
                            } catch (InterruptedException e) {
                                return text(id, "interrupted", true);
                            }
                        }
                    }
                }
                if ("denied".equals(name)) return ToolExecutor.error(id, ToolExecutor.LOCAL_DENIED, "no");
                if ("busy".equals(name)) return ToolExecutor.error(id, ToolExecutor.BUSY, "busy");
                if ("failing".equals(name)) return text(id, "failed", true);
                return text(id, "echo", false);
            }
        };
        return new LocalEndpointConfig(port, TOKEN_NOW::get, REQUIRE_TOKEN::get, dispatch, LocalPolicy::unrestricted,
                () -> ErrorDetail.SAP, NOW::get, "1.2.3", (tool, result, millis) -> LOG.add(tool + "/" + result),
                deadline);
    }

    private static JsonObject text(JsonElement id, String value, boolean error) {
        JsonObject item = new JsonObject();
        item.addProperty("type", "text");
        item.addProperty("text", value);
        JsonArray content = new JsonArray();
        content.add(item);
        JsonObject result = new JsonObject();
        result.add("content", content);
        result.addProperty("isError", error);
        return ToolExecutor.success(id, result);
    }

    // ---- B1, B2

    private static void loopbackOnly(int port) throws IOException {
        Response ok = post(port, headers(), ping(1));
        requireTrue(ok.status == 200, "loopback serves");
        // Any other local address of this machine must refuse the connection (bind is 127.0.0.1 only).
        for (NetworkInterface nic : Collections.list(NetworkInterface.getNetworkInterfaces())) {
            for (InetAddress address : Collections.list(nic.getInetAddresses())) {
                if (address.isLoopbackAddress() || address.getAddress().length != 4 || !nic.isUp()) continue;
                try (Socket socket = new Socket()) {
                    socket.connect(new InetSocketAddress(address, port), 500);
                    throw new AssertionError("The endpoint is reachable on " + address);
                } catch (IOException expected) {
                    // refused or unreachable, as required
                }
            }
        }
    }

    private static void pathAndMethod(int port) throws IOException {
        requireTrue(raw(port, "POST", "/", headers(), ping(1)).status == 404, "root path");
        requireTrue(raw(port, "POST", "/mcp/", headers(), ping(1)).status == 404, "trailing slash");
        requireTrue(raw(port, "POST", "/mcpx", headers(), ping(1)).status == 404, "prefix");
        requireTrue(raw(port, "POST", "/other", headers(), ping(1)).status == 404, "other");
        // The path check comes first, so a wrong path needs no token.
        Map<String, String> bare = new LinkedHashMap<>();
        bare.put("Host", "127.0.0.1:" + port);
        requireTrue(raw(port, "GET", "/nope", bare, null).status == 404, "path before everything");
        for (String method : List.of("GET", "DELETE", "OPTIONS", "PUT", "HEAD")) {
            Response response = raw(port, method, "/mcp", headers(), null);
            requireTrue(response.status == 405, method + " is " + response.status);
            requireTrue("POST".equals(response.header("allow")), "Allow header");
            requireTrue(response.headerNames().stream().noneMatch(name -> name.startsWith("access-control-")),
                    "no CORS headers on " + method);
        }
        // Method check comes before the token check.
        requireTrue(raw(port, "GET", "/mcp", bare, null).status == 405, "method before token");
    }

    private static void hostAndOrigin(int port) throws IOException {
        for (String host : List.of("evil.example:" + port, "127.0.0.1", "127.0.0.1:" + (port + 1), "[::1]:" + port,
                "127.0.0.1:" + port + ".evil.example", "localhost.evil.example:" + port)) {
            Map<String, String> headers = headers();
            headers.put("Host", host);
            requireTrue(raw(port, "POST", "/mcp", headers, ping(1)).status == 403, "foreign host " + host);
        }
        // HTTP/1.0 request without Host.
        requireTrue(rawLines(port, "POST /mcp HTTP/1.0\r\nAuthorization: Bearer " + TOKEN
                + "\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}").status == 403, "no host");
        Map<String, String> local = headers();
        local.put("Host", "localhost:" + port);
        requireTrue(raw(port, "POST", "/mcp", local, ping(1)).status == 200, "localhost host");
        local.put("Host", "LocalHost:" + port);
        requireTrue(raw(port, "POST", "/mcp", local, ping(1)).status == 200, "host is case-insensitive");
        // Any Origin gets 403, even with the right token and even a same-origin one.
        for (String origin : List.of("https://evil.example", "http://127.0.0.1:" + port, "null",
                "http://localhost:" + port)) {
            Map<String, String> headers = headers();
            headers.put("Origin", origin);
            requireTrue(raw(port, "POST", "/mcp", headers, ping(1)).status == 403, "origin " + origin);
        }
        // Host and Origin come before the token: no token, still 403.
        Map<String, String> noToken = headers();
        noToken.remove("Authorization");
        noToken.put("Origin", "https://evil.example");
        requireTrue(raw(port, "POST", "/mcp", noToken, ping(1)).status == 403, "origin before token");
        noToken.remove("Origin");
        noToken.put("Host", "evil.example");
        requireTrue(raw(port, "POST", "/mcp", noToken, ping(1)).status == 403, "host before token");
    }

    private static void tokenAndLimiter(int port) throws IOException {
        Map<String, String> missing = headers();
        missing.remove("Authorization");
        Response none = raw(port, "POST", "/mcp", missing, ping(1));
        requireTrue(none.status == 401 && none.header("www-authenticate") == null, "missing token: 401, no challenge");
        for (String wrong : List.of("Bearer wrong", "Bearer " + TOKEN + "x", "Bearer " + TOKEN.substring(1), "Basic abc",
                "Bearer", "Bearer ", TOKEN)) {
            Map<String, String> headers = headers();
            headers.put("Authorization", wrong);
            Response response = raw(port, "POST", "/mcp", headers, ping(1));
            requireTrue(response.status == 401 && response.header("www-authenticate") == null,
                    "wrong token '" + wrong + "' gives " + response.status);
        }
        // 1 missing + 7 wrong so far. 12 more reach 20 failures; the next wrong token gets 429.
        Map<String, String> wrong = headers();
        wrong.put("Authorization", "Bearer nope");
        for (int i = 0; i < 12; i++) {
            requireTrue(raw(port, "POST", "/mcp", wrong, ping(1)).status == 401, "failure " + i);
        }
        Response limited = raw(port, "POST", "/mcp", wrong, ping(1));
        requireTrue(limited.status == 429 && "60".equals(limited.header("retry-after")), "429 after 20 failures");
        // The correct token is always served, also while wrong ones are blocked.
        requireTrue(raw(port, "POST", "/mcp", headers(), ping(1)).status == 200, "correct token during the block");
        requireTrue(raw(port, "POST", "/mcp", wrong, ping(1)).status == 429, "still blocked");
        NOW.addAndGet(61_000);
        requireTrue(raw(port, "POST", "/mcp", wrong, ping(1)).status == 401, "block ends after a minute");
        // New token: the old one stops working at once.
        TOKEN_NOW.set("n".repeat(43));
        requireTrue(raw(port, "POST", "/mcp", headers(), ping(1)).status == 401, "old token refused after rotation");
        Map<String, String> fresh = headers();
        fresh.put("Authorization", "Bearer " + "n".repeat(43));
        requireTrue(raw(port, "POST", "/mcp", fresh, ping(1)).status == 200, "new token works");
        TOKEN_NOW.set(TOKEN);
        // Case-insensitive scheme, as HTTP allows.
        Map<String, String> lower = headers();
        lower.put("Authorization", "bearer " + TOKEN);
        requireTrue(raw(port, "POST", "/mcp", lower, ping(1)).status == 200, "scheme case");
    }

    /** local.requireToken=false: no token check, no limiter; every other B2 check stays; switching needs no restart. */
    private static void tokenNotRequired(int port) throws IOException {
        Map<String, String> missing = headers();
        missing.remove("Authorization");
        Map<String, String> wrong = headers();
        wrong.put("Authorization", "Bearer wrong");
        requireTrue(raw(port, "POST", "/mcp", missing, ping(1)).status == 401, "required: no header refused");
        REQUIRE_TOKEN.set(false);
        try {
            requireTrue(raw(port, "POST", "/mcp", missing, ping(1)).status == 200, "off: no Authorization is served");
            requireTrue(raw(port, "POST", "/mcp", wrong, ping(1)).status == 200, "off: a wrong token is ignored");
            requireTrue(post(port, headers(), ping(1)).status == 200, "off: the right token still works");
            // The limiter is not involved: far more than 20 wrong tokens are all served and counted nowhere.
            for (int i = 0; i < 30; i++) {
                requireTrue(raw(port, "POST", "/mcp", wrong, ping(1)).status == 200, "off: wrong token " + i);
            }
            // Every other check keeps working without a token.
            requireTrue(raw(port, "POST", "/other", missing, ping(1)).status == 404, "off: path");
            requireTrue(raw(port, "GET", "/mcp", missing, null).status == 405, "off: method");
            Map<String, String> foreignHost = new LinkedHashMap<>(missing);
            foreignHost.put("Host", "evil.example:" + port);
            requireTrue(raw(port, "POST", "/mcp", foreignHost, ping(1)).status == 403, "off: foreign Host is 403");
            Map<String, String> rebinding = new LinkedHashMap<>(missing);
            rebinding.put("Host", "127.0.0.1:" + (port + 1));
            requireTrue(raw(port, "POST", "/mcp", rebinding, ping(1)).status == 403, "off: wrong port in Host is 403");
            Map<String, String> origin = new LinkedHashMap<>(missing);
            origin.put("Origin", "https://evil.example");
            requireTrue(raw(port, "POST", "/mcp", origin, ping(1)).status == 403, "off: Origin is 403");
            origin.put("Origin", "http://127.0.0.1:" + port);
            requireTrue(raw(port, "POST", "/mcp", origin, ping(1)).status == 403, "off: same-origin Origin is 403");
            Map<String, String> plain = new LinkedHashMap<>(missing);
            plain.put("Content-Type", "text/plain");
            requireTrue(raw(port, "POST", "/mcp", plain, ping(1)).status == 415, "off: text/plain is 415");
            plain.remove("Content-Type");
            requireTrue(raw(port, "POST", "/mcp", plain, ping(1)).status == 415, "off: no content type is 415");
            int cap = 4 * 1024 * 1024;
            String padding = " ".repeat(cap - 2);
            requireTrue(post(port, missing, "{" + padding + "}").status != 413, "off: 4 MiB is allowed");
            requireTrue(post(port, missing, "{" + padding + " }").status == 413, "off: above 4 MiB is 413");
            Response declared = rawLines(port, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:" + port
                    + "\r\nContent-Type: application/json\r\nContent-Length: 99999999\r\nConnection: close\r\n\r\n");
            requireTrue(declared.status == 413, "off: declared length is 413: " + declared.status);
            // A tool call works without a token.
            Response call = post(port, missing, "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\","
                    + "\"params\":{\"name\":\"echo\",\"arguments\":{}}}");
            requireTrue(call.status == 200 && call.body.contains("echo"), "off: tools/call is served");
            // No token configured at all is fine while it is not required.
            TOKEN_NOW.set(null);
            requireTrue(raw(port, "POST", "/mcp", missing, ping(1)).status == 200, "off: no stored token needed");
            TOKEN_NOW.set(TOKEN);
        } finally {
            REQUIRE_TOKEN.set(true);
        }
        // Back on, without a restart: the next request is checked again, and the limiter saw none of the above.
        requireTrue(raw(port, "POST", "/mcp", missing, ping(1)).status == 401, "on again: no header refused");
        requireTrue(raw(port, "POST", "/mcp", wrong, ping(1)).status == 401, "on again: wrong token is 401, not 429");
        requireTrue(post(port, headers(), ping(1)).status == 200, "on again: the right token works");
    }

    private static void contentTypeAndSize(int port) throws IOException {
        Map<String, String> plain = headers();
        plain.put("Content-Type", "text/plain");
        requireTrue(raw(port, "POST", "/mcp", plain, ping(1)).status == 415, "text/plain");
        plain.put("Content-Type", "application/x-www-form-urlencoded");
        requireTrue(raw(port, "POST", "/mcp", plain, ping(1)).status == 415, "form");
        plain.remove("Content-Type");
        requireTrue(raw(port, "POST", "/mcp", plain, ping(1)).status == 415, "no content type");
        plain.put("Content-Type", "application/json; charset=latin1");
        requireTrue(raw(port, "POST", "/mcp", plain, ping(1)).status == 415, "other charset");
        plain.put("Content-Type", "application/json; charset=UTF-8");
        requireTrue(raw(port, "POST", "/mcp", plain, ping(1)).status == 200, "charset allowed");
        plain.put("Content-Type", "Application/JSON");
        requireTrue(raw(port, "POST", "/mcp", plain, ping(1)).status == 200, "media type is case-insensitive");
        // The type is checked before the size: a huge text/plain body is 415, not read.
        plain.put("Content-Type", "text/plain");
        requireTrue(raw(port, "POST", "/mcp", plain, "x".repeat(10)).status == 415, "type before size");

        // 4 MiB exactly is accepted by the size check (and is then invalid JSON); one more byte is 413.
        int cap = 4 * 1024 * 1024;
        String padding = " ".repeat(cap - 2);
        Response exact = post(port, headers(), "{" + padding + "}");
        requireTrue(exact.status != 413, "4 MiB is allowed");
        Response over = post(port, headers(), "{" + padding + " }");
        requireTrue(over.status == 413, "above 4 MiB: " + over.status);
        // A declared length above the cap is refused without reading the body.
        Response declared = rawLines(port, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nAuthorization: Bearer "
                + TOKEN + "\r\nContent-Type: application/json\r\nContent-Length: 99999999\r\nConnection: close\r\n\r\n");
        requireTrue(declared.status == 413, "declared length: " + declared.status);
    }

    // ---- B3

    private static void legacyEra(int port) throws IOException {
        for (String version : List.of("2025-03-26", "2025-06-18", "2025-11-25")) {
            Response response = post(port, headers(), "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\","
                    + "\"params\":{\"protocolVersion\":\"" + version + "\",\"capabilities\":{},"
                    + "\"clientInfo\":{\"name\":\"c\",\"version\":\"1\"}}}");
            requireTrue(response.status == 200 && response.json().has("result"), "initialize " + version);
            JsonObject result = response.json().getAsJsonObject("result");
            requireTrue(version.equals(result.get("protocolVersion").getAsString()), "version echoed " + version);
            requireTrue(!result.getAsJsonObject("capabilities").getAsJsonObject("tools").get("listChanged")
                    .getAsBoolean(), "listChanged false");
            requireTrue("sap-adt".equals(result.getAsJsonObject("serverInfo").get("name").getAsString())
                    && "1.2.3".equals(result.getAsJsonObject("serverInfo").get("version").getAsString()), "serverInfo");
            String instructions = result.get("instructions").getAsString();
            requireTrue(instructions.contains("selected") && instructions.contains("unknown"), "instructions");
            requireTrue(response.header("mcp-session-id") == null, "no session id issued");
            requireTrue(response.header("content-type").startsWith("application/json"), "json response");
        }
        Response unknown = post(port, headers(), "{\"jsonrpc\":\"2.0\",\"id\":\"a\",\"method\":\"initialize\","
                + "\"params\":{\"protocolVersion\":\"1999-01-01\"}}");
        requireTrue("2025-11-25".equals(unknown.json().getAsJsonObject("result").get("protocolVersion").getAsString()),
                "unknown version falls back to 2025-11-25");
        requireTrue("a".equals(unknown.json().get("id").getAsString()), "string id echoed");

        for (String method : List.of("notifications/initialized", "notifications/cancelled", "notifications/other")) {
            Response note = post(port, headers(), "{\"jsonrpc\":\"2.0\",\"method\":\"" + method + "\"}");
            requireTrue(note.status == 202 && note.body.isEmpty(), method + " is 202 without body");
        }
        // A session header from an old client is ignored and not echoed.
        Map<String, String> withSession = headers();
        withSession.put("Mcp-Session-Id", "abc");
        withSession.put("MCP-Protocol-Version", "2025-06-18");
        Response list = post(port, withSession, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}");
        requireTrue(list.status == 200 && list.header("mcp-session-id") == null, "legacy tools/list");
        requireTrue(list.json().getAsJsonObject("result").getAsJsonArray("tools").size() == 1, "tool listed");
        requireTrue(!list.json().getAsJsonObject("result").has("resultType"), "legacy result has no resultType");
        Response call = post(port, headers(), "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\","
                + "\"params\":{\"name\":\"echo\",\"arguments\":{}}}");
        requireTrue(call.status == 200 && !call.json().getAsJsonObject("result").get("isError").getAsBoolean(), "call");
        requireTrue(SEEN.contains("echo:sap"), "the effective error detail reaches the dispatch");
        Response ping = post(port, headers(), ping(4));
        requireTrue(ping.json().getAsJsonObject("result").size() == 0, "ping");
        Response unknownMethod = post(port, headers(), "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"resources/list\"}");
        requireTrue(unknownMethod.status == 200 && code(unknownMethod) == -32601, "legacy unknown method: 200/-32601");
    }

    private static String modern(String method, String params, int id) {
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"method\":\"" + method + "\",\"params\":" + params + "}";
    }

    private static String meta(String version) {
        return "\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"" + version
                + "\",\"io.modelcontextprotocol/clientInfo\":{\"name\":\"c\",\"version\":\"1\"},"
                + "\"io.modelcontextprotocol/clientCapabilities\":{}}";
    }

    private static Map<String, String> modernHeaders(String version, String method, String name) {
        Map<String, String> headers = headers();
        if (version != null) headers.put("MCP-Protocol-Version", version);
        if (method != null) headers.put("Mcp-Method", method);
        if (name != null) headers.put("Mcp-Name", name);
        return headers;
    }

    private static void modernEra(int port) throws IOException {
        String modern = "2026-07-28";
        Response discover = post(port, modernHeaders(modern, "server/discover", null),
                modern("server/discover", "{" + meta(modern) + "}", 1));
        requireTrue(discover.status == 200, "discover " + discover.body);
        JsonObject result = discover.json().getAsJsonObject("result");
        requireTrue(result.getAsJsonArray("supportedVersions").toString()
                .equals("[\"2026-07-28\",\"2025-11-25\",\"2025-06-18\",\"2025-03-26\"]"), "supportedVersions");
        requireTrue("complete".equals(result.get("resultType").getAsString()), "resultType");
        requireTrue("sap-adt".equals(result.getAsJsonObject("_meta").getAsJsonObject("io.modelcontextprotocol/serverInfo")
                .get("name").getAsString()), "serverInfo in _meta");
        requireTrue(result.has("capabilities") && result.has("instructions"), "capabilities and instructions");

        Response list = post(port, modernHeaders(modern, "tools/list", null), modern("tools/list", "{" + meta(modern) + "}", 2));
        requireTrue(list.status == 200 && list.json().getAsJsonObject("result").getAsJsonArray("tools").size() == 1,
                "modern list");
        Response ping = post(port, modernHeaders(modern, "ping", null), modern("ping", "{" + meta(modern) + "}", 3));
        requireTrue(ping.status == 200, "modern ping");
        String call = modern("tools/call", "{\"name\":\"echo\",\"arguments\":{}," + meta(modern) + "}", 4);
        requireTrue(post(port, modernHeaders(modern, "tools/call", "echo"), call).status == 200, "modern call");

        // Header validation: -32020 with 400.
        requireMismatch(post(port, modernHeaders(modern, "tools/call", null), call), "missing Mcp-Name");
        requireMismatch(post(port, modernHeaders(modern, "tools/call", "other"), call), "wrong Mcp-Name");
        requireMismatch(post(port, modernHeaders(modern, null, "echo"), call), "missing Mcp-Method");
        requireMismatch(post(port, modernHeaders(modern, "tools/list", "echo"), call), "wrong Mcp-Method");
        requireMismatch(post(port, modernHeaders(null, "tools/call", "echo"), call), "missing protocol header");
        requireMismatch(post(port, modernHeaders("2025-11-25", "tools/call", "echo"), call), "header version differs");
        requireMismatch(post(port, modernHeaders(modern, "server/discover", null), modern("server/discover",
                "{" + meta("2025-11-25") + "}", 5)), "discover version differs");
        // Base64 sentinel for Mcp-Name.
        String unicode = "tür_世";
        String encoded = "=?base64?" + Base64.getEncoder().encodeToString(unicode.getBytes(StandardCharsets.UTF_8)) + "?=";
        String unicodeCall = modern("tools/call", "{\"name\":\"" + unicode + "\",\"arguments\":{}," + meta(modern) + "}", 6);
        Response good = post(port, modernHeaders(modern, "tools/call", encoded), unicodeCall);
        requireTrue(good.status == 200, "base64 Mcp-Name matches: " + good.status + good.body);
        String wrong = "=?base64?" + Base64.getEncoder().encodeToString("other".getBytes(StandardCharsets.UTF_8)) + "?=";
        requireMismatch(post(port, modernHeaders(modern, "tools/call", wrong), unicodeCall), "base64 mismatch");
        requireMismatch(post(port, modernHeaders(modern, "tools/call", "=?base64?%%%?="), unicodeCall), "bad base64");
        requireMismatch(post(port, modernHeaders(modern, "tools/call", "echo"), unicodeCall), "plain vs unicode body");
        // Case: a name that looks like the sentinel must itself be encoded; the plain form is a mismatch.
        String sentinelName = "=?base64?abc?=";
        String sentinelCall = modern("tools/call", "{\"name\":\"" + sentinelName + "\",\"arguments\":{}," + meta(modern) + "}", 7);
        requireMismatch(post(port, modernHeaders(modern, "tools/call", sentinelName), sentinelCall), "sentinel-like plain");

        // Unsupported version: 400 with -32022 and data.supported / data.requested.
        Response old = post(port, modernHeaders("1900-01-01", "tools/list", null),
                modern("tools/list", "{" + meta("1900-01-01") + "}", 8));
        requireTrue(old.status == 400 && code(old) == -32022, "unsupported version: " + old.status + old.body);
        JsonObject data = old.json().getAsJsonObject("error").getAsJsonObject("data");
        requireTrue(data.getAsJsonArray("supported").size() == 4 && "1900-01-01".equals(data.get("requested").getAsString()),
                "data.supported and data.requested");

        // Unknown method: 404 with -32601 in the modern era.
        Response unknown = post(port, modernHeaders(modern, "resources/list", null),
                modern("resources/list", "{" + meta(modern) + "}", 9));
        requireTrue(unknown.status == 404 && code(unknown) == -32601, "modern unknown method: 404/-32601");
        // initialize is not a modern method.
        Response init = post(port, modernHeaders(modern, "initialize", null), modern("initialize", "{" + meta(modern) + "}", 10));
        requireTrue(init.status == 404 && code(init) == -32601, "initialize in the modern era");
        // Responses are JSON objects.
        requireTrue(unknown.header("content-type").startsWith("application/json"), "json content type on errors");
    }

    /** Header and _meta rules between the eras, and a client's response object. */
    private static void eraRules(int port) throws IOException {
        String list = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}";
        // (a) No modern _meta, but a header with a version this server does not support: 400.
        Map<String, String> unsupported = headers();
        unsupported.put("MCP-Protocol-Version", "1900-01-01");
        Response refused = post(port, unsupported, list);
        requireTrue(refused.status == 400 && code(refused) == -32022, "unsupported header version: " + refused.status);
        requireTrue(refused.json().getAsJsonObject("error").getAsJsonObject("data").getAsJsonArray("supported").size() == 4,
                "supported versions are listed");
        requireTrue(post(port, unsupported, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}").status == 400,
                "a notification with an unsupported header version");
        requireTrue(post(port, unsupported, ping(2)).status == 400, "ping with an unsupported header version");
        Map<String, String> bare = headers();
        bare.put("MCP-Protocol-Version", "2026-07-28");
        Response noMeta = post(port, bare, list);
        requireTrue(noMeta.status == 400 && code(noMeta) == -32020, "modern header without _meta: " + noMeta.status);
        for (String version : List.of("2025-03-26", "2025-06-18", "2025-11-25")) {
            Map<String, String> ok = headers();
            ok.put("MCP-Protocol-Version", version);
            requireTrue(post(port, ok, list).status == 200, "supported legacy header " + version);
        }

        // (b) A legacy version in _meta is served with the legacy semantics: no resultType, 200 for an unknown method.
        for (String version : List.of("2025-03-26", "2025-06-18", "2025-11-25")) {
            for (boolean withHeader : List.of(false, true)) {
                Map<String, String> headers = headers();
                if (withHeader) headers.put("MCP-Protocol-Version", version);
                Response served = post(port, headers, modern("tools/list", "{" + meta(version) + "}", 3));
                requireTrue(served.status == 200 && served.json().has("result"), "legacy _meta " + version + " " + served.body);
                requireTrue(!served.json().getAsJsonObject("result").has("resultType"), "no resultType for " + version);
                Response unknown = post(port, headers, modern("resources/list", "{" + meta(version) + "}", 4));
                requireTrue(unknown.status == 200 && code(unknown) == -32601, "legacy semantics: 200/-32601");
                Response init = post(port, headers, modern("initialize", "{" + meta(version) + ",\"protocolVersion\":\""
                        + version + "\"}", 5));
                requireTrue(init.status == 200 && init.json().getAsJsonObject("result").has("serverInfo"), "initialize works");
            }
        }
        Map<String, String> differs = headers();
        differs.put("MCP-Protocol-Version", "2025-06-18");
        Response other = post(port, differs, modern("tools/list", "{" + meta("2025-11-25") + "}", 6));
        requireTrue(other.status == 400 && code(other) == -32020, "header differs from a legacy _meta version");

        // (c) A client's response object is accepted without a body in the legacy era.
        for (String body : List.of("{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{}}",
                "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"error\":{\"code\":-32601,\"message\":\"no\"}}")) {
            Response response = post(port, headers(), body);
            requireTrue(response.status == 202 && response.body.isEmpty(), "client response: " + response.status);
            Map<String, String> legacy = headers();
            legacy.put("MCP-Protocol-Version", "2025-06-18");
            requireTrue(post(port, legacy, body).status == 202, "client response with a legacy header");
            requireTrue(post(port, unsupported, body).status == 400, "client response with an unsupported header");
            requireTrue(post(port, bare, body).status == 400, "no 202 for a client that announces 2026-07-28");
        }
        // An object with a method is still a request; an empty object is still invalid.
        requireTrue(post(port, headers(), "{\"jsonrpc\":\"2.0\",\"id\":9}").status == 400, "neither method nor result");
    }

    private static void requireMismatch(Response response, String what) {
        requireTrue(response.status == 400 && code(response) == -32020, what + ": " + response.status + " " + response.body);
    }

    private static void envelopeErrors(int port) throws IOException {
        Response array = post(port, headers(), "[" + ping(1) + "," + ping(2) + "]");
        requireTrue(array.status == 400 && code(array) == -32600, "array body: 400/-32600");
        Response invalid = post(port, headers(), "{not json");
        requireTrue(invalid.status == 400 && code(invalid) == -32700, "invalid JSON");
        Response empty = post(port, headers(), "");
        requireTrue(empty.status == 400, "empty body");
        Response badId = post(port, headers(), "{\"jsonrpc\":\"2.0\",\"id\":1.5,\"method\":\"ping\"}");
        requireTrue(badId.status == 400 && code(badId) == -32600, "fractional id");
        Response nullId = post(port, headers(), "{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}");
        requireTrue(nullId.status == 400, "null id");
        Response badVersion = post(port, headers(), "{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"ping\"}");
        requireTrue(badVersion.status == 400 && code(badVersion) == -32600, "jsonrpc version");
        Response badParams = post(port, headers(), "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":[]}");
        requireTrue(badParams.status == 400 && code(badParams) == -32602, "params not an object");
        // String and negative or zero integer ids are fine for MCP.
        requireTrue(post(port, headers(), "{\"jsonrpc\":\"2.0\",\"id\":\"abc\",\"method\":\"ping\"}").status == 200, "string id");
        requireTrue(post(port, headers(), "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"ping\"}").status == 200, "zero id");
        // Invalid UTF-8.
        Response utf = rawBytes(port, headers(), new byte[] {'{', (byte) 0xC3, (byte) 0x28, '}'});
        requireTrue(utf.status == 400, "invalid UTF-8");
    }

    private static void callLogAndClasses(int port) throws IOException {
        LOG.clear();
        for (String name : List.of("echo", "denied", "busy", "failing")) {
            post(port, headers(), "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\""
                    + name + "\",\"arguments\":{\"secret\":\"S3CR3T\"}}}");
        }
        post(port, headers(), "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"a b\\nc\"}}");
        requireTrue(LOG.equals(List.of("echo/ok", "denied/denied", "busy/busy", "failing/tool-error", "?/ok")), "log " + LOG);
        requireTrue(LOG.stream().noneMatch(line -> line.contains("S3CR3T")), "no arguments in the log");
    }

    private static void cancelInterruptsTheCall(int port) throws Exception {
        LOG.clear();
        AtomicReference<Response> blocked = new AtomicReference<>();
        Thread caller = new Thread(() -> {
            try {
                blocked.set(post(port, headers(), "{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"tools/call\","
                        + "\"params\":{\"name\":\"block\",\"arguments\":{}}}"));
            } catch (IOException e) {
                throw new AssertionError(e);
            }
        });
        caller.start();
        requireTrue(BLOCK_STARTED.await(10, TimeUnit.SECONDS), "call started");
        // A cancel for another id changes nothing.
        post(port, headers(), "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":41}}");
        Thread.sleep(200);
        requireTrue(!BLOCK_INTERRUPTED.get(), "a cancel for another request does nothing");
        Response cancel = post(port, headers(), "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\","
                + "\"params\":{\"requestId\":42,\"reason\":\"user\"}}");
        requireTrue(cancel.status == 202, "cancel is accepted");
        caller.join(10_000);
        requireTrue(!caller.isAlive() && BLOCK_INTERRUPTED.get(), "the running call was interrupted");
        requireTrue(blocked.get().status == 200, "the interrupted call still answers");
        // The worker thread is clean afterwards: the next calls work.
        for (int i = 0; i < 6; i++) requireTrue(post(port, headers(), ping(100 + i)).status == 200, "after cancel");
    }

    private static void clientDisconnectIsDiscarded(int port) throws Exception {
        LOG.clear();
        SLOW_RELEASE.set(false);
        try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), port)) {
            byte[] body = ("{\"jsonrpc\":\"2.0\",\"id\":77,\"method\":\"tools/call\",\"params\":{\"name\":\"slow\"}}")
                    .getBytes(StandardCharsets.UTF_8);
            OutputStream out = socket.getOutputStream();
            out.write(("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nAuthorization: Bearer " + TOKEN
                    + "\r\nContent-Type: application/json\r\nContent-Length: " + body.length + "\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            out.write(body);
            out.flush();
            Thread.sleep(300);
        }
        // The client is gone; the call runs on. Release it and check the server is healthy.
        synchronized (SLOW_LOCK) {
            SLOW_RELEASE.set(true);
            SLOW_LOCK.notifyAll();
        }
        long end = System.currentTimeMillis() + 10_000;
        while (!LOG.contains("slow/ok") && System.currentTimeMillis() < end) Thread.sleep(50);
        requireTrue(LOG.contains("slow/ok"), "the abandoned call ran to its end: " + LOG);
        Thread.sleep(200);
        requireTrue(post(port, headers(), ping(1)).status == 200, "server healthy after a disconnect");
        requireTrue(UNCAUGHT.isEmpty(), "no error from the discarded reply: " + UNCAUGHT);
    }

    // ---- separate server instances

    private static void portInUse() throws Exception {
        LocalEndpoint first = LocalMcpServer.create(config(0, Duration.ofSeconds(30)));
        int port = first.start();
        try {
            LocalEndpoint second = LocalMcpServer.create(config(port, Duration.ofSeconds(30)));
            try {
                second.start();
                throw new AssertionError("A taken port must fail the start.");
            } catch (LocalEndpointException e) {
                requireTrue(e.reason() == LocalEndpointException.Reason.PORT_IN_USE, "reason");
                requireTrue(e.getMessage().contains(Integer.toString(port)), "the message names the port");
            }
            requireTrue(!second.running(), "not running");
            requireTrue(post(port, headers(port), ping(1)).status == 200, "the first keeps serving");
        } finally {
            first.stop();
        }
    }

    private static void deadlineInterruptsTheCall() throws Exception {
        BLOCK_INTERRUPTED.set(false);
        LocalEndpoint endpoint = LocalMcpServer.create(config(0, Duration.ofMillis(300)));
        int port = endpoint.start();
        try {
            long start = System.currentTimeMillis();
            Response response = post(port, headers(port), "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\","
                    + "\"params\":{\"name\":\"block\",\"arguments\":{}}}");
            requireTrue(response.status == 200 && BLOCK_INTERRUPTED.get(), "deadline interrupts the call");
            requireTrue(System.currentTimeMillis() - start < 8_000, "deadline was applied");
            requireTrue(post(port, headers(port), ping(2)).status == 200, "worker thread clean after the deadline");
        } finally {
            endpoint.stop();
        }
    }

    private static void noTokenRefusesEverything() throws Exception {
        TOKEN_NOW.set(null);
        LocalEndpoint endpoint = LocalMcpServer.create(config(0, Duration.ofSeconds(30)));
        int port = endpoint.start();
        try {
            requireTrue(post(port, headers(port), ping(1)).status == 401, "no token configured: fail closed");
            Map<String, String> empty = headers(port);
            empty.put("Authorization", "Bearer ");
            requireTrue(post(port, empty, ping(1)).status == 401, "empty bearer");
        } finally {
            endpoint.stop();
            TOKEN_NOW.set(TOKEN);
        }
    }

    // ---- worker starvation (stalled connections, busy calls, full queue)

    /** A request with valid headers and a large declared body that never arrives. */
    private static Socket stalled(int port, boolean withToken) throws IOException {
        Socket socket = new Socket(InetAddress.getLoopbackAddress(), port);
        socket.getOutputStream().write(("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\n"
                + (withToken ? "Authorization: Bearer " + TOKEN + "\r\n" : "")
                + "Content-Type: application/json\r\nContent-Length: 1000000\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII));
        socket.getOutputStream().flush();
        return socket;
    }

    private static long pingMillis(int port) throws IOException {
        long begin = System.currentTimeMillis();
        requireTrue(post(port, headers(port), ping(1)).status == 200, "a legitimate request is answered");
        return System.currentTimeMillis() - begin;
    }

    private static void stalledConnectionsDoNotStarveTheServer() throws Exception {
        LocalEndpoint endpoint = LocalMcpServer.create(config(0, Duration.ofSeconds(30)));
        int port = endpoint.start();
        List<Socket> open = new ArrayList<>();
        try {
            // More stalled connections than the old pool had threads, without a token: refused at once, nothing held.
            for (int i = 0; i < 12; i++) open.add(stalled(port, false));
            // And with a token, fewer than there are workers: each holds one worker until its body deadline.
            for (int i = 0; i < 6; i++) open.add(stalled(port, true));
            Thread.sleep(300);
            long fast = pingMillis(port);
            requireTrue(fast < 3_000, "stalled connections did not delay a legitimate request: " + fast + " ms");
            for (Socket socket : open) socket.close();
            open.clear();
            // More stalled bodies than workers: the body deadline frees the workers within a few seconds.
            for (int i = 0; i < 16; i++) open.add(stalled(port, true));
            Thread.sleep(300);
            long recovered = pingMillis(port);
            requireTrue(recovered < 9_000, "workers were freed by the body deadline: " + recovered + " ms");
            requireTrue(pingMillis(port) < 3_000, "the server is free again while the clients are still connected");
            // The stalled clients get an answer or a closed connection, never a hang.
            for (Socket socket : open) {
                socket.setSoTimeout(15_000);
                try {
                    socket.getInputStream().read();
                } catch (java.net.SocketTimeoutException e) {
                    throw new AssertionError("A stalled connection was left hanging.");
                } catch (IOException expected) {
                    // closed by the server
                }
            }
            requireTrue(UNCAUGHT.isEmpty(), "no uncaught error: " + UNCAUGHT);
        } finally {
            for (Socket socket : open) socket.close();
            endpoint.stop();
        }
    }

    private static void controlPlaneStaysFreeWhileCallsWait() throws Exception {
        SLOW_RELEASE.set(false);
        LocalEndpoint endpoint = LocalMcpServer.createSized(config(0, Duration.ofSeconds(30)), 4, 8, 2);
        int port = endpoint.start();
        List<Thread> callers = new ArrayList<>();
        AtomicLong answered = new AtomicLong();
        try {
            for (int i = 0; i < 2; i++) {
                int id = 500 + i;
                Thread caller = new Thread(() -> {
                    try {
                        if (post(port, headers(port), "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"method\":\"tools/call\","
                                + "\"params\":{\"name\":\"slow\"}}").status == 200) answered.incrementAndGet();
                    } catch (IOException e) {
                        throw new AssertionError(e);
                    }
                });
                caller.start();
                callers.add(caller);
            }
            Thread.sleep(500);
            long begin = System.currentTimeMillis();
            // The cap is reached: a third call is answered "busy" at once.
            Response busy = post(port, headers(port), "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\","
                    + "\"params\":{\"name\":\"echo\"}}");
            requireTrue(busy.status == 200 && code(busy) == -32000, "beyond the cap: busy " + busy.body);
            // And the other methods are not blocked behind the waiting calls.
            requireTrue(post(port, headers(port), ping(10)).status == 200, "ping");
            requireTrue(post(port, headers(port), "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"initialize\","
                    + "\"params\":{\"protocolVersion\":\"2025-11-25\"}}").status == 200, "initialize");
            requireTrue(post(port, headers(port), "{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"tools/list\"}")
                    .status == 200, "tools/list");
            Map<String, String> modernHeaders = headers(port);
            modernHeaders.put("MCP-Protocol-Version", "2026-07-28");
            modernHeaders.put("Mcp-Method", "server/discover");
            Response discover = post(port, modernHeaders,
                    modern("server/discover", "{" + meta("2026-07-28") + "}", 13));
            requireTrue(discover.status == 200, "server/discover");
            requireTrue(System.currentTimeMillis() - begin < 3_000, "none of them waited for the calls");
        } finally {
            synchronized (SLOW_LOCK) {
                SLOW_RELEASE.set(true);
                SLOW_LOCK.notifyAll();
            }
            for (Thread caller : callers) caller.join(10_000);
            endpoint.stop();
        }
        requireTrue(answered.get() == 2, "the waiting calls were answered after the release");
        // After the release the cap is free again.
        LocalEndpoint again = LocalMcpServer.createSized(config(0, Duration.ofSeconds(30)), 4, 8, 2);
        int next = again.start();
        try {
            for (int i = 0; i < 5; i++) {
                requireTrue(post(next, headers(next), "{\"jsonrpc\":\"2.0\",\"id\":" + i + ",\"method\":\"tools/call\","
                        + "\"params\":{\"name\":\"echo\"}}").status == 200, "sequential calls stay within the cap");
            }
        } finally {
            again.stop();
        }
    }

    private static void fullQueueAnswersInsteadOfHanging() throws Exception {
        SLOW_RELEASE.set(false);
        // One worker, one queue slot: the second request waits, the third finds the queue full and gets 503.
        LocalEndpoint endpoint = LocalMcpServer.createSized(config(0, Duration.ofSeconds(30)), 1, 1, 1);
        int port = endpoint.start();
        AtomicReference<Response> first = new AtomicReference<>();
        AtomicReference<Response> queued = new AtomicReference<>();
        try {
            Thread running = new Thread(() -> {
                try {
                    first.set(post(port, headers(port), "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\","
                            + "\"params\":{\"name\":\"slow\"}}"));
                } catch (IOException e) {
                    throw new AssertionError(e);
                }
            });
            running.start();
            Thread.sleep(500);
            Thread waiting = new Thread(() -> {
                try {
                    queued.set(post(port, headers(port), ping(2)));
                } catch (IOException e) {
                    throw new AssertionError(e);
                }
            });
            waiting.start();
            Thread.sleep(500);
            long begin = System.currentTimeMillis();
            Response turnedAway = post(port, headers(port), ping(3));
            requireTrue(turnedAway.status == 503 && code(turnedAway) == -32000, "full queue: " + turnedAway.status);
            requireTrue("1".equals(turnedAway.header("retry-after")), "Retry-After");
            requireTrue(System.currentTimeMillis() - begin < 3_000, "the 503 came at once");
            requireTrue(queued.get() == null, "the queued request is still waiting");
            synchronized (SLOW_LOCK) {
                SLOW_RELEASE.set(true);
                SLOW_LOCK.notifyAll();
            }
            running.join(10_000);
            waiting.join(10_000);
            requireTrue(first.get().status == 200 && queued.get() != null && queued.get().status == 200,
                    "the running and the queued request are answered after the release");
            requireTrue(post(port, headers(port), ping(4)).status == 200, "healthy afterwards");
        } finally {
            synchronized (SLOW_LOCK) {
                SLOW_RELEASE.set(true);
                SLOW_LOCK.notifyAll();
            }
            endpoint.stop();
        }
    }

    // ---- ToolExecutor.callLocal (B4)

    private static void callLocalBusy() throws Exception {
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        McpTool slow = new FakeTool("t_slow", ToolClass.READ) {
            @Override
            public String execute(JsonObject arguments) throws Exception {
                started.countDown();
                release.await();
                return "done";
            }
        };
        McpTool write = new FakeTool("t_write", ToolClass.WRITE);
        ToolCatalog catalog = ToolCatalog.load(new java.io.StringReader("{\"version\":2,\"tools\":["
                + "{\"name\":\"t_slow\",\"class\":\"read\",\"packageAware\":false,\"components\":[]},"
                + "{\"name\":\"t_write\",\"class\":\"write\",\"packageAware\":false,\"components\":[]}]}"));
        ToolExecutor executor = new ToolExecutor(List.of(slow, write), new NoSap(), catalog, 300);
        LocalPolicy open = LocalPolicy.unrestricted();
        JsonObject slowCall = JsonParser.parseString("{\"name\":\"t_slow\",\"arguments\":{}}").getAsJsonObject();
        AtomicReference<JsonObject> first = new AtomicReference<>();
        Thread runner = new Thread(() -> first.set(executor.callLocal(new com.google.gson.JsonPrimitive(1), slowCall, open,
                ErrorDetail.SAP)));
        runner.start();
        requireTrue(started.await(10, TimeUnit.SECONDS), "first call runs");
        long begin = System.currentTimeMillis();
        JsonObject busy = executor.callLocal(new com.google.gson.JsonPrimitive(2), slowCall, open, ErrorDetail.SAP);
        requireTrue(busy.getAsJsonObject("error").get("code").getAsInt() == -32000, "busy answer: " + busy);
        requireTrue(System.currentTimeMillis() - begin >= 250, "the second call waited");
        release.countDown();
        runner.join(10_000);
        requireTrue(first.get().has("result"), "the first call finished");
        requireTrue(executor.callLocal(new com.google.gson.JsonPrimitive(3), slowCall, open, ErrorDetail.SAP).has("result"),
                "the slot is free again");
        // An interrupt ends the wait.
        // Policy applies without a relay layer: read-only refuses the write tool with the local code.
        LocalPolicy readOnly = LocalPolicy.of(true, null, List.of(), false);
        JsonObject denied = executor.callLocal(new com.google.gson.JsonPrimitive(4),
                JsonParser.parseString("{\"name\":\"t_write\",\"arguments\":{}}").getAsJsonObject(), readOnly, ErrorDetail.SAP);
        requireTrue(denied.getAsJsonObject("error").get("code").getAsInt() == ToolExecutor.LOCAL_DENIED, "read-only");
        JsonArray listed = executor.listLocal(new com.google.gson.JsonPrimitive(5), readOnly).getAsJsonObject("result")
                .getAsJsonArray("tools");
        requireTrue(listed.size() == 1 && "t_slow".equals(listed.get(0).getAsJsonObject().get("name").getAsString()),
                "listLocal hides the write tool");
        JsonObject unknown = executor.callLocal(new com.google.gson.JsonPrimitive(6),
                JsonParser.parseString("{\"name\":\"nope\"}").getAsJsonObject(), open, ErrorDetail.SAP);
        requireTrue(unknown.getAsJsonObject("error").get("code").getAsInt() == -32602, "unknown tool");
        // No relay package scopes are needed locally: a call works without any.
        JsonObject write2 = executor.callLocal(new com.google.gson.JsonPrimitive(7),
                JsonParser.parseString("{\"name\":\"t_write\",\"arguments\":{}}").getAsJsonObject(), open, ErrorDetail.SAP);
        requireTrue(write2.has("result"), "no relay package scopes needed");
    }

    private static class FakeTool implements McpTool {
        private final String name;
        private final ToolClass toolClass;

        FakeTool(String name, ToolClass toolClass) {
            this.name = name;
            this.toolClass = toolClass;
        }

        @Override public String getName() { return name; }
        @Override public ToolClass toolClass() { return toolClass; }
        @Override public String getDescription() { return "fake"; }

        @Override
        public JsonObject getInputSchema() {
            return JsonParser.parseString("{\"type\":\"object\",\"properties\":{}}").getAsJsonObject();
        }

        @Override
        public String execute(JsonObject arguments) throws Exception {
            return "ok";
        }
    }

    private static final class NoSap extends AdtRestClient {
        @Override public void login() { }
        @Override public boolean isLoggedIn() { return true; }
        @Override public String getUsername() { return "TEST"; }
        @Override public java.net.http.HttpResponse<String> get(String path, String accept) { throw new IllegalStateException(); }
        @Override public java.net.http.HttpResponse<String> postWithHeaders(String path, String body, String contentType,
                String accept, Map<String, String> extraHeaders) { throw new IllegalStateException(); }
        @Override public java.net.http.HttpResponse<String> putWithHeaders(String path, String body, String contentType,
                Map<String, String> extraHeaders) { throw new IllegalStateException(); }
        @Override public java.net.http.HttpResponse<String> delete(String path) { throw new IllegalStateException(); }
    }

    // ---- raw HTTP

    private static Map<String, String> headers() {
        return headers(-1);
    }

    private static Map<String, String> headers(int port) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Host", "127.0.0.1:" + (port < 0 ? currentPort : port));
        headers.put("Authorization", "Bearer " + TOKEN);
        headers.put("Content-Type", "application/json");
        return headers;
    }

    private static int currentPort;

    private static String ping(int id) {
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"method\":\"ping\"}";
    }

    private static int code(Response response) {
        return response.json().getAsJsonObject("error").get("code").getAsInt();
    }

    private static Response post(int port, Map<String, String> headers, String body) throws IOException {
        return raw(port, "POST", "/mcp", headers, body);
    }

    private static Response raw(int port, String method, String path, Map<String, String> headers, String body)
            throws IOException {
        Map<String, String> sent = headers;
        return rawBytes(port, method, path, sent, body == null ? null : body.getBytes(StandardCharsets.UTF_8));
    }

    private static Response rawBytes(int port, Map<String, String> headers, byte[] body) throws IOException {
        return rawBytes(port, "POST", "/mcp", headers, body);
    }

    private static Response rawBytes(int port, String method, String path, Map<String, String> headers, byte[] body)
            throws IOException {
        StringBuilder head = new StringBuilder(method + " " + path + " HTTP/1.1\r\n");
        headers.forEach((name, value) -> head.append(name).append(": ").append(value).append("\r\n"));
        if (body != null || method.equals("POST")) {
            head.append("Content-Length: ").append(body == null ? 0 : body.length).append("\r\n");
        }
        head.append("Connection: close\r\n\r\n");
        try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), port)) {
            socket.setSoTimeout(20_000);
            OutputStream out = socket.getOutputStream();
            IOException writeFailure = null;
            try {
                out.write(head.toString().getBytes(StandardCharsets.ISO_8859_1));
                if (body != null) out.write(body);
                out.flush();
            } catch (IOException e) {
                // The server may answer (for example 413) and close before it has read the whole body, which resets
                // the connection under the writer. What matters is the answer that was sent first.
                writeFailure = e;
            }
            try {
                return read(socket.getInputStream(), method.equals("HEAD"));
            } catch (IOException | AssertionError e) {
                if (writeFailure != null) throw writeFailure;
                throw e;
            }
        }
    }

    private static Response rawLines(int port, String text) throws IOException {
        try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), port)) {
            socket.setSoTimeout(20_000);
            socket.getOutputStream().write(text.getBytes(StandardCharsets.ISO_8859_1));
            socket.getOutputStream().flush();
            return read(socket.getInputStream(), false);
        }
    }

    private static Response read(InputStream in, boolean head) throws IOException {
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int count;
        try {
            while ((count = in.read(buffer)) != -1) all.write(buffer, 0, count);
        } catch (IOException e) {
            if (all.size() == 0) throw e;
        }
        String text = all.toString(StandardCharsets.ISO_8859_1);
        int split = text.indexOf("\r\n\r\n");
        requireTrue(split > 0, "no HTTP response: '" + text + "'");
        String[] lines = text.substring(0, split).split("\r\n");
        int status = Integer.parseInt(lines[0].split(" ")[1]);
        Map<String, String> headers = new LinkedHashMap<>();
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            headers.put(lines[i].substring(0, colon).toLowerCase(Locale.ROOT), lines[i].substring(colon + 1).strip());
        }
        String body = text.substring(split + 4);
        if ("chunked".equals(headers.get("transfer-encoding"))) body = dechunk(body);
        return new Response(status, headers, new String(body.getBytes(StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8));
    }

    private static String dechunk(String body) {
        StringBuilder out = new StringBuilder();
        int at = 0;
        while (at < body.length()) {
            int eol = body.indexOf("\r\n", at);
            int size = Integer.parseInt(body.substring(at, eol).strip(), 16);
            if (size == 0) break;
            out.append(body, eol + 2, eol + 2 + size);
            at = eol + 2 + size + 2;
        }
        return out.toString();
    }

    private record Response(int status, Map<String, String> headers, String body) {
        String header(String name) {
            return headers.get(name);
        }

        List<String> headerNames() {
            return new ArrayList<>(headers.keySet());
        }

        JsonObject json() {
            return JsonParser.parseString(body).getAsJsonObject();
        }
    }

    private static void requireTrue(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
