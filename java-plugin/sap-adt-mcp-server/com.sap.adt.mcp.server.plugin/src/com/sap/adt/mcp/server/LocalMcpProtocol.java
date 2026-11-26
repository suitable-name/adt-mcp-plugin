package com.sap.adt.mcp.server;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.IntSupplier;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;

/**
 * The rules of the local MCP endpoint (B2, B3, B4), free of the HTTP server and of Eclipse: {@link LocalMcpServer}
 * feeds it one request at a time and writes the {@link Reply}. Every reply is a JSON object or empty; there is no SSE.
 *
 * <p>The checks run in a fixed order before any JSON is parsed: path, method, Host, Origin, token (only while
 * {@code local.requireToken} is on), Content-Type, body size. The endpoint serves two protocol eras on one path without sessions: a request that carries
 * {@code _meta["io.modelcontextprotocol/protocolVersion"]} (or is {@code server/discover}) is served as 2026-07-28;
 * everything else follows the legacy 2025 revisions, where {@code initialize} only negotiates the version.</p>
 *
 * <p>Era rules, in addition to the table in the plan (B3):</p>
 * <ul>
 * <li>A request without a modern {@code _meta} version that carries an {@code MCP-Protocol-Version} header naming a
 * version this server does not support gets 400 (the 2025-06-18 rule). The header 2026-07-28 without the matching
 * {@code _meta} is a header mismatch.</li>
 * <li>A {@code _meta} protocol version that is a legacy revision (2025-03-26, 2025-06-18, 2025-11-25) is served with
 * the legacy semantics: no {@code resultType}, an unknown method is 200 with -32601, {@code initialize} works. A
 * header that is present must name the same version. (The alternative, answering such a request as 2026-07-28, would
 * give a 2025 client a {@code resultType} it does not know.)</li>
 * <li>A client's JSON-RPC response object (no {@code method}; it has {@code result} or {@code error}) in the legacy
 * era is accepted with 202 and no body. This server never sends requests to the client, so there is nothing to
 * match it to.</li>
 * </ul>
 */
final class LocalMcpProtocol {
    static final String PATH = "/mcp";
    static final int MAX_BODY_BYTES = 4 * 1024 * 1024;
    static final String MODERN = "2026-07-28";
    static final List<String> SUPPORTED = List.of(MODERN, "2025-11-25", "2025-06-18", "2025-03-26");
    private static final List<String> LEGACY = List.of("2025-03-26", "2025-06-18", "2025-11-25");
    private static final String META_VERSION = "io.modelcontextprotocol/protocolVersion";
    private static final String META_SERVER_INFO = "io.modelcontextprotocol/serverInfo";
    static final String SERVER_NAME = "sap-adt";
    static final int HEADER_MISMATCH = -32_020;
    static final int UNSUPPORTED_VERSION = -32_022;
    private static final String SENTINEL_START = "=?base64?";
    private static final String SENTINEL_END = "?=";

    static final String INSTRUCTIONS = "These tools work on the SAP system of the ABAP project selected in the SAP ADT "
            + "Relay view of one Eclipse, as the SAP user that project is logged on with: they can only do what "
            + "that user is authorized to do, and this Eclipse's permissions can hide or refuse tools. SAP calls "
            + "run one at a time. If a write reports that its outcome is \"unknown\", check the object in SAP "
            + "before you retry it.";

    /** A request as the HTTP layer saw it. Header names are lower case. */
    interface BodyReader {
        /** The body, or null if it is longer than {@code maxBytes}. */
        byte[] read(int maxBytes) throws IOException;
    }

    /** The answer: a status, an optional JSON body and extra headers. */
    record Reply(int status, String body, Map<String, String> headers) {
        static Reply of(int status, String body) {
            return new Reply(status, body, Map.of());
        }
    }

    private final IntSupplier port;
    private final LocalEndpointConfig config;
    private final LocalAuthLimiter limiter;
    private final ScheduledExecutorService timer;
    private final Map<String, Flight> flights = new ConcurrentHashMap<>();
    private final java.util.concurrent.atomic.AtomicInteger pendingCalls = new java.util.concurrent.atomic.AtomicInteger();
    private final int maxPendingCalls;

    /**
     * @param maxPendingCalls how many {@code tools/call} requests may run or wait for the SAP slot at once; further
     *        calls are answered "busy" immediately. Keep it below the server's worker count, so the other methods
     *        always find a free worker.
     */
    LocalMcpProtocol(IntSupplier port, LocalEndpointConfig config, int maxPendingCalls) {
        this.port = port;
        this.config = config;
        this.maxPendingCalls = maxPendingCalls;
        this.limiter = new LocalAuthLimiter(config.clock());
        ScheduledThreadPoolExecutor scheduler = new ScheduledThreadPoolExecutor(1, task -> {
            Thread thread = new Thread(task, "SAP ADT local MCP deadline");
            thread.setDaemon(true);
            return thread;
        });
        scheduler.setRemoveOnCancelPolicy(true);
        this.timer = scheduler;
    }

    void close() {
        timer.shutdownNow();
        for (Flight flight : flights.values()) flight.interrupt();
    }

    Reply handle(String method, String path, Map<String, List<String>> headers, BodyReader body) {
        if (!PATH.equals(path)) return failure(404, -32000, "Not found.");
        if (!"POST".equals(method)) {
            return new Reply(405, errorBody(-32000, "Use POST."), Map.of("Allow", "POST"));
        }
        if (!hostAllowed(headers)) return failure(403, -32000, "Forbidden host.");
        if (headers.containsKey("origin")) return failure(403, -32000, "Forbidden origin.");
        Reply denied = authenticate(headers);
        if (denied != null) return denied;
        if (!jsonContentType(single(headers, "content-type"))) {
            return failure(415, -32000, "Content-Type must be application/json.");
        }
        String length = single(headers, "content-length");
        if (length != null) {
            try {
                if (Long.parseLong(length.strip()) > MAX_BODY_BYTES) return failure(413, -32000, "Request too large.");
            } catch (NumberFormatException e) {
                return failure(400, -32600, "Invalid Content-Length.");
            }
        }
        byte[] bytes;
        try {
            bytes = body.read(MAX_BODY_BYTES);
        } catch (IOException e) {
            return failure(400, -32600, "The request body could not be read.");
        }
        if (bytes == null) return failure(413, -32000, "Request too large.");
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException e) {
            return failure(400, -32700, "Invalid JSON.");
        }
        return post(text, headers);
    }

    // ---- B2 checks

    private boolean hostAllowed(Map<String, List<String>> headers) {
        List<String> hosts = headers.get("host");
        if (hosts == null || hosts.size() != 1) return false;
        String host = hosts.get(0).strip().toLowerCase(Locale.ROOT);
        int bound = port.getAsInt();
        return host.equals("127.0.0.1:" + bound) || host.equals("localhost:" + bound);
    }

    /**
     * Null when the token is right or not required; otherwise the 401 or 429 reply. A right token is never rate
     * limited.
     */
    private Reply authenticate(Map<String, List<String>> headers) {
        // Read per request, so a preference change applies without restarting the endpoint. When no token is
        // required the Authorization header is ignored and the limiter is not involved.
        if (!config.requireToken().getAsBoolean()) return null;
        List<String> values = headers.get("authorization");
        String expected = config.token().get();
        boolean good = false;
        if (values != null && values.size() == 1 && expected != null && !expected.isEmpty()) {
            String value = values.get(0);
            if (value.length() > 7 && value.regionMatches(true, 0, "Bearer ", 0, 7)) {
                good = constantTimeEquals(value.substring(7), expected);
            }
        }
        if (good) return null;
        if (limiter.blocked()) {
            return new Reply(429, errorBody(-32000, "Too many wrong tokens. Try again later."),
                    Map.of("Retry-After", "60"));
        }
        limiter.failure();
        // No WWW-Authenticate header: Claude Code must not start an OAuth flow.
        return failure(401, -32000, "Unauthorized.");
    }

    private static boolean constantTimeEquals(String given, String expected) {
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            byte[] a = sha.digest(given.getBytes(StandardCharsets.UTF_8));
            sha.reset();
            byte[] b = sha.digest(expected.getBytes(StandardCharsets.UTF_8));
            return MessageDigest.isEqual(a, b);
        } catch (java.security.NoSuchAlgorithmException e) {
            return false;
        }
    }

    /** application/json, with an optional charset parameter that must be UTF-8. */
    static boolean jsonContentType(String value) {
        if (value == null) return false;
        String[] parts = value.split(";", -1);
        if (!"application/json".equalsIgnoreCase(parts[0].strip())) return false;
        for (int i = 1; i < parts.length; i++) {
            String parameter = parts[i].strip();
            if (parameter.isEmpty()) continue;
            int equals = parameter.indexOf('=');
            if (equals < 0) return false;
            String name = parameter.substring(0, equals).strip();
            String parameterValue = parameter.substring(equals + 1).strip();
            if (parameterValue.length() >= 2 && parameterValue.startsWith("\"") && parameterValue.endsWith("\"")) {
                parameterValue = parameterValue.substring(1, parameterValue.length() - 1);
            }
            if (!name.equalsIgnoreCase("charset") || !parameterValue.equalsIgnoreCase("utf-8")) return false;
        }
        return true;
    }

    private static String single(Map<String, List<String>> headers, String name) {
        List<String> values = headers.get(name);
        return values == null || values.size() != 1 ? null : values.get(0);
    }

    // ---- B3 protocol

    private Reply post(String text, Map<String, List<String>> headers) {
        if (legacyClientResponse(text, headers)) {
            Reply bad = legacyHeader(JsonNull.INSTANCE, headers, null);
            return bad != null ? bad : Reply.of(202, null);
        }
        JsonRpc.Parsed parsed = JsonRpc.check(text, JsonRpc.Ids.STRING_OR_INTEGER_OR_ABSENT);
        if (!parsed.ok()) return Reply.of(400, parsed.error().toString());
        JsonRpc.Request request = parsed.request();
        JsonObject params = request.params();
        JsonElement version = metaVersion(params);
        String metaText = ToolExecutor.string(version);
        boolean legacyMeta = metaText != null && LEGACY.contains(metaText);
        boolean modern = "server/discover".equals(request.method()) || version != null && !legacyMeta;
        if (!modern) {
            Reply bad = legacyHeader(request.notification() ? JsonNull.INSTANCE : request.id(), headers,
                    legacyMeta ? metaText : null);
            if (bad != null) return bad;
        }
        if (request.notification()) {
            if ("notifications/cancelled".equals(request.method())) cancel(params.get("requestId"));
            return Reply.of(202, null);
        }
        JsonElement id = request.id();
        if (modern) {
            Reply bad = validateModern(request, headers);
            if (bad != null) return bad;
        }
        JsonObject response = switch (request.method()) {
            case "initialize" -> modern ? unknownMethod(id) : initialize(id, params);
            case "server/discover" -> discover(id);
            case "ping" -> ToolExecutor.success(id, new JsonObject());
            case "tools/list" -> safeList(id);
            case "tools/call" -> call(id, params);
            default -> unknownMethod(id);
        };
        String json = ToolExecutor.limited(id, modern ? withResultType(response) : response);
        boolean unknown = response.has("error") && response.getAsJsonObject("error").get("code").getAsInt() == -32601;
        return Reply.of(modern && unknown ? 404 : 200, json);
    }

    /**
     * Whether the body is a JSON-RPC response from the client (no method; result or error) in the legacy era. A client
     * that announces 2026-07-28 in its header is not given the 202: its body goes through the normal checks, which
     * refuse it as an invalid request.
     */
    private static boolean legacyClientResponse(String text, Map<String, List<String>> headers) {
        JsonElement parsed;
        try {
            parsed = JsonRpc.parse(text);
        } catch (com.google.gson.JsonParseException e) {
            return false;
        }
        if (parsed == null || !parsed.isJsonObject()) return false;
        JsonObject object = parsed.getAsJsonObject();
        boolean response = !object.has("method") && (object.has("result") || object.has("error"))
                && "2.0".equals(ToolExecutor.string(object.get("jsonrpc")));
        String header = single(headers, "mcp-protocol-version");
        return response && !(header != null && MODERN.equals(header.strip()));
    }

    /**
     * The {@code MCP-Protocol-Version} header of a request that is not served as 2026-07-28: an unsupported version is
     * 400, the modern version needs the matching {@code _meta}, and a legacy {@code _meta} version must equal the
     * header. Null when the header is absent or fine.
     */
    private static Reply legacyHeader(JsonElement id, Map<String, List<String>> headers, String metaVersion) {
        String header = single(headers, "mcp-protocol-version");
        if (header == null) return null;
        String value = header.strip();
        if (!SUPPORTED.contains(value)) return unsupported(id, value);
        if (MODERN.equals(value)) return mismatch(id, "The MCP-Protocol-Version header needs a matching _meta version.");
        if (metaVersion != null && !metaVersion.equals(value)) {
            return mismatch(id, "The MCP-Protocol-Version header does not match the request.");
        }
        return null;
    }

    private static JsonObject unknownMethod(JsonElement id) {
        return ToolExecutor.error(id, -32601, "Method not found.");
    }

    private static JsonObject withResultType(JsonObject response) {
        JsonElement result = response.get("result");
        if (result != null && result.isJsonObject() && !result.getAsJsonObject().has("resultType")) {
            result.getAsJsonObject().addProperty("resultType", "complete");
        }
        return response;
    }

    /** The protocol version of a modern request's {@code _meta}, or null when there is none. */
    private static JsonElement metaVersion(JsonObject params) {
        JsonElement meta = params.get("_meta");
        return meta != null && meta.isJsonObject() ? meta.getAsJsonObject().get(META_VERSION) : null;
    }

    private Reply validateModern(JsonRpc.Request request, Map<String, List<String>> headers) {
        JsonElement id = request.id();
        JsonElement meta = metaVersion(request.params());
        String bodyVersion = meta == null ? null : ToolExecutor.string(meta);
        if (meta != null && bodyVersion == null) return mismatch(id, "The protocol version in _meta is not a string.");
        String headerVersion = single(headers, "mcp-protocol-version");
        if (meta != null || headerVersion != null) {
            if (headerVersion == null) return mismatch(id, "The MCP-Protocol-Version header is missing.");
            if (bodyVersion != null && !headerVersion.strip().equals(bodyVersion)) {
                return mismatch(id, "The MCP-Protocol-Version header does not match the request.");
            }
            String requested = bodyVersion != null ? bodyVersion : headerVersion.strip();
            if (!SUPPORTED.contains(requested)) return unsupported(id, requested);
        }
        String methodHeader = single(headers, "mcp-method");
        if (methodHeader == null) return mismatch(id, "The Mcp-Method header is missing.");
        if (!methodHeader.strip().equals(request.method())) {
            return mismatch(id, "The Mcp-Method header does not match the request.");
        }
        if ("tools/call".equals(request.method())) {
            String nameHeader = single(headers, "mcp-name");
            if (nameHeader == null) return mismatch(id, "The Mcp-Name header is missing.");
            String decoded = decodeHeaderValue(nameHeader);
            String name = ToolExecutor.string(request.params().get("name"));
            if (decoded == null || !decoded.equals(name)) {
                return mismatch(id, "The Mcp-Name header does not match the request.");
            }
        }
        return null;
    }

    /** The header value, with a Base64 sentinel decoded; null if it is malformed (control characters, bad Base64). */
    static String decodeHeaderValue(String raw) {
        String value = raw.strip();
        if (value.startsWith(SENTINEL_START) && value.endsWith(SENTINEL_END)
                && value.length() >= SENTINEL_START.length() + SENTINEL_END.length()) {
            String encoded = value.substring(SENTINEL_START.length(), value.length() - SENTINEL_END.length());
            try {
                byte[] bytes = Base64.getDecoder().decode(encoded);
                return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
            } catch (IllegalArgumentException | CharacterCodingException e) {
                return null;
            }
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 && c != '\t' || c > 0x7e) return null;
        }
        return value;
    }

    private static Reply mismatch(JsonElement id, String message) {
        return Reply.of(400, ToolExecutor.error(id, HEADER_MISMATCH, message).toString());
    }

    private static Reply unsupported(JsonElement id, String requested) {
        JsonObject response = ToolExecutor.error(id, UNSUPPORTED_VERSION, "Unsupported protocol version");
        JsonObject data = new JsonObject();
        data.add("supported", versions(SUPPORTED));
        data.addProperty("requested", requested);
        response.getAsJsonObject("error").add("data", data);
        return Reply.of(400, response.toString());
    }

    private static JsonArray versions(List<String> list) {
        JsonArray array = new JsonArray();
        list.forEach(array::add);
        return array;
    }

    private JsonObject capabilities() {
        JsonObject tools = new JsonObject();
        tools.addProperty("listChanged", false);
        JsonObject capabilities = new JsonObject();
        capabilities.add("tools", tools);
        return capabilities;
    }

    private JsonObject serverInfo() {
        JsonObject info = new JsonObject();
        info.addProperty("name", SERVER_NAME);
        info.addProperty("version", config.serverVersion());
        return info;
    }

    private JsonObject initialize(JsonElement id, JsonObject params) {
        String requested = ToolExecutor.string(params.get("protocolVersion"));
        JsonObject result = new JsonObject();
        result.addProperty("protocolVersion", requested != null && LEGACY.contains(requested) ? requested : "2025-11-25");
        result.add("capabilities", capabilities());
        result.add("serverInfo", serverInfo());
        result.addProperty("instructions", INSTRUCTIONS);
        return ToolExecutor.success(id, result);
    }

    private JsonObject discover(JsonElement id) {
        JsonObject result = new JsonObject();
        result.add("supportedVersions", versions(SUPPORTED));
        result.add("capabilities", capabilities());
        JsonObject meta = new JsonObject();
        meta.add(META_SERVER_INFO, serverInfo());
        result.add("_meta", meta);
        result.addProperty("instructions", INSTRUCTIONS);
        return ToolExecutor.success(id, result);
    }

    private JsonObject safeList(JsonElement id) {
        try {
            return config.dispatch().listLocal(id, config.policy().get());
        } catch (RuntimeException e) {
            return ToolExecutor.error(id, -32603, "Internal error.");
        }
    }

    // ---- tools/call, cancel and deadline (B3, B4)

    private JsonObject call(JsonElement id, JsonObject params) {
        String tool = safeName(ToolExecutor.string(params.get("name")));
        long start = config.clock().getAsLong();
        if (pendingCalls.incrementAndGet() > maxPendingCalls) {
            pendingCalls.decrementAndGet();
            JsonObject busy = ToolExecutor.error(id, ToolExecutor.BUSY,
                    "Busy: other SAP calls are still waiting or running. Try again in a moment.");
            report(tool, busy, 0);
            return busy;
        }
        try {
            return run(id, params, tool, start);
        } finally {
            pendingCalls.decrementAndGet();
        }
    }

    private JsonObject run(JsonElement id, JsonObject params, String tool, long start) {
        Flight flight = new Flight(Thread.currentThread());
        String key = id.toString();
        boolean registered = flights.putIfAbsent(key, flight) == null;
        Duration deadline = config.callDeadline();
        flight.watch(timer, deadline.toMillis());
        JsonObject response;
        try {
            response = config.dispatch().callLocal(id, params, config.policy().get(), config.errorDetail().get());
        } catch (RuntimeException e) {
            response = ToolExecutor.error(id, -32603, "Internal error.");
        } finally {
            flight.finish();
            if (registered) flights.remove(key, flight);
        }
        report(tool, response, config.clock().getAsLong() - start);
        return response;
    }

    private void report(String tool, JsonObject response, long millis) {
        String resultClass;
        if (response.has("error")) {
            int code = response.getAsJsonObject("error").get("code").getAsInt();
            resultClass = code == ToolExecutor.RELAY_DENIED || code == ToolExecutor.LOCAL_DENIED ? "denied"
                    : code == ToolExecutor.BUSY ? "busy" : "error";
        } else {
            JsonElement result = response.get("result");
            boolean failed = result != null && result.isJsonObject() && result.getAsJsonObject().has("isError")
                    && result.getAsJsonObject().get("isError").getAsBoolean();
            resultClass = failed ? "tool-error" : "ok";
        }
        try {
            config.listener().called(tool, resultClass, millis);
        } catch (RuntimeException e) {
            // A failing display must not fail the call.
        }
    }

    /** The tool name for the call log: at most 64 characters of letters, digits and _.-; anything else is "?". */
    static String safeName(String name) {
        if (name == null || name.isEmpty() || name.length() > 64) return "?";
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            boolean safe = c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.'
                    || c == '-';
            if (!safe) return "?";
        }
        return name;
    }

    /** {@code notifications/cancelled}: interrupts the running call with that request ID, if any. */
    private void cancel(JsonElement requestId) {
        if (requestId == null || requestId.isJsonNull()) return;
        Flight flight = flights.get(requestId.toString());
        if (flight != null) flight.interrupt();
    }

    /** One running call: its thread, and the deadline timer. */
    private static final class Flight {
        private final Thread thread;
        private ScheduledFuture<?> deadline;
        private boolean done;

        Flight(Thread thread) {
            this.thread = thread;
        }

        /** Interrupts the call after the deadline. */
        synchronized void watch(ScheduledExecutorService scheduler, long millis) {
            if (done) return;
            try {
                deadline = scheduler.schedule(this::interrupt, millis, TimeUnit.MILLISECONDS);
            } catch (java.util.concurrent.RejectedExecutionException e) {
                // Shutting down: close() interrupts the call.
            }
        }

        synchronized void interrupt() {
            if (!done) thread.interrupt();
        }

        /** After this no interrupt can reach the pooled thread any more, and a pending one is cleared. */
        synchronized void finish() {
            done = true;
            if (deadline != null) deadline.cancel(false);
            Thread.interrupted();
        }
    }

    // ---- replies

    private static Reply failure(int status, int code, String message) {
        return Reply.of(status, errorBody(code, message));
    }

    static String errorBody(int code, String message) {
        return ToolExecutor.error(JsonNull.INSTANCE, code, message).toString();
    }
}
