package com.sap.adt.mcp.server;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.Strictness;

/**
 * The JSON-RPC envelope checks shared by the relay path ({@link RelayRequests}) and the local endpoint
 * ({@link LocalMcpProtocol}). The relay keeps its stricter rule for request IDs; the local endpoint accepts the string
 * or integer IDs that MCP allows, and requests without an ID (notifications).
 */
public final class JsonRpc {
    private static final Gson JSON = new GsonBuilder().setStrictness(Strictness.STRICT).create();

    /** Which request IDs a path accepts. */
    public enum Ids {
        /** The relay: a JSON number written as a positive integer of at most 20 digits. A request needs an ID. */
        POSITIVE_INTEGER,
        /** MCP over HTTP: a string or an integer, or no ID at all (a notification). */
        STRING_OR_INTEGER_OR_ABSENT
    }

    /**
     * A well-formed request.
     *
     * @param id the request ID, or null for a notification
     * @param params the parameters; an empty object when the request has none
     */
    public record Request(JsonElement id, String method, JsonObject params) {
        public boolean notification() {
            return id == null;
        }
    }

    /** Either a request or the error response to send instead (never both). */
    public record Parsed(Request request, JsonObject error) {
        public boolean ok() {
            return error == null;
        }
    }

    private JsonRpc() {
    }

    /** Strict parse. Returns null for an empty message. @throws JsonParseException for invalid JSON */
    public static JsonElement parse(String message) {
        return JSON.fromJson(message, JsonElement.class);
    }

    /** Parses and checks the envelope of one message. The error responses are the relay's, byte for byte. */
    public static Parsed check(String message, Ids ids) {
        JsonElement parsed;
        try {
            parsed = parse(message);
        } catch (JsonParseException e) {
            return failure(JsonNull.INSTANCE, -32700, "Invalid JSON.");
        }
        if (parsed == null || !parsed.isJsonObject()) {
            return failure(JsonNull.INSTANCE, -32600, "Expected a request object.");
        }
        JsonObject request = parsed.getAsJsonObject();
        JsonElement id = request.get("id");
        if (ids == Ids.POSITIVE_INTEGER) {
            if (id == null || !id.isJsonPrimitive() || !id.getAsJsonPrimitive().isNumber()
                    || !id.getAsString().matches("[1-9][0-9]{0,19}")) {
                return failure(JsonNull.INSTANCE, -32600, "Expected a positive integer request ID.");
            }
        } else if (id != null && !validMcpId(id)) {
            return failure(JsonNull.INSTANCE, -32600, "Expected a string or integer request ID.");
        }
        String method = ToolExecutor.string(request.get("method"));
        JsonElement errorId = id == null ? JsonNull.INSTANCE : id;
        if (!"2.0".equals(ToolExecutor.string(request.get("jsonrpc"))) || method == null) {
            return failure(errorId, -32600, "Invalid JSON-RPC request.");
        }
        JsonElement params = request.get("params");
        if (params != null && !params.isJsonObject()) {
            return failure(errorId, -32602, "Expected a parameters object.");
        }
        return new Parsed(new Request(id, method, params == null ? new JsonObject() : params.getAsJsonObject()), null);
    }

    private static boolean validMcpId(JsonElement id) {
        if (!id.isJsonPrimitive()) return false;
        if (id.getAsJsonPrimitive().isString()) return id.getAsString().length() <= 256;
        if (!id.getAsJsonPrimitive().isNumber()) return false;
        try {
            id.getAsBigDecimal().toBigIntegerExact();
            return id.getAsString().length() <= 32;
        } catch (ArithmeticException | NumberFormatException e) {
            return false;
        }
    }

    private static Parsed failure(JsonElement id, int code, String message) {
        return new Parsed(null, ToolExecutor.error(id, code, message));
    }
}
