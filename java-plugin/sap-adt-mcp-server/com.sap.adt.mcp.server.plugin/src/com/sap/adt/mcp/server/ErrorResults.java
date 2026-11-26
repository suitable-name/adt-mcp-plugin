package com.sap.adt.mcp.server;

import java.nio.charset.StandardCharsets;

import com.google.gson.JsonObject;
import com.sap.adt.mcp.sap.AdtErrorParser;
import com.sap.adt.mcp.sap.AdtHttpException;
import com.sap.adt.mcp.tools.ToolClass;
import com.sap.adt.mcp.tools.ToolPhaseException;

/**
 * Builds the text of an error tool result from a failed tool call.
 *
 * <p>With {@link ErrorDetail#NONE} the text is the fixed sentence the plugin has always returned (also for an
 * argument error). Otherwise it is one
 * JSON object: {@code {"error":{"source","httpStatus","type","message","t100"},"outcome","hint"}}. Everything that
 * comes from SAP is stripped of control characters, and the whole text stays within {@link #MAX_BYTES}, so one
 * error cannot flood the model's context or smuggle in markup that looks like a new instruction.</p>
 */
final class ErrorResults {
    /** The text of every failure at {@link ErrorDetail#NONE}. */
    static final String FIXED = "The SAP tool failed. Its outcome is unknown. Check SAP before retrying.";
    /** The most UTF-8 bytes of an error text. */
    static final int MAX_BYTES = 4 * 1024;
    private static final String CHECK_SAP = "Check SAP before retrying.";
    /** The most characters of a tool's own argument error message. */
    private static final int MAX_ARGUMENT_MESSAGE = 300;

    private ErrorResults() {
    }

    /**
     * @param failure what the tool threw; a {@link ToolPhaseException} names the step that failed
     * @param toolClass the class of the tool, which decides the outcome when the tool reports no phase
     */
    static String text(Exception failure, ToolClass toolClass, ErrorDetail detail) {
        if (detail == null || !detail.passesSapText()) return FIXED;
        Throwable cause = failure;
        ErrorOutcome outcome = toolClass == ToolClass.READ ? ErrorOutcome.NOT_CHANGED : ErrorOutcome.UNKNOWN;
        if (failure instanceof ToolPhaseException phased) {
            cause = phased.getCause();
            outcome = phased.phase().mayHaveChanged() ? ErrorOutcome.UNKNOWN : ErrorOutcome.NOT_CHANGED;
        }
        // An argument error is raised by the plugin's own validation before anything is sent to SAP, so its message
        // is plugin text, not SAP text, and nothing has changed. It is passed on from level sap upward.
        if (cause instanceof IllegalArgumentException argument) return argumentError(argument);
        if (cause instanceof AdtHttpException http) return sapError(http, outcome, detail);
        return pluginError(cause, outcome);
    }

    private static String sapError(AdtHttpException http, ErrorOutcome outcome, ErrorDetail detail) {
        AdtErrorParser.Parsed parsed = AdtErrorParser.parse(http.body(), http.contentType());
        String message = !parsed.message().isEmpty() ? parsed.message()
                : "SAP returned HTTP " + http.status() + " for " + http.method() + ".";
        String excerpt = detail == ErrorDetail.FULL ? parsed.excerpt() : "";
        int excerptLimit = excerpt.length();
        int messageLimit = message.length();
        while (true) {
            String text = sapJson(http, parsed, cut(message, messageLimit), cut(excerpt, excerptLimit), outcome);
            if (text.getBytes(StandardCharsets.UTF_8).length <= MAX_BYTES) return text;
            // Shrink the excerpt first, then the message. Both reach zero, and the rest is far below the limit.
            if (excerptLimit > 0) {
                excerptLimit = excerptLimit <= 50 ? 0 : excerptLimit * 3 / 4;
            } else if (messageLimit > 0) {
                messageLimit = messageLimit <= 50 ? 0 : messageLimit * 3 / 4;
            } else {
                return FIXED;
            }
        }
    }

    private static String sapJson(AdtHttpException http, AdtErrorParser.Parsed parsed, String message, String excerpt,
            ErrorOutcome outcome) {
        JsonObject error = new JsonObject();
        error.addProperty("source", "sap");
        error.addProperty("httpStatus", http.status());
        if (!parsed.type().isEmpty()) error.addProperty("type", parsed.type());
        error.addProperty("message", message);
        if (parsed.t100() != null) {
            AdtErrorParser.T100 key = parsed.t100();
            JsonObject t100 = new JsonObject();
            t100.addProperty("id", key.id());
            t100.addProperty("no", key.no());
            for (int i = 0; i < key.vars().size(); i++) {
                if (!key.vars().get(i).isEmpty()) t100.addProperty("v" + (i + 1), key.vars().get(i));
            }
            error.add("t100", t100);
        }
        if (!excerpt.isEmpty()) error.addProperty("excerpt", excerpt);
        return wrap(error, outcome, hint(http, parsed, outcome));
    }

    /** The message of a tool's own argument validation, control characters stripped and capped. */
    private static String argumentError(IllegalArgumentException failure) {
        String message = AdtErrorParser.sanitize(failure.getMessage(), MAX_ARGUMENT_MESSAGE);
        if (message.isEmpty()) return FIXED;
        JsonObject error = new JsonObject();
        error.addProperty("source", "plugin");
        error.addProperty("type", "IllegalArgumentException");
        error.addProperty("message", message);
        return wrap(error, ErrorOutcome.NOT_CHANGED, null);
    }

    private static String pluginError(Throwable cause, ErrorOutcome outcome) {
        JsonObject error = new JsonObject();
        error.addProperty("source", "plugin");
        error.addProperty("type", AdtErrorParser.sanitize(cause == null ? "" : cause.getClass().getSimpleName(), 80));
        error.addProperty("message", "The SAP tool failed.");
        return wrap(error, outcome, outcome == ErrorOutcome.UNKNOWN ? CHECK_SAP : null);
    }

    private static String wrap(JsonObject error, ErrorOutcome outcome, String hint) {
        JsonObject result = new JsonObject();
        result.add("error", error);
        result.addProperty("outcome", outcome.key());
        if (hint != null) result.addProperty("hint", hint);
        return result.toString();
    }

    /** Plugin-written advice, never taken from SAP text. */
    private static String hint(AdtHttpException http, AdtErrorParser.Parsed parsed, ErrorOutcome outcome) {
        if (outcome == ErrorOutcome.UNKNOWN) return CHECK_SAP;
        if (http.status() == 423 || parsed.type().contains("Locked")) return "Release the lock in SM12 or wait.";
        if (http.status() == 401 || http.status() == 403 || parsed.type().contains("NoAccess")
                || parsed.type().contains("Authorization")) {
            return "Check the authorizations of the SAP user.";
        }
        return null;
    }

    /** At most {@code limit} characters; a shortened text ends with an ellipsis. */
    private static String cut(String text, int limit) {
        if (text.length() <= limit) return text;
        if (limit <= 0) return "";
        return AdtErrorParser.sanitize(text, limit - 1) + "…";
    }
}
