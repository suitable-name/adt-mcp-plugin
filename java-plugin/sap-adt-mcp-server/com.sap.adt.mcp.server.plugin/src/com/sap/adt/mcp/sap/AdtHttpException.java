package com.sap.adt.mcp.sap;

import java.io.IOException;
import java.util.Locale;

/**
 * SAP answered an ADT request with a status outside 2xx. Keeps what the error passthrough needs: the status, the
 * method, the resource path (never the query string, because queries carry {@code lockHandle}), the content type and
 * the response body capped at {@link #MAX_BODY_CHARS}.
 *
 * <p>The message is the generic text the plugin has always used. It never contains the path or the body, so code
 * that still treats this as a plain {@link IOException} leaks nothing. Whether and how much of the SAP error reaches
 * the model is decided by {@code ToolExecutor} through the {@code errors.detail} setting.</p>
 */
public final class AdtHttpException extends IOException {
    private static final long serialVersionUID = 1L;
    /** The most response characters kept (64 KiB for ASCII bodies). */
    public static final int MAX_BODY_CHARS = 64 * 1024;

    private final int status;
    private final String method;
    private final String resourcePath;
    private final String contentType;
    private final String body;

    /**
     * @param resourcePath the request path; anything from {@code ?} or {@code #} on is dropped
     * @param body the response body, or null; longer bodies are cut at {@link #MAX_BODY_CHARS}
     */
    public AdtHttpException(int status, String method, String resourcePath, String contentType, String body) {
        super("SAP returned HTTP " + status + " for " + upper(method)
                + ". Check the selected ADT project's connection and authorizations.");
        this.status = status;
        this.method = upper(method);
        this.resourcePath = pathOnly(resourcePath);
        this.contentType = contentType == null ? "" : contentType;
        this.body = cap(body);
    }

    private static String upper(String method) {
        return method == null ? "" : method.toUpperCase(Locale.ROOT);
    }

    private static String pathOnly(String path) {
        if (path == null) return "";
        int end = path.length();
        for (char stop : new char[] { '?', '#' }) {
            int at = path.indexOf(stop);
            if (at >= 0 && at < end) end = at;
        }
        return path.substring(0, end);
    }

    private static String cap(String text) {
        if (text == null) return "";
        if (text.length() <= MAX_BODY_CHARS) return text;
        int end = MAX_BODY_CHARS;
        if (Character.isHighSurrogate(text.charAt(end - 1))) end--;
        return text.substring(0, end);
    }

    public int status() {
        return status;
    }

    public String method() {
        return method;
    }

    /** The request path without query string or fragment. */
    public String resourcePath() {
        return resourcePath;
    }

    /** The response Content-Type header, or an empty string. */
    public String contentType() {
        return contentType;
    }

    /** The response body, at most {@link #MAX_BODY_CHARS} characters. */
    public String body() {
        return body;
    }
}
