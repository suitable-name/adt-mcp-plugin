package com.sap.adt.mcp.server;

import java.time.Duration;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

/**
 * Everything the local endpoint needs, as interfaces, so it runs without Eclipse. The suppliers are read on every
 * request: a new token, a changed policy or a changed error detail applies to the next call.
 *
 * @param port the port to bind on 127.0.0.1; 0 picks a free one (tests only, the product passes a fixed port)
 * @param token the current bearer token; null or empty refuses every request (while the token is required)
 * @param requireToken whether the bearer token is checked, read on every request; {@code false} only when the user
 *        switched {@code local.requireToken} off. The other checks (path, method, Host, Origin, Content-Type, body
 *        limits) apply either way
 * @param dispatch lists and runs the tools
 * @param policy the effective local policy (global permissions combined with the Local endpoint profile)
 * @param errorDetail the effective {@code errors.detail} level
 * @param clock milliseconds, monotonic enough for rate limits and durations
 * @param serverVersion reported in {@code serverInfo}
 * @param listener told about each finished tool call (name, result class, duration); never arguments or results
 * @param callDeadline a call still running after this is interrupted
 */
public record LocalEndpointConfig(int port, Supplier<String> token, BooleanSupplier requireToken, LocalDispatch dispatch, Supplier<LocalPolicy> policy,
        Supplier<ErrorDetail> errorDetail, java.util.function.LongSupplier clock, String serverVersion,
        CallListener listener, Duration callDeadline) {

    /** The 10-minute deadline of B4. */
    public static final Duration DEFAULT_DEADLINE = Duration.ofMinutes(10);

    /** Receives one record per finished {@code tools/call}. */
    public interface CallListener {
        /**
         * @param tool the tool name as the client sent it, reduced to safe characters
         * @param resultClass {@code ok}, {@code tool-error}, {@code denied}, {@code busy} or {@code error}
         */
        void called(String tool, String resultClass, long millis);
    }
}
