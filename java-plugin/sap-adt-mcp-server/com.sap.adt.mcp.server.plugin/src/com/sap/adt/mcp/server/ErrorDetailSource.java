package com.sap.adt.mcp.server;

import java.util.function.Supplier;
import java.util.function.UnaryOperator;

/**
 * Where the bridge paths read the effective {@code errors.detail} level. The preference store installs its reader
 * ({@code LocalPolicyStore} does it when it loads), so the bridge classes stay free of Eclipse types. Until a
 * reader is installed every path uses its own default.
 *
 * <p>There are two settings. {@code errors.detail} governs Local mode and encrypted streams ({@link #effective}).
 * Legacy (unencrypted) relay calls are readable by the relay and have their own key,
 * {@code errors.detail.unencrypted} ({@link #effectiveUnencrypted}), which {@code errors.detail} never overrides.</p>
 */
public final class ErrorDetailSource {
    private static volatile UnaryOperator<ErrorDetail> reader = pathDefault -> pathDefault;
    private static volatile Supplier<ErrorDetail> unencryptedReader = () -> ErrorDetail.LEGACY_DEFAULT;

    private ErrorDetailSource() {
    }

    /** @param resolver gets the default of the call path and returns the level that applies (never null) */
    public static void install(UnaryOperator<ErrorDetail> resolver) {
        reader = resolver;
    }

    /** @param resolver returns the level of legacy relay calls (never null) */
    public static void installUnencrypted(Supplier<ErrorDetail> resolver) {
        unencryptedReader = resolver;
    }

    /** The level of a legacy (unencrypted) relay call, read on every call. A failing reader means NONE. */
    public static ErrorDetail effectiveUnencrypted() {
        try {
            ErrorDetail level = unencryptedReader.get();
            return level == null ? ErrorDetail.NONE : level;
        } catch (RuntimeException e) {
            return ErrorDetail.NONE;
        }
    }

    /**
     * The level for Local mode or an encrypted stream, read on every call. A failing reader means
     * {@link ErrorDetail#NONE}.
     */
    public static ErrorDetail effective(ErrorDetail pathDefault) {
        try {
            ErrorDetail level = reader.apply(pathDefault);
            return level == null ? ErrorDetail.NONE : level;
        } catch (RuntimeException e) {
            return ErrorDetail.NONE;
        }
    }
}
