package com.sap.adt.mcp.server;

import java.util.ArrayDeque;
import java.util.function.LongSupplier;

/**
 * Counts wrong tokens. After {@link #MAX_FAILURES} in one minute, further wrong tokens are answered with 429 for a
 * minute. The caller checks the token first and never asks this class for a correct one, so a request with the
 * right token is always served and another local process cannot lock the real client out.
 */
final class LocalAuthLimiter {
    static final int MAX_FAILURES = 20;
    static final long WINDOW_MILLIS = 60_000;
    private final LongSupplier clock;
    private final ArrayDeque<Long> failures = new ArrayDeque<>();
    private long blockedUntil;

    LocalAuthLimiter(LongSupplier clock) {
        this.clock = clock;
    }

    /** Whether wrong tokens are currently refused with 429. */
    synchronized boolean blocked() {
        return clock.getAsLong() < blockedUntil;
    }

    /** Records one wrong token. */
    synchronized void failure() {
        long now = clock.getAsLong();
        failures.addLast(now);
        while (!failures.isEmpty() && now - failures.peekFirst() >= WINDOW_MILLIS) failures.removeFirst();
        if (failures.size() >= MAX_FAILURES) {
            blockedUntil = now + WINDOW_MILLIS;
            failures.clear();
        }
    }
}
