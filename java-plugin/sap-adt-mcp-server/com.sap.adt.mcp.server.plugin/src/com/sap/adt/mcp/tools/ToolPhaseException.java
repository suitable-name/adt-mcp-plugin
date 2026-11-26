package com.sap.adt.mcp.tools;

import java.util.Objects;

/**
 * Carries the failure of one step of a write tool together with the {@link ToolPhase} it happened in. The cause is
 * the original exception (for a SAP error an {@code AdtHttpException}). Argument errors, policy denials and
 * interrupts are not wrapped, so they keep their own handling.
 */
public final class ToolPhaseException extends Exception {
    private static final long serialVersionUID = 1L;
    private final ToolPhase phase;

    public ToolPhaseException(ToolPhase phase, Exception cause) {
        super(cause.getMessage(), Objects.requireNonNull(cause));
        this.phase = Objects.requireNonNull(phase);
    }

    public ToolPhase phase() {
        return phase;
    }
}
