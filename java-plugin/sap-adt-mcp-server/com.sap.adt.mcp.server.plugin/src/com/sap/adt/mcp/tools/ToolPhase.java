package com.sap.adt.mcp.tools;

/**
 * The step of a write sequence a tool was in when it failed. {@code ToolExecutor} turns it into the {@code outcome}
 * of the error result: a failure in {@link #LOCK} came before anything was written, every later step may have
 * changed SAP.
 */
public enum ToolPhase {
    LOCK,
    WRITE,
    ACTIVATE,
    UNLOCK;

    /** Whether SAP may already hold a change when this step fails. */
    public boolean mayHaveChanged() {
        return this != LOCK;
    }
}
