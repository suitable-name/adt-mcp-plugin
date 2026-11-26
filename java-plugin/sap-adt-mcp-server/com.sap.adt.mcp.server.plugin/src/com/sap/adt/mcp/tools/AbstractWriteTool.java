package com.sap.adt.mcp.tools;

import java.net.http.HttpResponse;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.sap.adt.mcp.sap.AdtRestClient;
import com.sap.adt.mcp.sap.AdtXmlParser;

/**
 * Base of the tools that change an object: lock, write, activate, unlock.
 *
 * <p>The sequence is the one {@code sap_set_source} has always run, with the same requests and the same result:</p>
 * <ol>
 * <li>lock the object (stateful session); a failure is reported in phase {@link ToolPhase#LOCK};</li>
 * <li>run the {@link LockedObjectCheck} the caller passes (the package check of {@code ScopedSapCall}), then
 * {@link WritePlan#beforeWrite}; a request or program failure here is reported in phase {@link ToolPhase#LOCK},
 * because nothing has been written yet;</li>
 * <li>{@link WritePlan#write} (phase {@link ToolPhase#WRITE}), with {@code corrNr} when a transport is given;</li>
 * <li>activate (phase {@link ToolPhase#ACTIVATE}); the activation result is returned as data, never thrown;</li>
 * <li>if activation fails and the plan restores, {@link WritePlan#restore} and a second activation; the result
 * then carries {@code outcome} {@code restored}, or {@code unknown} if the restore failed as well;</li>
 * <li>unlock, always attempted. A failed unlock never hides the original failure; it is attached as suppressed. A
 * failed unlock after success is reported in phase {@link ToolPhase#UNLOCK}.</li>
 * </ol>
 * Argument errors ({@link IllegalArgumentException}) and interrupts are never wrapped in a phase.
 */
public abstract class AbstractWriteTool extends AbstractMcpTool {

    /** The {@code outcome} of a result whose failed activation was undone. Equals {@code ErrorOutcome.RESTORED}. */
    public static final String OUTCOME_RESTORED = "restored";
    /** The {@code outcome} when the undo itself failed. Equals {@code ErrorOutcome.UNKNOWN}. */
    public static final String OUTCOME_UNKNOWN = "unknown";

    private static final String LOCK_ACCEPT = "application/vnd.sap.as+xml;charset=UTF-8;dataname=com.sap.adt.lock.result;q=0.8, "
            + "application/vnd.sap.as+xml;charset=UTF-8;dataname=com.sap.adt.lock.result2;q=0.9";

    /** Runs right after the lock is held, before anything is written. Throws to stop the write. */
    @FunctionalInterface
    public interface LockedObjectCheck {
        void verify() throws Exception;
    }

    /** What a concrete tool contributes to the sequence. */
    public interface WritePlan {
        /** The ADT object URL that is locked, unlocked and activated. */
        String objectUrl();

        /** The object name sent with the activation request. */
        String objectName();

        /** The transport request for {@code corrNr}, or null/empty for none. */
        String transport();

        /** Writes to the locked object, for example a PUT of the source or of the object XML. */
        HttpResponse<String> write(String lockHandle) throws Exception;

        /** Whether to activate after the write. */
        default boolean activate() {
            return true;
        }

        /** Runs after the lock and the check, before the write (for example, read the active version). */
        default void beforeWrite(String lockHandle) throws Exception {}

        /** Whether {@link #restore} runs when activation reports errors. */
        default boolean restoresOnActivationFailure() {
            return false;
        }

        /** Writes the previous content back while the lock is still held; the base class then activates it. */
        default void restore(String lockHandle) throws Exception {
            throw new UnsupportedOperationException();
        }
    }

    /** The parsed activation answer; {@code messages} is null when SAP answered 204. */
    protected record ActivationOutcome(boolean activated, JsonArray messages) {}

    protected AbstractWriteTool(AdtRestClient client) {
        super(client);
    }

    /** Runs the sequence for the plan and returns the result JSON text. */
    protected final String lockWriteActivateUnlock(WritePlan plan, LockedObjectCheck afterLock) throws Exception {
        String objectUrl = plan.objectUrl();
        String lockHandle = lock(objectUrl);

        // The failure is kept, so a failed unlock cannot hide it and a failed unlock after success is still reported.
        String result = null;
        Exception failure = null;
        try {
            verifyAfterLock(afterLock);
            result = writeAndActivate(plan, lockHandle);
        } catch (Exception e) {
            failure = e;
        }
        try {
            String unlockPath = objectUrl + "?_action=UNLOCK&lockHandle=" + urlEncode(lockHandle);
            client.postWithHeaders(unlockPath, "", "application/*", "application/*", STATEFUL_HEADERS);
        } catch (Exception e) {
            if (failure == null) {
                failure = phase(ToolPhase.UNLOCK, e);
            } else {
                failure.addSuppressed(e);
            }
        }
        if (failure != null) throw failure;
        return result;
    }

    /**
     * Runs the check. Nothing has been written yet, so a request or program failure of the check is reported in phase
     * {@link ToolPhase#LOCK} (outcome not changed). A refusal the check throws as its own checked exception (the
     * package scope's {@code Denied}), an argument error and an interrupt pass through unchanged.
     */
    private static void verifyAfterLock(LockedObjectCheck afterLock) throws Exception {
        try {
            afterLock.verify();
        } catch (java.io.IOException | RuntimeException e) {
            throw phase(ToolPhase.LOCK, e);
        }
    }

    private String lock(String objectUrl) throws Exception {
        String lockHandle;
        try {
            String lockPath = objectUrl + "?_action=LOCK&accessMode=MODIFY";
            HttpResponse<String> lockResp = client.postWithHeaders(lockPath, "", "application/*", LOCK_ACCEPT,
                    STATEFUL_HEADERS);
            lockHandle = AdtXmlParser.extractLockHandle(lockResp.body());
        } catch (Exception e) {
            throw phase(ToolPhase.LOCK, e);
        }
        if (lockHandle == null || lockHandle.isEmpty()) {
            throw new ToolPhaseException(ToolPhase.LOCK, new java.io.IOException("SAP did not return a lock handle."));
        }
        return lockHandle;
    }

    private String writeAndActivate(WritePlan plan, String lockHandle) throws Exception {
        try {
            plan.beforeWrite(lockHandle);
        } catch (Exception e) {
            // Nothing has been written yet, so this is reported like a failed lock.
            throw phase(ToolPhase.LOCK, e);
        }
        HttpResponse<String> response;
        try {
            response = plan.write(lockHandle);
        } catch (Exception e) {
            throw phase(ToolPhase.WRITE, e);
        }

        JsonObject output = new JsonObject();
        output.addProperty("status", "success");
        output.addProperty("statusCode", response.statusCode());
        if (!plan.activate()) return output.toString();

        ActivationOutcome activation = activateObject(plan.objectUrl(), plan.objectName());
        output.addProperty("activated", activation.activated());
        if (!activation.activated()) {
            // The source was written but stays inactive. The messages are data for the caller, not an error.
            output.addProperty("status", "activation_failed");
            output.addProperty("phase", "activate");
            output.add("messages", activation.messages());
            if (plan.restoresOnActivationFailure()) {
                output.addProperty("outcome", restore(plan, lockHandle) ? OUTCOME_RESTORED : OUTCOME_UNKNOWN);
            }
        }
        return output.toString();
    }

    /** Puts the old content back and activates it. Any failure except an interrupt means "not restored". */
    private boolean restore(WritePlan plan, String lockHandle) throws Exception {
        try {
            plan.restore(lockHandle);
            return activateObject(plan.objectUrl(), plan.objectName()).activated();
        } catch (InterruptedException e) {
            throw e;
        } catch (Exception e) {
            return false;
        }
    }

    /** Activates one object. A failure of the request is reported in phase {@link ToolPhase#ACTIVATE}. */
    protected final ActivationOutcome activateObject(String objectUrl, String objectName) throws Exception {
        String activateXml = "<adtcore:objectReferences xmlns:adtcore=\"http://www.sap.com/adt/core\">"
                + "<adtcore:objectReference adtcore:uri=\"" + escapeXml(objectUrl)
                + "\" adtcore:name=\"" + escapeXml(objectName) + "\"/>"
                + "</adtcore:objectReferences>";
        HttpResponse<String> activation;
        try {
            activation = client.post(
                    "/sap/bc/adt/activation?method=activate&preauditRequested=true", activateXml,
                    "application/xml", "application/xml,application/vnd.sap.adt.inactivectsobjects.v1+xml;q=0.9");
        } catch (Exception e) {
            throw phase(ToolPhase.ACTIVATE, e);
        }
        if (activation.statusCode() == 204) return new ActivationOutcome(true, null);
        JsonObject parsed = AdtXmlParser.parseActivationResult(activation.body());
        return new ActivationOutcome(parsed.get("success").getAsBoolean(), parsed.getAsJsonArray("messages"));
    }

    /** {@code url?lockHandle=...} plus {@code &corrNr=...} when a transport is given. */
    protected final String lockedPath(String url, String lockHandle, String transport) {
        String path = url + "?lockHandle=" + urlEncode(lockHandle);
        if (transport != null && !transport.isEmpty()) {
            path = path + "&corrNr=" + urlEncode(transport);
        }
        return path;
    }

    /** Wraps a step's failure with its phase. Interrupts and argument errors keep their own handling. */
    protected static Exception phase(ToolPhase phase, Exception failure) {
        if (failure instanceof InterruptedException || failure instanceof IllegalArgumentException) return failure;
        return new ToolPhaseException(phase, failure);
    }
}
