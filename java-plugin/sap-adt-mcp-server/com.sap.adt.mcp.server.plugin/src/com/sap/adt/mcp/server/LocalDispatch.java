package com.sap.adt.mcp.server;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

/**
 * What the local endpoint needs from the tool layer: list and call with an explicit local policy. {@link ToolExecutor}
 * implements it; the endpoint's harness uses a fake, so the endpoint can be tested without SAP.
 */
public interface LocalDispatch {
    /** The {@code tools/list} response for the tools the policy allows. */
    JsonObject listLocal(JsonElement id, LocalPolicy policy);

    /** The {@code tools/call} response. Failures are JSON-RPC errors or tool results with {@code isError}. */
    JsonObject callLocal(JsonElement id, JsonObject params, LocalPolicy policy, ErrorDetail errorDetail);
}
