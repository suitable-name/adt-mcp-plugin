package com.sap.adt.mcp.tools;

import java.net.http.HttpResponse;
import java.util.Locale;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.sap.adt.mcp.sap.AdtRestClient;

/**
 * Tool: sap_set_source -- Write ABAP source code.
 */
public class SetSourceTool extends AbstractWriteTool {

    public static final String NAME = "sap_set_source";

    public SetSourceTool(AdtRestClient client) {
        super(client);
    }

    @Override
    public ToolClass toolClass() {
        return ToolClass.WRITE;
    }

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public String getDescription() {
        return "Write ABAP source code to existing object. Locks, writes, unlocks, and activates automatically.";
    }

    @Override
    public JsonObject getInputSchema() {
        JsonObject sourceProp = new JsonObject();
        sourceProp.addProperty("type", "string");
        sourceProp.addProperty("description", "The complete ABAP source code to write");

        JsonObject transportProp = new JsonObject();
        transportProp.addProperty("type", "string");
        transportProp.addProperty("description", "Optional transport request number (e.g. 'DEVK900123')");

        JsonObject properties = new JsonObject();
        properties.add("objectType", AdtUrlResolver.buildTypeProperty());
        properties.add("objectName", AdtUrlResolver.buildNameProperty());
        properties.add("source", sourceProp);
        properties.add("transport", transportProp);

        JsonArray required = new JsonArray();
        required.add("objectType");
        required.add("objectName");
        required.add("source");

        JsonObject schema = new JsonObject();
        schema.addProperty("type", "object");
        schema.add("properties", properties);
        schema.add("required", required);

        return schema;
    }

    @Override
    public String execute(JsonObject arguments) throws Exception {
        return execute(arguments, () -> {});
    }

    public String execute(JsonObject arguments, LockedObjectCheck afterLock) throws Exception {
        String objectUrl = AdtUrlResolver.resolveObjectUrl(optString(arguments, "objectType"), optString(arguments, "objectName"));
        if (objectUrl == null) throw new IllegalArgumentException("Provide objectType and objectName.");
        String objectSourceUrl = objectUrl + "/source/main";
        String source = arguments.get("source").getAsString();
        String transport = optString(arguments, "transport");

        if (isFunctionModuleUrl(objectSourceUrl)) {
            source = sanitizeFmSource(source);
        }

        return lockWriteActivateUnlock(new SourcePlan(objectUrl, objectSourceUrl, source, transport,
                arguments.get("objectName").getAsString().toUpperCase(Locale.ROOT)), afterLock);
    }

    /** PUT of the plain-text source to {@code .../source/main}. Restoring on failure is added with workstream E. */
    private final class SourcePlan implements WritePlan {
        private final String objectUrl;
        private final String sourceUrl;
        private final String source;
        private final String transport;
        private final String objectName;

        SourcePlan(String objectUrl, String sourceUrl, String source, String transport, String objectName) {
            this.objectUrl = objectUrl;
            this.sourceUrl = sourceUrl;
            this.source = source;
            this.transport = transport;
            this.objectName = objectName;
        }

        @Override
        public String objectUrl() {
            return objectUrl;
        }

        @Override
        public String objectName() {
            return objectName;
        }

        @Override
        public String transport() {
            return transport;
        }

        @Override
        public HttpResponse<String> write(String lockHandle) throws Exception {
            return client.putWithHeaders(lockedPath(sourceUrl, lockHandle, transport), source,
                    "text/plain; charset=utf-8", STATEFUL_HEADERS);
        }
    }
}
