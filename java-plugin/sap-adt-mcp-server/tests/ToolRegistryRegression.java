package com.sap.adt.mcp.tools;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import com.google.gson.JsonObject;
import com.sap.adt.mcp.sap.AdtCapabilities;
import com.sap.adt.mcp.sap.AdtRestClient;
import com.sap.adt.mcp.testsupport.FakeAdtRestClient;

/**
 * Source-level harness for {@link ToolRegistry}. Pass the fixture root (tests/fixtures/adt) as the only argument.
 * The 15 original tools must come back in the order of the former McpServerView.sapTools(), whatever discovery
 * says; tools with requiredCollections() appear only when the system lists every collection.
 */
public final class ToolRegistryRegression {

    /**
     * The name, description and input schema (including every enum) of the 15 original tools must serialize byte for
     * byte like the tools of the starting state. The fixture was generated once by running those tool classes; new
     * object types of the resolver must not leak into them.
     */
    private static void schemasMatchTheBaseline(List<McpTool> tools, Path fixtureRoot) throws Exception {
        String expected = java.nio.file.Files.readString(fixtureRoot.resolve("schemas/tool-schemas-baseline.json"),
                java.nio.charset.StandardCharsets.UTF_8).replace("\r\n", "\n");
        StringBuilder actual = new StringBuilder("[\n");
        for (int i = 0; i < tools.size(); i++) {
            McpTool tool = tools.get(i);
            JsonObject entry = new JsonObject();
            entry.addProperty("name", tool.getName());
            entry.addProperty("description", tool.getDescription());
            entry.add("inputSchema", tool.getInputSchema());
            actual.append(entry).append(i + 1 < tools.size() ? ",\n" : "\n");
        }
        actual.append("]\n");
        check(actual.toString().equals(expected), "The 15 tool schemas differ from the baseline fixture.");
        for (String type : List.of("TTYP", "ENQU", "MSAG", "AUTH", "SUSO", "NROB")) {
            check(!actual.toString().contains("\"" + type + "\""), type + " must not be offered by an existing tool.");
            check(AdtUrlResolver.resolveObjectUrl(type, "ZX") == null, "Existing tools do not resolve " + type);
            check(AdtUrlResolver.resolveExtendedObjectUrl(type, "ZX") != null, "Future tools resolve " + type);
        }
        check("/sap/bc/adt/messageclass/zx".equals(AdtUrlResolver.resolveExtendedObjectUrl("msag", "ZX")), "MSAG URL.");
        check("/sap/bc/adt/oo/classes/zx".equals(AdtUrlResolver.resolveExtendedObjectUrl("CLAS", "ZX")), "Base types too.");
    }

    public static void main(String[] args) throws Exception {
        check(args.length == 1, "Pass tests/fixtures/adt as the only argument.");
        FakeAdtRestClient sap = new FakeAdtRestClient("DEVELOPER");
        sap.replay(Path.of(args[0]), "discovery", "get_discovery_SYNTHETIC");
        AdtCapabilities caps = AdtCapabilities.discover(sap);
        check(caps.isDiscovered(), "Fixture discovery parses.");

        List<Class<?>> original = List.of(SearchObjectTool.class, GetSourceTool.class, SetSourceTool.class,
                ObjectStructureTool.class, LockTool.class, UnlockTool.class, SyntaxCheckTool.class,
                ActivateTool.class, InactiveObjectsTool.class, CreateObjectTool.class, RunUnitTestTool.class,
                AtcRunTool.class, UsageReferencesTool.class, SqlQueryTool.class, AbapDocuTool.class);

        // The original tools are registered in the same order with discovery, without it and with a null.
        for (AdtCapabilities known : new AdtCapabilities[] { caps, AdtCapabilities.none(), null }) {
            List<McpTool> tools = ToolRegistry.forProject(sap, known);
            check(classes(tools).equals(original), "The original 15 tools, in the original order.");
            for (McpTool tool : tools) {
                check(tool.requiredCollections().isEmpty(), tool.getName() + " requires no collection.");
            }
        }
        check(ToolRegistry.baseTools(sap).size() == 15, "baseTools has 15 entries.");
        schemasMatchTheBaseline(ToolRegistry.baseTools(sap), Path.of(args[0]));

        // Discovery-dependent tools.
        List<ToolRegistry.ToolFactory> factories = List.of(
                client -> new Stub(client, "sap_test_transport_list", "/sap/bc/adt/cts/transportrequests"),
                client -> new Stub(client, "sap_test_domain", "/sap/bc/adt/ddic/domains",
                        "/sap/bc/adt/ddic/dataelements"),
                client -> new Stub(client, "sap_test_lockobject", "/sap/bc/adt/ddic/lockobjects/sources"),
                client -> new Stub(client, "sap_test_mixed", "/sap/bc/adt/ddic/domains",
                        "/sap/bc/adt/refactoring/changepackage"),
                client -> new Stub(client, "sap_test_always"));
        List<String> names = names(ToolRegistry.forProject(sap, caps, factories));
        check(names.size() == 15 + 3, "Three of five extra tools are supported: " + names);
        check(names.subList(15, 18).equals(List.of("sap_test_transport_list", "sap_test_domain", "sap_test_always")),
                "Supported tools follow the original ones in declaration order: " + names);

        List<String> none = names(ToolRegistry.forProject(sap, AdtCapabilities.none(), factories));
        check(none.size() == 16 && none.get(15).equals("sap_test_always"),
                "Failed discovery registers only tools without requirements: " + none);
        check(names(ToolRegistry.forProject(sap, null, factories)).equals(none), "Null capabilities fail closed.");

        // Names must stay unique.
        try {
            ToolRegistry.forProject(sap, caps, List.of(client -> new Stub(client, "sap_get_source")));
            throw new AssertionError("A duplicate name must be refused.");
        } catch (IllegalStateException expected) {
            // refused
        }
        try {
            ToolRegistry.forProject(sap, caps, List.of(client -> new Stub(client, "sap_x", "/sap/bc/adt/oo/classes"),
                    client -> new Stub(client, "sap_x", "/sap/bc/adt/oo/classes")));
            throw new AssertionError("Two extra tools with one name must be refused.");
        } catch (IllegalStateException expected) {
            // refused
        }
        // With nothing registered yet in phase 3, the default list adds nothing.
        check(ToolRegistry.forProject(sap, caps).size() == 15, "No discovery-dependent tool is registered yet.");

        System.out.println("ToolRegistryRegression passed");
    }

    private static List<Class<?>> classes(List<McpTool> tools) {
        List<Class<?>> classes = new ArrayList<>();
        tools.forEach(tool -> classes.add(tool.getClass()));
        return classes;
    }

    private static List<String> names(List<McpTool> tools) {
        List<String> names = new ArrayList<>();
        tools.forEach(tool -> names.add(tool.getName()));
        return names;
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static final class Stub extends AbstractMcpTool {
        private final String name;
        private final List<String> required;

        Stub(AdtRestClient client, String name, String... required) {
            super(client);
            this.name = name;
            this.required = List.of(required);
        }

        @Override public String getName() { return name; }
        @Override public ToolClass toolClass() { return ToolClass.READ; }
        @Override public String getDescription() { return "stub"; }
        @Override public JsonObject getInputSchema() { return new JsonObject(); }
        @Override public String execute(JsonObject arguments) { return "{}"; }
        @Override public List<String> requiredCollections() { return required; }
    }
}
