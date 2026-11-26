package com.sap.adt.mcp.tools;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import com.sap.adt.mcp.sap.AdtCapabilities;
import com.sap.adt.mcp.sap.AdtRestClient;

/**
 * Builds the tool list for one selected project. Replaces {@code McpServerView.sapTools()}.
 *
 * <p>The original 15 tools are always registered, in the order the view has always used. Tools added in later
 * phases are listed in {@link #DISCOVERED} and registered only when every collection they declare through
 * {@link McpTool#requiredCollections()} appears in the system's ADT discovery, so {@code tools/list} never offers a
 * tool the system cannot serve. A failed discovery ({@link AdtCapabilities#none()}) registers none of them.</p>
 */
public final class ToolRegistry {

    /** Creates one tool for a client. */
    @FunctionalInterface
    public interface ToolFactory {
        McpTool create(AdtRestClient client);
    }

    /** Tools that depend on discovery. Phases 4 to 7 add their factories here, e.g. {@code SomeTool::new}. */
    private static final List<ToolFactory> DISCOVERED = List.of();

    private ToolRegistry() {}

    /** Whether any registered tool depends on ADT discovery, so callers can skip the request while none does. */
    public static boolean needsDiscovery() {
        return !DISCOVERED.isEmpty();
    }

    /** The tools to serve for this project: the 15 original tools plus the discovered ones the system supports. */
    public static List<McpTool> forProject(AdtRestClient client, AdtCapabilities capabilities) {
        return forProject(client, capabilities, DISCOVERED);
    }

    /** As {@link #forProject(AdtRestClient, AdtCapabilities)} with an explicit list of discovery-dependent tools. */
    public static List<McpTool> forProject(AdtRestClient client, AdtCapabilities capabilities,
            List<ToolFactory> discovered) {
        AdtCapabilities known = capabilities == null ? AdtCapabilities.none() : capabilities;
        List<McpTool> tools = new ArrayList<>(baseTools(client));
        Set<String> names = new HashSet<>();
        tools.forEach(tool -> names.add(tool.getName()));
        for (ToolFactory factory : discovered) {
            McpTool tool = factory.create(client);
            if (!names.add(tool.getName())) throw new IllegalStateException("Duplicate tool " + tool.getName());
            if (supported(tool, known)) tools.add(tool);
            else names.remove(tool.getName());
        }
        return List.copyOf(tools);
    }

    /** The original tools, in the order of the former {@code McpServerView.sapTools()}. */
    public static List<McpTool> baseTools(AdtRestClient client) {
        return List.of(new SearchObjectTool(client), new GetSourceTool(client), new SetSourceTool(client),
                new ObjectStructureTool(client), new LockTool(client), new UnlockTool(client),
                new SyntaxCheckTool(client), new ActivateTool(client), new InactiveObjectsTool(client),
                new CreateObjectTool(client), new RunUnitTestTool(client), new AtcRunTool(client),
                new UsageReferencesTool(client), new SqlQueryTool(client), new AbapDocuTool(client));
    }

    private static boolean supported(McpTool tool, AdtCapabilities capabilities) {
        for (String collection : tool.requiredCollections()) {
            if (!capabilities.has(collection)) return false;
        }
        return true;
    }
}
