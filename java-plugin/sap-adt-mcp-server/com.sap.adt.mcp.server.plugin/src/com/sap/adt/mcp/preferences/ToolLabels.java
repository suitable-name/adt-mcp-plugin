package com.sap.adt.mcp.preferences;

import com.sap.adt.mcp.tools.ToolCatalog;

/**
 * How the permission editors show a tool: high-risk and off-by-default tools are marked, and an unrestricted list
 * means the default-enabled tools only (an off-by-default tool must be listed by name to be allowed). Free of SWT.
 */
final class ToolLabels {
    static final String ALL_TOOLS_LABEL = "Allow all default-enabled tools";

    private ToolLabels() {
    }

    /** The row text: the tool name, marked when the tool is high risk or off by default. */
    static String label(ToolCatalog catalog, String tool) {
        boolean high = catalog.risk(tool).filter(risk -> risk == ToolCatalog.Risk.HIGH).isPresent();
        boolean off = !catalog.defaultEnabled(tool);
        if (high && off) return tool + "  (high risk, off by default)";
        if (high) return tool + "  (high risk)";
        if (off) return tool + "  (off by default)";
        return tool;
    }

    /** Whether the row is ticked: an unrestricted list ticks the default-enabled tools, a list ticks what it names. */
    static boolean checked(ToolCatalog catalog, java.util.Set<String> allowed, String tool) {
        return allowed == null ? catalog.defaultEnabled(tool) : allowed.contains(tool);
    }
}
