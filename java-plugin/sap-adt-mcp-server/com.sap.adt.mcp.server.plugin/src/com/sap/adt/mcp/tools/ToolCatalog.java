package com.sap.adt.mcp.tools;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * The shared tool table (resources/tools.json), the same file the relay embeds.
 * Lists every tool with its action class, package awareness and component actions. Version 2 adds the
 * optional {@code defaultEnabled} (default true) and {@code risk} ({@code normal} or {@code high}, default
 * {@code normal}) fields; version 1 tables stay readable.
 */
public final class ToolCatalog {

    private static final String RESOURCE = "/resources/tools.json";
    private static volatile ToolCatalog bundled;

    private final Map<String, Entry> entries;

    private ToolCatalog(Map<String, Entry> entries) {
        this.entries = entries;
    }

    /** How much damage a tool can do. Informational; the permission editors mark {@link #HIGH} tools. */
    public enum Risk {
        NORMAL, HIGH
    }

    private record Entry(ToolClass toolClass, boolean packageAware, List<String> components,
            boolean defaultEnabled, Risk risk) {
    }

    /** Loads the table bundled with the plugin; parsed once. */
    public static ToolCatalog bundled() {
        ToolCatalog catalog = bundled;
        if (catalog == null) {
            synchronized (ToolCatalog.class) {
                catalog = bundled;
                if (catalog == null) {
                    try (InputStream stream = ToolCatalog.class.getResourceAsStream(RESOURCE)) {
                        if (stream == null) {
                            throw new IllegalStateException("Missing bundled resource " + RESOURCE);
                        }
                        catalog = load(new InputStreamReader(stream, StandardCharsets.UTF_8));
                    } catch (IOException e) {
                        throw new IllegalStateException("Cannot read " + RESOURCE, e);
                    }
                    bundled = catalog;
                }
            }
        }
        return catalog;
    }

    /** Parses a table. Throws {@link IllegalStateException} when it is malformed. */
    public static ToolCatalog load(Reader reader) {
        JsonObject root;
        try {
            root = JsonParser.parseReader(reader).getAsJsonObject();
        } catch (RuntimeException e) {
            throw new IllegalStateException("tools.json is not a valid JSON object", e);
        }
        if (!root.has("version") || !supportedVersion(root.get("version").getAsInt())) {
            throw new IllegalStateException("tools.json has an unsupported version");
        }
        JsonArray tools = root.getAsJsonArray("tools");
        if (tools == null) {
            throw new IllegalStateException("tools.json has no tools array");
        }
        Map<String, Entry> entries = new LinkedHashMap<>();
        for (JsonElement element : tools) {
            JsonObject tool = element.getAsJsonObject();
            String name = tool.get("name").getAsString();
            ToolClass toolClass = ToolClass.parse(tool.get("class").getAsString())
                    .orElseThrow(() -> new IllegalStateException("tools.json: invalid class for " + name));
            List<String> components = new ArrayList<>();
            for (JsonElement component : tool.getAsJsonArray("components")) {
                components.add(component.getAsString());
            }
            boolean defaultEnabled = !tool.has("defaultEnabled") || tool.get("defaultEnabled").getAsBoolean();
            Risk risk = parseRisk(name, tool.has("risk") ? tool.get("risk").getAsString() : "normal");
            Entry entry = new Entry(toolClass, tool.get("packageAware").getAsBoolean(),
                    Collections.unmodifiableList(components), defaultEnabled, risk);
            if (entries.put(name, entry) != null) {
                throw new IllegalStateException("tools.json: duplicate tool " + name);
            }
        }
        for (Map.Entry<String, Entry> item : entries.entrySet()) {
            for (String component : item.getValue().components()) {
                if (!entries.containsKey(component)) {
                    throw new IllegalStateException(
                            "tools.json: " + item.getKey() + " lists unknown component " + component);
                }
            }
        }
        return new ToolCatalog(Collections.unmodifiableMap(entries));
    }

    private static boolean supportedVersion(int version) {
        return version == 1 || version == 2;
    }

    private static Risk parseRisk(String tool, String value) {
        return switch (value) {
            case "normal" -> Risk.NORMAL;
            case "high" -> Risk.HIGH;
            default -> throw new IllegalStateException("tools.json: invalid risk for " + tool);
        };
    }

    public Optional<ToolClass> classOf(String tool) {
        return Optional.ofNullable(entries.get(tool)).map(Entry::toolClass);
    }

    public boolean packageAware(String tool) {
        Entry entry = entries.get(tool);
        return entry != null && entry.packageAware();
    }

    /**
     * Whether an unrestricted tool list covers the tool. A tool that is off by default must be listed by name.
     * Unknown tools are never enabled.
     */
    public boolean defaultEnabled(String tool) {
        Entry entry = entries.get(tool);
        return entry != null && entry.defaultEnabled();
    }

    /** The tool's risk, or empty for an unknown tool. */
    public Optional<Risk> risk(String tool) {
        return Optional.ofNullable(entries.get(tool)).map(Entry::risk);
    }

    public List<String> components(String tool) {
        Entry entry = entries.get(tool);
        return entry == null ? List.of() : entry.components();
    }

    public Set<String> names() {
        return entries.keySet();
    }

    /**
     * Fails when a registered tool is missing from the bundled table or declares another class.
     *
     * @throws IllegalStateException naming the first offending tool
     */
    public static void verify(Collection<McpTool> tools) {
        bundled().verifyAgainst(tools);
    }

    /** Same check against this table. */
    public void verifyAgainst(Collection<McpTool> tools) {
        for (McpTool tool : tools) {
            Optional<ToolClass> listed = classOf(tool.getName());
            if (listed.isEmpty()) {
                throw new IllegalStateException("Tool " + tool.getName() + " is missing from tools.json");
            }
            if (listed.get() != tool.toolClass()) {
                throw new IllegalStateException("Tool " + tool.getName() + " is class " + tool.toolClass()
                        + " in code but " + listed.get() + " in tools.json");
            }
        }
    }
}
