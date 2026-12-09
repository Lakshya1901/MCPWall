package com.mcpwall.policy;

import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.error.YAMLException;
import org.yaml.snakeyaml.nodes.MappingNode;
import org.yaml.snakeyaml.nodes.Node;
import org.yaml.snakeyaml.nodes.ScalarNode;
import org.yaml.snakeyaml.nodes.SequenceNode;
import org.yaml.snakeyaml.nodes.Tag;

import java.io.IOException;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

public final class PolicyConfig {
    public enum Action { ALLOW, DENY, INSPECT }

    private static final Set<String> TOP_LEVEL = Set.of("defaultAction", "tools", "allowedRoots", "sql", "rateLimit");
    private static final Pattern TOOL_NAME = Pattern.compile("[A-Za-z0-9_.-]{1,128}");
    private static final Pattern POSITIVE_INTEGER = Pattern.compile("[1-9][0-9]{0,5}");
    private static final int MAX_CONFIG_INTEGER = 100_000;

    private final Action defaultAction;
    private final Map<String, Action> tools;
    private final List<Path> allowedRoots;
    private final int maxRows;
    private final int capacity;
    private final int refillPerSecond;

    private PolicyConfig(Action defaultAction, Map<String, Action> tools, List<Path> allowedRoots, int maxRows,
                         int capacity, int refillPerSecond) {
        this.defaultAction = defaultAction;
        this.tools = Map.copyOf(tools);
        this.allowedRoots = List.copyOf(allowedRoots);
        this.maxRows = maxRows;
        this.capacity = capacity;
        this.refillPerSecond = refillPerSecond;
    }

    public static PolicyConfig load(Path file) throws IOException {
        Path absolute = file.toAbsolutePath().normalize();
        try (Reader reader = Files.newBufferedReader(absolute)) {
            return parse(reader, absolute.getParent());
        }
    }

    public static PolicyConfig defaults() {
        var resource = PolicyConfig.class.getResourceAsStream("/policy.yaml");
        if (resource == null) {
            throw new IllegalStateException("Bundled policy.yaml is missing");
        }
        try (Reader reader = new InputStreamReader(resource, StandardCharsets.UTF_8)) {
            return parse(reader, Path.of("").toAbsolutePath());
        } catch (IOException e) {
            throw new IllegalStateException("Cannot load bundled policy.yaml", e);
        }
    }

    private static PolicyConfig parse(Reader reader, Path base) throws IOException {
        LoaderOptions options = new LoaderOptions();
        options.setMaxAliasesForCollections(0);
        options.setNestingDepthLimit(12);
        options.setCodePointLimit(65_536);
        try {
            Node root = new Yaml(new SafeConstructor(options)).compose(reader);
            Map<String, Node> top = fields(root, TOP_LEVEL, "policy");
            Map<String, Node> sql = fields(top.get("sql"), Set.of("maxRows"), "sql");
            Map<String, Node> rate = fields(top.get("rateLimit"), Set.of("capacity", "refillPerSecond"), "rateLimit");
            Map<String, Action> tools = new LinkedHashMap<>();
            for (var entry : fields(top.get("tools"), null, "tools").entrySet()) {
                String tool = entry.getKey();
                if (!validToolName(tool)) {
                    throw new IllegalArgumentException("Invalid tool name: " + tool);
                }
                tools.put(tool, action(entry.getValue(), "tools." + tool));
            }
            return new PolicyConfig(action(top.get("defaultAction"), "defaultAction"), tools,
                    roots(top.get("allowedRoots"), base), positiveInt(sql.get("maxRows"), "sql.maxRows"),
                    positiveInt(rate.get("capacity"), "rateLimit.capacity"),
                    positiveInt(rate.get("refillPerSecond"), "rateLimit.refillPerSecond"));
        } catch (YAMLException | IllegalArgumentException e) {
            throw new IOException("Invalid policy: " + e.getMessage(), e);
        }
    }

    private static Map<String, Node> fields(Node node, Set<String> names, String label) {
        if (!(node instanceof MappingNode map) || !Tag.MAP.equals(map.getTag()) || map.getAnchor() != null) {
            throw new IllegalArgumentException(label + " must be a mapping without anchors");
        }
        Map<String, Node> result = new LinkedHashMap<>();
        for (var field : map.getValue()) {
            String key = scalar(field.getKeyNode(), Tag.STR, label + " key");
            if (names != null && !names.contains(key)) {
                throw new IllegalArgumentException("Unknown policy field: " + label + "." + key);
            }
            if (result.putIfAbsent(key, field.getValueNode()) != null) {
                throw new IllegalArgumentException("Duplicate policy field: " + label + "." + key);
            }
        }
        if (names != null && !result.keySet().equals(names)) {
            throw new IllegalArgumentException(label + " requires " + names);
        }
        return result;
    }

    private static String scalar(Node node, Tag tag, String label) {
        if (!(node instanceof ScalarNode value) || !tag.equals(value.getTag()) || value.getAnchor() != null) {
            throw new IllegalArgumentException("Invalid value for " + label);
        }
        return value.getValue();
    }

    private static Action action(Node node, String label) {
        String value = scalar(node, Tag.STR, label);
        return switch (value) {
            case "ALLOW" -> Action.ALLOW;
            case "DENY" -> Action.DENY;
            case "INSPECT" -> Action.INSPECT;
            default -> throw new IllegalArgumentException(label + " must be ALLOW, DENY or INSPECT");
        };
    }

    private static int positiveInt(Node node, String label) {
        String value = scalar(node, Tag.INT, label);
        if (!POSITIVE_INTEGER.matcher(value).matches() || Integer.parseInt(value) > MAX_CONFIG_INTEGER) {
            throw new IllegalArgumentException(label + " must be an integer from 1 to " + MAX_CONFIG_INTEGER);
        }
        return Integer.parseInt(value);
    }

    private static List<Path> roots(Node node, Path base) throws IOException {
        if (!(node instanceof SequenceNode list) || !Tag.SEQ.equals(list.getTag()) || list.getAnchor() != null) {
            throw new IllegalArgumentException("allowedRoots must be a sequence of directories");
        }
        List<Path> roots = new ArrayList<>();
        for (Node item : list.getValue()) {
            String value = scalar(item, Tag.STR, "allowedRoots entry");
            if (value.isBlank()) {
                throw new IllegalArgumentException("allowedRoots entries must name a directory");
            }
            Path resolved = base.resolve(value).toRealPath();
            if (!Files.isDirectory(resolved) || roots.contains(resolved)) {
                throw new IllegalArgumentException("allowedRoots must contain distinct directories: " + value);
            }
            roots.add(resolved);
        }
        return roots;
    }

    static boolean validToolName(String tool) {
        return tool != null && TOOL_NAME.matcher(tool).matches();
    }

    Action actionFor(String tool) {
        return tools.getOrDefault(tool, defaultAction);
    }

    Set<String> configuredTools() {
        return tools.keySet();
    }

    List<Path> allowedRoots() {
        return allowedRoots;
    }

    int maxRows() {
        return maxRows;
    }

    int capacity() {
        return capacity;
    }

    int refillPerSecond() {
        return refillPerSecond;
    }
}
