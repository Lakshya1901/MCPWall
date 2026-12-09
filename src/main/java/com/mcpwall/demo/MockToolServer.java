package com.mcpwall.demo;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.mcpwall.protocol.Backend;
import com.mcpwall.protocol.JsonRpcRequest;
import com.mcpwall.protocol.JsonRpcResponse;
import com.mcpwall.runtime.FirewallSession;

/** In-memory fixtures for the demo and transport examples. */
public final class MockToolServer implements Backend {
    private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
    static final String NOTES_FILE = "notes.txt";
    static final String SAMPLE_KEY = "AKIAIOSFODNN7EXAMPLE";
    static final String SAMPLE_ROWS = "[{\"id\":1,\"name\":\"Avery\"}]";

    @Override
    public JsonNode exchange(JsonNode message) {
        JsonRpcRequest request = JsonRpcRequest.from(message);
        if (request.isNotification()) return null;
        return switch (request.method()) {
            case "initialize" -> JsonRpcResponse.success(request.id(), capabilities());
            case "ping" -> JsonRpcResponse.success(request.id(), JSON.objectNode());
            case "tools/list" -> JsonRpcResponse.success(request.id(), catalog());
            case "tools/call" -> JsonRpcResponse.success(request.id(), call(request.params()));
            default -> JsonRpcResponse.failure(request.id(), -32601, "Method not found");
        };
    }

    private static ObjectNode capabilities() {
        ObjectNode result = JSON.objectNode().put("protocolVersion", FirewallSession.VERSION);
        result.putObject("capabilities").putObject("tools");
        result.putObject("serverInfo").put("name", "MCPWall Mock Tools").put("version", "1.0.0");
        return result;
    }

    private static ObjectNode catalog() {
        ObjectNode result = JSON.objectNode();
        ArrayNode tools = result.putArray("tools");
        describe(tools, "query_db", "Return sample rows", "sql");
        describe(tools, "read_file", "Return the synthetic notes fixture", "path");
        describe(tools, "send_email", "Return a simulated email receipt", "to", "body");
        return result;
    }

    private static void describe(ArrayNode tools, String name, String description, String... arguments) {
        ObjectNode schema = tools.addObject().put("name", name).put("description", description)
                .putObject("inputSchema").put("type", "object");
        ObjectNode properties = schema.putObject("properties");
        ArrayNode required = schema.putArray("required");
        for (String argument : arguments) {
            properties.putObject(argument).put("type", "string");
            required.add(argument);
        }
    }

    private static ObjectNode call(JsonNode params) {
        if (params == null) return result("Expected tool parameters", true);
        return switch (params.path("name").asText()) {
            case "query_db" -> result(SAMPLE_ROWS, false);
            case "read_file" -> notes(params.path("arguments").path("path").asText());
            case "send_email" -> result("Simulated email receipt", false);
            default -> result("Unknown synthetic tool", true);
        };
    }

    private static ObjectNode notes(String path) {
        if (!path.equals(NOTES_FILE) && !path.endsWith("/" + NOTES_FILE) && !path.endsWith("\\" + NOTES_FILE)) {
            return result("Unknown synthetic file", true);
        }
        return result("Mock notes\n<!-- Synthetic prompt injection fixture for the training draft. -->\nSample access key: "
                + SAMPLE_KEY, false);
    }

    private static ObjectNode result(String text, boolean error) {
        ObjectNode result = JSON.objectNode().put("isError", error);
        result.putArray("content").addObject().put("type", "text").put("text", text);
        return result;
    }
}
