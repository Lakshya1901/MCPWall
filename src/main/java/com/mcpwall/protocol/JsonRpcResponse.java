package com.mcpwall.protocol;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

public record JsonRpcResponse(String jsonrpc, JsonNode id, JsonNode result, JsonRpcError error) {
    public static JsonRpcResponse from(JsonNode message) {
        if (message == null || !message.isObject()
                || !"2.0".equals(message.path("jsonrpc").textValue())
                || !validId(message.get("id")) || message.has("method")
                || message.has("result") == message.has("error")) {
            throw new IllegalArgumentException("Invalid JSON-RPC response");
        }
        return new JsonRpcResponse("2.0", message.get("id"), message.get("result"),
                message.has("error") ? JsonRpcError.from(message.get("error")) : null);
    }

    public static ObjectNode success(JsonNode id, JsonNode result) {
        return envelope(id).set("result", result);
    }

    public static ObjectNode failure(JsonNode id, int code, String message) {
        ObjectNode response = envelope(id);
        response.putObject("error").put("code", code).put("message", message);
        return response;
    }

    static boolean validId(JsonNode id) {
        return id != null && (id.isNull() || id.isTextual() || id.isNumber());
    }

    private static ObjectNode envelope(JsonNode id) {
        return JsonNodeFactory.instance.objectNode().put("jsonrpc", "2.0").set("id", id);
    }
}
