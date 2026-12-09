package com.mcpwall.protocol;

import com.fasterxml.jackson.databind.JsonNode;

public record JsonRpcRequest(String jsonrpc, String method, JsonNode params, JsonNode id) {
    public static JsonRpcRequest from(JsonNode message) {
        if (message == null || !message.isObject()
                || !"2.0".equals(message.path("jsonrpc").textValue())) {
            throw new IllegalArgumentException("Invalid JSON-RPC request");
        }
        JsonNode method = message.path("method");
        JsonNode params = message.get("params");
        JsonNode id = message.get("id");
        if (!method.isTextual() || method.textValue().isEmpty()
                || (params != null && !params.isContainerNode())
                || (id != null && !JsonRpcResponse.validId(id))
                || message.has("result") || message.has("error")) {
            throw new IllegalArgumentException("Invalid JSON-RPC request");
        }
        return new JsonRpcRequest("2.0", method.textValue(), params, id);
    }

    public boolean isNotification() {
        return id == null;
    }
}
