package com.mcpwall.protocol;

import com.fasterxml.jackson.databind.JsonNode;

public record JsonRpcError(int code, String message, JsonNode data) {
    public static JsonRpcError from(JsonNode error) {
        if (!error.isObject() || !error.path("code").isIntegralNumber()
                || !error.path("code").canConvertToInt() || !error.path("message").isTextual()) {
            throw new IllegalArgumentException("Invalid JSON-RPC error");
        }
        return new JsonRpcError(error.get("code").intValue(), error.get("message").textValue(), error.get("data"));
    }
}
