package com.mcpwall.transport;

import com.fasterxml.jackson.databind.JsonNode;
import com.mcpwall.protocol.Endpoint;
import com.mcpwall.protocol.JsonRpcRequest;
import com.mcpwall.protocol.JsonRpcResponse;
import com.mcpwall.protocol.RpcWire;

import java.io.IOException;

record TransportMessage(JsonNode message, JsonRpcRequest request, JsonNode error) {
    static final int MAX_IN_FLIGHT = 32;

    static TransportMessage parse(byte[] frame) {
        JsonNode message;
        try {
            message = RpcWire.parse(frame);
        } catch (IOException e) {
            return parseError();
        }
        try {
            return new TransportMessage(message, JsonRpcRequest.from(message), null);
        } catch (IllegalArgumentException e) {
            return new TransportMessage(null, null, JsonRpcResponse.failure(null, -32600, "Invalid request"));
        }
    }

    static TransportMessage parseError() {
        return new TransportMessage(null, null, JsonRpcResponse.failure(null, -32700, "Parse error"));
    }

    boolean isToolCall() {
        return request != null && request.method().equals("tools/call");
    }

    byte[] dispatch(Endpoint endpoint) throws IOException {
        if (error != null) {
            return RpcWire.encode(error);
        }
        try {
            JsonNode response = endpoint.handle(message);
            if (request.isNotification()) {
                return null;
            }
            if (response != null) {
                return RpcWire.encode(response);
            }
        } catch (RuntimeException | IOException e) {
            System.err.println("MCPWall: request handling failed");
            if (request.isNotification()) {
                return null;
            }
        }
        return RpcWire.encode(JsonRpcResponse.failure(request.id(), -32603, "Internal error"));
    }
}
