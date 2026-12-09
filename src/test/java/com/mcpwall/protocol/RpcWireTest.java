package com.mcpwall.protocol;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class RpcWireTest {
    @Test
    void rejectsAmbiguousOrOverlongJson() {
        assertThrows(IOException.class, () -> parse("{\"method\":\"initialize\",\"method\":\"tools/call\"}"));
        assertThrows(IOException.class, () -> parse("{} {}"));
        assertThrows(IOException.class, () -> parse("[".repeat(65) + "]".repeat(65)));
        assertThrows(IOException.class, () -> RpcWire.parse(new byte[] {'"', (byte) 0xff, '"'}));
        assertThrows(IOException.class, () -> RpcWire.parse(new byte[RpcWire.MAX_FRAME_BYTES + 1]));
    }

    @Test
    void distinguishesMissingAndExplicitNullIds() throws Exception {
        var notification = JsonRpcRequest.from(parse("{\"jsonrpc\":\"2.0\",\"method\":\"ping\"}"));
        var request = JsonRpcRequest.from(parse("{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":null}"));
        assertTrue(notification.isNotification());
        assertFalse(request.isNotification());
        var error = JsonRpcResponse.from(JsonRpcResponse.failure(request.id(), -32601, "Method not found"));
        assertTrue(error.id().isNull());
        assertEquals(-32601, error.error().code());
        assertThrows(IllegalArgumentException.class, () -> JsonRpcResponse.from(
                parse("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":null,\"error\":null}")));
    }

    @Test
    void rejectsUnpairedEscapesWhileAcceptingSupplementaryCharacters() throws Exception {
        assertThrows(IOException.class, () -> parse("{\"text\":\"\\ud800\"}"));
        assertThrows(IOException.class, () -> parse("{\"\\udc00\":1}"));
        assertThrows(IOException.class, () -> parse("[\"\\ud800x\"]"));
        assertEquals("🚧", parse("{\"text\":\"\\ud83d\\udea7\"}").path("text").textValue());
    }

    private static com.fasterxml.jackson.databind.JsonNode parse(String json) throws IOException {
        return RpcWire.parse(json.getBytes(StandardCharsets.UTF_8));
    }
}
