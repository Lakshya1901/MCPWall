package com.mcpwall.transport;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.mcpwall.protocol.JsonRpcResponse;
import com.mcpwall.protocol.RpcWire;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class StdioProxyRouterTest {
    @Test
    void runsToolsOnVirtualThreadsAndKeepsLifecycleOrderAndStdoutFraming() throws Exception {
        String input = """
                {"jsonrpc":"2.0","id":"init","method":"initialize"}
                {"jsonrpc":"2.0","method":"notifications/initialized"}
                {"jsonrpc":"2.0","id":"a","method":"tools/call"}
                {"jsonrpc":"2.0","id":"b","method":"tools/call"}
                {"jsonrpc":"2.0","id":"list","method":"tools/list"}
                """;
        var callsEntered = new CountDownLatch(2);
        var lifecycle = new ArrayList<String>();
        var output = new ByteArrayOutputStream();
        StdioProxyRouter.run(message -> {
            var method = message.get("method").textValue();
            if (method.equals("tools/call")) {
                assertEquals(2, lifecycle.size());
                assertTrue(Thread.currentThread().isVirtual());
                callsEntered.countDown();
                try {
                    assertTrue(callsEntered.await(3, TimeUnit.SECONDS));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    fail(e);
                }
            } else {
                lifecycle.add(method);
            }
            return JsonRpcResponse.success(message.get("id"), JsonNodeFactory.instance.objectNode());
        }, new ByteArrayInputStream(input.getBytes(UTF_8)), output);

        var responses = output.toString(UTF_8).lines().toList();
        assertEquals(4, responses.size());
        assertEquals("init", id(responses.get(0)));
        assertEquals(Set.of("a", "b"), new HashSet<>(Set.of(id(responses.get(1)), id(responses.get(2)))));
        assertEquals("list", id(responses.get(3)));
        assertEquals(java.util.List.of("initialize", "notifications/initialized", "tools/list"), lifecycle);
    }

    @Test
    void ambiguousJsonAndOversizedFramesNeverReachTheEndpoint() throws Exception {
        String oversized = " ".repeat(RpcWire.MAX_FRAME_BYTES + 1);
        String input = "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"method\":\"tools/call\"}\n"
                + "[]\n" + oversized + "\n";
        var output = new ByteArrayOutputStream();
        StdioProxyRouter.run(message -> fail("Invalid frames reached the endpoint"),
                new ByteArrayInputStream(input.getBytes(UTF_8)), output);
        var responses = output.toString(UTF_8).lines().toList();
        assertEquals(3, responses.size());
        assertEquals(-32700, parse(responses.get(0)).path("error").path("code").intValue());
        assertEquals(-32600, parse(responses.get(1)).path("error").path("code").intValue());
        assertEquals(-32700, parse(responses.get(2)).path("error").path("code").intValue());
    }

    private static String id(String response) throws Exception {
        return parse(response).get("id").textValue();
    }

    private static JsonNode parse(String response) throws Exception {
        return RpcWire.parse(response.getBytes(UTF_8));
    }
}
