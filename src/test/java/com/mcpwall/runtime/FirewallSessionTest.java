package com.mcpwall.runtime;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.mcpwall.policy.PolicyConfig;
import com.mcpwall.protocol.Backend;
import com.mcpwall.protocol.JsonRpcResponse;
import com.mcpwall.replay.BinaryTraceLogger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class FirewallSessionTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    @TempDir Path temp;

    @Test
    void lifecycleFiltersCatalogAndNeverInvokesDeniedTool() throws Exception {
        var count = new AtomicInteger();
        Backend backend = fixture(message -> {
            count.incrementAndGet();
            return payload("fixture response");
        });
        try (var trace = new BinaryTraceLogger(temp.resolve("audit.bin"));
             var session = new FirewallSession(policy(), backend, trace)) {
            assertEquals(-32002, session.handle(call("early", "read_file", "{}")).at("/error/code").intValue());
            ready(session);
            JsonNode page = session.handle(rpc("list", "tools/list", JSON.createObjectNode())).at("/result/tools");
            assertEquals(1, page.size());
            assertEquals("read_file", page.get(0).get("name").asText());
            assertTrue(session.handle(call("deny", "unlisted", "{}")).at("/result/isError").booleanValue());
            assertEquals(0, count.get());
            JsonNode output = session.handle(call("ok", "read_file", "{\"path\":\"notes.txt\"}"));
            assertTrue(output.at("/result/content/0/text").asText().startsWith("fixture response"));
            assertEquals(1, count.get());
        }
    }

    @Test
    void refusesOwnTraceAndHardLink() throws Exception {
        Path file = temp.resolve("audit.bin");
        try (var trace = new BinaryTraceLogger(file);
             var session = new FirewallSession(policy(), fixture(message -> { throw new AssertionError("trace read forwarded"); }), trace)) {
            Files.createLink(temp.resolve("alias"), file);
            ready(session);
            for (String path : new String[] {"audit.bin", "alias"}) {
                JsonNode result = session.handle(call(path, "read_file", "{\"path\":\"" + path + "\"}"));
                assertTrue(result.at("/result/content/0/text").asText().contains("PATH_DENIED"));
            }
        }
    }

    @Test
    void suppressesUninspectableContentAndBackendErrorDetails() throws Exception {
        Backend backend = fixture(message -> {
            if (message.get("id").asText().equals("error")) throw new IllegalStateException("private fixture string");
            var result = JSON.createObjectNode();
            result.putArray("content").addObject().put("type", "image").put("data", "private fixture string");
            return result;
        });
        try (var trace = new BinaryTraceLogger(temp.resolve("audit.bin"));
             var session = new FirewallSession(policy(), backend, trace)) {
            ready(session);
            for (String id : new String[] {"image", "error"}) {
                JsonNode response = session.handle(call(id, "send_email", "{}"));
                assertEquals(-32603, response.at("/error/code").asInt());
                assertFalse(response.toString().contains("private fixture string"));
            }
            assertFalse(Files.readString(trace.path(), StandardCharsets.ISO_8859_1).contains("private fixture string"));
        }
    }

    @Test
    void recordsAdmissionOrderWhenTheSecondToolCompletesFirst() throws Exception {
        var firstEntered = new CountDownLatch(1);
        var secondFinished = new CountDownLatch(1);
        Backend backend = fixture(message -> {
            if (message.get("id").asText().equals("first")) {
                firstEntered.countDown();
                assertTrue(secondFinished.await(5, TimeUnit.SECONDS));
            } else {
                secondFinished.countDown();
            }
            return payload("ok");
        });
        try (var trace = new BinaryTraceLogger(temp.resolve("audit.bin"));
             var session = new FirewallSession(policy(), backend, trace);
             var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            ready(session);
            var first = executor.submit(() -> session.handle(call("first", "send_email", "{}")));
            assertTrue(firstEntered.await(5, TimeUnit.SECONDS));
            var second = executor.submit(() -> session.handle(call("second", "send_email", "{}")));
            assertTrue(first.get(6, TimeUnit.SECONDS).has("result"));
            assertTrue(second.get(6, TimeUnit.SECONDS).has("result"));
            String frames = Files.readString(trace.path(), StandardCharsets.ISO_8859_1);
            assertTrue(frames.indexOf("\"first\"") >= 0);
            assertTrue(frames.lastIndexOf("\"first\"") < frames.indexOf("\"second\""));
        }
    }

    private PolicyConfig policy() throws Exception {
        Path file = temp.resolve("policy.yaml");
        Files.writeString(file, """
                defaultAction: DENY
                tools: {read_file: INSPECT, send_email: ALLOW}
                allowedRoots: ['.']
                sql: {maxRows: 5}
                rateLimit: {capacity: 20, refillPerSecond: 5}
                """);
        return PolicyConfig.load(file);
    }

    @FunctionalInterface
    private interface Tool { JsonNode result(JsonNode message) throws Exception; }

    private static Backend fixture(Tool tool) {
        return message -> {
            String method = message.path("method").asText();
            if (method.equals("notifications/initialized")) return null;
            ObjectNode value = JSON.createObjectNode();
            if (method.equals("initialize")) {
                value.put("protocolVersion", FirewallSession.VERSION).putObject("capabilities").putObject("tools");
            } else if (method.equals("tools/list")) {
                var tools = value.putArray("tools");
                for (String name : new String[] {"read_file", "unlisted"}) {
                    tools.addObject().put("name", name).putObject("inputSchema").put("type", "object");
                }
            } else {
                return JsonRpcResponse.success(message.get("id"), tool.result(message));
            }
            return JsonRpcResponse.success(message.get("id"), value);
        };
    }

    private static ObjectNode payload(String text) {
        ObjectNode result = JSON.createObjectNode();
        result.putArray("content").addObject().put("type", "text").put("text", text);
        return result;
    }

    private static void ready(FirewallSession session) {
        var params = JSON.createObjectNode().put("protocolVersion", FirewallSession.VERSION);
        params.putObject("clientInfo").put("name", "test").put("version", "1");
        params.putObject("capabilities");
        assertTrue(session.handle(rpc("i", "initialize", params)).has("result"));
        assertNull(session.handle(JSON.createObjectNode().put("jsonrpc", "2.0").put("method", "notifications/initialized")));
    }

    private static JsonNode call(String id, String tool, String arguments) throws Exception {
        ObjectNode params = JSON.createObjectNode().put("name", tool);
        return rpc(id, "tools/call", params.set("arguments", JSON.readTree(arguments)));
    }

    private static ObjectNode rpc(String id, String method, ObjectNode params) {
        return JSON.createObjectNode().put("jsonrpc", "2.0").put("id", id).put("method", method).set("params", params);
    }
}
