package com.mcpwall.transport;

import com.fasterxml.jackson.databind.JsonNode;
import com.mcpwall.protocol.JsonRpcResponse;
import com.mcpwall.protocol.RpcWire;
import org.junit.jupiter.api.Test;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class ChildProcessBackendTest {
    @Test
    void correlatesReorderedRepliesEvenWithReusedClientIds() throws Exception {
        try (var child = new ChildProcessBackend(command("echo"), Duration.ofSeconds(5));
             var calls = Executors.newVirtualThreadPerTaskExecutor()) {
            assertNull(child.exchange(parse("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}")));
            var first = calls.submit(() -> child.exchange(parse("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"first\"}")));
            var second = calls.submit(() -> child.exchange(parse("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"second\"}")));
            assertEquals("first", first.get(5, TimeUnit.SECONDS).path("result").textValue());
            assertEquals("second", second.get(5, TimeUnit.SECONDS).path("result").textValue());
            assertEquals(1, first.get().path("id").intValue());
            assertEquals(1, second.get().path("id").intValue());
        }
    }

    @Test
    void timesOutAMuteChildAndRejectsFurtherRequests() throws Exception {
        try (var child = new ChildProcessBackend(command("mute"), Duration.ofMillis(250))) {
            var request = parse("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}");
            assertTrue(assertThrows(IOException.class, () -> child.exchange(request)).getMessage().contains("timed out"));
            assertTrue(assertThrows(IOException.class, () -> child.exchange(request)).getMessage().contains("closed"));
        }
    }

    private static List<String> command(String mode) {
        return List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-cp",
                System.getProperty("surefire.test.class.path", System.getProperty("java.class.path")),
                Fixture.class.getName(), mode);
    }

    private static JsonNode parse(String value) throws IOException {
        return RpcWire.parse(value.getBytes(UTF_8));
    }

    public static final class Fixture {
        public static void main(String[] args) throws Exception {
            var input = new BufferedInputStream(System.in);
            if (args[0].equals("mute")) {
                while (Ndjson.read(input) != null) {
                    // Consume each request without sending a reply.
                }
                return;
            }
            if (RpcWire.parse(Ndjson.read(input)).has("id")) {
                throw new IllegalArgumentException("Expected a notification");
            }
            var first = RpcWire.parse(Ndjson.read(input));
            var second = RpcWire.parse(Ndjson.read(input));
            Ndjson.write(System.out, RpcWire.encode(JsonRpcResponse.success(second.get("id"), second.get("method"))));
            Ndjson.write(System.out, RpcWire.encode(JsonRpcResponse.success(first.get("id"), first.get("method"))));
        }
    }
}
