package com.mcpwall.upstream;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.mcpwall.protocol.JsonRpcResponse;
import com.mcpwall.transport.NettyMcpGateway;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class SseBackendTest {
    private static final ObjectMapper JSON = new ObjectMapper();

    @Test
    @Timeout(20)
    void correlatesConcurrentRequestsAndAcknowledgesNotificationOverRealSse() throws Exception {
        var both = new CountDownLatch(2);
        var notified = new CountDownLatch(1);
        try (var gateway = new NettyMcpGateway(0, () -> message -> {
            if (!message.has("id")) {
                notified.countDown();
                return null;
            }
            both.countDown();
            try {
                assertTrue(both.await(5, TimeUnit.SECONDS));
            } catch (InterruptedException stopped) {
                throw new AssertionError(stopped);
            }
            return JsonRpcResponse.success(message.get("id"), message.path("params"));
        })) {
            gateway.start();
            try (var backend = new SseBackend(URI.create("http://127.0.0.1:" + gateway.port() + "/sse"));
                 var calls = Executors.newVirtualThreadPerTaskExecutor()) {
                assertNull(backend.exchange(JSON.readTree("""
                        {"jsonrpc":"2.0","method":"notifications/initialized"}
                        """)));
                assertTrue(notified.await(5, TimeUnit.SECONDS));
                var first = calls.submit(() -> backend.exchange(JSON.readTree("""
                        {"jsonrpc":"2.0","id":"one","method":"tools/call","params":{"name":"alpha"}}
                        """)));
                var second = calls.submit(() -> backend.exchange(JSON.readTree("""
                        {"jsonrpc":"2.0","id":"two","method":"tools/call","params":{"name":"beta"}}
                        """)));
                var a = first.get(8, TimeUnit.SECONDS);
                var b = second.get(8, TimeUnit.SECONDS);
                assertEquals("one", a.path("id").textValue());
                assertEquals("alpha", a.at("/result/name").textValue());
                assertEquals("two", b.path("id").textValue());
                assertEquals("beta", b.at("/result/name").textValue());
            }
        }
    }

    @Test
    @Timeout(20)
    void requiresThePostEndpointToShareTheEventStreamOrigin() throws Exception {
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/sse", request -> {
            byte[] body = "event: endpoint\ndata: http://other.invalid/messages\n\n".getBytes(StandardCharsets.UTF_8);
            request.getResponseHeaders().add("Content-Type", "text/event-stream");
            request.sendResponseHeaders(200, body.length);
            try (var out = request.getResponseBody()) { out.write(body); }
        });
        server.start();
        try {
            var url = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/sse");
            assertThrows(java.util.concurrent.ExecutionException.class, () -> new SseBackend(url));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void rejectsUnusableBackendUrisBeforeStartingClient() {
        for (String target : new String[] {"file:///tmp/sse", "//host/sse", "/relative", "http://user@host/sse"}) {
            assertThrows(IllegalArgumentException.class, () -> new SseBackend(URI.create(target)));
        }
    }
}
