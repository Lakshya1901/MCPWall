package com.mcpwall.transport;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.IntNode;
import com.mcpwall.protocol.Endpoint;
import com.mcpwall.protocol.JsonRpcResponse;
import com.mcpwall.protocol.RpcWire;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

@Timeout(value = 15, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class NettyMcpGatewayTest {
    @Test
    void boundsSessionAuthorityAndRoutesRepliesOnlyToTheirOwnStream() throws Exception {
        var sessionCounter = new AtomicInteger();
        var closed = new CountDownLatch(2);
        try (var server = new NettyMcpGateway(0, () -> {
            var session = IntNode.valueOf(sessionCounter.incrementAndGet());
            return new Endpoint() {
                @Override
                public JsonNode handle(JsonNode message) {
                    assertTrue(Thread.currentThread().isVirtual());
                    return JsonRpcResponse.success(message.get("id"), session);
                }

                @Override
                public void close() {
                    closed.countDown();
                }
            };
        }); var client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build()) {
            server.start();
            URI base = URI.create("http://127.0.0.1:" + server.port());
            var hostile = get(client, base, "https://outside.example");
            assertEquals(403, hostile.statusCode());
            hostile.body().close();
            var otherPort = get(client, base, "http://127.0.0.1:" + (server.port() == 8080 ? 8081 : 8080));
            assertEquals(403, otherPort.statusCode());
            otherPort.body().close();
            assertRejectsForeignHost(server.port());
            assertEquals(0, sessionCounter.get());

            try (var first = open(client, base); var second = open(client, base)) {
                String firstPath = eventData(first, "endpoint");
                String secondPath = eventData(second, "endpoint");
                assertNotEquals(firstPath, secondPath);
                assertEquals(404, post(client, base.resolve("/messages?sessionId=missing"), "{}"));
                assertEquals(404, post(client, base.resolve(firstPath + "&sessionId=duplicate"), "{}"));
                assertEquals(202, post(client, base.resolve(secondPath), """
                        {"jsonrpc":"2.0","method":"notifications/initialized"}
                        """));
                assertEquals(202, post(client, base.resolve(secondPath), """
                        {"jsonrpc":"2.0","id":1,"method":"tools/call"}
                        """));
                assertEquals(202, post(client, base.resolve(firstPath), """
                        {"jsonrpc":"2.0","id":1,"method":"tools/call"}
                        """));
                var firstResult = RpcWire.parse(eventData(first, "message").getBytes(UTF_8));
                var secondResult = RpcWire.parse(eventData(second, "message").getBytes(UTF_8));
                assertEquals(1, firstResult.get("result").intValue());
                assertEquals(2, secondResult.get("result").intValue());
                assertEquals(1, secondResult.get("id").intValue());
            }
            assertTrue(closed.await(3, TimeUnit.SECONDS));
        }
    }

    private static void assertRejectsForeignHost(int port) throws Exception {
        try (var socket = new Socket("127.0.0.1", port)) {
            socket.setSoTimeout(3000);
            socket.getOutputStream().write(("GET /sse HTTP/1.1\r\nHost: outside.example:" + port + "\r\n\r\n")
                    .getBytes(US_ASCII));
            var input = new BufferedReader(new InputStreamReader(socket.getInputStream(), US_ASCII));
            assertTrue(input.readLine().startsWith("HTTP/1.1 403"));
        }
    }

    private static HttpResponse<InputStream> get(HttpClient client, URI base, String origin) throws Exception {
        var request = HttpRequest.newBuilder(base.resolve("/sse")).timeout(Duration.ofSeconds(3))
                .header("Origin", origin).build();
        return client.send(request, HttpResponse.BodyHandlers.ofInputStream());
    }

    private static BufferedReader open(HttpClient client, URI base) throws Exception {
        var response = get(client, base, base.toString());
        assertEquals(200, response.statusCode());
        assertEquals("text/event-stream; charset=utf-8", response.headers().firstValue("Content-Type").orElseThrow());
        return new BufferedReader(new InputStreamReader(response.body(), UTF_8));
    }

    private static int post(HttpClient client, URI target, String body) throws Exception {
        var request = HttpRequest.newBuilder(target).timeout(Duration.ofSeconds(3))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build();
        return client.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
    }

    private static String eventData(BufferedReader input, String event) throws Exception {
        assertEquals("event: " + event, input.readLine());
        String payload = input.readLine();
        assertTrue(payload.startsWith("data: "));
        assertEquals("", input.readLine());
        return payload.substring("data: ".length());
    }
}
