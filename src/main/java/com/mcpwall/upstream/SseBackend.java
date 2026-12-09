package com.mcpwall.upstream;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.mcpwall.protocol.Backend;
import com.mcpwall.protocol.JsonRpcResponse;
import com.mcpwall.protocol.RpcWire;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/** A legacy MCP HTTP/SSE client. Each firewall session opens its own event stream. */
public final class SseBackend implements Backend {
    private static final Duration DEADLINE = Duration.ofSeconds(15);
    private final HttpClient http;
    private final URI streamUri;
    private final CompletableFuture<URI> destination = new CompletableFuture<>();
    private final ConcurrentHashMap<Long, CompletableFuture<JsonNode>> pending = new ConcurrentHashMap<>();
    private final AtomicLong ids = new AtomicLong();
    private final AtomicBoolean closed = new AtomicBoolean();
    private InputStream stream;

    public SseBackend(URI streamUri) throws Exception {
        if (!validUri(streamUri)) throw new IllegalArgumentException("Expected an absolute HTTP(S) SSE URL");
        this.streamUri = streamUri;
        http = HttpClient.newBuilder().connectTimeout(DEADLINE).version(HttpClient.Version.HTTP_1_1)
                .followRedirects(HttpClient.Redirect.NEVER).build();
        try {
            var request = HttpRequest.newBuilder(streamUri).timeout(DEADLINE).header("Accept", "text/event-stream").build();
            var response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
            stream = response.body();
            String type = response.headers().firstValue("content-type").orElse("").split(";", 2)[0].trim();
            if (response.statusCode() != 200 || !type.equalsIgnoreCase("text/event-stream")) {
                throw new IOException("Backend refused SSE");
            }
            Thread.startVirtualThread(this::readEvents);
            destination.get(DEADLINE.toMillis(), TimeUnit.MILLISECONDS);
        } catch (Exception failure) {
            close();
            throw failure;
        }
    }

    @Override
    public JsonNode exchange(JsonNode message) throws Exception {
        if (closed.get()) throw new IOException("SSE backend closed");
        JsonNode clientId = message.get("id");
        long id = ids.incrementAndGet();
        ObjectNode outgoing = message.deepCopy();
        CompletableFuture<JsonNode> reply = new CompletableFuture<>();
        if (clientId != null) {
            outgoing.put("id", id);
            pending.put(id, reply);
        }
        try {
            if (closed.get()) throw new IOException("SSE backend closed");
            var request = HttpRequest.newBuilder(destination.join()).timeout(DEADLINE)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofByteArray(RpcWire.encode(outgoing))).build();
            var response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
            try (var unused = response.body()) {
                if (response.statusCode() / 100 != 2) throw new IOException("Backend rejected message");
            }
            if (clientId == null) return null;
            ObjectNode result = reply.get(DEADLINE.toMillis(), TimeUnit.MILLISECONDS).deepCopy();
            return result.set("id", clientId);
        } finally {
            pending.remove(id);
        }
    }

    private void readEvents() {
        try (var input = new BufferedInputStream(stream)) {
            String event = "message";
            var data = new ByteArrayOutputStream();
            while (true) {
                byte[] line = readLine(input);
                if (line.length == 0) {
                    if (data.size() > 0) onEvent(event, data.toByteArray());
                    data.reset();
                    event = "message";
                    continue;
                }
                String text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(line)).toString();
                if (text.startsWith("event:")) event = text.substring(6).strip();
                if (text.startsWith("data:")) {
                    int offset = line.length > 5 && line[5] == ' ' ? 6 : 5;
                    if ((long) data.size() + line.length - offset + 1 > RpcWire.MAX_FRAME_BYTES) {
                        throw new IOException("Oversized SSE data");
                    }
                    if (data.size() > 0) data.write('\n');
                    data.write(line, offset, line.length - offset);
                }
            }
        } catch (Exception disconnected) {
            close();
        }
    }

    private void onEvent(String event, byte[] data) throws IOException {
        if ("endpoint".equals(event)) {
            URI post = streamUri.resolve(new String(data, StandardCharsets.UTF_8));
            if (!validUri(post) || !streamUri.getHost().equalsIgnoreCase(post.getHost())
                    || !streamUri.getScheme().equalsIgnoreCase(post.getScheme())
                    || port(streamUri) != port(post) || !destination.complete(post)) {
                throw new IOException("Invalid backend endpoint event");
            }
        } else if ("message".equals(event)) {
            JsonNode message = RpcWire.parse(data);
            if (message.has("method") && !message.has("id")) return;
            JsonRpcResponse reply = JsonRpcResponse.from(message);
            if (!reply.id().isIntegralNumber() || !reply.id().canConvertToLong()) throw new IOException("Invalid backend id");
            var waiter = pending.get(reply.id().longValue());
            if (waiter != null) waiter.complete(message);
        }
    }

    private static byte[] readLine(InputStream input) throws IOException {
        var bytes = new ByteArrayOutputStream();
        for (int c; (c = input.read()) >= 0;) {
            if (c == '\n') return bytes.toByteArray();
            if (c == '\r') {
                input.mark(1);
                if (input.read() != '\n') input.reset();
                return bytes.toByteArray();
            }
            if (bytes.size() >= RpcWire.MAX_FRAME_BYTES) throw new IOException("Oversized SSE line");
            bytes.write(c);
        }
        throw new IOException("Backend disconnected");
    }

    private static boolean validUri(URI uri) {
        return uri.getScheme() != null && uri.getHost() != null && uri.getRawUserInfo() == null && uri.getRawFragment() == null
                && switch (uri.getScheme().toLowerCase(Locale.ROOT)) {
                    case "http", "https" -> true;
                    default -> false;
                };
    }

    private static int port(URI uri) {
        return uri.getPort() != -1 ? uri.getPort() : "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) return;
        var failure = new IOException("SSE backend disconnected");
        destination.completeExceptionally(failure);
        pending.values().forEach(waiter -> waiter.completeExceptionally(failure));
        if (stream != null) {
            try { stream.close(); } catch (IOException ignored) { /* Already disconnected. */ }
        }
        http.shutdownNow();
    }
}
