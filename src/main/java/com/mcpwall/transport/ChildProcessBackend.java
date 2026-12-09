package com.mcpwall.transport;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.mcpwall.protocol.Backend;
import com.mcpwall.protocol.JsonRpcRequest;
import com.mcpwall.protocol.JsonRpcResponse;
import com.mcpwall.protocol.RpcWire;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

public final class ChildProcessBackend implements Backend {
    private final Process process;
    private final Thread reader;
    private final Thread writer;
    private final long timeoutNanos;
    private final AtomicLong sequence = new AtomicLong();
    private final AtomicBoolean closed = new AtomicBoolean();
    private final Semaphore slots = new Semaphore(TransportMessage.MAX_IN_FLIGHT);
    private final ArrayBlockingQueue<Pending> writes = new ArrayBlockingQueue<>(TransportMessage.MAX_IN_FLIGHT);
    private final ConcurrentHashMap<Long, Pending> pending = new ConcurrentHashMap<>();

    public ChildProcessBackend(List<String> command) throws IOException {
        this(command, Duration.ofSeconds(30));
    }

    ChildProcessBackend(List<String> command, Duration timeout) throws IOException {
        timeoutNanos = timeout.toNanos();
        process = new ProcessBuilder(List.copyOf(command)).redirectError(ProcessBuilder.Redirect.DISCARD).start();
        // Process pipe streams can pin Java 21 virtual threads during blocking IO.
        reader = Thread.ofPlatform().daemon().name("mcpwall-child-reader").unstarted(this::readReplies);
        writer = Thread.ofPlatform().daemon().name("mcpwall-child-writer").unstarted(this::writeRequests);
        writer.start();
        reader.start();
    }

    @Override
    public JsonNode exchange(JsonNode message) throws IOException, InterruptedException {
        JsonRpcRequest request = JsonRpcRequest.from(message);
        if (!slots.tryAcquire()) {
            throw new IOException("Too many pending child requests");
        }
        long wireId = sequence.incrementAndGet();
        try {
            ObjectNode outgoing = message.deepCopy();
            if (!request.isNotification()) {
                outgoing.put("id", wireId);
            }
            Pending call = new Pending(request.id(), RpcWire.encode(outgoing), new CompletableFuture<>());
            pending.put(wireId, call);
            try {
                if (closed.get() || !writes.offer(call) || closed.get()) {
                    throw new IOException("Child transport is closed");
                }
                return call.reply().get(timeoutNanos, TimeUnit.NANOSECONDS);
            } catch (TimeoutException e) {
                close();
                throw new IOException("Child transport timed out");
            } catch (ExecutionException e) {
                throw new IOException("Child transport closed before replying");
            } finally {
                writes.remove(call);
                pending.remove(wireId);
            }
        } finally {
            slots.release();
        }
    }

    private void readReplies() {
        try {
            var input = new BufferedInputStream(process.getInputStream());
            byte[] frame;
            while ((frame = Ndjson.read(input)) != null) {
                JsonNode message = RpcWire.parse(frame);
                if (message.has("method")) {
                    continue;
                }
                JsonRpcResponse response = JsonRpcResponse.from(message);
                if (response.id().isIntegralNumber() && response.id().canConvertToLong()) {
                    Pending call = pending.get(response.id().longValue());
                    if (call != null && call.originalId() != null) {
                        call.reply().complete(((ObjectNode) message).set("id", call.originalId()));
                    }
                }
            }
        } catch (IOException | IllegalArgumentException e) {
            if (!closed.get()) {
                System.err.println("MCPWall: child transport rejected a response");
            }
        } finally {
            close();
        }
    }

    private void writeRequests() {
        try {
            while (!closed.get()) {
                Pending call = writes.take();
                Ndjson.write(process.getOutputStream(), call.frame());
                if (call.originalId() == null) {
                    call.reply().complete(null);
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (IOException e) {
            if (!closed.get()) {
                System.err.println("MCPWall: child transport write failed");
            }
        } finally {
            close();
        }
    }

    @Override
    public void close() {
        if (closed.compareAndSet(false, true)) {
            IOException failure = new IOException("Child transport is closed");
            pending.values().forEach(call -> call.reply().completeExceptionally(failure));
            writes.clear();
            reader.interrupt();
            writer.interrupt();
            process.toHandle().destroyForcibly();
        }
    }

    private record Pending(JsonNode originalId, byte[] frame, CompletableFuture<JsonNode> reply) {}
}
