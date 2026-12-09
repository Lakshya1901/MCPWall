package com.mcpwall.transport;

import com.mcpwall.protocol.Endpoint;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicReference;

public final class StdioProxyRouter {
    private StdioProxyRouter() {}

    public static void run(Endpoint endpoint, InputStream input, OutputStream output) throws IOException {
        InputStream frames = new BufferedInputStream(input);
        Semaphore slots = new Semaphore(TransportMessage.MAX_IN_FLIGHT);
        AtomicReference<IOException> writeFailure = new AtomicReference<>();
        try (var calls = Executors.newVirtualThreadPerTaskExecutor()) {
            while (writeFailure.get() == null) {
                byte[] frame;
                try {
                    frame = Ndjson.read(frames);
                } catch (FrameTooLargeException e) {
                    respond(endpoint, TransportMessage.parseError(), output, writeFailure);
                    break;
                }
                if (frame == null) {
                    break;
                }

                TransportMessage message = TransportMessage.parse(frame);
                if (message.isToolCall()) {
                    slots.acquire();
                    calls.submit(() -> {
                        try {
                            respond(endpoint, message, output, writeFailure);
                        } finally {
                            slots.release();
                        }
                    });
                } else {
                    slots.acquire(TransportMessage.MAX_IN_FLIGHT);
                    slots.release(TransportMessage.MAX_IN_FLIGHT);
                    respond(endpoint, message, output, writeFailure);
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Stdio router interrupted", e);
        }
        if (writeFailure.get() != null) {
            throw writeFailure.get();
        }
    }

    private static void respond(Endpoint endpoint, TransportMessage message, OutputStream output,
                                AtomicReference<IOException> writeFailure) {
        try {
            byte[] frame = message.dispatch(endpoint);
            if (frame != null) {
                synchronized (output) {
                    if (writeFailure.get() == null) {
                        Ndjson.write(output, frame);
                    }
                }
            }
        } catch (IOException e) {
            writeFailure.compareAndSet(null, e);
        }
    }
}
