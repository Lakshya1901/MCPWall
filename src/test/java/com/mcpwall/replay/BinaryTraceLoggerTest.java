package com.mcpwall.replay;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class BinaryTraceLoggerTest {
    @TempDir
    Path directory;

    @BeforeEach
    void requirePosix() {
        assumeTrue(directory.getFileSystem().supportedFileAttributeViews().contains("posix"));
    }

    @Test
    void writesOwnerOnlyFileAndReopensWithoutOverwritingFrames() throws IOException {
        Path path = directory.resolve("trace.bin");
        TraceFrame original = new TraceFrame(172, "session-é", "echo", "ALLOW", 42,
                "{\"sample\":\"🧪\u200b\"}", "{\"result\":\"example\"}");
        try (var logger = new BinaryTraceLogger(path)) {
            assertEquals(directory.toRealPath().resolve("trace.bin"), logger.path());
            logger.append(original);
        }
        TraceFrame later = new TraceFrame(172, "session-é", "echo", "DENY", 13, "{}", "{}");
        try (var logger = new BinaryTraceLogger(path)) {
            logger.append(later);
        }
        assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(path));
        try (FileChannel channel = FileChannel.open(path)) {
            assertEquals(original, BinaryTraceLogger.readFrame(channel));
            assertEquals(later, BinaryTraceLogger.readFrame(channel));
            assertNull(BinaryTraceLogger.readFrame(channel));
        }
    }

    @Test
    void serializesConcurrentAppendsAcrossLoggerInstances() throws Exception {
        Path path = directory.resolve("trace.bin");
        try (var first = new BinaryTraceLogger(path);
             var second = new BinaryTraceLogger(path);
             var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var left = executor.submit(() -> { appendSeries(first, "left"); return null; });
            var right = executor.submit(() -> { appendSeries(second, "right"); return null; });
            left.get();
            right.get();
        }
        Map<String, Long> nextTimestamp = new HashMap<>(Map.of("left", 0L, "right", 0L));
        try (FileChannel channel = FileChannel.open(path)) {
            TraceFrame frame;
            while ((frame = BinaryTraceLogger.readFrame(channel)) != null) {
                assertEquals(nextTimestamp.get(frame.sessionId()), frame.timestamp());
                nextTimestamp.put(frame.sessionId(), frame.timestamp() + 1);
            }
        }
        assertEquals(Map.of("left", 20L, "right", 20L), nextTimestamp);
    }

    @Test
    void refusesTraceFilesWithBroadPermissionsOrASymlink() throws IOException {
        Path path = Files.createFile(directory.resolve("readable.bin"));
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-r--r--"));
        assertThrows(IOException.class, () -> new BinaryTraceLogger(path));
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
        Path link = Files.createSymbolicLink(directory.resolve("alias.bin"), path.getFileName());
        assertThrows(IOException.class, () -> new BinaryTraceLogger(link));
        assertEquals(0L, Files.size(path));
    }

    @Test
    void rejectsTruncatedAndOversizedFrames() throws IOException {
        Path path = directory.resolve("corrupt.bin");
        Files.write(path, new byte[2]);
        try (FileChannel channel = FileChannel.open(path)) {
            assertThrows(EOFException.class, () -> BinaryTraceLogger.readFrame(channel));
        }
        Files.write(path, ByteBuffer.allocate(4).putInt(100).array());
        try (FileChannel channel = FileChannel.open(path)) {
            assertThrows(EOFException.class, () -> BinaryTraceLogger.readFrame(channel));
        }
        Files.write(path, ByteBuffer.allocate(4).putInt(Integer.MAX_VALUE).array());
        try (FileChannel channel = FileChannel.open(path)) {
            assertThrows(IOException.class, () -> BinaryTraceLogger.readFrame(channel));
        }
    }

    private static void appendSeries(BinaryTraceLogger logger, String session) throws IOException {
        String response = "{\"result\":\"" + "example".repeat(4096) + "\"}";
        for (int timestamp = 0; timestamp < 20; timestamp++) {
            logger.append(new TraceFrame(timestamp, session, "echo", "ALLOW", 0, "{}", response));
        }
    }
}
