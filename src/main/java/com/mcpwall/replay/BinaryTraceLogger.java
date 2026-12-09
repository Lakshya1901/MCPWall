package com.mcpwall.replay;

import java.io.Closeable;
import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;

public final class BinaryTraceLogger implements Closeable {
    // Java file locks are JVM-wide. Serialize channel access here and across processes with FileLock.
    static final ReentrantLock JVM_FILE_LOCK = new ReentrantLock();
    private static final int MAX_FRAME_BYTES = 16 * 1024 * 1024;
    private static final int FRAME_OVERHEAD = 2 * Long.BYTES + 5 * Integer.BYTES;
    private static final Set<PosixFilePermission> PRIVATE_PERMISSIONS =
            Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);

    private final Path path;
    private final FileChannel channel;

    public BinaryTraceLogger(Path trace) throws IOException {
        Path absolute = trace.toAbsolutePath();
        if (absolute.getParent() == null) {
            throw new IOException("Trace must be a regular file with owner-only permissions");
        }
        path = absolute.getParent().toRealPath().resolve(absolute.getFileName());
        JVM_FILE_LOCK.lock();
        try {
            channel = openTrace(path);
        } finally {
            JVM_FILE_LOCK.unlock();
        }
    }

    public Path path() {
        return path;
    }

    private static FileChannel openTrace(Path path) throws IOException {
        if (Files.getFileAttributeView(path, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS) == null) {
            throw new IOException("Writing raw traces requires a filesystem with POSIX permissions");
        }
        try {
            Files.createFile(path, PosixFilePermissions.asFileAttribute(PRIVATE_PERMISSIONS));
        } catch (FileAlreadyExistsException existing) {
            // Validate existing files before opening them for append.
        }
        PosixFileAttributes attributes = Files.readAttributes(
                path, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!attributes.isRegularFile() || !PRIVATE_PERMISSIONS.containsAll(attributes.permissions())) {
            throw new IOException("Trace must be a regular file with owner-only permissions");
        }
        return FileChannel.open(path, StandardOpenOption.WRITE, StandardOpenOption.APPEND, LinkOption.NOFOLLOW_LINKS);
    }

    public void append(TraceFrame frame) throws IOException {
        ByteBuffer data = encode(frame);
        JVM_FILE_LOCK.lock();
        try (FileLock ignored = channel.lock()) {
            long start = channel.size();
            try {
                while (data.hasRemaining()) {
                    channel.write(data);
                }
            } catch (IOException writeFailure) {
                try {
                    channel.truncate(start);
                } catch (IOException rollbackFailure) {
                    writeFailure.addSuppressed(rollbackFailure);
                }
                throw writeFailure;
            }
        } finally {
            JVM_FILE_LOCK.unlock();
        }
    }

    @Override
    public void close() throws IOException {
        JVM_FILE_LOCK.lock();
        try {
            channel.close();
        } finally {
            JVM_FILE_LOCK.unlock();
        }
    }

    private static ByteBuffer encode(TraceFrame frame) throws IOException {
        String[] strings = {
            frame.sessionId(), frame.toolName(), frame.verdict(), frame.requestJson(), frame.responseJson()
        };
        ByteBuffer[] fields = new ByteBuffer[strings.length];
        int size = FRAME_OVERHEAD;
        for (int index = 0; index < strings.length; index++) {
            if (strings[index].length() > MAX_FRAME_BYTES - size) {
                throw new IOException("Trace frame exceeds byte limit");
            }
            fields[index] = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(strings[index]));
            if (fields[index].remaining() > MAX_FRAME_BYTES - size) {
                throw new IOException("Trace frame exceeds byte limit");
            }
            size += fields[index].remaining();
        }
        ByteBuffer result = ByteBuffer.allocate(Integer.BYTES + size);
        result.putInt(size).putLong(frame.timestamp());
        putString(result, fields[0]);
        putString(result, fields[1]);
        putString(result, fields[2]);
        result.putLong(frame.latencyMicros());
        putString(result, fields[3]);
        putString(result, fields[4]);
        return result.flip();
    }

    private static void putString(ByteBuffer buffer, ByteBuffer utf8) {
        buffer.putInt(utf8.remaining()).put(utf8);
    }

    static TraceFrame readFrame(FileChannel channel) throws IOException {
        ByteBuffer length = ByteBuffer.allocate(Integer.BYTES);
        if (channel.read(length) < 0) {
            return null;
        }
        fill(channel, length);
        int size = length.flip().getInt();
        if (size < FRAME_OVERHEAD || size > MAX_FRAME_BYTES) {
            throw new IOException("Invalid trace frame length");
        }
        if (size > channel.size() - channel.position()) {
            throw new EOFException("Truncated trace frame");
        }
        ByteBuffer data = ByteBuffer.allocate(size);
        fill(channel, data);
        data.flip();
        long timestamp = data.getLong();
        String sessionId = readString(data);
        String toolName = readString(data);
        String verdict = readString(data);
        if (data.remaining() < Long.BYTES) {
            throw new IOException("Invalid trace latency field");
        }
        long latencyMicros = data.getLong();
        String request = readString(data);
        String response = readString(data);
        if (data.hasRemaining() || (!"ALLOW".equals(verdict) && !"DENY".equals(verdict))) {
            throw new IOException("Invalid trace frame");
        }
        return new TraceFrame(timestamp, sessionId, toolName, verdict, latencyMicros, request, response);
    }

    private static void fill(FileChannel channel, ByteBuffer buffer) throws IOException {
        while (buffer.hasRemaining()) {
            if (channel.read(buffer) < 0) {
                throw new EOFException("Truncated trace frame");
            }
        }
    }

    private static String readString(ByteBuffer data) throws IOException {
        if (data.remaining() < Integer.BYTES) {
            throw new IOException("Invalid trace string length");
        }
        int length = data.getInt();
        if (length < 0 || length > data.remaining()) {
            throw new IOException("Invalid trace string length");
        }
        ByteBuffer utf8 = data.slice(data.position(), length);
        data.position(data.position() + length);
        return StandardCharsets.UTF_8.newDecoder().decode(utf8).toString();
    }
}
