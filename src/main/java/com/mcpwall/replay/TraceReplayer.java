package com.mcpwall.replay;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.mcpwall.policy.FirewallEngine;
import com.mcpwall.policy.PolicyConfig;
import com.mcpwall.protocol.JsonRpcRequest;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

public final class TraceReplayer {
    private static final ObjectMapper MAPPER = new ObjectMapper(JsonFactory.builder()
            .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(64).build())
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .build())
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS, DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS);
    private static final Pattern REPORT_LABEL = Pattern.compile("[A-Za-z0-9_.-]{1,128}");

    private TraceReplayer() {}

    public static void replay(Path trace, PolicyConfig config, PrintStream out) throws IOException {
        if (!Files.isRegularFile(trace, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Trace must be a regular file");
        }
        Map<String, FirewallEngine> sessions = new HashMap<>();
        Map<String, Long> newlyDeniedByReason = new TreeMap<>();
        long total = 0;
        long originallyDenied = 0;
        long replayDenied = 0;
        long newlyDenied = 0;
        long newlyAllowed = 0;
        BinaryTraceLogger.JVM_FILE_LOCK.lock();
        try (FileChannel channel = FileChannel.open(trace, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);
             FileLock ignored = channel.lock(0, Long.MAX_VALUE, true)) {
            TraceFrame frame;
            while ((frame = BinaryTraceLogger.readFrame(channel)) != null) {
                JsonNode request = requestFrom(frame, ++total);
                JsonNode arguments = request.path("params").get("arguments");
                if (arguments == null) {
                    arguments = JsonNodeFactory.instance.objectNode();
                }
                FirewallEngine engine = sessions.computeIfAbsent(frame.sessionId(),
                        ignoredSession -> new FirewallEngine(config));
                boolean wasDenied = "DENY".equals(frame.verdict());
                var decision = engine.inspectRecorded(frame.toolName(), arguments, frame.timestamp(),
                        request.get("_mcpwallPath"));
                boolean isDenied = !decision.allowed();
                if (wasDenied) {
                    originallyDenied++;
                }
                if (isDenied) {
                    replayDenied++;
                }
                if (!wasDenied && isDenied) {
                    newlyDenied++;
                    String tool = safeLabel(frame.toolName(), "<invalid-tool>");
                    String reason = safeLabel(decision.reason(), "<other-reason>");
                    newlyDeniedByReason.merge(tool + " " + reason, 1L, Long::sum);
                }
                if (wasDenied && !isDenied) {
                    newlyAllowed++;
                }
            }
        } finally {
            BinaryTraceLogger.JVM_FILE_LOCK.unlock();
        }
        out.printf(Locale.ROOT,
                "MCPWall security diff%nTool calls replayed: %d%nOriginal policy denied: %d%n"
                        + "Replay policy denied: %d%nNewly blocked: %d%nNewly allowed: %d%n",
                total, originallyDenied, replayDenied, newlyDenied, newlyAllowed);
        if (!newlyDeniedByReason.isEmpty()) {
            out.println("Newly blocked by tool and reason");
            newlyDeniedByReason.forEach((key, count) -> out.printf(Locale.ROOT, "  %s %d%n", key, count));
        }
    }

    private static String safeLabel(String value, String fallback) {
        return REPORT_LABEL.matcher(value).matches() ? value : fallback;
    }

    private static JsonNode requestFrom(TraceFrame frame, long frameNumber) throws IOException {
        JsonNode envelope;
        JsonRpcRequest request;
        try {
            envelope = MAPPER.readValue(frame.requestJson(), JsonNode.class);
            request = JsonRpcRequest.from(envelope);
        } catch (IOException | IllegalArgumentException invalidRequest) {
            throw new IOException("Invalid JSON-RPC request in trace frame " + frameNumber);
        }
        JsonNode params = request.params();
        if (!"tools/call".equals(request.method()) || params == null
                || !frame.toolName().equals(params.path("name").textValue())) {
            throw new IOException("Tool name or method mismatch in trace frame " + frameNumber);
        }
        JsonNode arguments = params.get("arguments");
        if (arguments != null && !arguments.isObject()) {
            throw new IOException("Invalid tool arguments in trace frame " + frameNumber);
        }
        return envelope;
    }
}
