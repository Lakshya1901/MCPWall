package com.mcpwall.replay;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import com.mcpwall.guardrails.CanaryTripwireGuardrail;
import com.mcpwall.policy.PolicyConfig;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class TraceReplayerTest {
    private static final JsonNodeFactory JSON = JsonNodeFactory.instance;

    @TempDir
    Path directory;

    @BeforeEach
    void requirePosix() {
        assumeTrue(directory.getFileSystem().supportedFileAttributeViews().contains("posix"));
    }

    @Test
    void preservesSessionOrderAndHistoricalClockAndReportsPolicyTransitions() throws IOException {
        Path trace = directory.resolve("trace.bin");
        PolicyConfig policy = policy(1);
        JsonNode marker = CanaryTripwireGuardrail.mark(TextNode.valueOf("local fixture excerpt"));
        JsonNode markedArguments = JSON.objectNode().set("body", marker);
        try (var logger = new BinaryTraceLogger(trace)) {
            logger.append(frame(1000, "first", "echo", "ALLOW", null, null));
            logger.append(frame(1000, "first", "echo", "ALLOW", null, null));
            logger.append(frame(1000, "second", "echo", "DENY", null, null));
            logger.append(frame(1999, "first", "echo", "DENY", null, null));
            logger.append(frame(2000, "first", "echo", "ALLOW", null, null));
            logger.append(frame(2000, "first", "blocked", "ALLOW", null, null));
            logger.append(frame(2000, "first", "send_email", "ALLOW", markedArguments, null));
            logger.append(frame(2000, "first", "echo\nreport-forgery", "ALLOW", null, null));
        }

        String report = report(trace, policy);
        assertEquals(report, report(trace, policy));
        assertTrue(report.contains("Tool calls replayed: 8"));
        assertTrue(report.contains("Original policy denied: 2"));
        assertTrue(report.contains("Replay policy denied: 5"));
        assertTrue(report.contains("Newly blocked: 4"));
        assertTrue(report.contains("Newly allowed: 1"));
        assertEquals("""
                Newly blocked by tool and reason
                  <invalid-tool> INVALID_ARGUMENTS 1
                  blocked POLICY_DENY 1
                  echo RATE_LIMIT 1
                  send_email CANARY_DETECTED 1
                """, report.substring(report.indexOf("Newly blocked by tool and reason")));
        assertFalse(report.contains("report-forgery"));
        assertFalse(report.contains("local fixture excerpt"));
    }

    @Test
    void usesRecordedCanonicalTargetAfterTheFileIsRemoved() throws IOException {
        Path allowed = Files.createDirectory(directory.resolve("allowed"));
        Path sample = Files.createFile(allowed.resolve("sample.txt"));
        PolicyConfig policy = policy(10);
        Path trace = directory.resolve("trace.bin");
        JsonNode evidence = JSON.objectNode().put("verdict", "ALLOW")
                .put("canonicalPath", sample.toRealPath().toString());
        JsonNode arguments = JSON.objectNode().put("path", "sample.txt");

        try (var logger = new BinaryTraceLogger(trace)) {
            logger.append(frame(1000, "first", "read_file", "ALLOW", arguments, evidence));
            logger.append(frame(1001, "first", "read_file", "ALLOW", arguments, null));
        }
        String initial = report(trace, policy);
        Files.delete(sample);
        assertEquals(initial, report(trace, policy));
        assertTrue(initial.contains("Newly blocked: 1"));
        assertTrue(initial.contains("Tool calls replayed: 2"));
    }

    @Test
    void rejectsMismatchedMetadataAndMalformedRpcWithoutPrintingRawInput() throws IOException {
        Path trace = directory.resolve("trace.bin");
        PolicyConfig policy = policy(1);
        String request = frame(1000, "first", "echo", "ALLOW", null, null).requestJson();
        try (var logger = new BinaryTraceLogger(trace)) {
            logger.append(new TraceFrame(1000, "first", "another_tool", "ALLOW", 0, request, "{}"));
        }
        assertThrows(IOException.class, () -> report(trace, policy));

        Path malformed = directory.resolve("malformed.bin");
        try (var logger = new BinaryTraceLogger(malformed)) {
            logger.append(new TraceFrame(1000, "first", "echo", "ALLOW", 0,
                    request + " private fixture text", "{}"));
        }
        IOException failure = assertThrows(IOException.class, () -> report(malformed, policy));
        assertFalse(failure.getMessage().contains("private fixture text"));
    }

    private PolicyConfig policy(int capacity) throws IOException {
        Path roots = directory.resolve("allowed");
        Files.createDirectories(roots);
        Path yaml = Files.writeString(directory.resolve("test-policy.yaml"), """
                defaultAction: DENY
                tools:
                  echo: ALLOW
                  send_email: ALLOW
                  blocked: DENY
                  read_file: INSPECT
                allowedRoots: [allowed]
                sql:
                  maxRows: 5
                rateLimit:
                  capacity: %d
                  refillPerSecond: 1
                """.formatted(capacity));
        return PolicyConfig.load(yaml);
    }

    private static TraceFrame frame(long timestamp, String session, String tool, String verdict,
                                    JsonNode arguments, JsonNode evidence) {
        ObjectNode request = JSON.objectNode().put("jsonrpc", "2.0").put("method", "tools/call").put("id", 1);
        ObjectNode params = request.putObject("params").put("name", tool);
        if (arguments != null) {
            params.set("arguments", arguments);
        }
        if (evidence != null) {
            request.set("_mcpwallPath", evidence);
        }
        return new TraceFrame(timestamp, session, tool, verdict, 0, request.toString(), "{}");
    }

    private static String report(Path trace, PolicyConfig policy) throws IOException {
        var buffer = new ByteArrayOutputStream();
        try (var output = new PrintStream(buffer, false, StandardCharsets.UTF_8)) {
            TraceReplayer.replay(trace, policy, output);
        }
        return buffer.toString(StandardCharsets.UTF_8);
    }
}
