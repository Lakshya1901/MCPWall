package com.mcpwall.demo;

import com.mcpwall.policy.PolicyConfig;
import com.mcpwall.protocol.RpcWire;
import com.mcpwall.replay.BinaryTraceLogger;
import com.mcpwall.replay.TraceReplayer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DemoTest {
    @TempDir
    Path directory;

    @Test
    void demoConfirmsEveryVerdictAndReplaysTheFiveCalls() throws Exception {
        Path traceFile = directory.resolve("demo.bin");
        PolicyConfig policy = PolicyConfig.defaults();
        var screen = new ByteArrayOutputStream();
        try (var trace = new BinaryTraceLogger(traceFile);
             var out = new PrintStream(screen, true, StandardCharsets.UTF_8)) {
            Demo.run(policy, trace, out);
        }
        String output = screen.toString(StandardCharsets.UTF_8);
        assertTrue(output.contains("ALLOWED"));
        assertTrue(output.contains("SQL_SELECT_ONLY"));
        assertTrue(output.contains("PATH_DENIED"));
        assertTrue(output.contains("[REDACTED:AWS_ACCESS_KEY]"));
        assertTrue(output.contains("Zero-width canary present"));
        assertTrue(output.contains("CANARY_DETECTED"));
        assertFalse(output.contains(MockToolServer.SAMPLE_KEY));
        assertFalse(output.contains("\u001b["));

        screen.reset();
        try (var out = new PrintStream(screen, true, StandardCharsets.UTF_8)) {
            TraceReplayer.replay(traceFile, policy, out);
        }
        String replay = screen.toString(StandardCharsets.UTF_8);
        assertTrue(replay.contains("Tool calls replayed: 5"));
        assertTrue(replay.contains("Original policy denied: 3"));
        assertTrue(replay.contains("Replay policy denied: 3"));
        assertTrue(replay.contains("Newly blocked: 0"));
        assertTrue(replay.contains("Newly allowed: 0"));
    }

    @Test
    void mockExposesThreeSyntheticToolsAndKeepsNotificationsSilent() throws Exception {
        try (var backend = new MockToolServer()) {
            assertNull(backend.exchange(RpcWire.parse("""
                    {"jsonrpc":"2.0","method":"notifications/initialized"}
                    """.getBytes(StandardCharsets.UTF_8))));
            var catalog = backend.exchange(RpcWire.parse("""
                    {"jsonrpc":"2.0","method":"tools/list","id":"catalog"}
                    """.getBytes(StandardCharsets.UTF_8)));
            assertEquals("catalog", catalog.path("id").textValue());
            var tools = catalog.path("result").path("tools");
            assertEquals(3, tools.size());
            assertEquals("query_db", tools.path(0).path("name").textValue());
            assertEquals("read_file", tools.path(1).path("name").textValue());
            assertEquals("send_email", tools.path(2).path("name").textValue());
        }
    }
}
