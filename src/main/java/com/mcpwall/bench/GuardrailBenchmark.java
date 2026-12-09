package com.mcpwall.bench;

import com.mcpwall.demo.MockToolServer;
import com.mcpwall.policy.PolicyConfig;
import com.mcpwall.protocol.RpcWire;
import com.mcpwall.replay.BinaryTraceLogger;
import com.mcpwall.runtime.FirewallSession;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Level;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.TearDown;
import org.openjdk.jmh.annotations.Warmup;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.concurrent.TimeUnit;

@BenchmarkMode(Mode.SampleTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 1, time = 1)
@Measurement(iterations = 2, time = 1)
@Fork(1)
@State(Scope.Thread)
public class GuardrailBenchmark {
    private static final byte[] INITIALIZE = """
            {"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2024-11-05",
            "capabilities":{},"clientInfo":{"name":"JMH","version":"1.0.0"}}}
            """.getBytes(StandardCharsets.UTF_8);
    private static final byte[] READY = """
            {"jsonrpc":"2.0","method":"notifications/initialized"}
            """.getBytes(StandardCharsets.UTF_8);
    private static final byte[] REQUEST = """
            {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_db",
            "arguments":{"sql":"SELECT id, name FROM users LIMIT 5"}}}
            """.getBytes(StandardCharsets.UTF_8);
    private static final String POLICY = """
            defaultAction: DENY
            tools:
              query_db: INSPECT
            allowedRoots: []
            sql:
              maxRows: 100
            rateLimit:
              capacity: 100000
              refillPerSecond: 100000
            """;

    private Path directory;
    private Path traceFile;
    private BinaryTraceLogger trace;
    private FirewallSession session;

    @Setup(Level.Iteration)
    public void setup() throws IOException {
        directory = Files.createTempDirectory("mcpwall-jmh-",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        traceFile = directory.resolve("trace.bin");
        try {
            Path policyFile = directory.resolve("policy.yaml");
            PolicyConfig policy;
            try {
                policy = PolicyConfig.load(Files.writeString(policyFile, POLICY));
            } finally {
                Files.deleteIfExists(policyFile);
            }
            trace = new BinaryTraceLogger(traceFile);
            session = new FirewallSession(policy, new MockToolServer(), trace);
            if (!FirewallSession.VERSION.equals(session.handle(RpcWire.parse(INITIALIZE)).path("result")
                    .path("protocolVersion").textValue()) || session.handle(RpcWire.parse(READY)) != null) {
                throw new IOException("Benchmark MCP initialization failed");
            }
            inspect();
        } catch (IOException | RuntimeException setupFailure) {
            try {
                tearDown();
            } catch (IOException cleanupFailure) {
                setupFailure.addSuppressed(cleanupFailure);
            }
            throw setupFailure;
        }
    }

    @Benchmark
    public byte[] inspect() throws IOException {
        var response = session.handle(RpcWire.parse(REQUEST));
        var result = response.path("result");
        if (!result.path("isError").isBoolean() || result.path("isError").booleanValue()
                || !result.path("content").path(0).path("text").isTextual()) {
            throw new IOException("Expected the inspected query to reach the mock backend");
        }
        return RpcWire.encode(response);
    }

    @TearDown(Level.Iteration)
    public void tearDown() throws IOException {
        try (var iterationTrace = trace; var iterationSession = session) {
            // Close the session before the trace and remove the iteration's data.
        } finally {
            Files.deleteIfExists(traceFile);
            Files.deleteIfExists(directory);
        }
    }
}
