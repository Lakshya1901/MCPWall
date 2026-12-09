package com.mcpwall;

import com.mcpwall.demo.Demo;
import com.mcpwall.demo.MockToolServer;
import com.mcpwall.policy.PolicyConfig;
import com.mcpwall.protocol.Backend;
import com.mcpwall.protocol.Endpoint;
import com.mcpwall.replay.BinaryTraceLogger;
import com.mcpwall.replay.TraceReplayer;
import com.mcpwall.runtime.FirewallSession;
import com.mcpwall.transport.ChildProcessBackend;
import com.mcpwall.transport.NettyMcpGateway;
import com.mcpwall.transport.StdioProxyRouter;
import com.mcpwall.upstream.SseBackend;

import java.net.URI;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

public final class Main {
    private static final String HELP = """
            MCPWall 1.0.0  |  MCP tools firewall for Java 21

            java -jar target/mcpwall-1.0.0.jar --demo [--trace FILE]
            java -jar target/mcpwall-1.0.0.jar --stdio [--policy FILE] [--trace FILE] BACKEND
            java -jar target/mcpwall-1.0.0.jar --http PORT [--policy FILE] [--trace FILE] BACKEND
            java -jar target/mcpwall-1.0.0.jar replay --trace FILE --policy FILE

            BACKEND is --mock, --upstream-sse URL, or -- COMMAND [ARG ...].
            HTTP clients connect to http://127.0.0.1:PORT/sse (MCP 2024-11-05).
            Live traces default to mcpwall-trace.bin. They contain original tool arguments.
            """;

    private Main() {}

    public static void main(String[] args) {
        try {
            run(args);
        } catch (Exception failure) {
            String message = failure.getMessage();
            System.err.println("MCPWall: " + (message == null ? failure.getClass().getSimpleName() : message));
            System.exit(1);
        }
    }

    private static void run(String[] args) throws Exception {
        if (args.length == 0 || args[0].equals("--help") || args[0].equals("-h")) {
            System.out.print(HELP);
            return;
        }
        String mode = args[0];
        if (!List.of("--demo", "--stdio", "--http", "replay").contains(mode)) {
            throw new IllegalArgumentException("Unknown mode. Run with --help for usage.");
        }
        int port = 0;
        int index = 1;
        if (mode.equals("--http")) {
            port = Integer.parseInt(value(args, index++, "--http"));
            if (port < 0 || port > 65535) throw new IllegalArgumentException("Port must be between 0 and 65535");
        }
        Path policyFile = null;
        Path traceFile = null;
        BackendFactory backend = null;
        while (index < args.length) {
            String flag = args[index++];
            switch (flag) {
                case "--policy" -> {
                    if (policyFile != null) throw new IllegalArgumentException("Repeated --policy");
                    policyFile = Path.of(value(args, index++, flag));
                }
                case "--trace" -> {
                    if (traceFile != null) throw new IllegalArgumentException("Repeated --trace");
                    traceFile = Path.of(value(args, index++, flag));
                }
                case "--mock", "--upstream-sse", "--" -> {
                    if (backend != null) throw new IllegalArgumentException("Specify exactly one backend");
                    if (flag.equals("--mock")) {
                        backend = MockToolServer::new;
                    } else if (flag.equals("--upstream-sse")) {
                        URI uri = URI.create(value(args, index++, flag));
                        backend = () -> new SseBackend(uri);
                    } else {
                        value(args, index, flag);
                        var command = List.copyOf(Arrays.asList(args).subList(index, args.length));
                        backend = () -> new ChildProcessBackend(command);
                        index = args.length;
                    }
                }
                default -> throw new IllegalArgumentException("Unknown option. Run with --help for usage.");
            }
        }
        if (mode.equals("replay")) {
            if (policyFile == null || traceFile == null || backend != null) {
                throw new IllegalArgumentException("Replay requires --policy FILE and --trace FILE");
            }
            TraceReplayer.replay(traceFile, PolicyConfig.load(policyFile), System.out);
            return;
        }
        boolean demo = mode.equals("--demo");
        if (demo && (backend != null || policyFile != null)) {
            throw new IllegalArgumentException("--demo accepts --trace FILE and uses its built-in fixture policy");
        }
        if (!demo && backend == null) throw new IllegalArgumentException("Choose a backend. Run with --help for usage.");
        PolicyConfig policy = policyFile == null ? PolicyConfig.defaults() : PolicyConfig.load(policyFile);
        BackendFactory factory = backend;
        try (var trace = new BinaryTraceLogger(traceFile == null ? Path.of("mcpwall-trace.bin") : traceFile)) {
            if (demo) {
                Demo.run(policy, trace, System.out);
            } else if (mode.equals("--stdio")) {
                try (Endpoint session = new FirewallSession(policy, factory.open(), trace)) {
                    StdioProxyRouter.run(session, System.in, System.out);
                }
            } else {
                try (var gateway = new NettyMcpGateway(port, () -> {
                    try {
                        return new FirewallSession(policy, factory.open(), trace);
                    } catch (Exception failed) {
                        throw new IllegalStateException("Could not open backend session", failed);
                    }
                })) {
                    gateway.start();
                    System.err.println("MCPWall listening at http://127.0.0.1:" + gateway.port() + "/sse");
                    gateway.awaitClose();
                }
            }
        }
    }

    private static String value(String[] args, int index, String option) {
        if (index >= args.length || args[index].isBlank()) throw new IllegalArgumentException("Missing value for " + option);
        return args[index];
    }

    @FunctionalInterface
    private interface BackendFactory {
        Backend open() throws Exception;
    }
}
