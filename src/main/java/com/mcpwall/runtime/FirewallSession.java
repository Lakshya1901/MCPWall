package com.mcpwall.runtime;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.mcpwall.dlp.DlpRedactor;
import com.mcpwall.policy.FirewallEngine;
import com.mcpwall.policy.PolicyConfig;
import com.mcpwall.protocol.Backend;
import com.mcpwall.protocol.Endpoint;
import com.mcpwall.protocol.JsonRpcRequest;
import com.mcpwall.protocol.JsonRpcResponse;
import com.mcpwall.protocol.RpcWire;
import com.mcpwall.replay.BinaryTraceLogger;
import com.mcpwall.replay.TraceFrame;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

import static com.mcpwall.protocol.JsonRpcResponse.failure;
import static com.mcpwall.protocol.JsonRpcResponse.success;

/** One MCP lifecycle, one backend connection and one policy budget. */
public final class FirewallSession implements Endpoint {
    public static final String VERSION = "2024-11-05";
    private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
    private enum State { NEW, NEGOTIATED, READY, CLOSED }
    private final String sessionId = UUID.randomUUID().toString();
    private final FirewallEngine engine;
    private final Backend backend;
    private final BinaryTraceLogger trace;
    private final DlpRedactor redactor = new DlpRedactor();
    private final ReentrantLock lifecycle = new ReentrantLock();
    private final ReentrantLock order = new ReentrantLock();
    private final Condition committed = order.newCondition();
    private volatile State state = State.NEW;
    private long nextAdmission;
    private long nextCommit;
    private volatile boolean auditFailed;

    public FirewallSession(PolicyConfig policy, Backend backend, BinaryTraceLogger trace) {
        this.engine = new FirewallEngine(policy);
        this.backend = Objects.requireNonNull(backend);
        this.trace = Objects.requireNonNull(trace);
    }

    @Override
    public JsonNode handle(JsonNode wire) {
        JsonRpcRequest request;
        try {
            request = JsonRpcRequest.from(wire);
        } catch (IllegalArgumentException invalid) {
            return failure(null, -32600, "Invalid Request");
        }
        if (request.isNotification()) {
            if ("notifications/initialized".equals(request.method())) ready();
            return null;
        }
        JsonNode id = request.id();
        if (!id.isTextual() && !id.isIntegralNumber()) return failure(null, -32600, "Invalid MCP request id");
        try {
            if ("initialize".equals(request.method())) return initialize(request);
            if ("ping".equals(request.method())) return success(id, JSON.objectNode());
            if (state != State.READY) return failure(id, -32002, "Initialize the session first");
            return switch (request.method()) {
                case "tools/list" -> listTools(request);
                case "tools/call" -> callTool(request);
                default -> failure(id, -32601, "Method not found");
            };
        } catch (Exception invalidBackend) {
            // A backend error may itself contain tool arguments or private output.
            return failure(id, -32603, "Downstream request failed");
        }
    }

    private JsonNode initialize(JsonRpcRequest request) throws Exception {
        lifecycle.lock();
        try {
            JsonNode params = request.params();
            if (state != State.NEW) return failure(request.id(), -32600, "Session already initialized");
            if (params == null || !params.path("protocolVersion").isTextual()
                    || !params.path("capabilities").isObject() || !params.path("clientInfo").path("name").isTextual()
                    || !params.path("clientInfo").path("version").isTextual()) {
                return failure(request.id(), -32602, "Invalid initialization parameters");
            }
            ObjectNode init = JSON.objectNode().put("protocolVersion", VERSION);
            init.putObject("capabilities");
            init.putObject("clientInfo").put("name", "MCPWall").put("version", "1.0.0");
            JsonNode result = exchange(request.id(), "initialize", init);
            if (!VERSION.equals(result.path("protocolVersion").textValue())
                    || !result.path("capabilities").path("tools").isObject()) {
                return failure(request.id(), -32001, "Backend lacks a compatible tools capability");
            }
            ObjectNode reply = JSON.objectNode().put("protocolVersion", VERSION);
            reply.putObject("capabilities").putObject("tools");
            reply.putObject("serverInfo").put("name", "MCPWall").put("version", "1.0.0");
            state = State.NEGOTIATED;
            return success(request.id(), reply);
        } finally {
            lifecycle.unlock();
        }
    }

    private void ready() {
        lifecycle.lock();
        try {
            if (state != State.NEGOTIATED) return;
            try {
                backend.exchange(JSON.objectNode().put("jsonrpc", "2.0").put("method", "notifications/initialized"));
                state = State.READY;
            } catch (Exception failed) {
                close();
            }
        } finally {
            lifecycle.unlock();
        }
    }

    private JsonNode listTools(JsonRpcRequest request) throws Exception {
        if (request.params() != null && (!request.params().isObject() || request.params().has("cursor"))) {
            return failure(request.id(), -32602, "MCPWall returns the catalog in one page");
        }
        ObjectNode result = JSON.objectNode();
        ArrayNode visible = result.putArray("tools");
        ObjectNode params = JSON.objectNode();
        Set<String> cursors = new HashSet<>();
        Set<String> names = new HashSet<>();
        int totalBytes = 0;
        do {
            JsonNode page = exchange(request.id(), "tools/list", params);
            JsonNode tools = page.path("tools");
            if (!tools.isArray()) throw new IOException("Invalid tool catalog");
            for (JsonNode tool : tools) {
                String name = tool.path("name").textValue();
                if (name == null || !engine.visible(name)) continue;
                if (!names.add(name) || !tool.path("inputSchema").isObject()) throw new IOException("Invalid tool");
                ObjectNode descriptor = JSON.objectNode().put("name", name);
                descriptor.set("inputSchema", redactor.redact(tool.get("inputSchema")));
                if (tool.path("description").isTextual()) descriptor.set("description", redactor.redact(tool.get("description")));
                totalBytes += RpcWire.encode(descriptor).length + 1;
                if (totalBytes > RpcWire.MAX_FRAME_BYTES - 512) throw new IOException("Catalog too large");
                visible.add(descriptor);
            }
            if (!page.has("nextCursor")) break;
            String cursor = page.path("nextCursor").textValue();
            if (cursor == null || !cursors.add(cursor) || cursors.size() > 64) throw new IOException("Invalid pagination");
            params.put("cursor", cursor);
        } while (true);
        return success(request.id(), result);
    }

    private JsonNode callTool(JsonRpcRequest request) throws Exception {
        JsonNode params = request.params();
        if (params == null || !params.path("name").isTextual() || params.path("name").asText().isBlank()
                || (params.has("arguments") && !params.get("arguments").isObject())) {
            return failure(request.id(), -32602, "Expected a tool name and an arguments object");
        }
        String tool = params.get("name").textValue();
        JsonNode args = params.has("arguments") ? params.get("arguments") : JSON.objectNode();
        long start = System.nanoTime();
        long timestamp;
        long sequence;
        FirewallEngine.Decision decision;
        order.lock();
        try {
            if (auditFailed) return failure(request.id(), -32603, "Trace unavailable");
            timestamp = System.currentTimeMillis();
            decision = protectTrace(tool, engine.inspect(tool, args, timestamp));
            sequence = nextAdmission++;
        } finally {
            order.unlock();
        }
        JsonNode response = failure(request.id(), -32603, "Downstream request failed");
        try {
            if (decision.allowed()) {
                ObjectNode safeParams = JSON.objectNode().put("name", tool).set("arguments", decision.arguments());
                JsonNode output = textResult(exchange(request.id(), "tools/call", safeParams));
                response = success(request.id(), engine.markOutput(tool, redactor.redact(output)));
            } else {
                ObjectNode denial = JSON.objectNode().put("isError", true);
                denial.putArray("content").addObject().put("type", "text").put("text", "Blocked by MCPWall: " + decision.reason());
                response = success(request.id(), denial);
            }
            RpcWire.encode(response);
        } catch (Exception invalidOutput) {
            response = failure(request.id(), -32603, "Downstream request failed");
        } finally {
            // Do not hold the policy lock during backend I/O. Append in admission order
            // even when two virtual threads finish in the opposite order.
            order.lock();
            try {
                while (sequence != nextCommit) committed.awaitUninterruptibly();
                try {
                    if (!auditFailed) {
                        ObjectNode recorded = message(request.id(), "tools/call",
                                JSON.objectNode().put("name", tool).set("arguments", args));
                        if (decision.pathEvidence() != null) recorded.set("_mcpwallPath", decision.pathEvidence());
                        trace.append(new TraceFrame(timestamp, sessionId, tool, decision.allowed() ? "ALLOW" : "DENY",
                                (System.nanoTime() - start) / 1_000, recorded.toString(), response.toString()));
                    }
                } catch (IOException writeFailure) {
                    auditFailed = true;
                    System.err.println("MCPWall: trace write failed. Session tool routing suspended.");
                } finally {
                    nextCommit++;
                    committed.signalAll();
                }
            } finally {
                order.unlock();
            }
        }
        return auditFailed ? failure(request.id(), -32603, "Trace unavailable; check downstream state") : response;
    }

    private FirewallEngine.Decision protectTrace(String tool, FirewallEngine.Decision decision) {
        if (!decision.allowed() || !"read_file".equals(tool)) return decision;
        Path target = Path.of(decision.arguments().get("path").textValue());
        try {
            if (!Files.isSameFile(target, trace.path())) return decision;
        } catch (NoSuchFileException missingVirtualFile) {
            return decision;
        } catch (IOException cannotVerify) {
            // Fail closed when file identity cannot be checked.
        }
        return new FirewallEngine.Decision(false, "PATH_DENIED", null, JSON.objectNode().put("verdict", "PATH_DENIED"));
    }

    /** Only MCP text and JSON can pass the outbound text inspection boundary. */
    private static JsonNode textResult(JsonNode result) throws IOException {
        if (!result.path("content").isArray()) throw new IOException("Malformed content");
        ObjectNode clean = JSON.objectNode();
        ArrayNode content = clean.putArray("content");
        for (JsonNode item : result.get("content")) {
            if (!"text".equals(item.path("type").textValue()) || !item.path("text").isTextual()) {
                throw new IOException("Unsupported tool content type");
            }
            content.addObject().put("type", "text").put("text", item.get("text").textValue());
        }
        if (result.has("isError")) {
            if (!result.get("isError").isBoolean()) throw new IOException("Invalid tool error flag");
            clean.set("isError", result.get("isError"));
        }
        if (result.has("structuredContent")) {
            if (!result.get("structuredContent").isObject()) throw new IOException("Invalid structured content");
            clean.set("structuredContent", result.get("structuredContent"));
        }
        return clean;
    }

    private JsonNode exchange(JsonNode id, String method, ObjectNode params) throws Exception {
        JsonRpcResponse reply = JsonRpcResponse.from(backend.exchange(message(id, method, params)));
        if (!id.equals(reply.id()) || reply.error() != null || !reply.result().isObject()) {
            throw new IOException("Invalid downstream response");
        }
        return reply.result();
    }

    private static ObjectNode message(JsonNode id, String method, ObjectNode params) {
        ObjectNode message = JSON.objectNode().put("jsonrpc", "2.0").put("method", method);
        message.set("id", id);
        return message.set("params", params);
    }

    @Override
    public void close() {
        lifecycle.lock();
        try {
            if (state == State.CLOSED) return;
            state = State.CLOSED;
            backend.close();
        } finally {
            lifecycle.unlock();
        }
    }
}
