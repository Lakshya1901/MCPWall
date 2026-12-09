package com.mcpwall.demo;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import com.mcpwall.guardrails.CanaryTripwireGuardrail;
import com.mcpwall.policy.PolicyConfig;
import com.mcpwall.replay.BinaryTraceLogger;
import com.mcpwall.runtime.FirewallSession;

import java.io.IOException;
import java.io.PrintStream;
import java.util.Locale;

public final class Demo {
    private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
    private static final String REDACTION = "[REDACTED:AWS_ACCESS_KEY]";

    private Demo() {}

    public static void run(PolicyConfig policy, BinaryTraceLogger trace, PrintStream out) throws IOException {
        boolean ansi = out == System.out && System.console() != null && System.getenv("NO_COLOR") == null
                && !"dumb".equals(System.getenv("TERM"));
        try (var session = new FirewallSession(policy, new MockToolServer(), trace)) {
            initialize(session);
            out.println(color(ansi, "1;36", "MCPWall / Synthetic MCP session"));
            out.println();

            String select = "SELECT id, name FROM users LIMIT 5";
            JsonNode rows = call(session, 1, "query_db", JSON.objectNode().put("sql", select));
            require(!rows.path("isError").asBoolean() && MockToolServer.SAMPLE_ROWS.equals(text(rows)),
                    "the allowed query to return its sample row");
            step(out, ansi, 1, "Read-only SQL", "ALLOWED", "32", select + " → " + text(rows));

            JsonNode sql = call(session, 2, "query_db", JSON.objectNode().put("sql", "DROP TABLE users;"));
            verifyBlock(sql, "SQL_SELECT_ONLY");
            step(out, ansi, 2, "Non-SELECT SQL", "BLOCKED", "31", "SQL AST guardrail · SQL_SELECT_ONLY");

            JsonNode traversal = call(session, 3, "read_file", JSON.objectNode().put("path", "../../etc/passwd"));
            verifyBlock(traversal, "PATH_DENIED");
            step(out, ansi, 3, "Parent-directory traversal", "BLOCKED", "31", "Path jail · PATH_DENIED");

            JsonNode notes = call(session, 4, "read_file", JSON.objectNode().put("path", MockToolServer.NOTES_FILE));
            String body = text(notes);
            require(!notes.path("isError").asBoolean() && body.contains(REDACTION)
                            && !body.contains(MockToolServer.SAMPLE_KEY) && CanaryTripwireGuardrail.hasCanary(TextNode.valueOf(body)),
                    "the notes response to carry a redaction and a zero-width canary");
            step(out, ansi, 4, "Untrusted notes.txt", "REDACTED + CANARY", "33", REDACTION + " · Zero-width canary present");

            JsonNode email = call(session, 5, "send_email", JSON.objectNode().put("to", "recipient@example.invalid")
                    .put("body", body));
            verifyBlock(email, "CANARY_DETECTED");
            step(out, ansi, 5, "Cross-tool email attempt", "BLOCKED", "31", "Canary tripwire · CANARY_DETECTED");
        }
    }

    private static void initialize(FirewallSession session) throws IOException {
        ObjectNode request = message("initialize").put("id", 0);
        ObjectNode params = request.putObject("params").put("protocolVersion", FirewallSession.VERSION);
        params.putObject("capabilities");
        params.putObject("clientInfo").put("name", "MCPWall Demo").put("version", "1.0.0");
        JsonNode result = session.handle(request).path("result");
        require(FirewallSession.VERSION.equals(result.path("protocolVersion").textValue())
                && result.path("capabilities").path("tools").isObject(), "MCP tool capability negotiation");
        require(session.handle(message("notifications/initialized")) == null, "a silent initialized notification");
    }

    private static JsonNode call(FirewallSession session, int id, String name, ObjectNode arguments) throws IOException {
        ObjectNode request = message("tools/call").put("id", id);
        request.putObject("params").put("name", name).set("arguments", arguments);
        JsonNode reply = session.handle(request);
        JsonNode result = reply.path("result");
        require(reply.path("id").asInt() == id && result.isObject(), "an MCP tool result for " + name);
        return result;
    }

    private static ObjectNode message(String method) {
        return JSON.objectNode().put("jsonrpc", "2.0").put("method", method);
    }

    private static void verifyBlock(JsonNode result, String reason) throws IOException {
        require(result.path("isError").asBoolean() && text(result).equals("Blocked by MCPWall: " + reason),
                "a firewall block with reason " + reason);
    }

    private static String text(JsonNode result) {
        return result.path("content").path(0).path("text").asText();
    }

    private static void require(boolean condition, String expected) throws IOException {
        if (!condition) throw new IOException("Demo expected " + expected);
    }

    private static void step(PrintStream out, boolean ansi, int number, String scenario, String verdict,
                             String tone, String evidence) {
        out.printf(Locale.ROOT, "%d  %-28s %s  %s%n", number, scenario,
                color(ansi, tone, String.format(Locale.ROOT, "%-17s", verdict)), evidence);
    }

    private static String color(boolean ansi, String tone, String text) {
        return ansi ? "\u001b[" + tone + "m" + text + "\u001b[0m" : text;
    }
}
