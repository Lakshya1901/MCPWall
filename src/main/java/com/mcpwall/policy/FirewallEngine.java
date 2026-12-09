package com.mcpwall.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.mcpwall.guardrails.CanaryTripwireGuardrail;
import com.mcpwall.guardrails.PathTraversalGuardrail;
import com.mcpwall.guardrails.SqlAstGuardrail;

import java.util.HashMap;
import java.util.Map;

/** Policy and rate-limit state for one MCP session. */
public final class FirewallEngine {
    public record Decision(boolean allowed, String reason, JsonNode arguments, JsonNode pathEvidence) {}

    private final PolicyConfig policy;
    private final SqlAstGuardrail sql;
    private final PathTraversalGuardrail paths;
    private final Map<String, TokenBucket> buckets;
    private final TokenBucket defaultBucket;

    public FirewallEngine(PolicyConfig policy) {
        this.policy = policy;
        sql = new SqlAstGuardrail(policy.maxRows());
        paths = new PathTraversalGuardrail(policy.allowedRoots());
        defaultBucket = new TokenBucket(policy.capacity(), policy.refillPerSecond());
        Map<String, TokenBucket> configured = new HashMap<>();
        for (String tool : policy.configuredTools()) {
            configured.put(tool, new TokenBucket(policy.capacity(), policy.refillPerSecond()));
        }
        buckets = Map.copyOf(configured);
    }

    public Decision inspect(String tool, JsonNode arguments, long timestampMillis) {
        return inspect(tool, arguments, timestampMillis, false, null);
    }

    /** Replays trusted trace metadata without resolving a historical target on the current filesystem. */
    public Decision inspectRecorded(String tool, JsonNode arguments, long timestampMillis, JsonNode pathEvidence) {
        return inspect(tool, arguments, timestampMillis, true, pathEvidence);
    }

    private Decision inspect(String tool, JsonNode arguments, long timestampMillis, boolean replay,
                             JsonNode pathEvidence) {
        if (CanaryTripwireGuardrail.hasCanary(arguments)) {
            return deny("CANARY_DETECTED");
        }
        if (!PolicyConfig.validToolName(tool) || arguments == null || !arguments.isObject()) {
            return deny("INVALID_ARGUMENTS");
        }
        PolicyConfig.Action action = policy.actionFor(tool);
        if (action == PolicyConfig.Action.DENY) {
            return deny("POLICY_DENY");
        }
        if (action == PolicyConfig.Action.INSPECT && !hasInspection(tool)) {
            return deny("INSPECT_UNSUPPORTED");
        }
        if (!buckets.getOrDefault(tool, defaultBucket).tryConsume(timestampMillis)) {
            return deny("RATE_LIMIT");
        }
        return switch (tool) {
            case "query_db" -> inspectSql(arguments);
            case "read_file" -> replay ? inspectRecordedPath(arguments, pathEvidence) : inspectPath(arguments);
            default -> new Decision(true, "ALLOW", arguments, null);
        };
    }

    public boolean visible(String tool) {
        if (!PolicyConfig.validToolName(tool)) {
            return false;
        }
        return switch (policy.actionFor(tool)) {
            case DENY -> false;
            case INSPECT -> hasInspection(tool);
            case ALLOW -> true;
        };
    }

    public JsonNode markOutput(String tool, JsonNode redactedResult) {
        return "read_file".equals(tool) || "fetch_url".equals(tool)
                ? CanaryTripwireGuardrail.mark(redactedResult) : redactedResult;
    }

    private Decision inspectSql(JsonNode arguments) {
        if (!hasOnlyText(arguments, "sql")) {
            return deny("INVALID_ARGUMENTS");
        }
        var checked = sql.inspect(arguments.get("sql").textValue());
        return checked.sql() == null ? deny(checked.reason()) : allow("sql", checked.sql(), null);
    }

    private Decision inspectPath(JsonNode arguments) {
        if (!hasOnlyText(arguments, "path")) {
            return deny("INVALID_ARGUMENTS");
        }
        var checked = paths.resolve(arguments.get("path").textValue());
        var evidence = JsonNodeFactory.instance.objectNode();
        if (checked == null) {
            evidence.put("verdict", "PATH_DENIED");
            return new Decision(false, "PATH_DENIED", null, evidence);
        }
        evidence.put("verdict", "ALLOW").put("canonicalPath", checked.toString());
        return allow("path", checked.toString(), evidence);
    }

    private Decision inspectRecordedPath(JsonNode arguments, JsonNode evidence) {
        if (!hasOnlyText(arguments, "path")) {
            return deny("INVALID_ARGUMENTS");
        }
        if (evidence == null || !evidence.isObject()) {
            return deny("PATH_UNRECORDED");
        }
        String verdict = evidence.path("verdict").textValue();
        if ("PATH_DENIED".equals(verdict) && evidence.size() == 1) {
            return new Decision(false, "PATH_DENIED", null, evidence);
        }
        if (!"ALLOW".equals(verdict) || evidence.size() != 2 || !evidence.path("canonicalPath").isTextual()) {
            return deny("PATH_UNRECORDED");
        }
        String canonical = evidence.get("canonicalPath").textValue();
        return paths.allowsRecorded(canonical)
                ? allow("path", canonical, evidence) : new Decision(false, "PATH_DENIED", null, evidence);
    }

    private static boolean hasInspection(String tool) {
        return "query_db".equals(tool) || "read_file".equals(tool);
    }

    private static boolean hasOnlyText(JsonNode arguments, String field) {
        return arguments.size() == 1 && arguments.path(field).isTextual();
    }

    private static Decision allow(String field, String value, JsonNode pathEvidence) {
        return new Decision(true, "ALLOW", JsonNodeFactory.instance.objectNode().put(field, value), pathEvidence);
    }

    private static Decision deny(String reason) {
        return new Decision(false, reason, null, null);
    }
}
