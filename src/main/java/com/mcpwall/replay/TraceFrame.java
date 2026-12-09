package com.mcpwall.replay;

import java.util.Objects;

public record TraceFrame(long timestamp, String sessionId, String toolName, String verdict,
                         long latencyMicros, String requestJson, String responseJson) {
    public TraceFrame {
        Objects.requireNonNull(sessionId, "sessionId");
        Objects.requireNonNull(toolName, "toolName");
        if (!"ALLOW".equals(verdict) && !"DENY".equals(verdict)) {
            throw new IllegalArgumentException("Trace verdict must be ALLOW or DENY");
        }
        Objects.requireNonNull(requestJson, "requestJson");
        Objects.requireNonNull(responseJson, "responseJson");
    }
}
