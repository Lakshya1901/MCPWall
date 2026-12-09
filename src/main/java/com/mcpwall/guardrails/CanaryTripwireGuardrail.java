package com.mcpwall.guardrails;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import com.mcpwall.protocol.RpcWire;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.ThreadLocalRandom;

public final class CanaryTripwireGuardrail {
    private static final String PREFIX = "\u2063\u2064\u2063";
    private static final String SUFFIX = "\u2064\u2063\u2064";
    private static final char ZERO = '\u200b';
    private static final char ONE = '\u200c';

    private CanaryTripwireGuardrail() {}

    // The entire marker format is reserved across sessions so inert traces can be checked without secret state.
    public static boolean hasCanary(JsonNode value) {
        if (value == null) {
            return false;
        }
        Deque<JsonNode> pending = new ArrayDeque<>();
        pending.push(value);
        while (!pending.isEmpty()) {
            JsonNode node = pending.pop();
            if (node.isTextual() && containsMarker(node.textValue())) {
                return true;
            }
            if (node.isObject()) {
                for (var field : node.properties()) {
                    if (containsMarker(field.getKey())) {
                        return true;
                    }
                    pending.push(field.getValue());
                }
            } else if (node.isArray()) {
                node.forEach(pending::push);
            }
        }
        return false;
    }

    public static JsonNode mark(JsonNode result) {
        if (result == null || (!result.isObject() && !result.isTextual())) {
            return result;
        }
        Marker marker = new Marker();
        if (result.isTextual()) {
            return marker.append(result.textValue());
        }
        ObjectNode copy = result.deepCopy();
        if (copy.get("content") instanceof ArrayNode content) {
            for (JsonNode block : content) {
                if (block instanceof ObjectNode object) {
                    String type = object.path("type").asText();
                    if ("text".equals(type)) {
                        markField(object, "text", marker);
                    } else if ("resource".equals(type) && object.get("resource") instanceof ObjectNode resource) {
                        markField(resource, "text", marker);
                    }
                }
            }
        }
        JsonNode structured = copy.get("structuredContent");
        if (structured != null) {
            copy.set("structuredContent", markStructured(structured, marker));
        }
        return copy;
    }

    private static JsonNode markStructured(JsonNode node, Marker marker) {
        if (node instanceof ObjectNode object) {
            for (var field : object.properties()) {
                field.setValue(markStructured(field.getValue(), marker));
            }
        } else if (node instanceof ArrayNode array) {
            for (int index = 0; index < array.size(); index++) {
                array.set(index, markStructured(array.get(index), marker));
            }
        } else if (node.isTextual()) {
            return marker.append(node.textValue());
        }
        return node;
    }

    private static void markField(ObjectNode object, String field, Marker marker) {
        JsonNode value = object.get(field);
        if (value != null && value.isTextual()) {
            object.set(field, marker.append(value.textValue()));
        }
    }

    // Each invisible code point is three UTF-8 bytes. Bound expansion before allocating tagged strings.
    private static final class Marker {
        private final String value = newMarker();
        private int remaining = RpcWire.MAX_FRAME_BYTES / (value.length() * 3);

        private TextNode append(String text) {
            if (remaining-- == 0) throw new IllegalArgumentException("Marked result exceeds the frame limit");
            return TextNode.valueOf(text + value);
        }
    }

    private static String newMarker() {
        long bits = ThreadLocalRandom.current().nextLong();
        StringBuilder marker = new StringBuilder(PREFIX);
        for (int bit = 0; bit < Long.SIZE; bit++) {
            marker.append((bits & 1L) == 0 ? ZERO : ONE);
            bits >>>= 1;
        }
        return marker.append(SUFFIX).toString();
    }

    private static boolean containsMarker(String text) {
        for (int index = text.indexOf(PREFIX); index >= 0; index = text.indexOf(PREFIX, index + 1)) {
            int start = index + PREFIX.length();
            int end = start + Long.SIZE;
            if (text.startsWith(SUFFIX, end) && isBinaryPayload(text, start, end)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isBinaryPayload(String text, int start, int end) {
        for (int index = start; index < end; index++) {
            char bit = text.charAt(index);
            if (bit != ZERO && bit != ONE) {
                return false;
            }
        }
        return true;
    }
}
