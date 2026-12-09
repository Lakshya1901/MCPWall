package com.mcpwall.protocol;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

public final class RpcWire {
    public static final int MAX_FRAME_BYTES = 1_048_576;

    private static final ObjectMapper MAPPER = new ObjectMapper(JsonFactory.builder()
            .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(64).build())
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .build())
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS, DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS);

    private RpcWire() {}

    public static JsonNode parse(byte[] frame) throws IOException {
        limit(frame);
        String json = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(frame)).toString();
        JsonNode message = MAPPER.readValue(json, JsonNode.class);
        validateUnicode(message);
        return message;
    }

    public static byte[] encode(JsonNode message) throws IOException {
        byte[] frame = MAPPER.writeValueAsBytes(message);
        limit(frame);
        return frame;
    }

    private static void validateUnicode(JsonNode node) throws IOException {
        if (node.isTextual()) {
            validateText(node.textValue());
        } else if (node.isObject()) {
            var fields = node.fields();
            while (fields.hasNext()) {
                var field = fields.next();
                validateText(field.getKey());
                validateUnicode(field.getValue());
            }
        } else if (node.isArray()) {
            for (JsonNode child : node) validateUnicode(child);
        }
    }

    private static void validateText(String text) throws IOException {
        for (int i = 0; i < text.length(); i++) {
            char value = text.charAt(i);
            if (!Character.isSurrogate(value)) continue;
            if (!Character.isHighSurrogate(value) || i + 1 == text.length()
                    || !Character.isLowSurrogate(text.charAt(++i))) {
                throw new IOException("JSON string contains an unpaired surrogate");
            }
        }
    }

    private static void limit(byte[] frame) throws IOException {
        if (frame.length > MAX_FRAME_BYTES) {
            throw new IOException("JSON-RPC frame exceeds byte limit");
        }
    }
}
