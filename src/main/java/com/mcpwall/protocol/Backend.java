package com.mcpwall.protocol;

import com.fasterxml.jackson.databind.JsonNode;

public interface Backend extends AutoCloseable {
    JsonNode exchange(JsonNode message) throws Exception;

    @Override
    default void close() {}
}
