package com.mcpwall.protocol;

import com.fasterxml.jackson.databind.JsonNode;

public interface Endpoint extends AutoCloseable {
    JsonNode handle(JsonNode message);

    @Override
    default void close() {}
}
