package com.mcpwall.guardrails;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;

class CanaryTripwireGuardrailTest {
    @Test
    void limitsExpansionOfStructuredTextDuringMarking() {
        var result = JsonNodeFactory.instance.objectNode();
        var fields = result.putObject("structuredContent").putArray("fields");
        for (int n = 0; n < 6000; n++) fields.add("");
        assertThrows(IllegalArgumentException.class, () -> CanaryTripwireGuardrail.mark(result));
    }

    @Test
    void stampsSupportedTextWithoutChangingMcpBinaryContentOrMetadata() throws Exception {
        var result = new ObjectMapper().readTree("""
                {
                    "content": [
                        {"type": "text", "text": "notes"},
                        {"type": "image", "data": "c2FtcGxl", "mimeType": "image/png"},
                        {"type": "resource", "resource": {"uri": "file:///fixture", "text": "resource text"}}
                    ],
                    "structuredContent": {"values": [1, "example", {"nested": "text"}]}
                }
                """);
        var marked = CanaryTripwireGuardrail.mark(result);
        assertTrue(CanaryTripwireGuardrail.hasCanary(marked.at("/content/0/text")));
        assertTrue(CanaryTripwireGuardrail.hasCanary(marked.at("/content/2/resource/text")));
        assertTrue(CanaryTripwireGuardrail.hasCanary(marked.at("/structuredContent/values/1")));
        assertTrue(CanaryTripwireGuardrail.hasCanary(marked.at("/structuredContent/values/2/nested")));
        assertEquals(result.at("/content/1"), marked.at("/content/1"));
        assertEquals(result.at("/content/2/resource/uri"), marked.at("/content/2/resource/uri"));
        assertEquals(1, marked.at("/structuredContent/values/0").intValue());
        assertFalse(CanaryTripwireGuardrail.hasCanary(result));
    }

    @Test
    void findsACompleteMarkerInAnObjectKeyAndAllowsOrdinaryZeroWidthCharacters() {
        var json = JsonNodeFactory.instance;
        var marked = CanaryTripwireGuardrail.mark(json.textNode("quoted"));
        assertTrue(CanaryTripwireGuardrail.hasCanary(json.objectNode().put(marked.textValue(), "value")));
        assertFalse(CanaryTripwireGuardrail.hasCanary(json.textNode("word\u200cword\u2063word")));
        assertFalse(CanaryTripwireGuardrail.hasCanary(json.textNode(marked.textValue().substring(0, marked.textValue().length() - 1))));
    }
}
