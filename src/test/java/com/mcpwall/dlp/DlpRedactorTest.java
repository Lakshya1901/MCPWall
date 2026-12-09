package com.mcpwall.dlp;

import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.TextNode;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DlpRedactorTest {
    private final DlpRedactor redactor = new DlpRedactor();

    @Test
    void masksExactWholeNumberCardIdentifiersInDecimalNotation() throws Exception {
        var result = com.mcpwall.protocol.RpcWire.parse(
                "[4.111111111111111e15,4111111111111111.0,42.5,9e100000]".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        var masked = new DlpRedactor().redact(result);
        assertEquals("[REDACTED:CREDIT_CARD]", masked.get(0).textValue());
        assertEquals("[REDACTED:CREDIT_CARD]", masked.get(1).textValue());
        assertEquals(result.get(2), masked.get(2));
        assertEquals(result.get(3), masked.get(3));
    }

    @Test
    void masksCloudKeysAndWholeJwtInsideToolText() {
        String aws = "AKIA" + "A".repeat(16);
        String temporaryAws = "ASIA" + "B".repeat(16);
        String jwt = "eyJhbGciOiJub25lIn0.eyJzYW1wbGUiOnRydWV9.";
        assertEquals("keys [REDACTED:AWS_ACCESS_KEY], [REDACTED:AWS_ACCESS_KEY]; JWT [REDACTED:JWT].",
                redact("keys " + aws + ", " + temporaryAws + "; JWT " + jwt + "."));
    }

    @Test
    void redactsCompletePrivateKeyAndDropsUnterminatedKeyMaterial() {
        assertEquals("before [REDACTED:PRIVATE_KEY] after",
                redact("before -----BEGIN ENCRYPTED PRIVATE KEY-----\r\n"
                        + "synthetic-fixture-line\r\nsecond-fixture-line\r\n"
                        + "-----END ENCRYPTED PRIVATE KEY----- after"));
        assertEquals("before [REDACTED:PRIVATE_KEY]",
                redact("before -----BEGIN RSA PRIVATE KEY-----\nsynthetic-fixture-line"));
    }

    @Test
    void appliesStrictEntropyThresholdToTokens() {
        String lowEntropy = "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb";
        String belowThreshold = "ABCDEFGHIJKLMNOPQRSTUV";
        String aboveThreshold = "ABCDEFGHIJKLMNOPQRSTUVW";
        assertEquals(lowEntropy + " " + belowThreshold + " [REDACTED:HIGH_ENTROPY]",
                redact(lowEntropy + " " + belowThreshold + " " + aboveThreshold));
    }

    @Test
    void validatesCardChecksumAndRedactsEmailAndInternationalPhone() {
        assertEquals("[REDACTED:CREDIT_CARD] / 4111-1111-1111-1112",
                redact("4111-1111-1111-1111 / 4111-1111-1111-1112"));
        assertEquals("Contact [REDACTED:EMAIL] or [REDACTED:PHONE].",
                redact("Contact reader+trial@example.test or +1 (202) 555-0100."));
        assertEquals("Call [REDACTED:PHONE] or [REDACTED:PHONE]",
                redact("Call +44 20 7946 0958 or 020 7946 0958"));
    }

    @Test
    void recursivelyMasksNumericAndNestedValuesAndRetainsCollidingFields() {
        var source = JsonNodeFactory.instance.objectNode();
        var nested = source.putArray("results").addObject();
        nested.put("[REDACTED:EMAIL]#2", 7);
        nested.put("reader@example.test", 4111111111111111L);
        nested.put("reviewer@example.test", false);
        nested.put("label", "public note");

        var result = redactor.redact(source).path("results").get(0);
        assertEquals(4, result.size());
        assertEquals(7, result.path("[REDACTED:EMAIL]#2").intValue());
        assertEquals("[REDACTED:CREDIT_CARD]", result.path("[REDACTED:EMAIL]").textValue());
        assertTrue(result.path("[REDACTED:EMAIL]#3").isBoolean());
        assertFalse(result.path("[REDACTED:EMAIL]#3").booleanValue());
        assertEquals("public note", result.path("label").textValue());
        assertEquals(4111111111111111L, nested.path("reader@example.test").longValue());
    }

    private String redact(String text) {
        return redactor.redact(TextNode.valueOf(text)).textValue();
    }
}
