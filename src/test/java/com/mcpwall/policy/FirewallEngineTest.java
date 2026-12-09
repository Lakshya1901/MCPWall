package com.mcpwall.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FirewallEngineTest {
    private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
    private static final String VALID_POLICY = """
            defaultAction: DENY
            tools:
              query_db: ALLOW
              read_file: ALLOW
              send_email: ALLOW
              unrecognized: INSPECT
            allowedRoots: [jail]
            sql:
              maxRows: 5
            rateLimit:
              capacity: 2
              refillPerSecond: 2
            """;

    @TempDir
    Path temp;

    private Path root;

    @BeforeEach
    void setUp() throws IOException {
        root = Files.createDirectory(temp.resolve("jail")).toRealPath();
    }

    @Test
    void makesSqlAndPathChecksMandatoryEvenWhenToolsAreAllowed() throws IOException {
        var engine = new FirewallEngine(load(VALID_POLICY));
        var select = JSON.objectNode().put("sql", "SELECT id FROM items LIMIT 5");
        assertTrue(engine.inspect("query_db", select, 100).allowed());
        assertEquals("SQL_SELECT_ONLY", engine.inspect("query_db", JSON.objectNode().put("sql", "DROP TABLE items"), 100).reason());
        assertEquals("PATH_DENIED", engine.inspect("read_file", path(".env"), 100).reason());
        assertEquals(root.resolve("notes.txt").toString(), engine.inspect("read_file", path("notes.txt"), 100)
                .arguments().get("path").textValue());
        assertTrue(engine.visible("send_email"));
        assertFalse(engine.visible("unknown"));
        assertFalse(engine.visible("unrecognized"));
        assertEquals("POLICY_DENY", engine.inspect("unknown", JSON.objectNode(), 100).reason());
        assertEquals("INSPECT_UNSUPPORTED", engine.inspect("unrecognized", JSON.objectNode(), 100).reason());
        assertEquals("INVALID_ARGUMENTS", engine.inspect("send_email", JSON.arrayNode(), 100).reason());
    }

    @Test
    void rejectsExtraPathAndSqlArguments() throws IOException {
        var engine = new FirewallEngine(load(VALID_POLICY));
        var path = JSON.objectNode().put("path", "notes.txt").put("other", "sample.txt");
        var query = JSON.objectNode().put("sql", "SELECT 1 LIMIT 1").put("other", "different query");
        assertEquals("INVALID_ARGUMENTS", engine.inspect("read_file", path, 100).reason());
        assertEquals("INVALID_ARGUMENTS", engine.inspect("query_db", query, 100).reason());
    }

    @Test
    void tripsOnMarkedContentInAnotherSessionEvenWithAClosedPolicy() throws IOException {
        var source = new FirewallEngine(load(VALID_POLICY));
        var target = new FirewallEngine(load(VALID_POLICY.replace("send_email: ALLOW", "send_email: DENY")));
        var output = source.markOutput("read_file", JSON.textNode("Fixture content"));
        var call = JSON.objectNode();
        call.putArray("entries").addObject().put("body", output.textValue());
        assertEquals("CANARY_DETECTED", target.inspect("send_email", call, 100).reason());
        assertEquals("CANARY_DETECTED", target.inspectRecorded("send_email", call, 100, null).reason());
        assertTrue(source.inspect("send_email", JSON.objectNode().put("body", "Fixture content"), 100).allowed());
    }

    @Test
    void keepsHistoricalPathEvidenceStableWhenTheFilesystemChanges() throws IOException {
        var policy = load(VALID_POLICY);
        var live = new FirewallEngine(policy);
        Path file = Files.writeString(root.resolve("notes.txt"), "local fixture");
        JsonNode arguments = path("notes.txt");
        var original = live.inspect("read_file", arguments, 100);
        assertTrue(original.allowed());
        assertEquals(file.toString(), original.pathEvidence().path("canonicalPath").textValue());

        Files.delete(file);
        Files.createSymbolicLink(file, Files.writeString(temp.resolve("outside.txt"), "other fixture"));
        var replay = new FirewallEngine(policy);
        var afterChange = new FirewallEngine(policy).inspect("read_file", arguments, 100);
        assertEquals("PATH_DENIED", afterChange.reason());
        assertTrue(replay.inspectRecorded("read_file", arguments, 100, original.pathEvidence()).allowed());
        assertEquals("PATH_DENIED", replay.inspectRecorded("read_file", arguments, 100, afterChange.pathEvidence()).reason());

        Files.createDirectory(temp.resolve("restricted"));
        var narrower = new FirewallEngine(load(VALID_POLICY.replace("[jail]", "[restricted]")));
        assertEquals("PATH_DENIED", narrower.inspectRecorded("read_file", arguments, 100, original.pathEvidence()).reason());
        var noEvidence = new FirewallEngine(policy).inspectRecorded("read_file", arguments, 100, null);
        assertEquals("PATH_UNRECORDED", noEvidence.reason());
        assertNull(noEvidence.pathEvidence());
    }

    @Test
    void refillsByElapsedTimeAndIsolatesToolsAndSessions() throws IOException {
        var policy = load(VALID_POLICY);
        var first = new FirewallEngine(policy);
        JsonNode arguments = JSON.objectNode();
        assertTrue(first.inspect("send_email", arguments, 10_000).allowed());
        assertTrue(first.inspect("send_email", arguments, 10_000).allowed());
        assertEquals("RATE_LIMIT", first.inspect("send_email", arguments, 10_499).reason());
        assertEquals("RATE_LIMIT", first.inspect("send_email", arguments, 9_999).reason());
        assertTrue(first.inspect("send_email", arguments, 10_500).allowed());
        assertTrue(first.inspect("query_db", JSON.objectNode().put("sql", "SELECT 1 LIMIT 1"), 10_000).allowed());
        assertTrue(new FirewallEngine(policy).inspect("send_email", arguments, 10_000).allowed());
    }

    @Test
    void concurrentConsumersCannotExceedTheBurstBudget() throws Exception {
        var engine = new FirewallEngine(load(VALID_POLICY));
        Callable<Boolean> call = () -> engine.inspect("send_email", JSON.objectNode(), 20_000).allowed();
        try (var workers = Executors.newVirtualThreadPerTaskExecutor()) {
            int accepted = 0;
            for (var result : workers.invokeAll(java.util.Collections.nCopies(32, call))) {
                if (result.get()) {
                    accepted++;
                }
            }
            assertEquals(2, accepted);
        }
    }

    @Test
    void failsClosedOnInvalidPolicyData() {
        List<String> invalid = List.of(
                VALID_POLICY + "unrecognizedField: true\n",
                VALID_POLICY.replace("maxRows: 5", "maxRows: 5\n  maxRows: 1"),
                VALID_POLICY.replace("maxRows: 5", "maxRows: '5'"),
                VALID_POLICY.replace("maxRows: 5", "maxRows: 0"),
                VALID_POLICY.replace("maxRows: 5", "maxRows: 100001"),
                VALID_POLICY.replace("capacity: 2", "capacity: 02"),
                VALID_POLICY.replace("[jail]", "&alias [jail]"),
                VALID_POLICY.replace("[jail]", "[absent]"),
                VALID_POLICY.replace("send_email: ALLOW", "send_email: AL0W"),
                VALID_POLICY.replace("maxRows: 5", "<<: {maxRows: 5}"),
                VALID_POLICY + "---\n{}\n"
        );
        for (String yaml : invalid) {
            assertThrows(IOException.class, () -> load(yaml), yaml);
        }
    }

    @Test
    void loadsBundledPolicyIndependentlyOfASidecarFile() {
        assertTrue(new FirewallEngine(PolicyConfig.defaults()).visible("query_db"));
    }

    private PolicyConfig load(String yaml) throws IOException {
        return PolicyConfig.load(Files.writeString(temp.resolve("policy.yaml"), yaml));
    }

    private static JsonNode path(String path) {
        return JSON.objectNode().put("path", path);
    }
}
