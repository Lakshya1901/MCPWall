package com.mcpwall.guardrails;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class PathTraversalGuardrailTest {
    @TempDir
    Path workspace;

    private Path root;
    private PathTraversalGuardrail guard;

    @BeforeEach
    void configureRoot() throws IOException {
        root = Files.createDirectory(workspace.resolve("files")).toRealPath();
        guard = new PathTraversalGuardrail(List.of(root));
    }

    @Test
    void canonicalizesAFileAndPermitsAVirtualLeafInAnExistingDirectory() throws IOException {
        Path existing = Files.writeString(root.resolve("sample.txt"), "fixture");
        assertEquals(existing, guard.resolve("./sample.txt"));
        assertEquals(existing, guard.resolve(existing.toString()));
        assertEquals(root.resolve("notes.txt"), guard.resolve("notes.txt"));
        assertNull(guard.resolve("missing/notes.txt"));
        assertNull(guard.resolve("."));
    }

    @Test
    void blocksSiblingDirectoriesDotfilesAndConventionalSecretNames() throws IOException {
        Path outside = Files.createDirectory(workspace.resolve("files-sibling")).toRealPath();
        assertNull(guard.resolve(outside.resolve("sample.txt").toString()));
        assertNull(guard.resolve("../files-sibling/sample.txt"));
        assertNull(guard.resolve("child/../sample.txt"));
        assertNull(guard.resolve(".env"));
        assertNull(guard.resolve(".private/sample.txt"));
        assertNull(guard.resolve("credentials.JSON"));
        assertNull(guard.resolve("host.PEM"));
        assertNull(guard.resolve("bad\u0000name"));
    }

    @Test
    void rejectsLinksToInternalExternalAndMissingTargets() throws IOException {
        Path external = Files.createDirectory(workspace.resolve("external"));
        Path secret = Files.writeString(root.resolve(".hidden"), "fixture");
        Files.createSymbolicLink(root.resolve("linked-directory"), external);
        Files.createSymbolicLink(root.resolve("linked-file"), secret);
        Files.createSymbolicLink(root.resolve("broken-link"), root.resolve("absent.txt"));
        assertNull(guard.resolve("linked-directory/a.txt"));
        assertNull(guard.resolve("linked-file"));
        assertNull(guard.resolve("broken-link"));
    }

    @Test
    void checksAdditionalRootsForAbsolutePaths() throws IOException {
        Path second = Files.createDirectory(workspace.resolve("other")).toRealPath();
        var multiRoot = new PathTraversalGuardrail(List.of(root, second));
        assertEquals(root.resolve("sample.txt"), multiRoot.resolve("sample.txt"));
        assertEquals(second.resolve("sample.txt"), multiRoot.resolve(second.resolve("sample.txt").toString()));
    }
}
