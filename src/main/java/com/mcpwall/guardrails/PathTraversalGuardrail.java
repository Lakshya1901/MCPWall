package com.mcpwall.guardrails;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public final class PathTraversalGuardrail {
    private static final Set<String> SECRET_NAMES = Set.of("credentials", "secret", "secrets", "id_rsa", "id_dsa",
            "id_ecdsa", "id_ed25519");
    private static final Set<String> KEY_EXTENSIONS = Set.of("key", "pem", "p12", "pfx", "jks");

    private final List<Path> roots;

    public PathTraversalGuardrail(List<Path> roots) {
        this.roots = List.copyOf(roots);
    }

    public Path resolve(String raw) {
        if (roots.isEmpty() || raw.isBlank() || raw.length() > 4_096) {
            return null;
        }
        try {
            Path path = Path.of(raw);
            Path candidate = (path.isAbsolute() ? path : roots.getFirst().resolve(path)).normalize();
            for (Path part : path) {
                if (part.toString().equals("..")) {
                    return null;
                }
            }
            for (Path root : roots) {
                if (candidate.startsWith(root) && !candidate.equals(root)) {
                    return checkedPath(root, candidate);
                }
            }
        } catch (IOException | InvalidPathException | SecurityException e) {
            return null;
        }
        return null;
    }

    public boolean allowsRecorded(String canonical) {
        try {
            Path target = Path.of(canonical);
            if (!target.isAbsolute() || !target.equals(target.normalize())) {
                return false;
            }
            for (Path root : roots) {
                if (target.startsWith(root) && !target.equals(root)) {
                    for (Path part : root.relativize(target)) {
                        if (deniedName(part.toString())) {
                            return false;
                        }
                    }
                    return true;
                }
            }
        } catch (InvalidPathException e) {
            return false;
        }
        return false;
    }

    private static Path checkedPath(Path root, Path candidate) throws IOException {
        if (!root.equals(root.toRealPath()) || !Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
            return null;
        }
        Path relative = root.relativize(candidate);
        Path current = root;
        for (int index = 0; index < relative.getNameCount(); index++) {
            Path part = relative.getName(index);
            if (deniedName(part.toString())) {
                return null;
            }
            current = current.resolve(part);
            boolean last = index == relative.getNameCount() - 1;
            try {
                var attributes = Files.readAttributes(current, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (attributes.isSymbolicLink() || (last ? !attributes.isRegularFile() : !attributes.isDirectory())) {
                    return null;
                }
            } catch (NoSuchFileException e) {
                // Virtual tools may serve a named file whose parent exists in the jail.
                return last ? current : null;
            }
        }
        Path canonical = current.toRealPath();
        return canonical.startsWith(root) && root.relativize(canonical).equals(relative) ? canonical : null;
    }

    private static boolean deniedName(String name) {
        if (name.startsWith(".") || name.endsWith(".") || !name.equals(name.strip())
                || name.chars().anyMatch(c -> Character.isISOControl(c) || c == '\\' || c == ':')) {
            return true;
        }
        String lower = name.toLowerCase(Locale.ROOT);
        int firstDot = lower.indexOf('.');
        int lastDot = lower.lastIndexOf('.');
        String stem = firstDot == -1 ? lower : lower.substring(0, firstDot);
        return SECRET_NAMES.contains(stem) || (lastDot != -1 && KEY_EXTENSIONS.contains(lower.substring(lastDot + 1)));
    }
}
