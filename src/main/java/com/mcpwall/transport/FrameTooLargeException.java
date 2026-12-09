package com.mcpwall.transport;

import java.io.IOException;

final class FrameTooLargeException extends IOException {
    FrameTooLargeException() {
        super("JSON-RPC frame exceeds byte limit");
    }
}
