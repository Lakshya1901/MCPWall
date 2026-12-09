package com.mcpwall.transport;

import com.mcpwall.protocol.RpcWire;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

final class Ndjson {
    private Ndjson() {}

    static byte[] read(InputStream input) throws IOException {
        ByteArrayOutputStream frame = new ByteArrayOutputStream();
        int character = input.read();
        if (character == -1) {
            return null;
        }
        while (character != '\n' && character != -1) {
            if (frame.size() == RpcWire.MAX_FRAME_BYTES) {
                throw new FrameTooLargeException();
            }
            frame.write(character);
            character = input.read();
        }
        return frame.toByteArray();
    }

    static void write(OutputStream output, byte[] frame) throws IOException {
        output.write(frame);
        output.write('\n');
        output.flush();
    }
}
