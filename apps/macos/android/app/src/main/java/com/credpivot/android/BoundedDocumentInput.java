package com.credpivot.android;

import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.util.function.BooleanSupplier;
import java.io.OutputStream;
import java.util.Arrays;

/** Copy only up to the caller's limit, without buffering the document in memory. */
final class BoundedDocumentInput {
    static final long DEFAULT_BYTES = 64L * 1024 * 1024;
    static final class TooLarge extends IOException {
        private static final long serialVersionUID = 1L;
    }
    static void copy(InputStream source, OutputStream destination, long limit) throws IOException {
        copy(source, destination, limit, () -> false);
    }
    private static void checkpoint(BooleanSupplier cancelled) throws InterruptedIOException {
        if (cancelled.getAsBoolean()) throw new InterruptedIOException("rehearsal cancelled");
    }
    static void copy(InputStream source, OutputStream destination, long limit, BooleanSupplier cancelled) throws IOException {
        if (limit <= 0) throw new IllegalArgumentException("invalid document limit");
        byte[] block = new byte[8192];
        long total = 0;
        try {
            for (;;) {
                checkpoint(cancelled);
                int count = source.read(block);
                checkpoint(cancelled);
                if (count == -1) break;
                if (count > limit - total) throw new TooLarge();
                destination.write(block, 0, count);
                total += count;
            }
        } finally {
            Arrays.fill(block, (byte) 0);
        }
    }
    private BoundedDocumentInput() {}
}
