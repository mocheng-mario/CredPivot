package com.credpivot.android;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;

/** Copy only up to the caller's limit, without buffering the document in memory. */
final class BoundedDocumentInput {
    static final long DEFAULT_BYTES = 64L * 1024 * 1024;
    static final class TooLarge extends IOException {
        private static final long serialVersionUID = 1L;
    }
    static void copy(InputStream source, OutputStream destination, long limit) throws IOException {
        if (limit <= 0) throw new IllegalArgumentException("invalid document limit");
        byte[] block = new byte[8192];
        long total = 0;
        try {
            for (int count; (count = source.read(block)) != -1;) {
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
