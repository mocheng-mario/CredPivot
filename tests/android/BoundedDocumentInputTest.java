package com.credpivot.android;

import java.io.InputStream;
import java.io.OutputStream;

/** Standalone regression; no Android SDK, JUnit, large files or real vault needed. */
public final class BoundedDocumentInputTest {
    private static InputStream ofSize(long bytes) {
        return new InputStream() {
            long remaining = bytes;
            public int read() { if (remaining == 0) return -1; remaining--; return 0; }
            public int read(byte[] b, int o, int n) {
                if (remaining == 0) return -1;
                int length = (int) Math.min(n, remaining);
                remaining -= length;
                return length;
            }
        };
    }
    private static long copied(long size, long limit) throws Exception {
        long[] total = {0};
        OutputStream sink = new OutputStream() {
            public void write(int b) { total[0]++; }
            public void write(byte[] b, int off, int len) { total[0] += len; }
        };
        BoundedDocumentInput.copy(ofSize(size), sink, limit);
        return total[0];
    }
    public static void main(String[] args) throws Exception {
        long ordinary = BoundedDocumentInput.DEFAULT_BYTES, ovb = 256L * 1024 * 1024;
        if (copied(ordinary + 1, ovb) != ordinary + 1 || copied(ovb, ovb) != ovb) throw new AssertionError();
        for (long cap : new long[]{ordinary, ovb}) {
            try { copied(cap + 1, cap); throw new AssertionError("accepted oversized document"); }
            catch (BoundedDocumentInput.TooLarge expected) {}
        }
    }
}
