package com.credpivot.android;

import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;

/** Cancellable SAF write; never hold a monitor while entering a potentially remote provider. */
final class DocumentExport {
    private volatile boolean cancelled;
    private OutputStream active;

    boolean isCancelled() { return cancelled; }
    void invalidate() { cancelled = true; }
    void checkCurrent() throws InterruptedIOException {
        if (cancelled) throw new InterruptedIOException("document export cancelled");
    }
    private synchronized boolean attach(OutputStream output) {
        if (cancelled) return false;
        active = output;
        return true;
    }
    private synchronized OutputStream take() {
        OutputStream out = active;
        active = null;
        return out;
    }
    void closeActive() throws IOException {
        OutputStream out = take();
        if (out != null) out.close();
    }
    // Takes ownership of an already-open output even if cancellation raced with open.
    void copy(InputStream input, OutputStream output) throws IOException {
        if (!attach(output)) {
            output.close();
            throw new InterruptedIOException("document export cancelled");
        }
        try {
            BoundedDocumentInput.copy(input, output, Long.MAX_VALUE, this::isCancelled);
        } finally {
            closeActive();
        }
        checkCurrent();
    }
}
