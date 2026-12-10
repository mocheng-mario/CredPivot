package com.credpivot.android;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.util.function.Consumer;
import java.util.function.Function;

/** Owner of exactly one picker-to-agent transfer. No monitor is held across a provider read/close. */
final class RehearsalStreamState<T extends Closeable> {
    private volatile boolean cancelled;
    private boolean ready;
    private T storage;
    private OutputStream output;
    private InputStream source;

    void checkCurrent() throws InterruptedIOException {
        if (cancelled) throw new InterruptedIOException("rehearsal cancelled");
    }

    synchronized boolean invalidate() {
        boolean wasActive = !cancelled;
        cancelled = true;
        return wasActive;
    }

    synchronized void attach(T owner, OutputStream writer) throws IOException {
        checkCurrent();
        if (storage != null) throw new IOException("duplicate rehearsal input");
        storage = owner; output = writer;
    }

    void copy(InputStream in, OutputStream out, long limit) throws IOException {
        synchronized (this) { checkCurrent(); source = in; }
        try { BoundedDocumentInput.copy(in, out, limit, () -> cancelled); }
        finally { synchronized (this) { if (source == in) source = null; } }
    }

    synchronized void finish(Consumer<T> rewind) throws IOException {
        checkCurrent();
        if (storage == null) throw new IOException("missing rehearsal input");
        rewind.accept(storage); ready = true;
    }

    synchronized void writerClosed(OutputStream writer) {
        if (output == writer) output = null;
    }

    synchronized <R> R borrow(Function<T,R> duplicate) throws IOException {
        checkCurrent();
        if (!ready || storage == null) throw new IOException("rehearsal input not ready");
        return duplicate.apply(storage);
    }

    void close(Runnable cancelProvider) throws IOException {
        T local; OutputStream sink; InputStream external;
        synchronized (this) {
            cancelled = true; ready = false;
            local = storage; sink = output; external = source;
            storage = null; output = null; source = null;
        }
        // Reclaim local anonymous storage before a slow/blocked external provider can delay close.
        try { if (local != null) local.close(); } finally {
            try { if (sink != null) sink.close(); } finally {
                try { cancelProvider.run(); } finally { if (external != null) external.close(); }
            }
        }
    }
}
