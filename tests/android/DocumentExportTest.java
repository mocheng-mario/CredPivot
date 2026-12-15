package com.credpivot.android;

import java.io.*;
import java.util.Arrays;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

/** Synthetic providers only. A blocked Binder-style write/close must not own the vault queue. */
public final class DocumentExportTest {
    private static void require(boolean ok) { if (!ok) throw new AssertionError(); }
    private static void await(CountDownLatch latch) throws IOException {
        try { if (!latch.await(20, TimeUnit.SECONDS)) throw new IOException("test latch timed out"); }
        catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new IOException(e); }
    }
    private static final class Sink extends ByteArrayOutputStream {
        int closes;
        @Override public void close() { closes++; }
    }
    private static void basic() throws IOException {
        byte[] sample = new byte[16497];
        for (int i = 0; i < sample.length; ++i) sample[i] = (byte)i;
        DocumentExport normal = new DocumentExport(); Sink sink = new Sink();
        normal.copy(new ByteArrayInputStream(sample), sink);
        require(Arrays.equals(sample, sink.toByteArray()) && sink.closes == 1);
        normal.closeActive(); require(sink.closes == 1);

        DocumentExport retired = new DocumentExport(); retired.invalidate(); sink = new Sink();
        try { retired.copy(new ByteArrayInputStream(sample), sink); throw new AssertionError("stale open"); }
        catch (InterruptedIOException expected) { require(sink.size() == 0 && sink.closes == 1); }

        AtomicInteger closes = new AtomicInteger();
        OutputStream failing = new OutputStream() {
            public void write(int b) throws IOException { throw new IOException("synthetic write failure"); }
            public void close() { closes.incrementAndGet(); }
        };
        try { new DocumentExport().copy(new ByteArrayInputStream(sample), failing); throw new AssertionError(); }
        catch (IOException normalFailure) { require(closes.get() == 1); }
    }
    private static void slow(boolean hostLockProbe) throws Exception {
        byte[] sample = new byte[25000];
        CountDownLatch writing = new CountDownLatch(1), closing = new CountDownLatch(1), release = new CountDownLatch(1);
        AtomicInteger writes = new AtomicInteger(), closes = new AtomicInteger();
        OutputStream stalled = new OutputStream() {
            public void write(int b) { throw new AssertionError("expected block writes"); }
            public void write(byte[] b, int off, int len) throws IOException {
                writes.incrementAndGet(); writing.countDown(); await(release);
            }
            public void close() throws IOException { closes.incrementAndGet(); closing.countDown(); await(release); }
        };
        ExecutorService provider = Executors.newSingleThreadExecutor(), closer = Executors.newSingleThreadExecutor(),
            owner = Executors.newSingleThreadExecutor();
        DocumentExport state = new DocumentExport();
        try {
            Future<?> copied = provider.submit(() -> {
                try { state.copy(new ByteArrayInputStream(sample), stalled); throw new AssertionError("late success"); }
                catch (InterruptedIOException expected) { return null; }
            });
            await(writing);
            state.invalidate(); // Synchronous revocation, no external calls.
            Future<?> closed = closer.submit(() -> { state.closeActive(); return null; });
            await(closing);
            Future<?> locked = owner.submit(() -> {
                if (hostLockProbe) {
                    System.out.println("EXPORT_STALLED"); System.out.flush();
                    require("VAULT_LOCK_VERIFIED".equals(new BufferedReader(new InputStreamReader(System.in)).readLine()));
                }
                require(state.isCancelled() && !copied.isDone() && !closed.isDone());
                return null;
            });
            locked.get(12, TimeUnit.SECONDS);
            release.countDown(); copied.get(5, TimeUnit.SECONDS); closed.get(5, TimeUnit.SECONDS);
            require(writes.get() == 1 && closes.get() == 1);
        } finally {
            release.countDown(); provider.shutdownNow(); closer.shutdownNow(); owner.shutdownNow();
        }
    }
    public static void main(String[] args) throws Exception {
        basic(); slow(args.length == 1 && "--host-lock-probe".equals(args[0]));
        System.out.println("DocumentExportTest PASS: complete, failed, cancelled and stalled destinations");
    }
}
