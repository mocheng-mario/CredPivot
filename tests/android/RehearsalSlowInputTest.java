package com.credpivot.android;

import java.io.*;
import java.nio.file.*;
import java.util.Arrays;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/** Standalone on a POSIX host with javac. Only synthetic input/canaries in a private temp folder. */
public final class RehearsalSlowInputTest {
    private static void require(boolean ok) { if (!ok) throw new AssertionError(); }
    private static void await(CountDownLatch latch) throws IOException {
        try { if (!latch.await(5,TimeUnit.SECONDS)) throw new IOException("test timeout"); }
        catch (InterruptedException e) { throw new IOException(e); }
    }
    private static final class Owner implements Closeable {
        final RandomAccessFile file; final AtomicBoolean closed = new AtomicBoolean();
        Owner(Path cache) throws IOException {
            Path empty = Files.createTempFile(cache,"empty-", ".stub");
            file = new RandomAccessFile(empty.toFile(),"rw");
            Files.delete(empty); // Mirror Android's unlink-before-any-byte contract.
            require(!Files.exists(empty));
        }
        public void close() throws IOException { closed.set(true); file.close(); }
    }
    private static final class Sink extends OutputStream {
        final Owner owner; final AtomicInteger written = new AtomicInteger();
        final AtomicBoolean closed = new AtomicBoolean();
        Sink(Owner owner) { this.owner=owner; }
        public void write(int b) throws IOException { write(new byte[]{(byte)b},0,1); }
        public void write(byte[] b,int off,int len) throws IOException {
            owner.file.write(b,off,len); written.addAndGet(len);
        }
        public void close() { closed.set(true); }
    }
    private static void noDataFile(Path dir) throws IOException {
        try (var entries=Files.list(dir)) { require(entries.count()==0); }
    }

    private static void slowAndCancelled(Path cache) throws Exception {
        var state=new RehearsalStreamState<Owner>(); var owner=new Owner(cache); var sink=new Sink(owner);
        state.attach(owner,sink);
        var blocked=new CountDownLatch(1); var unblock=new CountDownLatch(1);
        var input=new InputStream() {
            int reads; public int read() { throw new UnsupportedOperationException(); }
            public int read(byte[] b,int off,int len) throws IOException {
                if (++reads==1) { b[off]=1; return 1; }
                blocked.countDown(); await(unblock); b[off]=2; return 1;
            }
            public void close() { unblock.countDown(); }
        };
        ExecutorService background=Executors.newSingleThreadExecutor(),locks=Executors.newSingleThreadExecutor();
        try {
            var copy=background.submit(() -> {
                try { state.copy(input,sink,256L<<20); state.finish(unused -> {}); throw new AssertionError("stale success"); }
                catch (InterruptedIOException expected) { return true; }
            });
            await(blocked); require(sink.written.get()==1); noDataFile(cache);
            // The provider stays blocked while the independent lock path invalidates the transfer.
            require(locks.submit(state::invalidate).get(2,TimeUnit.SECONDS));
            require(!copy.isDone()); noDataFile(cache);
            state.close(() -> {
                // Reclaim the half-written anonymous file before waiting for provider cancellation.
                require(owner.closed.get() && sink.closed.get()); unblock.countDown();
            });
            require(copy.get(3,TimeUnit.SECONDS)); require(sink.written.get()==1);
            try { state.borrow(x -> x); throw new AssertionError("stale ticket"); }
            catch (InterruptedIOException expected) {}
            noDataFile(cache);
        } finally { unblock.countDown(); background.shutdownNow(); locks.shutdownNow(); }
    }

    private static void successfulAndFailed(Path cache) throws Exception {
        byte[] fake={1,2,3,4};
        var ready=new RehearsalStreamState<Owner>(); var owner=new Owner(cache); var sink=new Sink(owner);
        ready.attach(owner,sink); ready.copy(new ByteArrayInputStream(fake),sink,4);
        ready.finish(unused->{}); require(ready.borrow(x -> x)==owner);
        owner.file.seek(0); byte[] bytes=new byte[4]; owner.file.readFully(bytes); require(Arrays.equals(fake,bytes));
        ready.close(()->{}); noDataFile(cache);
        for (boolean tooLarge:new boolean[]{false,true}) {
            var bad=new RehearsalStreamState<Owner>(); owner=new Owner(cache); sink=new Sink(owner);
            bad.attach(owner,sink);
            var fault=new InputStream() {
                public int read() throws IOException { throw new IOException("synthetic failure"); }
            };
            try {
                bad.copy(tooLarge ? new ByteArrayInputStream(fake) : fault,sink,2);
                throw new AssertionError("failed input reported success");
            } catch (IOException expected) {} finally { bad.close(()->{}); }
            require(owner.closed.get() && sink.closed.get()); noDataFile(cache);
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length==2 && args[0].equals("abandon")) {
            var state=new RehearsalStreamState<Owner>(); var local=new Owner(Path.of(args[1])); var out=new Sink(local);
            state.attach(local,out); state.copy(new ByteArrayInputStream(new byte[8192]),out,16384);
            Runtime.getRuntime().halt(0); // Discard the process with the temporary descriptors still open.
        }
        Path root=Files.createTempDirectory("cp-slow-synthetic-"); Path cache=Files.createDirectory(root.resolve("cache"));
        Path original=root.resolve("original.ovb"); Files.write(original,new byte[]{8,9});
        try {
            slowAndCancelled(cache); successfulAndFailed(cache);
            var child=new ProcessBuilder(Path.of(System.getProperty("java.home"),"bin","java").toString(),
                "-XX:-UsePerfData","-cp",System.getProperty("java.class.path"),RehearsalSlowInputTest.class.getName(),
                "abandon",cache.toString()).start();
            require(child.waitFor(8,TimeUnit.SECONDS) && child.exitValue()==0);
            noDataFile(cache); require(Arrays.equals(Files.readAllBytes(original),new byte[]{8,9}));
        } finally { Files.delete(original); Files.delete(cache); Files.delete(root); }
        System.out.println("PASS: stalled provider, independent invalidation, stale result, half file, errors, normal read, process exit; source unchanged");
    }
}
