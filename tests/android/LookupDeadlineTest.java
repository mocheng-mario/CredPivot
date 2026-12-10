package com.credpivot.android;

import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/** Deterministic deadline and lifecycle checks; no network or Android device. */
public final class LookupDeadlineTest {
    static final class Pending extends FutureTask<Boolean> {
        final AtomicLong clock;
        Pending(AtomicLong clock) { super(() -> true); this.clock = clock; }
        @Override public Boolean get(long time, TimeUnit unit) throws TimeoutException {
            clock.addAndGet(unit.toMillis(time));
            throw new TimeoutException();
        }
    }
    public static void main(String[] args) throws Exception {
        AtomicLong clock = new AtomicLong();
        AtomicInteger cleanup = new AtomicInteger();
        if (!LookupDeadline.await(CompletableFuture.completedFuture(true), 250, clock::get,
                () -> true, cleanup::incrementAndGet) || cleanup.get() != 0) throw new AssertionError();
        Pending slow = new Pending(clock);
        try { LookupDeadline.await(slow, 250, clock::get, () -> true, cleanup::incrementAndGet);
            throw new AssertionError("deadline missing"); } catch (TimeoutException expected) {}
        if (clock.get() != 250 || !slow.isCancelled() || cleanup.get() != 1) throw new AssertionError();
        Pending closed = new Pending(clock);
        try { LookupDeadline.await(closed, 2000, clock::get, () -> false, cleanup::incrementAndGet);
            throw new AssertionError("cancellation missing"); } catch (CancellationException expected) {}
        if (!closed.isCancelled() || cleanup.get() != 2) throw new AssertionError();
    }
}
