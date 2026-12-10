package com.credpivot.android;

import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;

/** One absolute monotonic deadline, shared by connect, read and response validation. */
final class LookupDeadline {
    static <T> T await(Future<T> task, long deadline, LongSupplier now,
                       BooleanSupplier current, Runnable disconnect) throws Exception {
        try {
            for (;;) {
                if (!current.getAsBoolean()) throw new CancellationException();
                long left = deadline - now.getAsLong();
                if (left <= 0) throw new TimeoutException();
                try {
                    T result = task.get(Math.min(left, 100L), TimeUnit.MILLISECONDS);
                    if (!current.getAsBoolean()) throw new CancellationException();
                    if (now.getAsLong() >= deadline) throw new TimeoutException();
                    return result;
                } catch (TimeoutException expiredInterval) {
                    if (now.getAsLong() >= deadline) throw expiredInterval;
                } catch (ExecutionException failure) {
                    Throwable cause = failure.getCause();
                    if (cause instanceof Exception) throw (Exception) cause;
                    throw failure;
                }
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw interrupted;
        } finally {
            if (task.cancel(true)) disconnect.run();
        }
    }
    private LookupDeadline() {}
}
