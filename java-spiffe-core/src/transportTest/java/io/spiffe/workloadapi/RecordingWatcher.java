package io.spiffe.workloadapi;

import io.grpc.Status;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class RecordingWatcher<T> implements Watcher<T> {

    private final CountDownLatch updated = new CountDownLatch(1);
    private final List<Throwable> errors = new CopyOnWriteArrayList<>();
    private final Consumer<T> onFirstUpdate;

    RecordingWatcher() {
        this(update -> { });
    }

    RecordingWatcher(Consumer<T> onFirstUpdate) {
        this.onFirstUpdate = onFirstUpdate;
    }

    @Override
    public void onUpdate(T update) {
        if (updated.getCount() > 0) {
            updated.countDown();
            onFirstUpdate.accept(update);
        }
    }

    @Override
    public void onError(Throwable error) {
        errors.add(error);
    }

    void awaitUpdate() throws InterruptedException {
        assertTrue(updated.await(5, TimeUnit.SECONDS), "no update received");
    }

    List<Throwable> errors() {
        return errors;
    }

    /**
     * Asserts that the watch reported exactly one terminal error, with a {@code CANCELLED} cause, waiting up to
     * 2 seconds for it and 300 ms more for any later one.
     */
    void assertOneCancelledError() throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
        while (errors.isEmpty() && System.nanoTime() - deadline < 0) {
            Thread.sleep(10);
        }
        Thread.sleep(300);
        assertEquals(1, errors.size(), "terminal errors: " + errors);
        assertEquals(Status.Code.CANCELLED, Status.fromThrowable(errors.get(0)).getCode(),
                "terminal error: " + errors.get(0));
    }
}
