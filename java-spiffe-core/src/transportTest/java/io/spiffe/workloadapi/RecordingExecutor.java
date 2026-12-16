package io.spiffe.workloadapi;

import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * A caller-supplied executor that records the tasks it rejects, then rejects them as the default policy does.
 */
final class RecordingExecutor extends ThreadPoolExecutor {

    private final List<Runnable> rejected;

    private RecordingExecutor(int core, int max, BlockingQueue<Runnable> queue,
                              List<Runnable> rejected) {
        super(core, max, 60, TimeUnit.SECONDS, queue, (task, executor) -> {
            rejected.add(task);
            throw new RejectedExecutionException("rejected " + task);
        });
        this.rejected = rejected;
    }

    /** Like {@code Executors.newCachedThreadPool()}. */
    static RecordingExecutor cached() {
        return new RecordingExecutor(0, Integer.MAX_VALUE, new SynchronousQueue<>(), new CopyOnWriteArrayList<>());
    }

    /** Like {@code Executors.newSingleThreadExecutor()}. */
    static RecordingExecutor singleThread() {
        return new RecordingExecutor(1, 1, new LinkedBlockingQueue<>(), new CopyOnWriteArrayList<>());
    }

    List<Runnable> rejected() {
        return rejected;
    }
}
