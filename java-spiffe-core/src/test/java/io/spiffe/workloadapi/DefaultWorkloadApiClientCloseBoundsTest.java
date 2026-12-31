package io.spiffe.workloadapi;

import io.grpc.CallOptions;
import io.grpc.ClientCall;
import io.grpc.ManagedChannel;
import io.grpc.MethodDescriptor;
import io.spiffe.workloadapi.grpc.SpiffeWorkloadAPIGrpc;
import io.spiffe.workloadapi.internal.ManagedChannelWrapper;
import io.spiffe.workloadapi.retry.ExponentialBackoffPolicy;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The waits of {@link DefaultWorkloadApiClient#close()}, against a channel whose termination the test scripts. The
 * transport tests run close() over a real channel.
 */
class DefaultWorkloadApiClientCloseBoundsTest {

    // The bound documented on close(): 5 seconds, then 1 second after the forced shutdown
    private static final long CLOSE_BOUND_MILLIS = 6000;

    @Test
    void close_returnsWithinTheBound_whenAnInterruptArrivesDuringEveryWait() throws Exception {
        AtomicBoolean interrupting = new AtomicBoolean(true);
        ScriptedChannel channel = new ScriptedChannel((ch, timeoutNanos) -> {
            if (interrupting.get()) {
                Thread.currentThread().interrupt();
            }
            // Like ManagedChannelImpl: a pending interrupt throws at once, whatever the timeout.
            if (Thread.interrupted()) {
                throw new InterruptedException();
            }
            return false;
        });
        DefaultWorkloadApiClient client = newClient(channel);

        AtomicBoolean interruptedAfterClose = new AtomicBoolean();
        AtomicReference<Throwable> closeError = new AtomicReference<>();
        Thread closer = new Thread(() -> {
            try {
                client.close();
            } catch (Throwable e) {
                closeError.set(e);
            }
            interruptedAfterClose.set(Thread.currentThread().isInterrupted());
        });
        closer.setDaemon(true);
        closer.start();
        closer.join(CLOSE_BOUND_MILLIS + 2000);
        boolean returnedWithinBound = !closer.isAlive();
        // Lets a close() stuck in its wait loop end, so the thread doesn't outlive the test.
        interrupting.set(false);
        closer.join(5000);

        assertTrue(returnedWithinBound, "close() didn't return within the bound");
        assertNull(closeError.get(), "close() threw");
        assertTrue(interruptedAfterClose.get(), "interrupt status lost");
        assertTrue(channel.events.contains("shutdownNow"), "events: " + channel.events);
    }

    @Test
    void close_waitsForTheChannelAfterTheForcedShutdown() throws Exception {
        CountDownLatch forcedWaitStarted = new CountDownLatch(1);
        CountDownLatch terminate = new CountDownLatch(1);
        ScriptedChannel channel = new ScriptedChannel((ch, timeoutNanos) -> {
            if (!ch.events.contains("shutdownNow")) {
                // the graceful wait times out
                return false;
            }
            forcedWaitStarted.countDown();
            terminate.await();
            ch.terminated = true;
            return true;
        });
        DefaultWorkloadApiClient client = newClient(channel);

        AtomicReference<Throwable> closeError = new AtomicReference<>();
        Thread closer = new Thread(() -> {
            try {
                client.close();
            } catch (Throwable e) {
                closeError.set(e);
            }
        });
        closer.setDaemon(true);
        closer.start();

        boolean forcedWait = forcedWaitStarted.await(5, TimeUnit.SECONDS);
        boolean closingDuringForcedWait = closer.isAlive();
        terminate.countDown();
        closer.join(5000);

        assertTrue(forcedWait, "close() didn't wait after the forced shutdown; events: " + channel.events);
        assertTrue(closingDuringForcedWait, "close() returned during the forced wait");
        assertFalse(closer.isAlive(), "close() didn't return once the channel terminated");
        assertNull(closeError.get(), "close() threw");
        assertEquals(Arrays.asList("shutdown", "awaitTermination", "shutdownNow", "awaitTermination"),
                channel.events);
    }

    @Test
    void close_keepsTheInterruptStatus_whenItInterruptsALogHandler() throws Exception {
        DefaultWorkloadApiClient client = newClient(new ScriptedChannel((ch, timeoutNanos) -> true));
        AtomicBoolean interruptedAfterClose = new AtomicBoolean();
        AtomicReference<Throwable> closeError = new AtomicReference<>();
        Thread closer = new Thread(() -> {
            Thread.currentThread().interrupt();
            try {
                client.close();
            } catch (Throwable e) {
                closeError.set(e);
            }
            interruptedAfterClose.set(Thread.currentThread().isInterrupted());
        });
        closer.setDaemon(true);

        AtomicBoolean handlerInterrupted = new AtomicBoolean();
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                if (Thread.currentThread() != closer) {
                    return;
                }
                try {
                    // Like a handler that waits for space in a queue: throws and clears the interrupt status.
                    new CountDownLatch(1).await();
                } catch (InterruptedException e) {
                    handlerInterrupted.set(true);
                    throw ThrowingLogging.<RuntimeException>unchecked(e);
                }
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        Logger logger = Logger.getLogger(DefaultWorkloadApiClient.class.getName());
        Level previousLevel = logger.getLevel();
        // Only the last log call of close(), so that nothing after it can set the status again.
        logger.setLevel(Level.INFO);
        logger.addHandler(handler);
        try {
            closer.start();
            closer.join(5000);
        } finally {
            logger.removeHandler(handler);
            logger.setLevel(previousLevel);
        }

        assertFalse(closer.isAlive(), "close() didn't return");
        assertNull(closeError.get(), "close() threw");
        assertTrue(handlerInterrupted.get(), "the handler wasn't interrupted");
        assertTrue(interruptedAfterClose.get(), "interrupt status lost");
    }

    private static DefaultWorkloadApiClient newClient(ScriptedChannel channel) {
        return new DefaultWorkloadApiClient(
                SpiffeWorkloadAPIGrpc.newStub(channel),
                SpiffeWorkloadAPIGrpc.newBlockingStub(channel),
                new ManagedChannelWrapper(channel),
                ExponentialBackoffPolicy.DEFAULT);
    }

    private interface Await {
        boolean await(ScriptedChannel channel, long timeoutNanos) throws InterruptedException;
    }

    // A channel without a transport, which close() only shuts down and waits for.
    private static final class ScriptedChannel extends ManagedChannel {
        final List<String> events = new CopyOnWriteArrayList<>();
        private final Await await;
        volatile boolean shutdown;
        volatile boolean terminated;

        ScriptedChannel(Await await) {
            this.await = await;
        }

        @Override
        public ManagedChannel shutdown() {
            events.add("shutdown");
            shutdown = true;
            return this;
        }

        @Override
        public ManagedChannel shutdownNow() {
            events.add("shutdownNow");
            shutdown = true;
            return this;
        }

        @Override
        public boolean isShutdown() {
            return shutdown;
        }

        @Override
        public boolean isTerminated() {
            return terminated;
        }

        @Override
        public boolean awaitTermination(long timeout, TimeUnit unit) throws InterruptedException {
            if (events.isEmpty() || !"awaitTermination".equals(events.get(events.size() - 1))) {
                events.add("awaitTermination");
            }
            return await.await(this, unit.toNanos(timeout));
        }

        @Override
        public <RequestT, ResponseT> ClientCall<RequestT, ResponseT> newCall(
                MethodDescriptor<RequestT, ResponseT> methodDescriptor, CallOptions callOptions) {
            throw new UnsupportedOperationException();
        }

        @Override
        public String authority() {
            return "scripted";
        }
    }
}
