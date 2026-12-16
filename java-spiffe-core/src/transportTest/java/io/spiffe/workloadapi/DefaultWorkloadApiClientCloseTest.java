package io.spiffe.workloadapi;

import io.grpc.ManagedChannel;
import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.exception.SocketEndpointAddressException;
import io.spiffe.workloadapi.DefaultWorkloadApiClient.ClientOptions;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * {@link DefaultWorkloadApiClient#close()} over a real Netty transport. Delaying the client's event loop makes
 * the stream cancellation that close() queues on it run late, as it does under load.
 */
class DefaultWorkloadApiClientCloseTest {

    // The bound documented on close(): 5 seconds for the channel to terminate, then 1 second after a forced shutdown
    private static final Duration CLOSE_BOUND = Duration.ofSeconds(6);
    private static final Duration EVENT_LOOP_DELAY = Duration.ofMillis(300);

    private final List<AutoCloseable> resources = new ArrayList<>();

    @AfterEach
    void cleanUp() throws Exception {
        Collections.reverse(resources);
        for (AutoCloseable resource : resources) {
            resource.close();
        }
    }

    static Stream<Arguments> transportsAndDelays() {
        return Stream.of(
                Arguments.of("tcp", false),
                Arguments.of("tcp", true),
                Arguments.of("unix", false),
                Arguments.of("unix", true));
    }

    @ParameterizedTest(name = "{displayName} [{0}, event loop delayed: {1}]")
    @MethodSource("transportsAndDelays")
    void close_cancelsEveryWatchAndTerminatesTheChannel(String scheme, boolean delayed) throws Exception {
        assumeTrue("tcp".equals(scheme) || ClientTransport.unixSupported(), "no native transport for unix sockets");
        WorkloadApiServer server = startServer(scheme);
        ClientTransport transport = registerTransport(server);
        RecordingExecutor executor = RecordingExecutor.cached();
        WorkloadApiClient client = newClient(server, executor);

        RecordingWatcher<X509Context> x509Context = new RecordingWatcher<>();
        RecordingWatcher<X509BundleSet> x509Bundles = new RecordingWatcher<>();
        RecordingWatcher<JwtBundleSet> jwtBundles = new RecordingWatcher<>();
        client.watchX509Context(x509Context);
        client.watchX509Bundles(x509Bundles);
        client.watchJwtBundles(jwtBundles);
        x509Context.awaitUpdate();
        x509Bundles.awaitUpdate();
        jwtBundles.awaitUpdate();
        server.awaitOpenStreams(3, Duration.ofSeconds(5));

        if (delayed) {
            transport.blockEventLoops(EVENT_LOOP_DELAY);
        }
        long elapsed = timeClose(client);

        assertTrue(elapsed < CLOSE_BOUND.toNanos(), "close() took " + Duration.ofNanos(elapsed));
        assertClosed(server, transport.onlyChannel());
        assertEquals(3, server.cancelledStreams());
        x509Context.assertOneCancelledError();
        x509Bundles.assertOneCancelledError();
        jwtBundles.assertOneCancelledError();
        assertEquals(Collections.emptyList(), executor.rejected());
        assertTrue(executor.isShutdown());
    }

    @Test
    void close_shutsTheChannelDownForcefullyWhenItDoesNotTerminateInTime() throws Exception {
        WorkloadApiServer server = startServer("tcp");
        ClientTransport transport = registerTransport(server);
        RecordingExecutor executor = RecordingExecutor.cached();
        WorkloadApiClient client = newClient(server, executor);
        RecordingWatcher<X509Context> watcher = new RecordingWatcher<>();
        client.watchX509Context(watcher);
        watcher.awaitUpdate();
        server.awaitOpenStreams(1, Duration.ofSeconds(5));

        // longer than the whole bound, so that neither the graceful nor the forced shutdown completes in time
        Duration block = CLOSE_BOUND.plusSeconds(1);
        transport.blockEventLoops(block);
        long blockedAt = System.nanoTime();
        long elapsed = timeClose(client);

        assertTrue(elapsed >= Duration.ofMillis(4900).toNanos(),
                "close() returned before the graceful shutdown timed out: " + Duration.ofNanos(elapsed));
        assertTrue(elapsed < CLOSE_BOUND.plusMillis(500).toNanos(), "close() took " + Duration.ofNanos(elapsed));
        assertTrue(executor.isShutdown());

        // The forced shutdown is queued behind the blocked event loop. Once that runs again, it ends the stream and
        // closes the connection, even if the cancellation was lost.
        Duration untilUnblocked = block.minusNanos(System.nanoTime() - blockedAt);
        assertTrue(server.awaitAllClosed(untilUnblocked.plusSeconds(2)),
                "open streams: " + server.openStreams() + ", open connections: " + server.openConnections());
        assertTrue(transport.onlyChannel().awaitTermination(5, TimeUnit.SECONDS), "channel not terminated");
        assertTrue(watcher.errors().size() <= 1, "terminal errors: " + watcher.errors());
    }

    @ParameterizedTest(name = "{displayName} [interrupted before close: {0}]")
    @ValueSource(booleans = {true, false})
    void close_keepsTheInterruptStatusAndCompletesTheShutdown(boolean interruptedBeforeClose) throws Exception {
        WorkloadApiServer server = startServer("tcp");
        ClientTransport transport = registerTransport(server);
        RecordingExecutor executor = RecordingExecutor.cached();
        WorkloadApiClient client = newClient(server, executor);
        RecordingWatcher<X509Context> watcher = new RecordingWatcher<>();
        client.watchX509Context(watcher);
        watcher.awaitUpdate();
        server.awaitOpenStreams(1, Duration.ofSeconds(5));

        AtomicBoolean interruptedAfterClose = new AtomicBoolean();
        AtomicReference<Throwable> closeError = new AtomicReference<>();
        Thread closer = new Thread(() -> {
            if (interruptedBeforeClose) {
                Thread.currentThread().interrupt();
            }
            try {
                client.close();
            } catch (Throwable e) {
                closeError.set(e);
            }
            interruptedAfterClose.set(Thread.currentThread().isInterrupted());
        });

        transport.blockEventLoops(Duration.ofMillis(500));
        closer.start();
        if (!interruptedBeforeClose) {
            awaitWaiting(closer);
            closer.interrupt();
        }
        closer.join(CLOSE_BOUND.plusSeconds(2).toMillis());

        assertFalse(closer.isAlive(), "close() didn't return");
        assertNull(closeError.get());
        assertTrue(interruptedAfterClose.get(), "interrupt status lost");
        assertTrue(executor.isShutdown());
        assertClosed(server, transport.onlyChannel());
        watcher.assertOneCancelledError();
        assertEquals(Collections.emptyList(), executor.rejected());
    }

    enum ExecutorKind {OWNED, SUPPLIED_SINGLE_THREAD, SUPPLIED_CACHED}

    @ParameterizedTest(name = "{displayName} [{0}]")
    @EnumSource(ExecutorKind.class)
    void close_fromAWatcherCallbackReturnsWithinTheBound(ExecutorKind executorKind) throws Exception {
        WorkloadApiServer server = startServer("tcp");
        ClientTransport transport = registerTransport(server);
        RecordingExecutor executor = executorKind == ExecutorKind.SUPPLIED_SINGLE_THREAD ? RecordingExecutor.singleThread()
                : executorKind == ExecutorKind.SUPPLIED_CACHED ? RecordingExecutor.cached()
                : null;
        WorkloadApiClient client = newClient(server, executor);

        AtomicLong closeNanos = new AtomicLong(-1);
        AtomicReference<Throwable> closeError = new AtomicReference<>();
        CountDownLatch closeReturned = new CountDownLatch(1);
        RecordingWatcher<X509Context> watcher = new RecordingWatcher<>(update -> {
            try {
                transport.blockEventLoops(EVENT_LOOP_DELAY);
                closeNanos.set(timeClose(client));
            } catch (Throwable e) {
                closeError.set(e);
            } finally {
                closeReturned.countDown();
            }
        });
        client.watchX509Context(watcher);

        assertTrue(closeReturned.await(CLOSE_BOUND.plusSeconds(4).toMillis(), TimeUnit.MILLISECONDS),
                "close() called from the callback didn't return");
        assertNull(closeError.get());
        assertTrue(closeNanos.get() < CLOSE_BOUND.toNanos(), "close() took " + Duration.ofNanos(closeNanos.get()));
        assertClosed(server, transport.onlyChannel());
        watcher.assertOneCancelledError();
        if (executor != null) {
            assertEquals(Collections.emptyList(), executor.rejected());
            assertTrue(executor.isShutdown());
        }
    }

    @Test
    void close_isIdempotentUnderConcurrentAndRepeatedCalls() throws Exception {
        WorkloadApiServer server = startServer("tcp");
        ClientTransport transport = registerTransport(server);
        RecordingExecutor executor = RecordingExecutor.cached();
        WorkloadApiClient client = newClient(server, executor);
        RecordingWatcher<X509Context> watcher = new RecordingWatcher<>();
        client.watchX509Context(watcher);
        watcher.awaitUpdate();
        server.awaitOpenStreams(1, Duration.ofSeconds(5));

        int callers = 8;
        ExecutorService closers = Executors.newFixedThreadPool(callers);
        resources.add(closers::shutdownNow);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Long>> durations = new ArrayList<>();
        for (int i = 0; i < callers; i++) {
            durations.add(closers.submit(() -> {
                start.await();
                return timeClose(client);
            }));
        }
        transport.blockEventLoops(EVENT_LOOP_DELAY);
        start.countDown();
        for (Future<Long> duration : durations) {
            long elapsed = duration.get(CLOSE_BOUND.plusSeconds(2).toMillis(), TimeUnit.MILLISECONDS);
            assertTrue(elapsed < CLOSE_BOUND.toNanos(), "close() took " + Duration.ofNanos(elapsed));
        }
        client.close();

        assertClosed(server, transport.onlyChannel());
        assertEquals(1, server.cancelledStreams());
        watcher.assertOneCancelledError();
        assertEquals(Collections.emptyList(), executor.rejected());
        assertTrue(executor.isShutdown());
    }

    @Test
    void watch_whileAnotherThreadWaitsInClose_failsWithoutWaiting() throws Exception {
        WorkloadApiServer server = startServer("tcp");
        ClientTransport transport = registerTransport(server);
        WorkloadApiClient client = newClient(server, RecordingExecutor.cached());
        RecordingWatcher<X509Context> watcher = new RecordingWatcher<>();
        client.watchX509Context(watcher);
        watcher.awaitUpdate();

        transport.blockEventLoops(Duration.ofSeconds(1));
        Thread closer = new Thread(() -> {
            try {
                client.close();
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        });
        closer.start();
        awaitWaiting(closer);

        long start = System.nanoTime();
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> client.watchX509Context(new RecordingWatcher<>()));
        long elapsed = System.nanoTime() - start;

        assertEquals("Cannot register watch on closed Workload API client", e.getMessage());
        assertTrue(elapsed < Duration.ofMillis(500).toNanos(), "watch blocked for " + Duration.ofNanos(elapsed));
        closer.join(CLOSE_BOUND.plusSeconds(2).toMillis());
        assertFalse(closer.isAlive(), "close() didn't return");
        assertClosed(server, transport.onlyChannel());
    }

    private static long timeClose(WorkloadApiClient client) throws IOException {
        long start = System.nanoTime();
        client.close();
        return System.nanoTime() - start;
    }

    // The server sees every stream end and the connection close within 2 seconds, and the channel terminates.
    private static void assertClosed(WorkloadApiServer server, ManagedChannel channel) throws InterruptedException {
        assertTrue(server.awaitAllClosed(Duration.ofSeconds(2)),
                "open streams: " + server.openStreams() + ", open connections: " + server.openConnections());
        assertTrue(channel.awaitTermination(5, TimeUnit.SECONDS), "channel not terminated");
    }

    private static void awaitWaiting(Thread thread) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
        while (thread.isAlive() && thread.getState() != Thread.State.TIMED_WAITING
                && thread.getState() != Thread.State.WAITING && System.nanoTime() - deadline < 0) {
            Thread.sleep(5);
        }
    }

    private WorkloadApiServer startServer(String scheme) throws IOException {
        WorkloadApiServer server = WorkloadApiServer.start(scheme);
        resources.add(server);
        return server;
    }

    private ClientTransport registerTransport(WorkloadApiServer server) {
        ClientTransport transport = new ClientTransport();
        TestChannelProvider.register(server.address(), transport);
        resources.add(() -> {
            TestChannelProvider.unregister(server.address());
            transport.close();
        });
        return transport;
    }

    private WorkloadApiClient newClient(WorkloadApiServer server, ExecutorService executor)
            throws SocketEndpointAddressException {
        WorkloadApiClient client = DefaultWorkloadApiClient.newClient(ClientOptions.builder()
                .spiffeSocketPath(server.address().toString())
                .executorService(executor)
                .build());
        resources.add(client);
        return client;
    }
}
