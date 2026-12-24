package io.spiffe.workloadapi;

import io.grpc.Status;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.workloadapi.DefaultWorkloadApiClient.ClientOptions;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.Closeable;
import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Closing the built-in sources over a real Netty transport.
 */
class SourceCloseTest {

    private static final Duration INIT_TIMEOUT = Duration.ofSeconds(10);
    // The bound documented on DefaultWorkloadApiClient.close()
    private static final Duration CLOSE_BOUND = Duration.ofSeconds(6);

    enum SourceKind {
        X509(DefaultX509Source.class),
        JWT(DefaultJwtSource.class),
        CACHED_JWT(CachedJwtSource.class);

        final Class<?> sourceClass;

        SourceKind(Class<?> sourceClass) {
            this.sourceClass = sourceClass;
        }

        // A getter that checks whether the source is closed before anything else.
        void readBundle(Closeable source) throws Exception {
            TrustDomain trustDomain = TrustDomain.parse("example.org");
            switch (this) {
                case X509:
                    ((DefaultX509Source) source).getBundleForTrustDomain(trustDomain);
                    break;
                case JWT:
                    ((DefaultJwtSource) source).getBundleForTrustDomain(trustDomain);
                    break;
                default:
                    ((CachedJwtSource) source).getBundleForTrustDomain(trustDomain);
            }
        }

        Closeable newSource(String socketPath, WorkloadApiClient client) throws Exception {
            switch (this) {
                case X509:
                    return DefaultX509Source.newSource(DefaultX509Source.X509SourceOptions.builder()
                            .spiffeSocketPath(socketPath).workloadApiClient(client).initTimeout(INIT_TIMEOUT).build());
                case JWT:
                    return DefaultJwtSource.newSource(JwtSourceOptions.builder()
                            .spiffeSocketPath(socketPath).workloadApiClient(client).initTimeout(INIT_TIMEOUT).build());
                default:
                    return CachedJwtSource.newSource(JwtSourceOptions.builder()
                            .spiffeSocketPath(socketPath).workloadApiClient(client).initTimeout(INIT_TIMEOUT).build());
            }
        }
    }

    private final List<AutoCloseable> resources = new ArrayList<>();
    private final List<Throwable> workerErrors = new CopyOnWriteArrayList<>();

    @AfterEach
    void cleanUp() throws Exception {
        Collections.reverse(resources);
        for (AutoCloseable resource : resources) {
            resource.close();
        }
        assertNoWorkerErrors();
    }

    private void assertNoWorkerErrors() {
        assertEquals(Collections.emptyList(), workerErrors, "exceptions on worker threads");
    }

    static Stream<Arguments> sourcesAndDelays() {
        return Stream.of(SourceKind.values())
                .flatMap(kind -> Stream.of(Arguments.of(kind, false), Arguments.of(kind, true)));
    }

    @ParameterizedTest(name = "{displayName} [{0}, event loop delayed: {1}]")
    @MethodSource("sourcesAndDelays")
    void close_ownedClient_endsTheStreamAndReportsTheCancellationBelowSevere(SourceKind kind, boolean delayed)
            throws Exception {
        WorkloadApiServer server = startServer();
        ClientTransport transport = registerTransport(server);
        LogRecorder log = recordLog(kind);

        Closeable source = kind.newSource(server.address().toString(), null);
        resources.add(source);
        server.awaitOpenStreams(1, Duration.ofSeconds(5));

        if (delayed) {
            transport.blockEventLoops(Duration.ofMillis(300));
        }
        source.close();

        assertClosed(server, transport);
        log.assertOneCancellationBelowSevere();
    }

    @ParameterizedTest(name = "{displayName} [{0}]")
    @EnumSource(SourceKind.class)
    void close_suppliedClient_leavesTheStreamToTheCallerWhoseCloseEndsIt(SourceKind kind) throws Exception {
        WorkloadApiServer server = startServer();
        ClientTransport transport = registerTransport(server);
        LogRecorder log = recordLog(kind);
        RecordingExecutor executor = RecordingExecutor.cached();
        WorkloadApiClient client = DefaultWorkloadApiClient.newClient(ClientOptions.builder()
                .spiffeSocketPath(server.address().toString())
                .executorService(executor)
                .build());
        resources.add(client);

        Closeable source = kind.newSource(null, client);
        server.awaitOpenStreams(1, Duration.ofSeconds(5));
        source.close();
        Thread.sleep(300);
        assertEquals(1, server.openStreams(), "the supplied client's watch stays open until the caller closes it");

        transport.blockEventLoops(Duration.ofMillis(300));
        client.close();

        assertClosed(server, transport);
        log.assertOneCancellationBelowSevere();
        assertEquals(Collections.emptyList(), executor.rejected());
    }

    // While close() waits for the owned client's channel, the source's lock is free: a getter fails at once and a
    // second close() returns at once, instead of blocking until the first close() returns.
    @ParameterizedTest(name = "{displayName} [{0}]")
    @EnumSource(SourceKind.class)
    void gettersAndClose_whileCloseWaitsForTheClient_returnWithoutBlocking(SourceKind kind) throws Exception {
        WorkloadApiServer server = startServer();
        ClientTransport transport = registerTransport(server);
        LogRecorder log = recordLog(kind);
        Closeable source = kind.newSource(server.address().toString(), null);
        resources.add(source);
        server.awaitOpenStreams(1, Duration.ofSeconds(5));

        // The first close() waits for the channel until the event loop runs again.
        transport.blockEventLoops(Duration.ofSeconds(2));
        Thread closer = start(() -> {
            source.close();
            return null;
        });
        awaitWaiting(closer);

        AtomicReference<Throwable> getterError = new AtomicReference<>();
        Thread getter = start(() -> {
            try {
                kind.readBundle(source);
            } catch (Throwable e) {
                getterError.set(e);
            }
            return null;
        });
        assertFinishesWithoutBlocking(getter, closer, "getter");
        assertTrue(getterError.get() instanceof IllegalStateException, "getter error: " + getterError.get());

        Thread secondCloser = start(() -> {
            source.close();
            return null;
        });
        assertFinishesWithoutBlocking(secondCloser, closer, "second close()");

        closer.join(TimeUnit.SECONDS.toMillis(10));
        assertFalse(closer.isAlive(), "first close() didn't return");
        assertNoWorkerErrors();
        assertClosed(server, transport);
        log.assertOneCancellationBelowSevere();
    }

    // A JWT-SVID lookup that passed the closed check before close() and then finds its cache entry stale must not
    // fetch once close() has begun, and doesn't hold up a getter or another close().
    @Test
    void cachedJwtSource_staleLookupResumedDuringClose_failsWithoutFetching() throws Exception {
        WorkloadApiServer server = startServer();
        ClientTransport transport = registerTransport(server);
        LogRecorder log = recordLog(SourceKind.CACHED_JWT);
        CachedJwtSource source = (CachedJwtSource) SourceKind.CACHED_JWT.newSource(server.address().toString(), null);
        resources.add(source);
        server.awaitOpenStreams(1, Duration.ofSeconds(5));
        source.fetchJwtSvid("audience");
        int fetches = server.jwtSvidRequests();

        // The lookup pauses on the clock after its closed check, then sees its entry a year later, stale.
        CountDownLatch lookupPaused = new CountDownLatch(1);
        CountDownLatch resumeLookup = new CountDownLatch(1);
        resources.add(resumeLookup::countDown);
        source.setClock(new PausingClock(lookupPaused, resumeLookup));
        // A fetch that reaches the server isn't answered, so the lookup would hang instead of failing.
        CountDownLatch releaseFetches = new CountDownLatch(1);
        resources.add(releaseFetches::countDown);
        server.holdJwtSvidRequests(releaseFetches);

        AtomicReference<Throwable> lookupError = new AtomicReference<>();
        Thread lookup = start(() -> {
            try {
                source.fetchJwtSvid("audience");
            } catch (Throwable e) {
                lookupError.set(e);
            }
            return null;
        });
        assertTrue(lookupPaused.await(5, TimeUnit.SECONDS), "lookup didn't reach the clock");

        // close() marks the source closed, then its client's shutdown is held.
        CountDownLatch closeHeld = new CountDownLatch(1);
        CountDownLatch releaseClose = new CountDownLatch(1);
        resources.add(releaseClose::countDown);
        transport.holdChannelClose(closeHeld, releaseClose);
        Thread closer = start(() -> {
            source.close();
            return null;
        });
        assertTrue(closeHeld.await(5, TimeUnit.SECONDS), "close() didn't reach the client's shutdown");

        resumeLookup.countDown();
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (lookup.isAlive() && server.jwtSvidRequests() == fetches && System.nanoTime() - deadline < 0) {
            Thread.sleep(5);
        }
        assertEquals(fetches, server.jwtSvidRequests(), "the lookup fetched after close()");
        assertFalse(lookup.isAlive(), "lookup didn't return");
        assertTrue(lookupError.get() instanceof IllegalStateException, "lookup error: " + lookupError.get());

        AtomicReference<Throwable> getterError = new AtomicReference<>();
        Thread getter = start(() -> {
            try {
                SourceKind.CACHED_JWT.readBundle(source);
            } catch (Throwable e) {
                getterError.set(e);
            }
            return null;
        });
        assertFinishesWithoutBlocking(getter, closer, "getter");
        assertTrue(getterError.get() instanceof IllegalStateException, "getter error: " + getterError.get());
        Thread secondCloser = start(() -> {
            source.close();
            return null;
        });
        assertFinishesWithoutBlocking(secondCloser, closer, "second close()");

        releaseClose.countDown();
        closer.join(TimeUnit.SECONDS.toMillis(10));
        assertFalse(closer.isAlive(), "first close() didn't return");
        assertNoWorkerErrors();
        assertClosed(server, transport);
        log.assertOneCancellationBelowSevere();
    }

    // An agent that never answers a fetch delays close() at most up to the bound of the owned client's close(). That
    // ends the fetch, and the callers waiting for it then fail without a request of their own.
    @Test
    void cachedJwtSource_closeDuringHungFetch_returnsWithinTheBoundAndEndsEveryFetch() throws Exception {
        WorkloadApiServer server = startServer();
        ClientTransport transport = registerTransport(server);
        CachedJwtSource source = (CachedJwtSource) SourceKind.CACHED_JWT.newSource(server.address().toString(), null);
        resources.add(source);
        server.awaitOpenStreams(1, Duration.ofSeconds(5));
        CountDownLatch releaseFetches = new CountDownLatch(1);
        resources.add(releaseFetches::countDown);
        server.holdJwtSvidRequests(releaseFetches);

        List<Throwable> fetchErrors = new CopyOnWriteArrayList<>();
        List<Thread> fetches = new ArrayList<>();
        fetches.add(startFetch(source, "audience", fetchErrors));
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (server.jwtSvidRequests() == 0 && System.nanoTime() - deadline < 0) {
            Thread.sleep(5);
        }
        assertEquals(1, server.jwtSvidRequests(), "the fetch didn't reach the server");
        for (String audience : new String[]{"audience", "other"}) {
            Thread waiting = startFetch(source, audience, fetchErrors);
            awaitBlocked(waiting);
            fetches.add(waiting);
        }

        // The client's shutdown is held only until the second close() has returned.
        CountDownLatch closeHeld = new CountDownLatch(1);
        CountDownLatch releaseClose = new CountDownLatch(1);
        resources.add(releaseClose::countDown);
        transport.holdChannelClose(closeHeld, releaseClose);
        AtomicLong closeNanos = new AtomicLong();
        Thread closer = start(() -> {
            long start = System.nanoTime();
            source.close();
            closeNanos.set(System.nanoTime() - start);
            return null;
        });
        assertTrue(closeHeld.await(5, TimeUnit.SECONDS), "close() didn't reach the client's shutdown");
        Thread secondCloser = start(() -> {
            source.close();
            return null;
        });
        assertFinishesWithoutBlocking(secondCloser, closer, "second close()");
        releaseClose.countDown();

        closer.join(CLOSE_BOUND.plusSeconds(2).toMillis());
        assertFalse(closer.isAlive(), "close() didn't return: " + closer.getState());
        assertTrue(closeNanos.get() < CLOSE_BOUND.plusMillis(500).toNanos(),
                "close() took " + Duration.ofNanos(closeNanos.get()));
        for (Thread fetch : fetches) {
            fetch.join(TimeUnit.SECONDS.toMillis(5));
            assertFalse(fetch.isAlive(), "a fetch didn't end with the client: " + fetch.getState());
        }
        assertEquals(3, fetchErrors.size(), "fetch errors: " + fetchErrors);
        for (Throwable error : fetchErrors) {
            assertTrue(error instanceof IllegalStateException, "fetch error: " + error);
        }
        assertEquals(1, server.jwtSvidRequests(), "requests");
        assertTrue(transport.onlyChannel().isTerminated(), "channel not terminated");
    }

    private Thread startFetch(CachedJwtSource source, String audience, List<Throwable> errors) {
        return start(() -> {
            try {
                source.fetchJwtSvid(audience);
            } catch (Throwable e) {
                errors.add(e);
            }
            return null;
        });
    }

    private static void awaitBlocked(Thread thread) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (thread.getState() != Thread.State.BLOCKED && System.nanoTime() - deadline < 0) {
            Thread.sleep(5);
        }
        assertEquals(Thread.State.BLOCKED, thread.getState(), "expected the call to wait for the fetch");
    }

    // Pauses the first reading until released, and reads a year ahead from then on.
    private static final class PausingClock extends Clock {
        private final CountDownLatch paused;
        private final CountDownLatch resume;

        PausingClock(CountDownLatch paused, CountDownLatch resume) {
            this.paused = paused;
            this.resume = resume;
        }

        @Override
        public Instant instant() {
            paused.countDown();
            try {
                resume.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return Instant.now().plus(Duration.ofDays(365));
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            throw new UnsupportedOperationException();
        }
    }

    @ParameterizedTest(name = "{displayName} [{0}]")
    @EnumSource(value = SourceKind.class, names = {"X509", "JWT"})
    void repeatedCreateAndClose_underCpuLoad_leavesNoStreamConnectionOrWorkerThread(SourceKind kind) throws Exception {
        // not registered: the channels come from the platform's grpc-netty module, on grpc-netty's shared event loops
        WorkloadApiServer server = startServer();
        String socketPath = server.address().toString();

        AtomicBoolean loaded = new AtomicBoolean(true);
        List<Thread> load = new ArrayList<>();
        for (int i = 0; i < 2 * Runtime.getRuntime().availableProcessors(); i++) {
            Thread spinner = new Thread(() -> {
                while (loaded.get()) {
                    // spin
                }
            });
            spinner.setDaemon(true);
            spinner.start();
            load.add(spinner);
        }
        try {
            for (int i = 0; i < 200; i++) {
                kind.newSource(socketPath, null).close();
            }
        } finally {
            loaded.set(false);
            for (Thread spinner : load) {
                spinner.join();
            }
        }

        assertTrue(server.awaitAllClosed(Duration.ofSeconds(5)),
                "open streams: " + server.openStreams() + ", open connections: " + server.openConnections());
        List<String> workers = Collections.emptyList();
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (System.nanoTime() - deadline < 0) {
            workers = grpcWorkerThreads();
            if (workers.isEmpty()) {
                break;
            }
            Thread.sleep(50);
        }
        assertEquals(Collections.emptyList(), workers, "grpc-netty worker threads still running");
    }

    // The threads of grpc-netty's shared worker event loop group: grpc-nio-worker-ELG, or grpc-default-worker-ELG
    // with epoll
    private static List<String> grpcWorkerThreads() {
        return Thread.getAllStackTraces().keySet().stream()
                .filter(Thread::isAlive)
                .map(Thread::getName)
                .filter(name -> name.matches("grpc-.*-worker-ELG.*"))
                .sorted()
                .collect(Collectors.toList());
    }

    private interface Action {
        Object run() throws Exception;
    }

    // Runs the action on a daemon thread. What it throws is kept for assertNoWorkerErrors(), which the test and
    // cleanUp() call on the JUnit thread.
    private Thread start(Action action) {
        Thread thread = new Thread(() -> {
            try {
                action.run();
            } catch (Throwable e) {
                workerErrors.add(e);
            }
        });
        thread.setDaemon(true);
        thread.start();
        return thread;
    }

    // Waits until the thread waits, as close() does for the channel, or ends.
    private static void awaitWaiting(Thread thread) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (thread.isAlive() && thread.getState() != Thread.State.TIMED_WAITING
                && thread.getState() != Thread.State.WAITING && System.nanoTime() - deadline < 0) {
            Thread.sleep(5);
        }
        assertTrue(thread.isAlive(), "close() returned before waiting for the channel");
    }

    // Waits until the thread ends or stays blocked on a monitor for 100 ms, and asserts that it ended while close() was still waiting.
    private static void assertFinishesWithoutBlocking(Thread thread, Thread closer, String what)
            throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        int blockedPolls = 0;
        while (thread.isAlive() && blockedPolls < 20 && System.nanoTime() - deadline < 0) {
            blockedPolls = thread.getState() == Thread.State.BLOCKED ? blockedPolls + 1 : 0;
            Thread.sleep(5);
        }
        assertFalse(thread.isAlive(), what + " blocked while close() waits for the client: " + thread.getState());
        assertTrue(closer.isAlive(), "close() returned before " + what + " ran");
    }

    private static void assertClosed(WorkloadApiServer server, ClientTransport transport) throws InterruptedException {
        assertTrue(server.awaitAllClosed(Duration.ofSeconds(2)),
                "open streams: " + server.openStreams() + ", open connections: " + server.openConnections());
        assertTrue(transport.onlyChannel().awaitTermination(5, TimeUnit.SECONDS), "channel not terminated");
    }

    private WorkloadApiServer startServer() throws IOException {
        WorkloadApiServer server = WorkloadApiServer.tcp();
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

    private LogRecorder recordLog(SourceKind kind) {
        LogRecorder recorder = new LogRecorder(Logger.getLogger(kind.sourceClass.getName()));
        resources.add(recorder);
        return recorder;
    }

    private static final class LogRecorder extends Handler implements AutoCloseable {
        private final Logger logger;
        private final Level previousLevel;
        private final List<LogRecord> records = new CopyOnWriteArrayList<>();

        LogRecorder(Logger logger) {
            this.logger = logger;
            this.previousLevel = logger.getLevel();
            setLevel(Level.ALL);
            logger.setLevel(Level.ALL);
            logger.addHandler(this);
        }

        // The source's watcher got the terminal error of the cancelled watch, and logged it below SEVERE.
        void assertOneCancellationBelowSevere() throws InterruptedException {
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
            while (cancellations().isEmpty() && System.nanoTime() - deadline < 0) {
                Thread.sleep(10);
            }
            Thread.sleep(300);
            List<LogRecord> cancellations = cancellations();
            assertEquals(1, cancellations.size(), "cancellation records: " + describe(cancellations));
            List<LogRecord> severe = records.stream()
                    .filter(r -> r.getLevel().intValue() >= Level.SEVERE.intValue())
                    .collect(Collectors.toList());
            assertEquals(Collections.emptyList(), describe(severe), "SEVERE records");
        }

        private List<LogRecord> cancellations() {
            return records.stream()
                    .filter(r -> r.getThrown() != null
                            && Status.fromThrowable(r.getThrown()).getCode() == Status.Code.CANCELLED)
                    .collect(Collectors.toList());
        }

        private static List<String> describe(List<LogRecord> records) {
            return records.stream()
                    .map(r -> r.getLevel() + " " + r.getMessage() + ": " + r.getThrown())
                    .collect(Collectors.toList());
        }

        @Override
        public void publish(LogRecord record) {
            records.add(record);
        }

        @Override
        public void flush() {
        }

        @Override
        public void close() {
            logger.removeHandler(this);
            logger.setLevel(previousLevel);
        }
    }
}
