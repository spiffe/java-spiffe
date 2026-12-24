package io.spiffe.workloadapi;

import io.spiffe.bundle.jwtbundle.JwtBundle;
import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.exception.JwtSvidException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.jwtsvid.JwtSvid;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What a {@link CachedJwtSource} with a supplied client does while a fetch waits for the Workload API.
 * {@code SourceCloseTest} covers closing a source that owns its client.
 */
class CachedJwtSourceFetchInProgressTest {

    private static final long TIMEOUT_SECONDS = 5;
    private static final TrustDomain TRUST_DOMAIN = TrustDomain.parse("example.org");
    private static final SpiffeId SUBJECT = SpiffeId.parse("spiffe://example.org/workload-server");

    private final HeldFetchClient client = new HeldFetchClient();
    private CachedJwtSource source;

    @BeforeEach
    void setUp() throws Exception {
        // CachedJwtSource reads this once, when it is loaded, and CachedJwtSourceTest relies on it in the same JVM.
        System.setProperty(CachedJwtSource.TIMEOUT_SYSTEM_PROPERTY, "PT1S");
        Clock clock = Clock.fixed(Instant.now(), ZoneOffset.UTC);
        client.setClock(clock);
        source = (CachedJwtSource) CachedJwtSource.newSource(
                JwtSourceOptions.builder().workloadApiClient(client).build());
        source.setClock(clock);
    }

    @AfterEach
    void tearDown() throws Exception {
        client.release.countDown();
        startClose().result("close() in tearDown");
    }

    @Test
    void bundleUpdate_isPublishedAndReturnedByTheNextLookup() throws Exception {
        Call<JwtSvid> fetch = startHeldFetch();
        JwtBundle updated = new JwtBundle(TRUST_DOMAIN);

        Call<Void> update = start(() -> {
            client.jwtBundlesWatcher.onUpdate(JwtBundleSet.of(Collections.singleton(updated)));
            return null;
        });
        update.result("bundle update");

        assertSame(updated, start(() -> source.getBundleForTrustDomain(TRUST_DOMAIN)).result("bundle lookup"));
        assertFalse(fetch.isDone(), "the fetch ended");
    }

    @Test
    void lookups_ofBundlesAndCachedTokens_dontWait() throws Exception {
        List<JwtSvid> cached = source.fetchJwtSvids("cached");
        List<JwtSvid> cachedForSubject = source.fetchJwtSvids(SUBJECT, "cached");
        JwtBundle bundle = source.getBundleForTrustDomain(TRUST_DOMAIN);
        Call<JwtSvid> fetch = startHeldFetch();

        List<Object> expected = Arrays.asList(
                bundle, cached.get(0), cachedForSubject.get(0), cached, cachedForSubject);
        List<Object> actual = new ArrayList<>();
        for (Callable<Object> method : everyMethod("cached")) {
            actual.add(start(method).result("lookup " + actual.size()));
        }

        assertEquals(expected, actual);
        assertFalse(fetch.isDone(), "the fetch ended");
    }

    @Test
    void close_returnsAndEveryMethodThrowsWithoutWaiting() throws Exception {
        source.fetchJwtSvids("cached");
        source.fetchJwtSvids(SUBJECT, "cached");
        Call<JwtSvid> fetch = startHeldFetch();

        startClose().result("close()");
        startClose().result("second close()");
        for (Callable<Object> method : everyMethod("cached")) {
            assertInstanceOf(IllegalStateException.class, start(method).error("method after close()"));
        }

        assertFalse(fetch.isDone(), "the fetch ended");
        assertFalse(client.closed, "the supplied client was closed");
    }

    @Test
    void fetchAnsweredAfterClose_throwsIllegalStateExceptionAndIsNotCached() throws Exception {
        Call<JwtSvid> fetch = startHeldFetch();
        startClose().result("close()");

        client.release.countDown();

        assertInstanceOf(IllegalStateException.class, fetch.error("fetch"));
        assertNull(source.getCachedJwtSvidsForTest(null, Collections.singleton("held")));
    }

    @Test
    void fetchFailedAfterClose_throwsIllegalStateExceptionWithTheFailureAsCause() throws Exception {
        client.failure = new JwtSvidException("Error fetching JWT SVID");
        Call<JwtSvid> fetch = startHeldFetch();
        startClose().result("close()");

        client.release.countDown();

        Throwable error = fetch.error("fetch");
        assertInstanceOf(IllegalStateException.class, error);
        assertSame(client.failure, error.getCause());
    }

    @Test
    void fetchFailedWhileOpen_throwsTheFailure() throws Exception {
        client.failure = new JwtSvidException("Error fetching JWT SVID");
        Call<JwtSvid> fetch = startHeldFetch();

        client.release.countDown();

        assertSame(client.failure, fetch.error("fetch"));
    }

    @Test
    void fetches_runOneAtATimeAndOncePerCacheKey() throws Exception {
        Call<JwtSvid> first = startHeldFetch();
        Call<JwtSvid> sameKey = start(() -> source.fetchJwtSvid("held"));
        Call<JwtSvid> otherKey = start(() -> source.fetchJwtSvid("other"));
        sameKey.awaitBlocked();
        otherKey.awaitBlocked();
        assertEquals(1, client.heldFetches.get(), "fetches while the first one is in progress");

        client.release.countDown();

        assertSame(first.result("first fetch"), sameKey.result("fetch of the same key"));
        assertEquals(Collections.singleton("other"), otherKey.result("fetch of another key").getAudience());
        assertEquals(2, client.heldFetches.get(), "fetches for two cache keys");
        assertEquals(1, client.maxConcurrentFetches.get(), "concurrent fetches");
    }

    @Test
    void fetchesWaitingForAnother_whenTheSourceCloses_throwIllegalStateExceptionWithoutFetching() throws Exception {
        Call<JwtSvid> fetch = startHeldFetch();
        Call<JwtSvid> sameKey = start(() -> source.fetchJwtSvid("held"));
        Call<JwtSvid> otherKey = start(() -> source.fetchJwtSvid("other"));
        sameKey.awaitBlocked();
        otherKey.awaitBlocked();
        startClose().result("close()");

        client.release.countDown();

        assertInstanceOf(IllegalStateException.class, fetch.error("fetch"));
        assertInstanceOf(IllegalStateException.class, sameKey.error("waiting fetch of the same key"));
        assertInstanceOf(IllegalStateException.class, otherKey.error("waiting fetch of another key"));
        assertEquals(1, client.heldFetches.get(), "fetches");
    }

    @Test
    void sourceClosedDuringTheSecondCacheCheck_throwsIllegalStateExceptionWithoutFetching() throws Exception {
        source.fetchJwtSvid("cached");
        client.hold = true;
        client.release.countDown();
        // The first reading is the cache check without the lock, the second one the check before the fetch.
        StaleClock clock = new StaleClock(2);
        source.setClock(clock);
        Call<JwtSvid> lookup = start(() -> source.fetchJwtSvid("cached"));
        assertTrue(clock.paused.await(TIMEOUT_SECONDS, TimeUnit.SECONDS), "no second cache check");

        startClose().result("close()");
        clock.resume.countDown();

        assertInstanceOf(IllegalStateException.class, lookup.error("lookup"));
        assertEquals(0, client.heldFetches.get(), "fetches after close()");
    }

    // An application can use the source as its own lock, so the source must not need that monitor to end a fetch.
    @Test
    void callerHoldingTheSourcesMonitor_doesNotDeadlockWithTheFetchItWaitsFor() throws Exception {
        Call<JwtSvid> fetch = startHeldFetch();
        Call<JwtSvid> synchronizedCaller = start(() -> {
            synchronized (source) {
                return source.fetchJwtSvid("other");
            }
        });
        synchronizedCaller.awaitBlocked();

        client.release.countDown();

        fetch.result("fetch");
        synchronizedCaller.result("fetch by the caller that holds the source's monitor");
    }

    // The list is the supplied client's code, so it must not run while the source's state is locked.
    @Test
    void returnedListThatBlocks_doesNotDelayUpdatesLookupsOrClose() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch resume = new CountDownLatch(1);
        client.answer = new ArrayList<JwtSvid>(source.fetchJwtSvids("cached")) {
            @Override
            public boolean isEmpty() {
                entered.countDown();
                try {
                    resume.await(60, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return super.isEmpty();
            }
        };
        client.release.countDown();
        Call<JwtSvid> fetch = startHeldFetch();
        try {
            assertTrue(entered.await(TIMEOUT_SECONDS, TimeUnit.SECONDS), "isEmpty() wasn't called");
            JwtBundle updated = new JwtBundle(TRUST_DOMAIN);

            start(() -> {
                client.jwtBundlesWatcher.onUpdate(JwtBundleSet.of(Collections.singleton(updated)));
                return null;
            }).result("bundle update");
            assertSame(updated, start(() -> source.getBundleForTrustDomain(TRUST_DOMAIN)).result("bundle lookup"));
            startClose().result("close()");
            assertFalse(fetch.isDone(), "the fetch ended");
        } finally {
            resume.countDown();
        }
        assertInstanceOf(IllegalStateException.class, fetch.error("fetch"));
    }

    @Test
    void emptyListReturnedAfterClose_throwsIllegalStateException() throws Exception {
        client.answer = Collections.emptyList();
        Call<JwtSvid> fetch = startHeldFetch();
        startClose().result("close()");

        client.release.countDown();

        assertInstanceOf(IllegalStateException.class, fetch.error("fetch"));
    }

    @Test
    void returnedListThatThrowsAfterClose_throwsIllegalStateException() throws Exception {
        client.answer = new ArrayList<JwtSvid>() {
            @Override
            public boolean isEmpty() {
                throw new UnsupportedOperationException();
            }
        };
        Call<JwtSvid> fetch = startHeldFetch();
        startClose().result("close()");

        client.release.countDown();

        assertInstanceOf(IllegalStateException.class, fetch.error("fetch"));
    }

    // Starts a fetch that the client doesn't answer until the test releases it.
    private Call<JwtSvid> startHeldFetch() throws InterruptedException {
        client.hold = true;
        Call<JwtSvid> fetch = start(() -> source.fetchJwtSvid("held"));
        assertTrue(client.held.await(TIMEOUT_SECONDS, TimeUnit.SECONDS), "the fetch didn't reach the client");
        return fetch;
    }

    private Call<Void> startClose() {
        return start(() -> {
            source.close();
            return null;
        });
    }

    private List<Callable<Object>> everyMethod(String audience) {
        return Arrays.asList(
                () -> source.getBundleForTrustDomain(TRUST_DOMAIN),
                () -> source.fetchJwtSvid(audience),
                () -> source.fetchJwtSvid(SUBJECT, audience),
                () -> source.fetchJwtSvids(audience),
                () -> source.fetchJwtSvids(SUBJECT, audience));
    }

    private static <T> Call<T> start(Callable<T> action) {
        Call<T> call = new Call<>(action);
        call.thread.setDaemon(true);
        call.thread.start();
        return call;
    }

    // A call on a thread of its own, so that one that waits for the fetch fails the test instead of hanging it.
    private static final class Call<T> {
        private final FutureTask<T> task;
        private final Thread thread;

        Call(Callable<T> action) {
            task = new FutureTask<>(action);
            thread = new Thread(task);
        }

        boolean isDone() {
            return task.isDone();
        }

        T result(String what) throws Exception {
            try {
                return task.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            } catch (TimeoutException e) {
                throw new AssertionError(what + " didn't return: " + thread.getState());
            }
        }

        Throwable error(String what) {
            return assertThrows(ExecutionException.class, () -> result(what), what).getCause();
        }

        void awaitBlocked() throws InterruptedException {
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(TIMEOUT_SECONDS);
            while (!isBlocked() && System.nanoTime() - deadline < 0) {
                Thread.sleep(5);
            }
            assertTrue(isBlocked(), "expected the call to wait: " + thread.getState());
        }

        private boolean isBlocked() {
            Thread.State state = thread.getState();
            return state == Thread.State.BLOCKED || state == Thread.State.WAITING
                    || state == Thread.State.TIMED_WAITING;
        }
    }

    // Reads a year ahead, so that every cached token is stale, and pauses the given reading until resumed.
    private static final class StaleClock extends Clock {
        final CountDownLatch paused = new CountDownLatch(1);
        final CountDownLatch resume = new CountDownLatch(1);
        private final int pausedReading;
        private final AtomicInteger readings = new AtomicInteger();

        StaleClock(int pausedReading) {
            this.pausedReading = pausedReading;
        }

        @Override
        public Instant instant() {
            if (readings.incrementAndGet() == pausedReading) {
                paused.countDown();
                try {
                    resume.await(60, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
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

    private static final class HeldFetchClient extends WorkloadApiClientStub {
        final CountDownLatch held = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        final AtomicInteger heldFetches = new AtomicInteger();
        final AtomicInteger maxConcurrentFetches = new AtomicInteger();
        private final AtomicInteger concurrentFetches = new AtomicInteger();
        volatile boolean hold;
        volatile JwtSvidException failure;
        volatile List<JwtSvid> answer;

        @Override
        public List<JwtSvid> fetchJwtSvids(String audience, String... extraAudience) throws JwtSvidException {
            if (!hold) {
                return super.fetchJwtSvids(audience, extraAudience);
            }
            heldFetches.incrementAndGet();
            maxConcurrentFetches.accumulateAndGet(concurrentFetches.incrementAndGet(), Math::max);
            try {
                held.countDown();
                if (!release.await(60, TimeUnit.SECONDS)) {
                    throw new IllegalArgumentException("the test didn't release the fetch");
                }
                if (failure != null) {
                    throw failure;
                }
                if (answer != null) {
                    return answer;
                }
                return super.fetchJwtSvids(audience, extraAudience);
            } catch (InterruptedException e) {
                throw new IllegalArgumentException("interrupted", e);
            } finally {
                concurrentFetches.decrementAndGet();
            }
        }
    }
}
