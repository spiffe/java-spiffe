package io.spiffe.workloadapi;

import com.nimbusds.jose.jwk.Curve;
import io.grpc.Context;
import io.grpc.testing.GrpcCleanupRule;
import io.spiffe.bundle.jwtbundle.JwtBundle;
import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.JwtBundleException;
import io.spiffe.exception.JwtSvidException;
import io.spiffe.exception.SocketEndpointAddressException;
import io.spiffe.exception.X509BundleException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.jwtsvid.JwtSvid;
import io.spiffe.utils.TestUtils;
import io.spiffe.workloadapi.retry.ExponentialBackoffPolicy;
import org.junit.Rule;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import uk.org.webcompere.systemstubs.environment.EnvironmentVariables;

import java.io.IOException;
import java.lang.reflect.Field;
import java.net.ServerSocket;
import java.security.KeyPair;
import java.time.Duration;
import java.util.AbstractList;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

class DefaultWorkloadApiClientTest {

    @Rule
    public final GrpcCleanupRule grpcCleanup = new GrpcCleanupRule();
    private FakeWorkloadApi fakeWorkloadApi;
    private DefaultWorkloadApiClient workloadApiClient;

    @BeforeEach
    void setUp() throws IOException {
        fakeWorkloadApi = new FakeWorkloadApi();
        workloadApiClient = WorkloadApiClientTestUtil.create(fakeWorkloadApi, grpcCleanup);
    }

    @AfterEach
    void tearDown() {
        workloadApiClient.close();
    }

    @Test
    void testNewClient_defaultOptions() throws Exception {
        new EnvironmentVariables(Address.SOCKET_ENV_VARIABLE, "unix:/tmp/agent.sock").execute(() -> {
            try {
                WorkloadApiClient client = DefaultWorkloadApiClient.newClient();
                assertNotNull(client);
            } catch (SocketEndpointAddressException e) {
                fail(e);
            }
        });
    }

    @Test
    void testNewClient_nullOptions() {
        try {
            DefaultWorkloadApiClient.newClient(null);
        } catch (NullPointerException e) {
            assertEquals("options must not be null", e.getMessage());
        } catch (SocketEndpointAddressException e) {
            fail(e);
        }
    }

    @Test
    void testNewClient_customOptions() {
        try {
            DefaultWorkloadApiClient.ClientOptions options =
                    DefaultWorkloadApiClient.ClientOptions
                            .builder()
                            .spiffeSocketPath("unix:/tmp/agent.sock")
                            .executorService(Executors.newCachedThreadPool())
                            .exponentialBackoffPolicy(ExponentialBackoffPolicy.DEFAULT)
                            .build();

            WorkloadApiClient client = DefaultWorkloadApiClient.newClient(options);
            assertNotNull(client);
        } catch (SocketEndpointAddressException e) {
            fail(e);
        }
    }

    @Test
    void testNewClient_customRetryExecutorService_schedulesRetriesAndIsShutdownOnClose() throws Exception {
        CountDownLatch retryScheduled = new CountDownLatch(1);
        ScheduledThreadPoolExecutor retryExecutorService = retryExecutorNotifying(retryScheduled);
        List<Throwable> watcherErrors = new CopyOnWriteArrayList<>();

        WorkloadApiClient client = DefaultWorkloadApiClient.newClient(unreachableEndpointOptions(retryExecutorService));
        try {
            client.watchX509Context(errorRecordingWatcher(watcherErrors));
            assertTrue(retryScheduled.await(10, TimeUnit.SECONDS));
            assertFalse(retryExecutorService.isShutdown());
        } finally {
            client.close();
        }

        assertTrue(retryExecutorService.isShutdown());
        // The pending retry has a one hour delay, so the executor only terminates
        // in time if close cancelled it.
        assertTrue(retryExecutorService.awaitTermination(10, TimeUnit.SECONDS),
                "the pending retry kept the retry executor alive after close");
        assertEquals(Collections.emptyList(), watcherErrors);
    }

    @Test
    void testNewClient_customRetryExecutorService_closeLeavesUnrelatedTasksScheduled() throws Exception {
        CountDownLatch retryScheduled = new CountDownLatch(1);
        ScheduledThreadPoolExecutor retryExecutorService = retryExecutorNotifying(retryScheduled);

        WorkloadApiClient client = DefaultWorkloadApiClient.newClient(unreachableEndpointOptions(retryExecutorService));
        try {
            client.watchX509Context(noopWatcher());
            assertTrue(retryScheduled.await(10, TimeUnit.SECONDS));
            ScheduledFuture<?> unrelatedTask = retryExecutorService.schedule(() -> { }, 1, TimeUnit.HOURS);

            client.close();

            assertFalse(unrelatedTask.isCancelled());
            assertEquals(Collections.singletonList(unrelatedTask), new ArrayList<>(retryExecutorService.getQueue()),
                    "close must cancel the client's pending retry and nothing else");
        } finally {
            client.close();
            retryExecutorService.shutdownNow();
        }
    }

    private static ScheduledThreadPoolExecutor retryExecutorNotifying(CountDownLatch retryScheduled) {
        return new ScheduledThreadPoolExecutor(1) {
            @Override
            public ScheduledFuture<?> schedule(Runnable command, long delay, TimeUnit unit) {
                ScheduledFuture<?> scheduled = super.schedule(command, delay, unit);
                retryScheduled.countDown();
                return scheduled;
            }
        };
    }

    // No server listens on the endpoint, so a watch fails with UNAVAILABLE and
    // waits for a retry whose delay is far longer than any test.
    private static DefaultWorkloadApiClient.ClientOptions unreachableEndpointOptions(
            ScheduledThreadPoolExecutor retryExecutorService) throws IOException {
        int unusedPort;
        try (ServerSocket serverSocket = new ServerSocket(0)) {
            unusedPort = serverSocket.getLocalPort();
        }

        return DefaultWorkloadApiClient.ClientOptions
                .builder()
                .spiffeSocketPath("tcp://127.0.0.1:" + unusedPort)
                .exponentialBackoffPolicy(ExponentialBackoffPolicy.builder()
                        .initialDelay(Duration.ofHours(1))
                        .maxDelay(Duration.ofHours(1))
                        .build())
                .retryExecutorService(retryExecutorService)
                .build();
    }

    private static <T> Watcher<T> errorRecordingWatcher(List<Throwable> errors) {
        return new Watcher<T>() {
            @Override
            public void onUpdate(T update) {
            }

            @Override
            public void onError(Throwable e) {
                errors.add(e);
            }
        };
    }

    @Test
    void testClientOptions_retryExecutorService() {
        ScheduledThreadPoolExecutor retryExecutorService = new ScheduledThreadPoolExecutor(1);
        try {
            DefaultWorkloadApiClient.ClientOptions options =
                    DefaultWorkloadApiClient.ClientOptions
                            .builder()
                            .retryExecutorService(retryExecutorService)
                            .build();

            assertEquals(retryExecutorService, options.getRetryExecutorService());
            assertEquals(new DefaultWorkloadApiClient.ClientOptions(null, null, null, retryExecutorService), options);
            assertNotEquals(new DefaultWorkloadApiClient.ClientOptions(null, null, null), options);
            assertNull(new DefaultWorkloadApiClient.ClientOptions(null, null, null).getRetryExecutorService());
        } finally {
            retryExecutorService.shutdown();
        }
    }

    @Test
    void testNewClient_reusedOptions_doesNotReuseDefaultExecutorOfClosedClient() throws Exception {
        DefaultWorkloadApiClient.ClientOptions options =
                DefaultWorkloadApiClient.ClientOptions
                        .builder()
                        .spiffeSocketPath("unix:/tmp/agent.sock")
                        .build();

        DefaultWorkloadApiClient firstClient = (DefaultWorkloadApiClient) DefaultWorkloadApiClient.newClient(options);
        firstClient.close();

        DefaultWorkloadApiClient secondClient = (DefaultWorkloadApiClient) DefaultWorkloadApiClient.newClient(options);
        try {
            assertFalse(getExecutorService(secondClient).isShutdown());
            assertNull(options.getExecutorService());
            assertNull(options.getExponentialBackoffPolicy());
        } finally {
            secondClient.close();
        }
    }

    @Test
    void testFetchX509Context() throws Exception {

        X509Context x509Context = workloadApiClient.fetchX509Context();

        assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), x509Context.getDefaultSvid().getSpiffeId());
        assertNotNull(x509Context.getDefaultSvid().getChain());
        assertNotNull(x509Context.getDefaultSvid().getPrivateKey());
        assertEquals("external", x509Context.getDefaultSvid().getHint());
        assertNotNull(x509Context.getX509BundleSet());
        try {
            X509Bundle bundle = x509Context.getX509BundleSet().getBundleForTrustDomain(TrustDomain.parse("example.org"));
            assertNotNull(bundle);
        } catch (BundleNotFoundException e) {
            fail(e);
        }
    }

    @Test
    void testWatchX509Context() throws InterruptedException {
        CountDownLatch done = new CountDownLatch(1);
        final X509Context[] x509Context = new X509Context[1];
        Watcher<X509Context> contextWatcher = new Watcher<X509Context>() {
            @Override
            public void onUpdate(X509Context update) {
                x509Context[0] = update;
                done.countDown();

            }

            @Override
            public void onError(Throwable e) {
            }
        };

        workloadApiClient.watchX509Context(contextWatcher);
        done.await();

        X509Context update = x509Context[0];
        assertNotNull(update);
        assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), update.getDefaultSvid().getSpiffeId());
        assertNotNull(update.getDefaultSvid().getChain());
        assertNotNull(update.getDefaultSvid().getPrivateKey());
        assertEquals("external", update.getDefaultSvid().getHint());
        assertNotNull(update.getX509BundleSet());
        try {
            X509Bundle bundle = update.getX509BundleSet().getBundleForTrustDomain(TrustDomain.parse("example.org"));
            assertNotNull(bundle);
        } catch (BundleNotFoundException e) {
            fail(e);
        }
    }

    @Test
    void testWatchX509ContextNullWatcher_throwsNullPointerException() {
        try {
            workloadApiClient.watchX509Context(null);
        } catch (NullPointerException e) {
            assertEquals("watcher must not be null", e.getMessage());
        }
    }

    @Test
    void testWatchX509ContextAfterClose_throwsIllegalStateException() {
        workloadApiClient.close();

        IllegalStateException exception = assertThrows(IllegalStateException.class,
                () -> workloadApiClient.watchX509Context(noopWatcher()));

        assertEquals("Cannot register watch on closed Workload API client", exception.getMessage());
    }

    @Test
    void testFetchX509Bundles() {
        X509BundleSet x509BundleSet = null;
        try {
            x509BundleSet = workloadApiClient.fetchX509Bundles();
        } catch (X509BundleException e) {
            fail(e);
        }

        assertNotNull(x509BundleSet);
        try {
            X509Bundle bundle = x509BundleSet.getBundleForTrustDomain(TrustDomain.parse("example.org"));
            assertNotNull(bundle);

            X509Bundle otherBundle = x509BundleSet.getBundleForTrustDomain(TrustDomain.parse("domain.test"));
            assertNotNull(otherBundle);
        } catch (BundleNotFoundException e) {
            fail(e);
        }
    }

    @Test
    void testWatchX509Bundles() throws InterruptedException {
        CountDownLatch done = new CountDownLatch(1);

        final X509BundleSet[] x509BundleSet = new X509BundleSet[1];

        Watcher<X509BundleSet> x509BundleSetWatcher = new Watcher<X509BundleSet>() {
            @Override
            public void onUpdate(X509BundleSet update) {
                x509BundleSet[0] = update;
                done.countDown();
            }

            @Override
            public void onError(Throwable e) {
            }
        };

        workloadApiClient.watchX509Bundles(x509BundleSetWatcher);
        done.await();

        X509BundleSet update = x509BundleSet[0];
        assertNotNull(update);
        try {
            X509Bundle bundle1 = update.getBundleForTrustDomain(TrustDomain.parse("example.org"));
            assertNotNull(bundle1);

            X509Bundle bundle2 = update.getBundleForTrustDomain(TrustDomain.parse("domain.test"));
            assertNotNull(bundle2);
        } catch (BundleNotFoundException e) {
            fail(e);
        }
    }

    @Test
    void testWatchX509BundlesNullWatcher_throwsNullPointerException() {
        try {
            workloadApiClient.watchX509Bundles(null);
        } catch (NullPointerException e) {
            assertEquals("watcher must not be null", e.getMessage());
        }
    }

    @Test
    void testWatchX509BundlesAfterClose_throwsIllegalStateException() {
        workloadApiClient.close();

        IllegalStateException exception = assertThrows(IllegalStateException.class,
                () -> workloadApiClient.watchX509Bundles(noopWatcher()));

        assertEquals("Cannot register watch on closed Workload API client", exception.getMessage());
    }


    @Test
    void testFetchJwtSvid() {
        try {
            JwtSvid jwtSvid = workloadApiClient.fetchJwtSvid("aud1", "aud2", "aud3");
            assertNotNull(jwtSvid);
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), jwtSvid.getSpiffeId());
            assertTrue(jwtSvid.getAudience().contains("aud1"));
            assertEquals(3, jwtSvid.getAudience().size());
            assertEquals("external", jwtSvid.getHint());
        } catch (JwtSvidException e) {
            fail(e);
        }
    }

    @Test
    void testFetchJwtSvidPassingSpiffeId() {
        try {
            JwtSvid jwtSvid = workloadApiClient.fetchJwtSvid(SpiffeId.parse("spiffe://example.org/test"), "aud1", "aud2", "aud3");
            assertNotNull(jwtSvid);
            assertEquals(SpiffeId.parse("spiffe://example.org/test"), jwtSvid.getSpiffeId());
            assertTrue(jwtSvid.getAudience().contains("aud1"));
            assertEquals(3, jwtSvid.getAudience().size());
            assertEquals("external", jwtSvid.getHint());
        } catch (JwtSvidException e) {
            fail(e);
        }
    }

    @Test
    void testFetchJwtSvid_notBeforeWithinClockSkewLeeway() throws JwtSvidException {
        // JWT-SVIDs are signed by the SPIRE server, whose clock can be a little ahead of the workload's clock
        fakeWorkloadApi.jwtSvidNotBefore = new Date(System.currentTimeMillis() + 5000);

        JwtSvid jwtSvid = workloadApiClient.fetchJwtSvid("aud1");

        assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), jwtSvid.getSpiffeId());
    }

    @Test
    void testFetchJwtSvid_notYetValid_throwsJwtSvidException() {
        fakeWorkloadApi.jwtSvidNotBefore = new Date(System.currentTimeMillis() + 120000);

        JwtSvidException exception = assertThrows(JwtSvidException.class,
                () -> workloadApiClient.fetchJwtSvid("aud1"));

        assertEquals("Error fetching JWT SVID", exception.getMessage());
        assertEquals("Token is not yet valid", exception.getCause().getMessage());
    }

    @Test
    void testFetchJwtSvid_nullAudience() {
        try {
            workloadApiClient.fetchJwtSvid(null, new String[]{"aud2", "aud3"});
            fail();
        } catch (NullPointerException e) {
            assertEquals("audience must not be null", e.getMessage());
        } catch (JwtSvidException e) {
            fail();
        }
    }

    @Test
    void testFetchJwtSvid_withSpiffeIdAndNullAudience() {
        try {
            workloadApiClient.fetchJwtSvid(SpiffeId.parse("spiffe://example.org/text"), null, "aud2", "aud3");
            fail();
        } catch (NullPointerException e) {
            assertEquals("audience must not be null", e.getMessage());
        } catch (JwtSvidException e) {
            fail();
        }
    }

    @Test
    void testFetchJwtSvid_nullSpiffeId() {
        try {
            workloadApiClient.fetchJwtSvid(null, "aud1", new String[]{"aud2", "aud3"});
            fail();
        } catch (NullPointerException e) {
            assertEquals("subject must not be null", e.getMessage());
        } catch (JwtSvidException e) {
            fail();
        }
    }

    @Test
    void testFetchJwtSvids() {
        try {
            List<JwtSvid> jwtSvids = workloadApiClient.fetchJwtSvids("aud1", "aud2", "aud3");
            System.out.println(jwtSvids.toString());
            assertNotNull(jwtSvids);
            assertEquals(3, jwtSvids.size());
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), jwtSvids.get(0).getSpiffeId());
            assertTrue(jwtSvids.get(0).getAudience().contains("aud1"));
            assertEquals(3, jwtSvids.get(0).getAudience().size());
            assertEquals("external", jwtSvids.get(0).getHint());
            assertEquals(SpiffeId.parse("spiffe://example.org/extra-workload-server"), jwtSvids.get(1).getSpiffeId());
            assertTrue(jwtSvids.get(1).getAudience().contains("aud1"));
            assertEquals(3, jwtSvids.get(1).getAudience().size());
            assertEquals("", jwtSvids.get(1).getHint());
            assertEquals(SpiffeId.parse("spiffe://example.org/other-workload-server"), jwtSvids.get(2).getSpiffeId());
            assertEquals("", jwtSvids.get(2).getHint());
        } catch (JwtSvidException e) {
            fail(e);
        }
    }

    @Test
    void testFetchJwtSvidsPassingSpiffeId() {
        try {
            List<JwtSvid> jwtSvids = workloadApiClient.fetchJwtSvids(SpiffeId.parse("spiffe://example.org/test"), "aud1", "aud2", "aud3");
            assertNotNull(jwtSvids);
            assertEquals(jwtSvids.size(), 1);
            assertEquals(SpiffeId.parse("spiffe://example.org/test"), jwtSvids.get(0).getSpiffeId());
            assertTrue(jwtSvids.get(0).getAudience().contains("aud1"));
            assertEquals(3, jwtSvids.get(0).getAudience().size());
            assertEquals("external", jwtSvids.get(0).getHint());
        } catch (JwtSvidException e) {
            fail(e);
        }
    }

    @Test
    void testFetchJwtSvids_nullAudience() {
        try {
            workloadApiClient.fetchJwtSvid(null, new String[]{"aud2", "aud3"});
            fail();
        } catch (NullPointerException e) {
            assertEquals("audience must not be null", e.getMessage());
        } catch (JwtSvidException e) {
            fail();
        }
    }

    @Test
    void testFetchJwtSvids_withSpiffeIdAndNullAudience() {
        try {
            workloadApiClient.fetchJwtSvid(SpiffeId.parse("spiffe://example.org/text"), null, "aud2", "aud3");
            fail();
        } catch (NullPointerException e) {
            assertEquals("audience must not be null", e.getMessage());
        } catch (JwtSvidException e) {
            fail();
        }
    }

    @Test
    void testFetchJwtSvids_nullSpiffeId() {
        try {
            workloadApiClient.fetchJwtSvid(null, "aud1", new String[]{"aud2", "aud3"});
            fail();
        } catch (NullPointerException e) {
            assertEquals("subject must not be null", e.getMessage());
        } catch (JwtSvidException e) {
            fail();
        }
    }

    @Test
    void testValidateJwtSvid() {
        String token = generateToken("spiffe://example.org/workload-server", Collections.singletonList("aud1"));
        try {
            JwtSvid jwtSvid = workloadApiClient.validateJwtSvid(token, "aud1");
            assertNotNull(jwtSvid);
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), jwtSvid.getSpiffeId());
            assertTrue(jwtSvid.getAudience().contains("aud1"));
            assertEquals(1, jwtSvid.getAudience().size());
        } catch (JwtSvidException e) {
            fail(e);
        }
    }

    @Test
    void testValidateJwtSvid_nullToken() {
        try {
            JwtSvid jwtSvid = workloadApiClient.validateJwtSvid(null, "aud1");
        } catch (NullPointerException e) {
            assertEquals("token must not be null", e.getMessage());
        } catch (JwtSvidException e) {
            fail();
        }
    }

    @Test
    void testValidateJwtSvid_nullAudience() {
        try {
            JwtSvid jwtSvid = workloadApiClient.validateJwtSvid("token", null);
        } catch (NullPointerException e) {
            assertEquals("audience must not be null", e.getMessage());
        } catch (JwtSvidException e) {
            fail();
        }
    }

    @Test
    void testFetchJwtBundles() {

        JwtBundleSet jwtBundleSet = null;
        try {
            jwtBundleSet = workloadApiClient.fetchJwtBundles();
        } catch (JwtBundleException e) {
            fail(e);
        }

        assertNotNull(jwtBundleSet);
        try {
            JwtBundle bundle = jwtBundleSet.getBundleForTrustDomain(TrustDomain.parse("example.org"));
            assertNotNull(bundle);
            assertEquals(3, bundle.getJwtAuthorities().size());
        } catch (BundleNotFoundException e) {
            fail(e);
        }
    }

    @Test
    void testWatchJwtBundles() throws InterruptedException {
        CountDownLatch done = new CountDownLatch(1);

        final JwtBundleSet[] jwtBundleSet = new JwtBundleSet[1];

        Watcher<JwtBundleSet> jwtBundleSetWatcher = new Watcher<JwtBundleSet>() {
            @Override
            public void onUpdate(JwtBundleSet update) {
                jwtBundleSet[0] = update;
                done.countDown();

            }

            @Override
            public void onError(Throwable e) {
            }
        };

        workloadApiClient.watchJwtBundles(jwtBundleSetWatcher);
        done.await();

        JwtBundleSet update = jwtBundleSet[0];
        assertNotNull(update);
        try {
            JwtBundle bundle = update.getBundleForTrustDomain(TrustDomain.parse("example.org"));
            assertNotNull(bundle);
            assertEquals(3, bundle.getJwtAuthorities().size());
        } catch (BundleNotFoundException e) {
            fail(e);
        }
    }

    @Test
    void testWatchJwtBundlesNullWatcher_throwsNullPointerException() {
        try {
            workloadApiClient.watchJwtBundles(null);
        } catch (NullPointerException e) {
            assertEquals("watcher must not be null", e.getMessage());
        }
    }

    @Test
    void testWatchJwtBundlesAfterClose_throwsIllegalStateException() {
        workloadApiClient.close();

        IllegalStateException exception = assertThrows(IllegalStateException.class,
                () -> workloadApiClient.watchJwtBundles(noopWatcher()));

        assertEquals("Cannot register watch on closed Workload API client", exception.getMessage());
    }

    @Test
    void testCloseClosesRegisteredContextsFromSynchronizedSnapshot() throws Exception {
        Context.CancellableContext firstContext = Context.current().withCancellation();
        Context.CancellableContext secondContext = Context.current().withCancellation();
        MonitorCheckingCancellableContexts contexts = new MonitorCheckingCancellableContexts();
        contexts.add(firstContext);
        contexts.add(secondContext);
        replaceCancellableContexts(contexts);

        workloadApiClient.close();

        assertTrue(firstContext.isCancelled());
        assertTrue(secondContext.isCancelled());
        assertTrue(contexts.isEmpty());
    }


    private String generateToken(String sub, List<String> aud) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("sub", sub);
        claims.put("aud", aud);
        Date expiration = new Date(System.currentTimeMillis() + 3600000);
        claims.put("exp", expiration);

        KeyPair keyPair = TestUtils.generateECKeyPair(Curve.P_256);
        return TestUtils.generateToken(claims, keyPair, "authority1");
    }

    private static <T> Watcher<T> noopWatcher() {
        return new Watcher<T>() {
            @Override
            public void onUpdate(T update) {
            }

            @Override
            public void onError(Throwable e) {
            }
        };
    }

    private static ExecutorService getExecutorService(DefaultWorkloadApiClient client) throws Exception {
        Field field = DefaultWorkloadApiClient.class.getDeclaredField("executorService");
        field.setAccessible(true);
        return (ExecutorService) field.get(client);
    }

    private void replaceCancellableContexts(List<Context.CancellableContext> contexts) throws Exception {
        Field field = DefaultWorkloadApiClient.class.getDeclaredField("cancellableContexts");
        field.setAccessible(true);
        field.set(workloadApiClient, contexts);
    }

    private static final class MonitorCheckingCancellableContexts extends AbstractList<Context.CancellableContext> {

        private final List<Context.CancellableContext> delegate = new ArrayList<>();

        @Override
        public Context.CancellableContext get(int index) {
            return delegate.get(index);
        }

        @Override
        public int size() {
            return delegate.size();
        }

        @Override
        public boolean add(Context.CancellableContext context) {
            return delegate.add(context);
        }

        @Override
        public Iterator<Context.CancellableContext> iterator() {
            assertListMonitorHeld();
            return delegate.iterator();
        }

        @Override
        public Object[] toArray() {
            assertListMonitorHeld();
            return delegate.toArray();
        }

        @Override
        public void clear() {
            assertListMonitorHeld();
            delegate.clear();
        }

        private void assertListMonitorHeld() {
            if (!Thread.holdsLock(this)) {
                throw new AssertionError("cancellableContexts must be accessed while synchronized on the list");
            }
        }
    }

}