package io.spiffe.workloadapi;

import com.google.protobuf.ByteString;
import io.grpc.stub.StreamObserver;
import io.grpc.testing.GrpcCleanupRule;
import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.SocketEndpointAddressException;
import io.spiffe.exception.X509ContextException;
import io.spiffe.exception.X509SourceException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.x509svid.X509Svid;
import io.spiffe.workloadapi.grpc.SpiffeWorkloadAPIGrpc;
import io.spiffe.workloadapi.grpc.Workload;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import uk.org.webcompere.systemstubs.environment.EnvironmentVariables;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.Collections;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static io.spiffe.utils.TestUtils.toUri;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

class DefaultX509SourceTest {

    private DefaultX509Source x509Source;
    private WorkloadApiClientStub workloadApiClient;
    private WorkloadApiClientErrorStub workloadApiClientErrorStub;

    @BeforeEach
    void setUp() throws X509SourceException, SocketEndpointAddressException {
        workloadApiClient = new WorkloadApiClientStub();
        DefaultX509Source.X509SourceOptions options = DefaultX509Source.X509SourceOptions.builder().workloadApiClient(workloadApiClient).build();
        System.setProperty(DefaultJwtSource.TIMEOUT_SYSTEM_PROPERTY, "PT1S");
        x509Source = DefaultX509Source.newSource(options);
        workloadApiClientErrorStub = new WorkloadApiClientErrorStub();
    }

    @AfterEach
    void tearDown() {
        x509Source.close();
    }


    @Test
    void testGetBundleForTrustDomain() {
        try {
            X509Bundle bundle = x509Source.getBundleForTrustDomain(TrustDomain.parse("example.org"));
            assertNotNull(bundle);
            assertEquals(TrustDomain.parse("example.org"), bundle.getTrustDomain());
        } catch (BundleNotFoundException e) {
            fail(e);
        }
    }

    @Test
    void testGetBundleForTrustDomain_nullParam() {
        try {
            x509Source.getBundleForTrustDomain(null);
            fail();
        } catch (NullPointerException e) {
            assertEquals("trustDomain must not be null", e.getMessage());
        } catch (BundleNotFoundException e) {
            fail();
        }
    }

    @Test
    void testGetBundleForTrustDomain_SourceIsClosed_ThrowsIllegalStateExceptions() {
        x509Source.close();
        try {
            x509Source.getBundleForTrustDomain(TrustDomain.parse("example.org"));
            fail("exceptions is expected");
        } catch (IllegalStateException e) {
            assertEquals("X.509 bundle source is closed", e.getMessage());
            assertFalse(workloadApiClient.closed);
        } catch (BundleNotFoundException e) {
            fail("not expected exception", e);
        }
    }

    @Test
    void testGetX509Svid() {
        X509Svid x509Svid = x509Source.getX509Svid();
        assertNotNull(x509Svid);
        assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), x509Svid.getSpiffeId());
        assertEquals("internal", x509Svid.getHint());
    }

    @Test
    void testGetX509Svid_SourceIsClosed_ThrowsIllegalStateException() {
        x509Source.close();
        try {
            x509Source.getX509Svid();
            fail("exceptions is expected");
        } catch (IllegalStateException e) {
            assertEquals("X.509 SVID source is closed", e.getMessage());
        }
    }

    @Test
    void testX509ContextWatcherError_afterInit_keepsX509ContextAndAppliesLaterUpdates() throws BundleNotFoundException {
        TrustDomain trustDomain = TrustDomain.parse("example.org");
        X509Svid initialSvid = x509Source.getX509Svid();
        X509Bundle initialBundle = x509Source.getBundleForTrustDomain(trustDomain);

        workloadApiClient.x509ContextWatcher.onError(new X509ContextException("Error processing X.509 Context update"));
        assertSame(initialSvid, x509Source.getX509Svid());
        assertSame(initialBundle, x509Source.getBundleForTrustDomain(trustDomain));

        X509Bundle updatedBundle = new X509Bundle(trustDomain);
        X509Context update = X509Context.of(Collections.singletonList(initialSvid), X509BundleSet.of(Collections.singleton(updatedBundle)));
        workloadApiClient.x509ContextWatcher.onUpdate(update);
        assertSame(updatedBundle, x509Source.getBundleForTrustDomain(trustDomain));
    }

    @Test
    void testPickerReturnsNull_afterInit_keepsX509ContextAndAppliesLaterUpdates() throws Exception {
        AtomicBoolean pickNothing = new AtomicBoolean(false);
        DefaultX509Source.X509SourceOptions options = DefaultX509Source.X509SourceOptions
                .builder()
                .workloadApiClient(workloadApiClient)
                .svidPicker(list -> pickNothing.get() ? null : list.get(0))
                .build();
        TrustDomain trustDomain = TrustDomain.parse("example.org");

        try (DefaultX509Source source = DefaultX509Source.newSource(options)) {
            X509Svid initialSvid = source.getX509Svid();
            X509Bundle initialBundle = source.getBundleForTrustDomain(trustDomain);
            X509Bundle updatedBundle = new X509Bundle(trustDomain);
            X509Context update = X509Context.of(Collections.singletonList(initialSvid), X509BundleSet.of(Collections.singleton(updatedBundle)));

            // The picker selects nothing: the update is rejected as a whole and does not escape the watcher.
            pickNothing.set(true);
            assertDoesNotThrow(() -> workloadApiClient.x509ContextWatcher.onUpdate(update));
            assertSame(initialSvid, source.getX509Svid());
            assertSame(initialBundle, source.getBundleForTrustDomain(trustDomain));

            pickNothing.set(false);
            workloadApiClient.x509ContextWatcher.onUpdate(update);
            assertSame(updatedBundle, source.getBundleForTrustDomain(trustDomain));
        }
    }

    @Test
    void newSource_pickerReturnsNull_fails() {
        DefaultX509Source.X509SourceOptions options = DefaultX509Source.X509SourceOptions
                .builder()
                .workloadApiClient(new WorkloadApiClientStub())
                .svidPicker(list -> null)
                .build();

        X509SourceException e = assertThrows(X509SourceException.class, () -> DefaultX509Source.newSource(options));
        assertEquals("Error creating X.509 source", e.getMessage());
        assertEquals("Error in X509Context watcher", e.getCause().getMessage());
        assertEquals("Error applying X.509 Context update", e.getCause().getCause().getMessage());
    }

    @Test
    void testWatchX509Context_corruptedUpdate_laterUpdatesAreApplied() throws Exception {
        byte[] svid = Files.readAllBytes(Paths.get(toUri("testdata/workloadapi/svid.der")));
        byte[] key = Files.readAllBytes(Paths.get(toUri("testdata/workloadapi/svid.key.der")));
        byte[] bundle = Files.readAllBytes(Paths.get(toUri("testdata/workloadapi/bundle.der")));
        byte[] corrupted = Files.readAllBytes(Paths.get(toUri("testdata/workloadapi/corrupted")));
        SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIImplBase fakeWorkloadApi = new SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIImplBase() {
            @Override
            public void fetchX509SVID(Workload.X509SVIDRequest request, StreamObserver<Workload.X509SVIDResponse> responseObserver) {
                responseObserver.onNext(newX509SvidResponse(svid, key, bundle, "initial"));
                responseObserver.onNext(newX509SvidResponse(corrupted, corrupted, corrupted, "corrupted"));
                responseObserver.onNext(newX509SvidResponse(svid, key, bundle, "rotated"));
            }
        };
        DefaultWorkloadApiClient client = WorkloadApiClientTestUtil.create(fakeWorkloadApi, new GrpcCleanupRule());
        DefaultX509Source.X509SourceOptions options = DefaultX509Source.X509SourceOptions.builder().workloadApiClient(client).build();

        try (DefaultX509Source source = DefaultX509Source.newSource(options)) {
            assertEquals("rotated", source.getX509Svid().getHint());
        }
    }

    @Test
    void testWatchX509Context_pickerThrows_laterUpdatesAreApplied() throws Exception {
        byte[] svid = Files.readAllBytes(Paths.get(toUri("testdata/workloadapi/svid.der")));
        byte[] key = Files.readAllBytes(Paths.get(toUri("testdata/workloadapi/svid.key.der")));
        byte[] bundle = Files.readAllBytes(Paths.get(toUri("testdata/workloadapi/bundle.der")));
        AtomicReference<StreamObserver<Workload.X509SVIDResponse>> stream = new AtomicReference<>();
        SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIImplBase fakeWorkloadApi = new SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIImplBase() {
            @Override
            public void fetchX509SVID(Workload.X509SVIDRequest request, StreamObserver<Workload.X509SVIDResponse> responseObserver) {
                stream.set(responseObserver);
                responseObserver.onNext(newX509SvidResponse(svid, key, bundle, "initial"));
            }
        };
        DefaultWorkloadApiClient client = WorkloadApiClientTestUtil.create(fakeWorkloadApi, new GrpcCleanupRule());
        AtomicBoolean pickerThrew = new AtomicBoolean(false);
        DefaultX509Source.X509SourceOptions options = DefaultX509Source.X509SourceOptions
                .builder()
                .workloadApiClient(client)
                .svidPicker(list -> {
                    if ("bad".equals(list.get(0).getHint())) {
                        pickerThrew.set(true);
                        throw new IllegalArgumentException("picker failure");
                    }
                    return list.get(0);
                })
                .build();

        try (DefaultX509Source source = DefaultX509Source.newSource(options)) {
            assertEquals("initial", source.getX509Svid().getHint());

            // Sent after newSource returns, so the picker sees them on the running watch.
            stream.get().onNext(newX509SvidResponse(svid, key, bundle, "bad"));
            stream.get().onNext(newX509SvidResponse(svid, key, bundle, "rotated"));

            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (!"rotated".equals(source.getX509Svid().getHint()) && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertTrue(pickerThrew.get());
            assertEquals("rotated", source.getX509Svid().getHint());
        }
    }

    @Test
    void newSource_success() {
        DefaultX509Source.X509SourceOptions options = DefaultX509Source.X509SourceOptions
                .builder()
                .workloadApiClient(workloadApiClient)
                .svidPicker((list) -> list.get(0))
                .initTimeout(Duration.ofSeconds(0))
                .build();
        try {
            DefaultX509Source jwtSource = DefaultX509Source.newSource(options);
            assertNotNull(jwtSource);
        } catch (SocketEndpointAddressException | X509SourceException e) {
            fail(e);
        }
    }

    @Test
    void newSource_nullParam() {
        try {
            DefaultX509Source.newSource(null);
            fail();
        } catch (NullPointerException e) {
            assertEquals("options must not be null", e.getMessage());
        } catch (SocketEndpointAddressException | X509SourceException e) {
            fail();
        }
    }

    @Test
    void newSource_timeout() throws Exception {
        try {
            DefaultX509Source.X509SourceOptions options = DefaultX509Source.X509SourceOptions
                    .builder()
                    .initTimeout(Duration.ofSeconds(1))
                    .spiffeSocketPath("unix:/tmp/test")
                    .build();
            DefaultX509Source.newSource(options);
            fail();
        } catch (X509SourceException e) {
            assertEquals("Error creating X.509 source", e.getMessage());
        } catch (SocketEndpointAddressException e) {
            fail();
        }
    }

    @Test
    void newSource_timeout_retryWithSameOptions_createsNewClient() {
        DefaultX509Source.X509SourceOptions options = DefaultX509Source.X509SourceOptions
                .builder()
                .spiffeSocketPath("unix:/tmp/test")
                .initTimeout(Duration.ofSeconds(1))
                .build();

        for (int attempt = 0; attempt < 2; attempt++) {
            X509SourceException e = assertThrows(X509SourceException.class, () -> DefaultX509Source.newSource(options));
            assertEquals("Timeout waiting for X.509 Context update", e.getCause().getMessage());
        }

        assertNull(options.getWorkloadApiClient());
    }

    @Test
    void newSource_subSecondTimeout_waitsForTheWholeTimeout() {
        DefaultX509Source.X509SourceOptions options = DefaultX509Source.X509SourceOptions
                .builder()
                .spiffeSocketPath("unix:/tmp/test")
                .initTimeout(Duration.ofMillis(500))
                .build();

        long start = System.nanoTime();
        X509SourceException e = assertThrows(X509SourceException.class, () -> DefaultX509Source.newSource(options));
        long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);

        assertEquals("Timeout waiting for X.509 Context update", e.getCause().getMessage());
        assertTrue(elapsedMillis >= 500, "newSource gave up after " + elapsedMillis + " ms, before the 500 ms timeout");
    }

    @ParameterizedTest
    @ValueSource(strings = {"PT0S", "PT5S"})
    void newSource_interruptedWhileWaiting_failsAndKeepsTheInterruptStatus(String initTimeout) {
        WorkloadApiClientStub silentClient = new WorkloadApiClientStub() {
            @Override
            public void watchX509Context(Watcher<X509Context> watcher) {
                // never sends an update
            }
        };
        DefaultX509Source.X509SourceOptions options = DefaultX509Source.X509SourceOptions
                .builder()
                .workloadApiClient(silentClient)
                .initTimeout(Duration.parse(initTimeout))
                .build();

        Thread.currentThread().interrupt();
        try {
            X509SourceException e = assertThrows(X509SourceException.class, () -> DefaultX509Source.newSource(options));
            assertEquals("Error creating X.509 source", e.getMessage());
            assertTrue(e.getCause() instanceof InterruptedException);
            assertTrue(Thread.currentThread().isInterrupted());
            assertFalse(silentClient.closed);
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void newSource_errorFetchingX509Context() {
        DefaultX509Source.X509SourceOptions options = DefaultX509Source.X509SourceOptions
                .builder()
                .workloadApiClient(workloadApiClientErrorStub)
                .spiffeSocketPath("unix:/tmp/test")
                .build();
        try {
            DefaultX509Source.newSource(options);
            fail();
        } catch (X509SourceException e) {
            assertEquals("Error creating X.509 source", e.getMessage());
            assertEquals("Error in X509Context watcher", e.getCause().getMessage());
        } catch (Exception e) {
            fail();
        }
    }

    @Test
    void newSource_noSocketAddress() throws Exception {
        new EnvironmentVariables(Address.SOCKET_ENV_VARIABLE, "").execute(() -> {
            try {
                DefaultX509Source.newSource();
                fail();
            } catch (X509SourceException | SocketEndpointAddressException e) {
                fail();
            } catch (IllegalStateException e) {
                assertEquals("Endpoint Socket Address Environment Variable is not set: SPIFFE_ENDPOINT_SOCKET", e.getMessage());
            }
        });
    }

    private static Workload.X509SVIDResponse newX509SvidResponse(byte[] svid, byte[] key, byte[] bundle, String hint) {
        Workload.X509SVID x509Svid = Workload.X509SVID
                .newBuilder()
                .setSpiffeId("spiffe://example.org/workload-server")
                .setX509Svid(ByteString.copyFrom(svid))
                .setX509SvidKey(ByteString.copyFrom(key))
                .setBundle(ByteString.copyFrom(bundle))
                .setHint(hint)
                .build();
        return Workload.X509SVIDResponse
                .newBuilder()
                .addSvids(x509Svid)
                .build();
    }

    @Test
    void close_doesNotCloseACallerSuppliedClientSharedWithAnotherSource() throws Exception {
        GrpcCleanupRule cleanup = new GrpcCleanupRule();
        DefaultWorkloadApiClient sharedClient =
                WorkloadApiClientTestUtil.create(new FakeWorkloadApi(), cleanup);

        DefaultX509Source x509Source = DefaultX509Source.newSource(
                DefaultX509Source.X509SourceOptions.builder()
                        .workloadApiClient(sharedClient)
                        .initTimeout(Duration.ofSeconds(5))
                        .build());
        JwtSource jwtSource = DefaultJwtSource.newSource(
                JwtSourceOptions.builder()
                        .workloadApiClient(sharedClient)
                        .initTimeout(Duration.ofSeconds(5))
                        .build());

        x509Source.close();

        // The caller still owns the client, so the other source keeps working and the client
        // still accepts watches.
        assertNotNull(jwtSource.getBundleForTrustDomain(TrustDomain.parse("example.org")));
        assertDoesNotThrow(() -> sharedClient.watchJwtBundles(new Watcher<JwtBundleSet>() {
            @Override
            public void onUpdate(JwtBundleSet update) {
                // no-op
            }

            @Override
            public void onError(Throwable error) {
                // no-op
            }
        }));

        jwtSource.close();
        sharedClient.close();
    }
}
