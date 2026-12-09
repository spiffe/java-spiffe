package io.spiffe.workloadapi;

import io.grpc.Status;
import io.grpc.stub.StreamObserver;
import io.grpc.testing.GrpcCleanupRule;
import io.spiffe.workloadapi.grpc.Workload;
import org.junit.Rule;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultWorkloadApiClientServerCancelledTest {

    @Rule
    public final GrpcCleanupRule grpcCleanup = new GrpcCleanupRule();

    private CancelledThenOpenWorkloadApi fakeWorkloadApi;
    private DefaultWorkloadApiClient workloadApiClient;

    @BeforeEach
    void setUp() throws IOException {
        fakeWorkloadApi = new CancelledThenOpenWorkloadApi();
        workloadApiClient = WorkloadApiClientTestUtil.create(fakeWorkloadApi, grpcCleanup);
    }

    @AfterEach
    void tearDown() {
        workloadApiClient.close();
    }

    @Test
    void streamCancelledByServerReconnectsAllWatches() throws InterruptedException {
        fakeWorkloadApi.cancelFirstStream = true;
        CountDownLatch updates = new CountDownLatch(3);
        List<String> x509ContextEvents = new CopyOnWriteArrayList<>();
        List<String> x509BundleEvents = new CopyOnWriteArrayList<>();
        List<String> jwtBundleEvents = new CopyOnWriteArrayList<>();

        workloadApiClient.watchX509Context(recordingWatcher(updates, null, x509ContextEvents));
        workloadApiClient.watchX509Bundles(recordingWatcher(updates, null, x509BundleEvents));
        workloadApiClient.watchJwtBundles(recordingWatcher(updates, null, jwtBundleEvents));

        assertTrue(updates.await(5, TimeUnit.SECONDS), "timed out waiting for updates after the server cancelled");
        assertEquals(Collections.singletonList("update"), x509ContextEvents);
        assertEquals(Collections.singletonList("update"), x509BundleEvents);
        assertEquals(Collections.singletonList("update"), jwtBundleEvents);
        assertEquals(2, fakeWorkloadApi.x509ContextRequests.get());
        assertEquals(2, fakeWorkloadApi.x509BundleRequests.get());
        assertEquals(2, fakeWorkloadApi.jwtBundleRequests.get());
    }

    @Test
    void closingTheClientStillEndsAllWatches() throws InterruptedException {
        CountDownLatch updates = new CountDownLatch(3);
        CountDownLatch errors = new CountDownLatch(3);
        List<String> x509ContextEvents = new CopyOnWriteArrayList<>();
        List<String> x509BundleEvents = new CopyOnWriteArrayList<>();
        List<String> jwtBundleEvents = new CopyOnWriteArrayList<>();
        workloadApiClient.watchX509Context(recordingWatcher(updates, errors, x509ContextEvents));
        workloadApiClient.watchX509Bundles(recordingWatcher(updates, errors, x509BundleEvents));
        workloadApiClient.watchJwtBundles(recordingWatcher(updates, errors, jwtBundleEvents));
        assertTrue(updates.await(5, TimeUnit.SECONDS), "timed out waiting for the first updates");

        workloadApiClient.close();

        assertTrue(errors.await(5, TimeUnit.SECONDS), "timed out waiting for the watches to end");
        assertEquals(Arrays.asList("update", "CANCELLED"), x509ContextEvents);
        assertEquals(Arrays.asList("update", "CANCELLED"), x509BundleEvents);
        assertEquals(Arrays.asList("update", "CANCELLED"), jwtBundleEvents);
        assertEquals(1, fakeWorkloadApi.x509ContextRequests.get());
        assertEquals(1, fakeWorkloadApi.x509BundleRequests.get());
        assertEquals(1, fakeWorkloadApi.jwtBundleRequests.get());
    }

    @Test
    void watcherThatThrowsEndsTheWatchWithoutReconnecting() throws InterruptedException {
        CountDownLatch errors = new CountDownLatch(3);
        RuntimeException x509ContextFailure = new RuntimeException("X.509 context watcher failed");
        RuntimeException x509BundleFailure = new RuntimeException("X.509 bundles watcher failed");
        RuntimeException jwtBundleFailure = new RuntimeException("JWT bundles watcher failed");
        List<Throwable> x509ContextErrors = new CopyOnWriteArrayList<>();
        List<Throwable> x509BundleErrors = new CopyOnWriteArrayList<>();
        List<Throwable> jwtBundleErrors = new CopyOnWriteArrayList<>();

        workloadApiClient.watchX509Context(throwingWatcher(x509ContextFailure, errors, x509ContextErrors));
        workloadApiClient.watchX509Bundles(throwingWatcher(x509BundleFailure, errors, x509BundleErrors));
        workloadApiClient.watchJwtBundles(throwingWatcher(jwtBundleFailure, errors, jwtBundleErrors));

        assertTrue(errors.await(5, TimeUnit.SECONDS), "timed out waiting for the watches to end");
        assertEndedOnceBy(x509ContextFailure, x509ContextErrors);
        assertEndedOnceBy(x509BundleFailure, x509BundleErrors);
        assertEndedOnceBy(jwtBundleFailure, jwtBundleErrors);
        assertEquals(1, fakeWorkloadApi.x509ContextRequests.get());
        assertEquals(1, fakeWorkloadApi.x509BundleRequests.get());
        assertEquals(1, fakeWorkloadApi.jwtBundleRequests.get());
    }

    private static void assertEndedOnceBy(RuntimeException failure, List<Throwable> errors) {
        assertEquals(1, errors.size());
        boolean inCauseChain = false;
        for (Throwable cause = errors.get(0); cause != null; cause = cause.getCause()) {
            inCauseChain |= cause == failure;
        }
        assertTrue(inCauseChain, "the watcher's exception is not in the cause chain of " + errors.get(0));
    }

    private static <T> Watcher<T> throwingWatcher(RuntimeException failure, CountDownLatch errors,
                                                  List<Throwable> recorded) {
        return new Watcher<T>() {
            @Override
            public void onUpdate(T update) {
                throw failure;
            }

            @Override
            public void onError(Throwable error) {
                recorded.add(error);
                errors.countDown();
            }
        };
    }

    private static <T> Watcher<T> recordingWatcher(CountDownLatch updates, CountDownLatch errors, List<String> events) {
        return new Watcher<T>() {
            @Override
            public void onUpdate(T update) {
                events.add("update");
                updates.countDown();
            }

            @Override
            public void onError(Throwable error) {
                events.add(Status.fromThrowable(error).getCode().name());
                if (errors != null) {
                    errors.countDown();
                }
            }
        };
    }

    // Optionally ends the first stream of each watch with a Cancelled status, the way a gRPC Java server
    // that shuts down with shutdownNow() does. Other streams deliver an update and stay open.
    private static final class CancelledThenOpenWorkloadApi extends FakeWorkloadApi {

        private boolean cancelFirstStream;
        private final AtomicInteger x509ContextRequests = new AtomicInteger();
        private final AtomicInteger x509BundleRequests = new AtomicInteger();
        private final AtomicInteger jwtBundleRequests = new AtomicInteger();

        @Override
        public void fetchX509SVID(
                Workload.X509SVIDRequest request,
                StreamObserver<Workload.X509SVIDResponse> responseObserver) {
            if (x509ContextRequests.incrementAndGet() == 1 && cancelFirstStream) {
                responseObserver.onError(Status.CANCELLED.asRuntimeException());
            } else {
                super.fetchX509SVID(request, withoutCompletion(responseObserver));
            }
        }

        @Override
        public void fetchX509Bundles(
                Workload.X509BundlesRequest request,
                StreamObserver<Workload.X509BundlesResponse> responseObserver) {
            if (x509BundleRequests.incrementAndGet() == 1 && cancelFirstStream) {
                responseObserver.onError(Status.CANCELLED.asRuntimeException());
            } else {
                super.fetchX509Bundles(request, withoutCompletion(responseObserver));
            }
        }

        @Override
        public void fetchJWTBundles(
                Workload.JWTBundlesRequest request,
                StreamObserver<Workload.JWTBundlesResponse> responseObserver) {
            if (jwtBundleRequests.incrementAndGet() == 1 && cancelFirstStream) {
                responseObserver.onError(Status.CANCELLED.asRuntimeException());
            } else {
                super.fetchJWTBundles(request, withoutCompletion(responseObserver));
            }
        }
    }
}
