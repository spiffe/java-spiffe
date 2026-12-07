package io.spiffe.workloadapi;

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

class DefaultWorkloadApiClientStreamCompletedTest {

    @Rule
    public final GrpcCleanupRule grpcCleanup = new GrpcCleanupRule();

    private CompletedThenOpenWorkloadApi fakeWorkloadApi;
    private DefaultWorkloadApiClient workloadApiClient;

    @BeforeEach
    void setUp() throws IOException {
        fakeWorkloadApi = new CompletedThenOpenWorkloadApi();
        workloadApiClient = WorkloadApiClientTestUtil.create(fakeWorkloadApi, grpcCleanup);
    }

    @AfterEach
    void tearDown() {
        workloadApiClient.close();
    }

    @Test
    void streamCompletedBeforeAnyUpdateReconnectsAllWatches() throws InterruptedException {
        CountDownLatch updates = new CountDownLatch(3);
        List<String> x509ContextEvents = new CopyOnWriteArrayList<>();
        List<String> x509BundleEvents = new CopyOnWriteArrayList<>();
        List<String> jwtBundleEvents = new CopyOnWriteArrayList<>();

        workloadApiClient.watchX509Context(recordingWatcher(updates, x509ContextEvents));
        workloadApiClient.watchX509Bundles(recordingWatcher(updates, x509BundleEvents));
        workloadApiClient.watchJwtBundles(recordingWatcher(updates, jwtBundleEvents));

        assertTrue(updates.await(5, TimeUnit.SECONDS), "timed out waiting for updates after the streams completed");
        assertEquals(Collections.singletonList("update"), x509ContextEvents);
        assertEquals(Collections.singletonList("update"), x509BundleEvents);
        assertEquals(Collections.singletonList("update"), jwtBundleEvents);
        assertEquals(2, fakeWorkloadApi.x509ContextRequests.get());
        assertEquals(2, fakeWorkloadApi.x509BundleRequests.get());
        assertEquals(2, fakeWorkloadApi.jwtBundleRequests.get());
    }

    @Test
    void streamCompletedAfterAnUpdateReconnectsAllWatches() throws InterruptedException {
        fakeWorkloadApi.sendUpdateBeforeCompletion = true;
        CountDownLatch updates = new CountDownLatch(6);
        List<String> x509ContextEvents = new CopyOnWriteArrayList<>();
        List<String> x509BundleEvents = new CopyOnWriteArrayList<>();
        List<String> jwtBundleEvents = new CopyOnWriteArrayList<>();

        workloadApiClient.watchX509Context(recordingWatcher(updates, x509ContextEvents));
        workloadApiClient.watchX509Bundles(recordingWatcher(updates, x509BundleEvents));
        workloadApiClient.watchJwtBundles(recordingWatcher(updates, jwtBundleEvents));

        assertTrue(updates.await(5, TimeUnit.SECONDS), "timed out waiting for updates after the streams completed");
        assertEquals(Arrays.asList("update", "update"), x509ContextEvents);
        assertEquals(Arrays.asList("update", "update"), x509BundleEvents);
        assertEquals(Arrays.asList("update", "update"), jwtBundleEvents);
        assertEquals(2, fakeWorkloadApi.x509ContextRequests.get());
        assertEquals(2, fakeWorkloadApi.x509BundleRequests.get());
        assertEquals(2, fakeWorkloadApi.jwtBundleRequests.get());
    }

    private static <T> Watcher<T> recordingWatcher(CountDownLatch updates, List<String> events) {
        return new Watcher<T>() {
            @Override
            public void onUpdate(T update) {
                events.add("update");
                updates.countDown();
            }

            @Override
            public void onError(Throwable error) {
                events.add(error.getClass().getName());
            }
        };
    }

    // Completes the first stream of each watch, the way a server that shuts
    // down gracefully does. Later streams deliver an update and stay open, so
    // the request counts stay at two.
    private static final class CompletedThenOpenWorkloadApi extends FakeWorkloadApi {

        private boolean sendUpdateBeforeCompletion;
        private final AtomicInteger x509ContextRequests = new AtomicInteger();
        private final AtomicInteger x509BundleRequests = new AtomicInteger();
        private final AtomicInteger jwtBundleRequests = new AtomicInteger();

        @Override
        public void fetchX509SVID(
                Workload.X509SVIDRequest request,
                StreamObserver<Workload.X509SVIDResponse> responseObserver) {
            if (x509ContextRequests.incrementAndGet() > 1) {
                super.fetchX509SVID(request, withoutCompletion(responseObserver));
            } else if (sendUpdateBeforeCompletion) {
                super.fetchX509SVID(request, responseObserver);
            } else {
                responseObserver.onCompleted();
            }
        }

        @Override
        public void fetchX509Bundles(
                Workload.X509BundlesRequest request,
                StreamObserver<Workload.X509BundlesResponse> responseObserver) {
            if (x509BundleRequests.incrementAndGet() > 1) {
                super.fetchX509Bundles(request, withoutCompletion(responseObserver));
            } else if (sendUpdateBeforeCompletion) {
                super.fetchX509Bundles(request, responseObserver);
            } else {
                responseObserver.onCompleted();
            }
        }

        @Override
        public void fetchJWTBundles(
                Workload.JWTBundlesRequest request,
                StreamObserver<Workload.JWTBundlesResponse> responseObserver) {
            if (jwtBundleRequests.incrementAndGet() > 1) {
                super.fetchJWTBundles(request, withoutCompletion(responseObserver));
            } else if (sendUpdateBeforeCompletion) {
                super.fetchJWTBundles(request, responseObserver);
            } else {
                responseObserver.onCompleted();
            }
        }
    }
}
