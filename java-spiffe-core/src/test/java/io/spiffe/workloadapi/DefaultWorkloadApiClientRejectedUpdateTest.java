package io.spiffe.workloadapi;

import com.google.protobuf.ByteString;
import io.grpc.ManagedChannel;
import io.grpc.Server;
import io.grpc.StatusRuntimeException;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.inprocess.InProcessServerBuilder;
import io.grpc.stub.StreamObserver;
import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.exception.JwtBundleException;
import io.spiffe.exception.X509BundleException;
import io.spiffe.exception.X509ContextException;
import io.spiffe.internal.AsymmetricKeyAlgorithm;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.workloadapi.grpc.SpiffeWorkloadAPIGrpc;
import io.spiffe.workloadapi.grpc.Workload;
import io.spiffe.workloadapi.internal.ManagedChannelWrapper;
import io.spiffe.workloadapi.internal.SecurityHeaderInterceptor;
import io.spiffe.workloadapi.retry.ExponentialBackoffPolicy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

// Each watch receives a valid update, then an update that fails conversion, then another valid update, on one
// stream that the server keeps open. A rejected update is reported to onError and the watch keeps going, whether
// conversion fails with a checked or an unchecked exception.
class DefaultWorkloadApiClientRejectedUpdateTest {

    private static final String SPIFFE_ID = "spiffe://example.org/workload-server";
    private static final byte[] CORRUPT_DER = {1, 2, 3};

    // The servers and channels that each test starts. They are shut down after the test.
    private final List<Server> servers = new ArrayList<>();
    private final List<ManagedChannel> channels = new ArrayList<>();

    @AfterEach
    void tearDown() throws InterruptedException {
        for (ManagedChannel channel : channels) {
            channel.shutdownNow();
        }
        for (Server server : servers) {
            server.shutdownNow();
        }
        for (ManagedChannel channel : channels) {
            assertTrue(channel.awaitTermination(5, TimeUnit.SECONDS), "in-process channel is still open");
        }
        for (Server server : servers) {
            assertTrue(server.awaitTermination(5, TimeUnit.SECONDS), "in-process server is still running");
        }
    }

    enum ConversionFailure {
        CHECKED,
        UNCHECKED
    }

    @Test
    void x509SvidWithUnsupportedKeyAlgorithmFailsConversionWithUncheckedException() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> GrpcConversionUtils.toX509Context(x509ContextRejected(ConversionFailure.UNCHECKED)));

        assertTrue(e.getMessage().startsWith("Algorithm not supported"), e.getMessage());
        assertTrue(Arrays.stream(e.getStackTrace()).anyMatch(frame ->
                        frame.getClassName().equals(AsymmetricKeyAlgorithm.class.getName())
                                && frame.getMethodName().equals("parse")),
                "not thrown by AsymmetricKeyAlgorithm.parse");
    }

    @ParameterizedTest
    @EnumSource(ConversionFailure.class)
    void x509ContextRejectedUpdateIsReportedAndTheWatchContinues(ConversionFailure failure) throws Exception {
        Outcome outcome = watchX509Context(failure);

        assertEquals(Arrays.asList(
                "update update-a",
                "error Error processing X.509 Context update",
                "update update-b"), outcome.events);
        Throwable error = outcome.errors.get(0);
        assertInstanceOf(X509ContextException.class, error);
        if (failure == ConversionFailure.UNCHECKED) {
            assertInstanceOf(IllegalArgumentException.class, error.getCause());
            assertTrue(error.getCause().getMessage().startsWith("Algorithm not supported"),
                    error.getCause().getMessage());
        } else {
            assertInstanceOf(X509ContextException.class, error.getCause());
        }
    }

    @Test
    void x509ContextUncheckedConversionFailureBehavesLikeCheckedFailure() throws Exception {
        Outcome checked = watchX509Context(ConversionFailure.CHECKED);
        Outcome unchecked = watchX509Context(ConversionFailure.UNCHECKED);

        assertEquals(checked.events, unchecked.events);
        assertEquals(checked.calls, unchecked.calls);
    }

    // No input was found that makes X.509 bundle conversion throw an unchecked exception, so only the
    // checked failure is covered.
    @Test
    void x509BundlesRejectedUpdateIsReportedAndTheWatchContinues() throws Exception {
        RejectedUpdateWorkloadApi workloadApi = new RejectedUpdateWorkloadApi(ConversionFailure.CHECKED);
        Recorder<X509BundleSet> watcher = new Recorder<>(set -> trustDomains(set.getBundles()));

        Outcome outcome;
        try (DefaultWorkloadApiClient client = newClient(workloadApi)) {
            client.watchX509Bundles(watcher);
            outcome = watcher.awaitDone(workloadApi.x509BundlesCalls.get());
        }

        assertEquals(Arrays.asList(
                "update example.org",
                "error Error processing X.509 bundles update",
                "update domain.test,example.org"), outcome.events);
        assertInstanceOf(X509BundleException.class, outcome.errors.get(0));
        assertInstanceOf(X509BundleException.class, outcome.errors.get(0).getCause());
    }

    // No input was found that makes JWT bundle conversion throw an unchecked exception, so only the
    // checked failure is covered.
    @Test
    void jwtBundlesRejectedUpdateIsReportedAndTheWatchContinues() throws Exception {
        RejectedUpdateWorkloadApi workloadApi = new RejectedUpdateWorkloadApi(ConversionFailure.CHECKED);
        Recorder<JwtBundleSet> watcher = new Recorder<>(set -> trustDomains(set.getBundles()));

        Outcome outcome;
        try (DefaultWorkloadApiClient client = newClient(workloadApi)) {
            client.watchJwtBundles(watcher);
            outcome = watcher.awaitDone(workloadApi.jwtBundlesCalls.get());
        }

        assertEquals(Arrays.asList(
                "update example.org",
                "error Error processing JWT bundles update",
                "update domain.test,example.org"), outcome.events);
        assertInstanceOf(JwtBundleException.class, outcome.errors.get(0));
        assertInstanceOf(JwtBundleException.class, outcome.errors.get(0).getCause());
    }

    private Outcome watchX509Context(ConversionFailure failure) throws Exception {
        RejectedUpdateWorkloadApi workloadApi = new RejectedUpdateWorkloadApi(failure);
        Recorder<X509Context> watcher = new Recorder<>(context -> context.getDefaultSvid().getHint());

        try (DefaultWorkloadApiClient client = newClient(workloadApi)) {
            client.watchX509Context(watcher);
            return watcher.awaitDone(workloadApi.x509ContextCalls.get());
        }
    }

    // Like WorkloadApiClientTestUtil.create, but keeps the server and channel so that tearDown can stop them.
    private DefaultWorkloadApiClient newClient(SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIImplBase workloadApi)
            throws IOException {
        String serverName = InProcessServerBuilder.generateName();
        servers.add(InProcessServerBuilder.forName(serverName).directExecutor().addService(workloadApi).build().start());
        ManagedChannel channel = InProcessChannelBuilder.forName(serverName).directExecutor().build();
        channels.add(channel);

        SecurityHeaderInterceptor securityHeaderInterceptor = new SecurityHeaderInterceptor();
        return new DefaultWorkloadApiClient(
                SpiffeWorkloadAPIGrpc.newStub(channel).withInterceptors(securityHeaderInterceptor),
                SpiffeWorkloadAPIGrpc.newBlockingStub(channel).withInterceptors(securityHeaderInterceptor),
                new ManagedChannelWrapper(channel),
                ExponentialBackoffPolicy.builder().maxRetries(1).maxDelay(Duration.ofMillis(1)).build());
    }

    private static String trustDomains(Map<TrustDomain, ?> bundles) {
        return bundles.keySet().stream().map(TrustDomain::getName).sorted().collect(Collectors.joining(","));
    }

    private static Workload.X509SVIDResponse x509Context(String hint, byte[] svid) throws Exception {
        return Workload.X509SVIDResponse.newBuilder()
                .addSvids(Workload.X509SVID.newBuilder()
                        .setSpiffeId(SPIFFE_ID)
                        .setX509Svid(ByteString.copyFrom(svid))
                        .setX509SvidKey(ByteString.copyFrom(read("testdata/workloadapi/svid.key.der")))
                        .setBundle(ByteString.copyFrom(read("testdata/workloadapi/bundle.der")))
                        .setHint(hint))
                .build();
    }

    // The unchecked failure is an X.509-SVID whose key algorithm (Ed25519) is not supported. Conversion
    // rejects it before it reads the private key.
    private static Workload.X509SVIDResponse x509ContextRejected(ConversionFailure failure) throws Exception {
        byte[] svid = failure == ConversionFailure.UNCHECKED
                ? read("testdata/workloadapi/svid-ed25519.der")
                : CORRUPT_DER;
        return x509Context("rejected", svid);
    }

    private static byte[] read(String resource) throws IOException, URISyntaxException {
        return Files.readAllBytes(Paths.get(
                DefaultWorkloadApiClientRejectedUpdateTest.class.getClassLoader().getResource(resource).toURI()));
    }

    private static final class Outcome {
        private final List<String> events;
        private final List<Throwable> errors;
        private final int calls;

        private Outcome(List<String> events, List<Throwable> errors, int calls) {
            this.events = events;
            this.errors = errors;
            this.calls = calls;
        }
    }

    // Records updates by label and errors by message. It is done after the second update or a terminal error.
    private static final class Recorder<T> implements Watcher<T> {
        private final Function<T, String> label;
        private final List<String> events = new CopyOnWriteArrayList<>();
        private final List<Throwable> errors = new CopyOnWriteArrayList<>();
        private final AtomicInteger updates = new AtomicInteger();
        private final CountDownLatch done = new CountDownLatch(1);

        private Recorder(Function<T, String> label) {
            this.label = label;
        }

        @Override
        public void onUpdate(T update) {
            events.add("update " + label.apply(update));
            if (updates.incrementAndGet() == 2) {
                done.countDown();
            }
        }

        @Override
        public void onError(Throwable error) {
            errors.add(error);
            events.add("error " + error.getMessage());
            if (error.getMessage().startsWith("Cancelling")) {
                done.countDown();
            }
        }

        // Waits until done and returns the events and errors recorded so far, before closing the client adds its own.
        private Outcome awaitDone(int calls) throws InterruptedException {
            assertTrue(done.await(5, TimeUnit.SECONDS), "timed out, events: " + events);
            return new Outcome(new ArrayList<>(events), new ArrayList<>(errors), calls);
        }
    }

    // On the first call of each watch, sends a valid update, an update that fails conversion and another valid
    // update, and keeps the stream open. Later calls send nothing and stay open.
    private static final class RejectedUpdateWorkloadApi extends SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIImplBase {

        private final ConversionFailure failure;
        private final AtomicInteger x509ContextCalls = new AtomicInteger();
        private final AtomicInteger x509BundlesCalls = new AtomicInteger();
        private final AtomicInteger jwtBundlesCalls = new AtomicInteger();

        private RejectedUpdateWorkloadApi(ConversionFailure failure) {
            this.failure = failure;
        }

        @Override
        public void fetchX509SVID(Workload.X509SVIDRequest request,
                                  StreamObserver<Workload.X509SVIDResponse> responseObserver) {
            if (x509ContextCalls.incrementAndGet() > 1) {
                return;
            }
            try {
                byte[] svid = read("testdata/workloadapi/svid.der");
                send(responseObserver, Arrays.asList(
                        x509Context("update-a", svid),
                        x509ContextRejected(failure),
                        x509Context("update-b", svid)));
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        @Override
        public void fetchX509Bundles(Workload.X509BundlesRequest request,
                                     StreamObserver<Workload.X509BundlesResponse> responseObserver) {
            if (x509BundlesCalls.incrementAndGet() > 1) {
                return;
            }
            try {
                ByteString bundle = ByteString.copyFrom(read("testdata/workloadapi/bundle.der"));
                ByteString federatedBundle = ByteString.copyFrom(read("testdata/workloadapi/federated-bundle.pem"));
                send(responseObserver, Arrays.asList(
                        Workload.X509BundlesResponse.newBuilder()
                                .putBundles("example.org", bundle)
                                .build(),
                        Workload.X509BundlesResponse.newBuilder()
                                .putBundles("example.org", ByteString.copyFrom(CORRUPT_DER))
                                .build(),
                        Workload.X509BundlesResponse.newBuilder()
                                .putBundles("example.org", bundle)
                                .putBundles("domain.test", federatedBundle)
                                .build()));
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        @Override
        public void fetchJWTBundles(Workload.JWTBundlesRequest request,
                                    StreamObserver<Workload.JWTBundlesResponse> responseObserver) {
            if (jwtBundlesCalls.incrementAndGet() > 1) {
                return;
            }
            try {
                ByteString bundle = ByteString.copyFrom(read("testdata/workloadapi/bundle.json"));
                send(responseObserver, Arrays.asList(
                        Workload.JWTBundlesResponse.newBuilder()
                                .putBundles("example.org", bundle)
                                .build(),
                        Workload.JWTBundlesResponse.newBuilder()
                                .putBundles("example.org", ByteString.copyFrom("{", StandardCharsets.UTF_8))
                                .build(),
                        Workload.JWTBundlesResponse.newBuilder()
                                .putBundles("example.org", bundle)
                                .putBundles("domain.test", bundle)
                                .build()));
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        // Stops sending when the client has cancelled the call.
        private static <T> void send(StreamObserver<T> responseObserver, List<T> responses) {
            for (T response : responses) {
                try {
                    responseObserver.onNext(response);
                } catch (StatusRuntimeException e) {
                    return;
                }
            }
        }
    }
}
