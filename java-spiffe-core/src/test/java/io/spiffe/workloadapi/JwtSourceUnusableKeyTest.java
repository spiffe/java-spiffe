package io.spiffe.workloadapi;

import com.google.protobuf.ByteString;
import com.nimbusds.jose.jwk.Curve;
import io.grpc.ManagedChannel;
import io.grpc.Server;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.inprocess.InProcessServerBuilder;
import io.grpc.stub.StreamObserver;
import io.spiffe.bundle.jwtbundle.JwtBundle;
import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.exception.AuthorityNotFoundException;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.jwtsvid.JwtSvid;
import io.spiffe.utils.TestUtils;
import io.spiffe.workloadapi.grpc.SpiffeWorkloadAPIGrpc;
import io.spiffe.workloadapi.grpc.Workload;
import io.spiffe.workloadapi.internal.ManagedChannelWrapper;
import io.spiffe.workloadapi.retry.ExponentialBackoffPolicy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.logging.Filter;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

// What the JWT sources do with a response in which one JWK Set has a key that can't be used, or is malformed. The first
// must be applied, so that a token signed by an authority that it removes is no longer accepted. The second must not.
class JwtSourceUnusableKeyTest {

    private static final TrustDomain OWN = TrustDomain.parse("example.org");
    private static final TrustDomain FEDERATED = TrustDomain.parse("partner.test");
    private static final Set<String> AUDIENCE = Collections.singleton("audience");
    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final String UNUSABLE_KEY =
            "{\"kty\":\"EC\",\"crv\":\"P-999\",\"kid\":\"unusable\",\"use\":\"jwt-svid\",\"x\":\"AQ\",\"y\":\"AQ\"}";

    private final Logger bundleLogger = Logger.getLogger(JwtBundle.class.getName());
    private final Filter originalFilter = bundleLogger.getFilter();
    private final Handler failingHandler = new Handler() {
        @Override
        public void publish(LogRecord record) {
            throw new IllegalStateException("handler failure");
        }

        @Override
        public void flush() {
        }

        @Override
        public void close() {
        }
    };

    private Server server;
    private ManagedChannel channel;

    @AfterEach
    void tearDown() throws InterruptedException {
        bundleLogger.removeHandler(failingHandler);
        bundleLogger.setFilter(originalFilter);
        channel.shutdownNow();
        server.shutdownNow();
        assertTrue(channel.awaitTermination(5, TimeUnit.SECONDS), "in-process channel is still open");
        assertTrue(server.awaitTermination(5, TimeUnit.SECONDS), "in-process server is still running");
    }

    enum SourceType {
        DEFAULT,
        CACHED
    }

    enum UnusableKeyIn {
        OWN_SET,
        FEDERATED_SET
    }

    enum Logging {
        WORKING,
        FAILING_FILTER,
        FAILING_HANDLER
    }

    @ParameterizedTest
    @CsvSource({
            "DEFAULT, FEDERATED_SET, WORKING",
            "DEFAULT, OWN_SET, WORKING",
            "DEFAULT, OWN_SET, FAILING_FILTER",
            "DEFAULT, OWN_SET, FAILING_HANDLER",
            "CACHED, FEDERATED_SET, WORKING",
            "CACHED, OWN_SET, WORKING",
            "CACHED, OWN_SET, FAILING_FILTER",
            "CACHED, OWN_SET, FAILING_HANDLER"
    })
    void removedAuthorityIsNoLongerAccepted(SourceType sourceType, UnusableKeyIn unusableKeyIn, Logging logging)
            throws Exception {
        if (logging == Logging.FAILING_FILTER) {
            bundleLogger.setFilter(record -> {
                throw new IllegalStateException("filter failure");
            });
        } else if (logging == Logging.FAILING_HANDLER) {
            bundleLogger.addHandler(failingHandler);
        }
        // TestUtils.generateToken signs with ES512, which needs P-521.
        KeyPair removed = TestUtils.generateECKeyPair(Curve.P_521);
        KeyPair kept = TestUtils.generateECKeyPair(Curve.P_521);
        KeyPair federated = TestUtils.generateECKeyPair(Curve.P_521);
        String removedKeyToken = token(OWN, removed, "removed");
        String keptKeyToken = token(OWN, kept, "kept");
        String federatedToken = token(FEDERATED, federated, "federated");
        String keptJwk = jwk("kept", kept);
        String federatedJwk = jwk("federated", federated);

        Agent agent = new Agent(response(jwks(jwk("removed", removed), keptJwk), jwks(federatedJwk)));
        BlockingQueue<String> watcherEvents = new LinkedBlockingQueue<>();
        WorkloadApiClient client = recordJwtBundleEvents(newClient(agent), watcherEvents);

        try (WorkloadApiClient ignored = client; JwtSource source = newSource(sourceType, client)) {
            assertEquals("update", watcherEvents.poll(TIMEOUT.getSeconds(), TimeUnit.SECONDS));
            assertAccepted(removedKeyToken, source);

            agent.send(unusableKeyIn == UnusableKeyIn.OWN_SET
                    ? response(jwks(keptJwk, UNUSABLE_KEY), jwks(federatedJwk))
                    : response(jwks(keptJwk), jwks(federatedJwk, UNUSABLE_KEY)));

            assertEquals("update", watcherEvents.poll(TIMEOUT.getSeconds(), TimeUnit.SECONDS));
            assertThrows(AuthorityNotFoundException.class,
                    () -> JwtSvid.parseAndValidate(removedKeyToken, source, AUDIENCE));
            assertAccepted(keptKeyToken, source);
            assertAccepted(federatedToken, source);
        }
    }

    @ParameterizedTest
    @EnumSource(SourceType.class)
    void malformedSetKeepsTheCurrentBundles(SourceType sourceType) throws Exception {
        KeyPair first = TestUtils.generateECKeyPair(Curve.P_521);
        KeyPair second = TestUtils.generateECKeyPair(Curve.P_521);
        KeyPair federated = TestUtils.generateECKeyPair(Curve.P_521);
        String firstKeyToken = token(OWN, first, "first");
        String firstJwk = jwk("first", first);
        String secondJwk = jwk("second", second);
        String federatedJwk = jwk("federated", federated);

        Agent agent = new Agent(response(jwks(firstJwk), jwks(federatedJwk)));
        BlockingQueue<String> watcherEvents = new LinkedBlockingQueue<>();
        WorkloadApiClient client = recordJwtBundleEvents(newClient(agent), watcherEvents);

        try (WorkloadApiClient ignored = client; JwtSource source = newSource(sourceType, client)) {
            assertEquals("update", watcherEvents.poll(TIMEOUT.getSeconds(), TimeUnit.SECONDS));

            for (String entry : Arrays.asList("null", "1", "\"key\"", "[]")) {
                for (String malformed : Arrays.asList(jwks(entry), jwks(federatedJwk, entry))) {
                    agent.send(response(jwks(secondJwk), malformed));

                    assertEquals("error Error processing JWT bundles update",
                            watcherEvents.poll(TIMEOUT.getSeconds(), TimeUnit.SECONDS), malformed);
                    assertAccepted(firstKeyToken, source);
                }
            }

            agent.send(response(jwks(secondJwk), jwks(federatedJwk)));

            assertEquals("update", watcherEvents.poll(TIMEOUT.getSeconds(), TimeUnit.SECONDS));
            assertThrows(AuthorityNotFoundException.class,
                    () -> JwtSvid.parseAndValidate(firstKeyToken, source, AUDIENCE));
        }
    }

    private static void assertAccepted(String token, JwtSource source) throws Exception {
        assertEquals(token, JwtSvid.parseAndValidate(token, source, AUDIENCE).marshal());
    }

    private WorkloadApiClient newClient(Agent agent) throws IOException {
        String serverName = InProcessServerBuilder.generateName();
        server = InProcessServerBuilder.forName(serverName).directExecutor().addService(agent).build().start();
        channel = InProcessChannelBuilder.forName(serverName).directExecutor().build();
        return new DefaultWorkloadApiClient(
                SpiffeWorkloadAPIGrpc.newStub(channel),
                SpiffeWorkloadAPIGrpc.newBlockingStub(channel),
                new ManagedChannelWrapper(channel),
                ExponentialBackoffPolicy.builder().maxRetries(1).maxDelay(Duration.ofMillis(1)).build());
    }

    private static JwtSource newSource(SourceType type, WorkloadApiClient client) throws Exception {
        JwtSourceOptions options = JwtSourceOptions.builder().workloadApiClient(client).initTimeout(TIMEOUT).build();
        return type == SourceType.DEFAULT ? DefaultJwtSource.newSource(options) : CachedJwtSource.newSource(options);
    }

    // Records what the watcher of the source has received, once the watcher has handled it.
    private static WorkloadApiClient recordJwtBundleEvents(WorkloadApiClient client, BlockingQueue<String> events) {
        return (WorkloadApiClient) Proxy.newProxyInstance(WorkloadApiClient.class.getClassLoader(),
                new Class<?>[]{WorkloadApiClient.class}, (proxy, method, args) -> {
                    if (method.getName().equals("watchJwtBundles")) {
                        @SuppressWarnings("unchecked")
                        Watcher<JwtBundleSet> watcher = (Watcher<JwtBundleSet>) args[0];
                        client.watchJwtBundles(new Watcher<JwtBundleSet>() {
                            @Override
                            public void onUpdate(JwtBundleSet update) {
                                watcher.onUpdate(update);
                                events.add("update");
                            }

                            @Override
                            public void onError(Throwable e) {
                                watcher.onError(e);
                                events.add("error " + e.getMessage());
                            }
                        });
                        return null;
                    }
                    try {
                        return method.invoke(client, args);
                    } catch (InvocationTargetException e) {
                        throw e.getCause();
                    }
                });
    }

    private static String token(TrustDomain trustDomain, KeyPair keyPair, String keyId) {
        Date expiration = new Date(System.currentTimeMillis() + TimeUnit.MINUTES.toMillis(10));
        return TestUtils.generateToken(
                TestUtils.buildJWTClaimSet(AUDIENCE, "spiffe://" + trustDomain + "/workload", expiration), keyPair, keyId);
    }

    private static String jwk(String keyId, KeyPair keyPair) throws Exception {
        String set = new String(new JwtBundle(OWN, Collections.singletonMap(keyId, keyPair.getPublic())).marshal(),
                StandardCharsets.UTF_8);
        return set.substring(set.indexOf('[') + 1, set.lastIndexOf(']'));
    }

    private static String jwks(String... keys) {
        return "{\"keys\":[" + String.join(",", keys) + "]}";
    }

    private static Workload.JWTBundlesResponse response(String own, String federated) {
        return Workload.JWTBundlesResponse.newBuilder()
                .putBundles(OWN.toIdString(), ByteString.copyFromUtf8(own))
                .putBundles(FEDERATED.toIdString(), ByteString.copyFromUtf8(federated))
                .build();
    }

    // Sends the first response when the watch starts and the others on request, on a stream that stays open.
    private static final class Agent extends SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIImplBase {

        private final Workload.JWTBundlesResponse first;
        private final BlockingQueue<StreamObserver<Workload.JWTBundlesResponse>> streams = new LinkedBlockingQueue<>();

        private Agent(Workload.JWTBundlesResponse first) {
            this.first = first;
        }

        @Override
        public void fetchJWTBundles(Workload.JWTBundlesRequest request,
                                    StreamObserver<Workload.JWTBundlesResponse> responseObserver) {
            responseObserver.onNext(first);
            streams.add(responseObserver);
        }

        private void send(Workload.JWTBundlesResponse response) throws InterruptedException {
            StreamObserver<Workload.JWTBundlesResponse> stream =
                    streams.poll(TIMEOUT.getSeconds(), TimeUnit.SECONDS);
            assertNotNull(stream, "the watch was not started");
            stream.onNext(response);
            streams.add(stream);
        }
    }
}
