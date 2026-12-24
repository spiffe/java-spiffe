package io.spiffe.workloadapi;

import com.google.protobuf.ByteString;
import io.grpc.ManagedChannel;
import io.grpc.Server;
import io.grpc.Status;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.inprocess.InProcessServerBuilder;
import io.grpc.stub.ServerCallStreamObserver;
import io.grpc.stub.StreamObserver;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.x509svid.X509Svid;
import io.spiffe.workloadapi.grpc.SpiffeWorkloadAPIGrpc;
import io.spiffe.workloadapi.grpc.Workload;
import io.spiffe.workloadapi.internal.ManagedChannelWrapper;
import io.spiffe.workloadapi.retry.ExponentialBackoffPolicy;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.Constructor;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.Random;
import java.util.TreeMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RunnableScheduledFuture;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.stream.Collectors;

import static io.spiffe.utils.TestUtils.toUri;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Sends sequences of agent responses to a {@link DefaultX509Source} and, after each one, compares what the source shows
 * with what it should hold. The client, the parser and the retries are the real ones. The agent is an in-process gRPC
 * server, and a retry runs when the sequence needs it instead of after its delay. All of it runs on the test's thread.
 * <p>
 * A sequence is a list of events:
 * <ul>
 * <li>{@code update a.test=13 example.org=2 svid=ba}: a response with the SVIDs {@code b} and {@code a}, the authority
 * {@code 2} for their trust domain, and the authorities {@code 1} and {@code 3} for the federated {@code a.test}
 * <li>{@code reject KEY example.org=2 svid=a}: the same kind of response, with a {@link Flaw}
 * <li>{@code end UNAVAILABLE}: the agent ends the stream with this status. If the client retries, the next event
 * arrives on the new stream.
 * <li>{@code close}: the application closes the source, but not the client that it supplied
 * </ul>
 * The first update is the first response. The events before it end the attempts made while {@code newSource} waits.
 * <p>
 * A failure prints its seed and a call to {@link #play} that reproduces it, to paste into a test here.
 */
class DefaultX509SourceSequenceTest {

    private static final int SEQUENCES_PER_SEED = 40;

    private static final String OWN = "example.org";
    private static final List<String> DOMAINS = Arrays.asList("a.test", "b.test", "c.test", OWN);
    private static final String SVID = "svid";

    private static final List<String> RETRIED =
            Arrays.asList("OK", "UNAVAILABLE", "PERMISSION_DENIED", "CANCELLED", "INTERNAL");
    private static final List<String> NOT_RETRIED =
            Arrays.asList("INVALID_ARGUMENT", "UNAUTHENTICATED", "UNIMPLEMENTED", "FAILED_PRECONDITION");
    // The delays of the default policy, as the README lists them. The last one repeats.
    private static final long[] BACKOFF_SECONDS = {1, 2, 4, 8, 16, 32, 60};

    private static final ByteString CORRUPT = ByteString.copyFrom(new byte[]{1, 2, 3});
    // a and b have the same SPIFFE ID, as before and after a rotation.
    private static final List<X509Svid> SVIDS = new ArrayList<>();
    private static final List<X509Certificate> AUTHORITIES = new ArrayList<>();

    // Rejected updates and ended streams are logged with their stack traces. The field keeps the logger alive.
    private static final Logger LOGGER = Logger.getLogger("io.spiffe");
    private static Level previousLevel;

    enum Flaw {
        CERTIFICATE, KEY, SPIFFE_ID, OWN_BUNDLE, EMPTY_OWN_BUNDLE, FEDERATED_BUNDLE, EMPTY_FEDERATED_BUNDLE,
        FEDERATED_NAME, NO_SVIDS,
        /** The response is valid, but the application's SVID picker selects nothing. */
        NOT_PICKED
    }

    @BeforeAll
    static void setUp() throws Exception {
        previousLevel = LOGGER.getLevel();
        LOGGER.setLevel(Level.OFF);

        SVIDS.add(X509Svid.parseRaw(read("workloadapi/svid.der"), read("workloadapi/svid.key.der")));
        SVIDS.add(X509Svid.parseRaw(read("x509svid/cert.der"), read("x509svid/keyEC.der")));
        SVIDS.add(X509Svid.load(path("x509svid/good-leaf-only.pem"), path("x509svid/key-pkcs8-rsa.pem")));
        for (String ca : Arrays.asList(
                "workloadapi/bundle.der", "workloadapi/federated-bundle.pem", "internal/bundle.pem")) {
            AUTHORITIES.add((X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(read(ca))));
        }
    }

    @AfterAll
    static void tearDown() {
        LOGGER.setLevel(previousLevel);
    }

    @ParameterizedTest(name = "seed {0}")
    @ValueSource(longs = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10})
    void randomSequences(long seed) {
        Random random = new Random(seed);
        for (int i = 0; i < SEQUENCES_PER_SEED; i++) {
            List<String> events = randomSequence(random);
            Throwable failure = failureOf(events);
            if (failure != null) {
                List<String> shortest = shorten(events);
                throw new AssertionError(String.format("Seed %d, sequence %d. Reproduce with:%nplay(\"%s\");%n%s",
                        seed, i, String.join("\",\n        \"", shortest), failureOf(shortest)), failure);
            }
        }
    }

    @Test
    void bundlesAndAuthoritiesChangeOnTheirOwn() throws Exception {
        play("update example.org=12 svid=a",
                "update a.test=12 example.org=12 svid=a",
                "update a.test=2 example.org=2 svid=a",
                "update example.org=2 svid=a");
    }

    @Test
    void oneBadPartRejectsTheWholeResponse() throws Exception {
        play("update a.test=1 example.org=1 svid=a",
                "reject FEDERATED_BUNDLE a.test=1 b.test=2 example.org=12 svid=b",
                "reject EMPTY_FEDERATED_BUNDLE a.test=1 b.test=2 example.org=12 svid=b",
                // Only the second SVID is bad. The source would pick the first.
                "reject CERTIFICATE b.test=2 example.org=12 svid=bc");
    }

    @Test
    void responseWithoutAPickedSvidDoesNotChangeTheBundles() throws Exception {
        play("update a.test=1 example.org=1 svid=a",
                "reject NOT_PICKED b.test=2 example.org=12 svid=b");
    }

    @Test
    void onlyAnAcceptedResponseResetsTheBackoff() throws Exception {
        play("end PERMISSION_DENIED",
                "end PERMISSION_DENIED",
                "update example.org=1 svid=a",
                "end UNAVAILABLE",
                "end UNAVAILABLE",
                "reject KEY example.org=1 svid=a",
                "end UNAVAILABLE",
                "update example.org=1 svid=a",
                "end UNAVAILABLE");
    }

    @Test
    void responseAfterClose() throws Exception {
        play("update example.org=1 svid=a",
                "close",
                "update a.test=2 example.org=2 svid=b");
    }

    // ---- Sequences

    private static List<String> randomSequence(Random random) {
        List<String> events = new ArrayList<>();
        while (random.nextInt(3) == 0) {
            events.add("end " + pick(RETRIED, random));
        }
        Map<String, String> response = parse("example.org=1 svid=a");
        events.add("update " + format(response));
        for (int remaining = random.nextInt(25); remaining > 0; remaining--) {
            // Mostly one edit of the previous response: unrelated responses rarely differ in a single bundle.
            for (int edits = random.nextInt(5) == 0 ? 5 : 1; edits > 0; edits--) {
                edit(response, random);
            }
            int kind = random.nextInt(40);
            if (kind < 18) {
                events.add("update " + format(response));
            } else if (kind < 27) {
                events.add("reject " + pick(Arrays.asList(Flaw.values()), random) + " " + format(response));
            } else if (kind < 38) {
                for (int times = random.nextInt(4) == 0 ? 8 : 1; times > 0; times--) {
                    events.add("end " + pick(RETRIED, random));
                }
            } else {
                events.add(kind == 38 ? "end " + pick(NOT_RETRIED, random) : "close");
            }
        }
        return events;
    }

    /** Gives one part of the response a random value, possibly the one it has. An empty one removes the bundle. */
    private static void edit(Map<String, String> response, Random random) {
        String part = random.nextInt(5) == 0 ? SVID : pick(DOMAINS, random);
        List<String> values = Arrays.asList((part.equals(SVID) ? "a b c" : "1 2 3").split(" "));
        Collections.shuffle(values, random);
        boolean optional = !part.equals(SVID) && !part.equals(OWN);
        int size = optional ? random.nextInt(4) : 1 + random.nextInt(3);
        String value = values.stream().limit(size).collect(Collectors.joining());
        response.put(part, part.equals(SVID) ? value : sorted(value));
        response.values().removeIf(String::isEmpty);
    }

    /** Drops each event that the failure doesn't need, except the first update. */
    private static List<String> shorten(List<String> events) {
        List<String> shortest = new ArrayList<>(events);
        int first = firstUpdate(events);
        for (int i = events.size() - 1; i >= 0; i--) {
            String event = shortest.get(i);
            if (i != first) {
                shortest.remove(i);
                if (failureOf(shortest) == null) {
                    shortest.add(i, event);
                }
            }
        }
        return shortest;
    }

    private static Throwable failureOf(List<String> events) {
        try {
            play(events.toArray(new String[0]));
            return null;
        } catch (Exception | AssertionError e) {
            return e;
        }
    }

    private static int firstUpdate(List<String> events) {
        int i = 0;
        while (!events.get(i).startsWith("update ")) {
            i++;
        }
        return i;
    }

    private static void play(String... sequence) throws Exception {
        List<String> events = Arrays.asList(sequence);
        int first = firstUpdate(events);
        try (Run run = new Run()) {
            run.start(events.subList(0, first), events.get(first));
            run.check(events.get(first));
            for (String event : events.subList(first + 1, events.size())) {
                run.apply(event);
                run.check(event);
            }
            run.closeClient();
        }
    }

    /** One sequence: the source, its client and the agent, and what the source should show. */
    private static final class Run implements AutoCloseable {
        private final Agent agent = new Agent();
        private final Retries retries = new Retries();
        private Server server;
        private ManagedChannel channel;
        private DefaultWorkloadApiClient client;
        private DefaultX509Source source;
        private boolean pickNothing;

        // The model. The response is the last one that was accepted.
        private Map<String, String> accepted;
        private boolean closed;
        private boolean waiting;
        private boolean ended;
        private int failures;
        private int attempts = 1;
        private final List<Long> delays = new ArrayList<>();

        /** Not in the constructor, so that {@link #close()} releases what a failure leaves behind. */
        void start(List<String> endsBeforeFirstUpdate, String firstUpdate) throws Exception {
            String name = InProcessServerBuilder.generateName();
            server = InProcessServerBuilder.forName(name).directExecutor().addService(agent).build().start();
            channel = InProcessChannelBuilder.forName(name).directExecutor().build();
            client = newClient(channel, retries);

            accepted = parse(argument(firstUpdate));
            agent.first = response(accepted, null);
            for (String end : endsBeforeFirstUpdate) {
                agent.endsBeforeFirst.add(Status.Code.valueOf(argument(end)).toStatus());
                expectRetry();
                attempts++;
            }
            waiting = false;
            failures = 0;

            // newSource blocks this thread after it registers the watch, so the first response has to be there by then.
            // Nothing can arrive later, so the timeout only keeps a failure short.
            WorkloadApiClient retryingClient = new WorkloadApiClientStub() {
                @Override
                public void watchX509Context(Watcher<X509Context> watcher) {
                    client.watchX509Context(watcher);
                    while (!retries.pending().isEmpty()) {
                        retries.runPending();
                    }
                }
            };
            source = DefaultX509Source.newSource(DefaultX509Source.X509SourceOptions.builder()
                    .workloadApiClient(retryingClient)
                    .initTimeout(Duration.ofMillis(1))
                    .svidPicker(svids -> pickNothing ? null : svids.get(0))
                    .build());
        }

        void apply(String event) throws Exception {
            if (event.equals("close")) {
                source.close();
                closed = true;
                return;
            }
            if (ended) {
                return;
            }
            if (waiting) {
                retries.runPending();
                waiting = false;
                attempts++;
            }
            String argument = argument(event);
            if (event.startsWith("end ")) {
                // What the source shows after a denial or a final status isn't a documented guarantee. Today it
                // keeps the last accepted response, and this records that.
                if (NOT_RETRIED.contains(argument)) {
                    ended = true;
                } else {
                    expectRetry();
                }
                agent.end(Status.Code.valueOf(argument).toStatus());
            } else if (event.startsWith("reject ")) {
                Flaw flaw = Flaw.valueOf(argument.substring(0, argument.indexOf(' ')));
                pickNothing = flaw == Flaw.NOT_PICKED;
                agent.stream.onNext(response(parse(argument(argument)), flaw));
                if (pickNothing) {
                    // Also what happens today and not a documented guarantee: the client accepted the response
                    // before the source rejected it, so the backoff starts again.
                    failures = 0;
                }
                pickNothing = false;
            } else {
                accepted = parse(argument);
                failures = 0;
                agent.stream.onNext(response(accepted, null));
            }
        }

        private void expectRetry() {
            waiting = true;
            delays.add(BACKOFF_SECONDS[Math.min(failures, BACKOFF_SECONDS.length - 1)]);
            failures++;
        }

        void check(String event) throws Exception {
            String after = "after \"" + event + "\"";
            assertEquals(attempts, agent.attempts, "connection attempts " + after);
            assertEquals(delays, retries.delays, "retry delays " + after);
            assertEquals(waiting ? 1 : 0, retries.pending().size(), "waiting retries " + after);
            if (closed) {
                assertThrows(IllegalStateException.class, source::getX509Svid, after);
                for (String domain : DOMAINS) {
                    assertThrows(IllegalStateException.class,
                            () -> source.getBundleForTrustDomain(TrustDomain.parse(domain)), after);
                }
                return;
            }
            // The picker takes the first SVID.
            Map<String, String> expected = new TreeMap<>(accepted);
            expected.put(SVID, accepted.get(SVID).substring(0, 1));
            assertEquals(expected, shown(), after);
        }

        private Map<String, String> shown() {
            Map<String, String> shown = new TreeMap<>();
            for (int i = 0; i < SVIDS.size(); i++) {
                if (SVIDS.get(i).getChain().equals(source.getX509Svid().getChain())) {
                    shown.put(SVID, "abc".substring(i, i + 1));
                }
            }
            for (String domain : DOMAINS) {
                try {
                    shown.put(domain, sorted(source.getBundleForTrustDomain(TrustDomain.parse(domain))
                            .getX509Authorities().stream()
                            .map(authority -> String.valueOf(AUTHORITIES.indexOf(authority) + 1))
                            .collect(Collectors.joining())));
                } catch (BundleNotFoundException e) {
                    // Not shown.
                }
            }
            return shown;
        }

        /** Closing the client ends the watch, whether it has a stream or waits to retry. */
        void closeClient() {
            client.close();
            assertEquals(0, retries.pending().size(), "waiting retries after closing the client");
            assertTrue(waiting || ended || agent.stream.isCancelled(), "stream still open after closing the client");
        }

        @Override
        public void close() {
            if (source != null) {
                source.close();
            }
            // Before the client, which waits for any stream that it can't cancel itself.
            if (channel != null) {
                channel.shutdownNow();
            }
            if (client != null) {
                client.close();
            }
            if (server != null) {
                server.shutdownNow();
            }
            retries.shutdownNow();
        }
    }

    // ---- Agent, client and retries

    private static final class Agent extends SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIImplBase {
        private final Queue<Status> endsBeforeFirst = new ArrayDeque<>();
        private Workload.X509SVIDResponse first;
        private ServerCallStreamObserver<Workload.X509SVIDResponse> stream;
        private int attempts;

        @Override
        public void fetchX509SVID(Workload.X509SVIDRequest request,
                                  StreamObserver<Workload.X509SVIDResponse> responseObserver) {
            attempts++;
            stream = (ServerCallStreamObserver<Workload.X509SVIDResponse>) responseObserver;
            if (!endsBeforeFirst.isEmpty()) {
                end(endsBeforeFirst.remove());
            } else if (first != null) {
                Workload.X509SVIDResponse response = first;
                first = null;
                stream.onNext(response);
            }
        }

        void end(Status status) {
            if (status.isOk()) {
                stream.onCompleted();
            } else {
                stream.onError(status.asRuntimeException());
            }
        }
    }

    /** Records the delay of each retry and holds it until {@link #runPending()} runs it on the calling thread. */
    private static final class Retries extends ScheduledThreadPoolExecutor {
        private final List<Long> delays = new ArrayList<>();

        Retries() {
            super(1);
        }

        @Override
        public ScheduledFuture<?> schedule(Runnable retry, long delay, TimeUnit unit) {
            delays.add(unit.toSeconds(delay));
            return super.schedule(retry, 1, TimeUnit.DAYS);
        }

        List<RunnableScheduledFuture<?>> pending() {
            return getQueue().stream()
                    .map(retry -> (RunnableScheduledFuture<?>) retry)
                    .filter(retry -> !retry.isDone())
                    .collect(Collectors.toList());
        }

        void runPending() {
            RunnableScheduledFuture<?> retry = pending().get(0);
            retry.run();
            assertDoesNotThrow(() -> retry.get());
        }
    }

    // Only the private constructor takes the executor that runs the retries.
    private static DefaultWorkloadApiClient newClient(ManagedChannel channel, Retries retries) throws Exception {
        Constructor<DefaultWorkloadApiClient> constructor = DefaultWorkloadApiClient.class.getDeclaredConstructor(
                SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIStub.class,
                SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIBlockingStub.class,
                ManagedChannelWrapper.class,
                ExponentialBackoffPolicy.class,
                ScheduledExecutorService.class,
                ExecutorService.class);
        constructor.setAccessible(true);
        return constructor.newInstance(
                SpiffeWorkloadAPIGrpc.newStub(channel),
                SpiffeWorkloadAPIGrpc.newBlockingStub(channel),
                new ManagedChannelWrapper(channel),
                ExponentialBackoffPolicy.DEFAULT,
                retries,
                Executors.newCachedThreadPool());
    }

    // ---- Responses

    private static Workload.X509SVIDResponse response(Map<String, String> content, Flaw flaw) throws Exception {
        Workload.X509SVIDResponse.Builder response = Workload.X509SVIDResponse.newBuilder();
        for (char name : content.get(SVID).toCharArray()) {
            X509Svid svid = SVIDS.get(name - 'a');
            response.addSvids(Workload.X509SVID.newBuilder()
                    .setSpiffeId(svid.getSpiffeId().toString())
                    .setX509Svid(ByteString.copyFrom(svid.marshalRawCertificates()))
                    .setX509SvidKey(ByteString.copyFrom(svid.marshalRawPrivateKey()))
                    .setBundle(bundle(content.get(OWN))));
        }
        for (String domain : DOMAINS) {
            if (!domain.equals(OWN) && content.containsKey(domain)) {
                response.putFederatedBundles("spiffe://" + domain, bundle(content.get(domain)));
            }
        }
        if (flaw == null) {
            return response.build();
        }
        // The last SVID, so that the ones before it are valid.
        Workload.X509SVID.Builder svid = response.getSvidsBuilder(response.getSvidsCount() - 1);
        switch (flaw) {
            case CERTIFICATE: svid.setX509Svid(CORRUPT); break;
            case KEY: svid.setX509SvidKey(CORRUPT); break;
            case SPIFFE_ID: svid.setSpiffeId("spiffe://example.org/other"); break;
            case OWN_BUNDLE: svid.setBundle(CORRUPT); break;
            case EMPTY_OWN_BUNDLE: svid.setBundle(ByteString.EMPTY); break;
            case FEDERATED_BUNDLE: response.putFederatedBundles("spiffe://a.test", CORRUPT); break;
            case EMPTY_FEDERATED_BUNDLE: response.putFederatedBundles("spiffe://a.test", ByteString.EMPTY); break;
            case FEDERATED_NAME: response.putFederatedBundles("not a trust domain", bundle("1")); break;
            case NO_SVIDS: response.clearSvids(); break;
            default: break;
        }
        return response.build();
    }

    private static ByteString bundle(String authorities) throws Exception {
        ByteArrayOutputStream der = new ByteArrayOutputStream();
        for (char name : authorities.toCharArray()) {
            der.write(AUTHORITIES.get(name - '1').getEncoded());
        }
        return ByteString.copyFrom(der.toByteArray());
    }

    private static Map<String, String> parse(String response) {
        Map<String, String> content = new TreeMap<>();
        for (String part : response.split(" ")) {
            content.put(part.substring(0, part.indexOf('=')), part.substring(part.indexOf('=') + 1));
        }
        return content;
    }

    private static String format(Map<String, String> content) {
        return content.entrySet().stream().map(Map.Entry::toString).collect(Collectors.joining(" "));
    }

    private static String argument(String event) {
        return event.substring(event.indexOf(' ') + 1);
    }

    private static String sorted(String value) {
        return value.chars().sorted().mapToObj(c -> String.valueOf((char) c)).collect(Collectors.joining());
    }

    private static <T> T pick(List<T> values, Random random) {
        return values.get(random.nextInt(values.size()));
    }

    private static byte[] read(String name) throws Exception {
        return Files.readAllBytes(path(name));
    }

    private static Path path(String name) throws Exception {
        return Paths.get(toUri("testdata/" + name));
    }
}
