package io.spiffe.workloadapi;

import io.grpc.Status;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.JwtSourceException;
import io.spiffe.exception.X509SourceException;
import io.spiffe.spiffeid.TrustDomain;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.Closeable;
import java.io.IOException;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

// An exception that the application's logging throws out of a log call doesn't change what a source does.
class SourceLoggingFailureTest {

    private static final Duration LIMIT = Duration.ofSeconds(5);

    private ScriptedWorkloadApi workloadApi;
    private DefaultWorkloadApiClient client;

    // The JWT sources read their default timeout when their class is loaded, and the tests of those sources rely on this
    // value. The tests here pass their own timeouts.
    @BeforeAll
    static void setDefaultJwtSourceTimeout() {
        System.setProperty(DefaultJwtSource.TIMEOUT_SYSTEM_PROPERTY, "PT1S");
    }

    @AfterEach
    void tearDown() throws InterruptedException {
        client.close();
        workloadApi.close();
    }

    @ParameterizedTest
    @MethodSource("sourcesAndKinds")
    void updatesAreAppliedOverTheSameStream(SourceKind sourceKind, ThrowingLogging.Kind loggingKind) throws Exception {
        start((number, stream) -> stream.update(1));

        try (Closeable source = sourceKind.open(client, LIMIT);
             ThrowingLogging logging = new ThrowingLogging(loggingKind)) {
            workloadApi.lastStream().update(2);
            assertApplied(sourceKind, source, 2);
            logging.assertThrew();

            workloadApi.lastStream().update(3);
            assertApplied(sourceKind, source, 3);
            assertEquals(1, workloadApi.streamCount());
        }
    }

    @ParameterizedTest
    @MethodSource("sourcesAndKinds")
    void lostStreamIsRetriedUntilTheNextUpdate(SourceKind sourceKind, ThrowingLogging.Kind loggingKind) throws Exception {
        start((number, stream) -> {
            if (number == 1) {
                stream.update(1);
            } else if (number < 4) {
                stream.fail(Status.UNAVAILABLE);
            } else {
                stream.update(2);
            }
        });

        try (Closeable source = sourceKind.open(client, LIMIT);
             ThrowingLogging logging = new ThrowingLogging(loggingKind)) {
            workloadApi.lastStream().fail(Status.UNAVAILABLE);
            assertApplied(sourceKind, source, 2);

            // The recovery is logged after the update is applied. If that log call ended the watch, update 3 would
            // not arrive on the same stream.
            logging.awaitThrew(StreamObservers.class, Level.INFO);
            workloadApi.lastStream().update(3);
            assertApplied(sourceKind, source, 3);
            assertEquals(4, workloadApi.streamCount());
        }
    }

    @ParameterizedTest
    @MethodSource("sourcesAndKinds")
    void newSourceWithoutTimeoutReturnsWithTheFirstUpdate(SourceKind sourceKind, ThrowingLogging.Kind loggingKind)
            throws Exception {
        start((number, stream) -> stream.update(1));

        try (ThrowingLogging logging = new ThrowingLogging(loggingKind);
             Closeable source = assertTimeoutPreemptively(LIMIT, () -> sourceKind.open(client, Duration.ZERO))) {
            assertTrue(sourceKind.hasUpdate(source, 1));
            logging.assertThrew();
        }
    }

    @ParameterizedTest
    @MethodSource("sourcesAndKinds")
    void newSourceWithoutTimeoutFailsWithATerminalError(SourceKind sourceKind, ThrowingLogging.Kind loggingKind)
            throws Exception {
        start((number, stream) -> stream.fail(Status.INVALID_ARGUMENT));

        try (ThrowingLogging logging = new ThrowingLogging(loggingKind)) {
            Exception error = assertTimeoutPreemptively(LIMIT, () -> assertThrows(Exception.class,
                    () -> sourceKind.open(client, Duration.ZERO)));

            assertInstanceOf(sourceKind.exceptionType, error);
            Throwable reported = error.getCause().getCause();
            assertEquals(Status.Code.INVALID_ARGUMENT, Status.fromThrowable(reported).getCode());
            logging.assertThrew();
        }
    }

    @ParameterizedTest
    @EnumSource(ThrowingLogging.Kind.class)
    void clientClosesItsChannel(ThrowingLogging.Kind loggingKind) throws Exception {
        start((number, stream) -> stream.update(1));

        try (ThrowingLogging logging = new ThrowingLogging(loggingKind)) {
            client.close();
            logging.assertThrew();
        }
        assertTrue(workloadApi.channelIsShutdown());
    }

    private void start(ScriptedWorkloadApi.Script script) throws IOException {
        workloadApi = new ScriptedWorkloadApi(script);
        client = workloadApi.newClient();
    }

    private static void assertApplied(SourceKind sourceKind, Closeable source, int update) throws InterruptedException {
        long deadline = System.nanoTime() + LIMIT.toNanos();
        while (!sourceKind.hasUpdate(source, update) && System.nanoTime() - deadline < 0) {
            TimeUnit.MILLISECONDS.sleep(5);
        }
        assertTrue(sourceKind.hasUpdate(source, update), "update " + update + " was not applied");
    }

    private static Stream<Arguments> sourcesAndKinds() {
        return Stream.of(SourceKind.values())
                .flatMap(source -> Stream.of(ThrowingLogging.Kind.values()).map(kind -> Arguments.of(source, kind)));
    }

    private enum SourceKind {
        X509(X509SourceException.class) {
            @Override
            Closeable open(WorkloadApiClient client, Duration timeout) throws Exception {
                return DefaultX509Source.newSource(DefaultX509Source.X509SourceOptions.builder()
                        .workloadApiClient(client).initTimeout(timeout).build());
            }

            @Override
            boolean hasUpdate(Closeable source, int number) {
                return ("update-" + number).equals(((X509Source) source).getX509Svid().getHint());
            }
        },
        JWT(JwtSourceException.class) {
            @Override
            Closeable open(WorkloadApiClient client, Duration timeout) throws Exception {
                return DefaultJwtSource.newSource(jwtOptions(client, timeout));
            }
        },
        CACHED_JWT(JwtSourceException.class) {
            @Override
            Closeable open(WorkloadApiClient client, Duration timeout) throws Exception {
                return CachedJwtSource.newSource(jwtOptions(client, timeout));
            }
        };

        private final Class<? extends Exception> exceptionType;

        SourceKind(Class<? extends Exception> exceptionType) {
            this.exceptionType = exceptionType;
        }

        abstract Closeable open(WorkloadApiClient client, Duration timeout) throws Exception;

        boolean hasUpdate(Closeable source, int number) {
            try {
                ((JwtSource) source).getBundleForTrustDomain(TrustDomain.parse("update-" + number + ".test"));
                return true;
            } catch (BundleNotFoundException e) {
                return false;
            }
        }

        private static JwtSourceOptions jwtOptions(WorkloadApiClient client, Duration timeout) {
            return JwtSourceOptions.builder().workloadApiClient(client).initTimeout(timeout).build();
        }
    }
}
