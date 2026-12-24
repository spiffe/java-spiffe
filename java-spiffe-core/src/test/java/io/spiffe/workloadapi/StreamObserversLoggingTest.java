package io.spiffe.workloadapi;

import io.grpc.Status;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.EOFException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

// The levels that a watch logs at when its stream fails, over an in-process gRPC server.
class StreamObserversLoggingTest {

    private static final Logger LOGGER = Logger.getLogger(StreamObservers.class.getName());

    private final List<LogRecord> records = new CopyOnWriteArrayList<>();
    private final Handler recorder = new Handler() {
        @Override
        public void publish(LogRecord record) {
            records.add(record);
        }

        @Override
        public void flush() {
        }

        @Override
        public void close() {
        }
    };
    private Level previousLevel;
    private ScriptedWorkloadApi workloadApi;

    @BeforeEach
    void setUp() {
        previousLevel = LOGGER.getLevel();
        LOGGER.setLevel(Level.ALL);
        LOGGER.addHandler(recorder);
    }

    @AfterEach
    void tearDown() throws InterruptedException {
        LOGGER.removeHandler(recorder);
        LOGGER.setLevel(previousLevel);
        workloadApi.close();
    }

    @ParameterizedTest
    @EnumSource(Watch.class)
    void outageLogsOneWarningAndOneInfo(Watch watch) throws Exception {
        // The second, third and fourth attempts fail. The other streams send an update and stay open.
        workloadApi = new ScriptedWorkloadApi((number, stream) -> {
            if (number > 1 && number < 5) {
                stream.fail(Status.UNAVAILABLE.withDescription("agent is down"));
            } else {
                stream.update(number);
            }
        });
        Recorder events = new Recorder();

        try (DefaultWorkloadApiClient client = workloadApi.newClient()) {
            watch.start(client, events);
            events.awaitUpdates(1);
            assertEquals(Collections.emptyList(), levels(), this::lines);

            workloadApi.lastStream().fail(Status.UNAVAILABLE.withDescription("agent stopped"));
            events.awaitUpdates(1);
            awaitRecords(5);
            assertEquals(Arrays.asList(Level.WARNING, Level.FINE, Level.FINE, Level.FINE, Level.INFO), levels(),
                    this::lines);
            assertEquals("agent stopped", Status.fromThrowable(records.get(0).getThrown()).getDescription());

            // The next outage is reported again, also when the server completes the stream.
            records.clear();
            workloadApi.lastStream().complete();
            events.awaitUpdates(1);
            awaitRecords(2);
            assertEquals(Arrays.asList(Level.WARNING, Level.INFO), levels(), this::lines);
            assertEquals(Collections.emptyList(), events.errors);

            records.clear();
        }
        assertEquals(Collections.emptyList(), levels(), this::lines);
    }

    // An agent that is down when the watch starts, and then answers that the workload isn't registered.
    @ParameterizedTest
    @EnumSource(Watch.class)
    void eachCauseOfAnOutageLogsOneWarning(Watch watch) throws Exception {
        workloadApi = new ScriptedWorkloadApi((number, stream) -> {
            if (number <= 2) {
                stream.fail(Status.UNAVAILABLE);
            } else if (number <= 4) {
                stream.fail(Status.PERMISSION_DENIED);
            } else {
                stream.update(number);
            }
        });
        Recorder events = new Recorder();

        try (DefaultWorkloadApiClient client = workloadApi.newClient()) {
            watch.start(client, events);
            events.awaitUpdates(1);
            awaitRecords(5);
            assertEquals(Arrays.asList(
                    "WARNING UNAVAILABLE", "FINE UNAVAILABLE",
                    "WARNING PERMISSION_DENIED", "FINE PERMISSION_DENIED",
                    "INFO"), levelsAndCauses(), this::lines);

            // The update starts over: the same causes are reported again.
            records.clear();
            workloadApi.lastStream().fail(Status.PERMISSION_DENIED);
            events.awaitUpdates(1);
            awaitRecords(2);
            assertEquals(Arrays.asList("WARNING PERMISSION_DENIED", "INFO"), levelsAndCauses(), this::lines);
        }
    }

    // UNKNOWN is the code that gRPC derives from an exception without a status, such as the one for a completed stream.
    @ParameterizedTest
    @EnumSource(Watch.class)
    void alternatingCausesLogOneWarningEach(Watch watch) throws Exception {
        workloadApi = new ScriptedWorkloadApi((number, stream) -> {
            if (number == 5) {
                stream.update(number);
            } else if (number % 2 == 0) {
                stream.fail(Status.UNKNOWN);
            } else {
                stream.complete();
            }
        });
        Recorder events = new Recorder();

        try (DefaultWorkloadApiClient client = workloadApi.newClient()) {
            watch.start(client, events);
            events.awaitUpdates(1);
            awaitRecords(5);
            assertEquals(Arrays.asList(
                    "WARNING completed", "WARNING UNKNOWN",
                    "FINE completed", "FINE UNKNOWN",
                    "INFO"), levelsAndCauses(), this::lines);
        }
    }

    @ParameterizedTest
    @EnumSource(Watch.class)
    void exhaustedRetriesLogSevere(Watch watch) throws Exception {
        workloadApi = new ScriptedWorkloadApi((number, stream) -> stream.fail(Status.UNAVAILABLE));
        Recorder events = new Recorder();

        try (DefaultWorkloadApiClient client = workloadApi.newClient(2)) {
            watch.start(client, events);
            events.awaitError();
        }

        // No line promises a reconnection: each one is logged before the retry is scheduled, and the last isn't.
        assertEquals(Arrays.asList(
                "WARNING: " + watch.logName + " stream lost. Repeated failures with the same cause are logged at FINE",
                "FINE: " + watch.logName + " stream lost again",
                "FINE: " + watch.logName + " stream lost again",
                "SEVERE: " + watch.logName + " watch ended, no further updates will arrive"), messages(), this::lines);
    }

    @ParameterizedTest
    @EnumSource(Watch.class)
    void errorThatIsNotRetriedLogsOnlySevere(Watch watch) throws Exception {
        workloadApi = new ScriptedWorkloadApi((number, stream) -> stream.fail(Status.INVALID_ARGUMENT));
        Recorder events = new Recorder();

        try (DefaultWorkloadApiClient client = workloadApi.newClient()) {
            watch.start(client, events);
            events.awaitError();
        }

        assertEquals(Collections.singletonList(Level.SEVERE), levels(), this::lines);
        assertEquals(Status.Code.INVALID_ARGUMENT, Status.fromThrowable(records.get(0).getThrown()).getCode());
    }

    // The update is delivered before it is logged, so the last record can arrive after it.
    private void awaitRecords(int count) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (records.size() < count && System.nanoTime() - deadline < 0) {
            TimeUnit.MILLISECONDS.sleep(5);
        }
    }

    private List<Level> levels() {
        return records.stream().map(LogRecord::getLevel).collect(Collectors.toList());
    }

    private List<String> messages() {
        return records.stream().map(record -> record.getLevel() + ": " + record.getMessage()).collect(Collectors.toList());
    }

    private List<String> levelsAndCauses() {
        return records.stream().map(record -> {
            Throwable thrown = record.getThrown();
            if (thrown == null) {
                return record.getLevel().getName();
            }
            return record.getLevel() + " "
                    + (thrown instanceof EOFException ? "completed" : Status.fromThrowable(thrown).getCode());
        }).collect(Collectors.toList());
    }

    private String lines() {
        return records.stream()
                .map(record -> record.getLevel() + ": " + record.getMessage()
                        + (record.getThrown() == null ? "" : " + stack trace of " + record.getThrown()))
                .collect(Collectors.joining("\n", "log lines:\n", "\n"));
    }

    private enum Watch {
        X509_CONTEXT("X.509 context", (client, events) -> client.watchX509Context(events.watcher())),
        X509_BUNDLES("X.509 bundles", (client, events) -> client.watchX509Bundles(events.watcher())),
        JWT_BUNDLES("JWT bundles", (client, events) -> client.watchJwtBundles(events.watcher()));

        private final String logName;
        private final BiConsumer<WorkloadApiClient, Recorder> start;

        Watch(String logName, BiConsumer<WorkloadApiClient, Recorder> start) {
            this.logName = logName;
            this.start = start;
        }

        void start(WorkloadApiClient client, Recorder events) {
            start.accept(client, events);
        }
    }

    private static final class Recorder {
        private final Semaphore updates = new Semaphore(0);
        private final Semaphore errorCount = new Semaphore(0);
        private final List<Throwable> errors = new CopyOnWriteArrayList<>();

        <T> Watcher<T> watcher() {
            return new Watcher<T>() {
                @Override
                public void onUpdate(T update) {
                    updates.release();
                }

                @Override
                public void onError(Throwable error) {
                    errors.add(error);
                    errorCount.release();
                }
            };
        }

        void awaitUpdates(int count) throws InterruptedException {
            assertTrue(updates.tryAcquire(count, 5, TimeUnit.SECONDS), "timed out waiting for an update");
        }

        void awaitError() throws InterruptedException {
            assertTrue(errorCount.tryAcquire(5, TimeUnit.SECONDS), "timed out waiting for an error");
        }
    }
}
