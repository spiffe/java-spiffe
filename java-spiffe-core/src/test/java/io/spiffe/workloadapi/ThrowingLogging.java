package io.spiffe.workloadapi;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

// While open, every log call of the Workload API client, its watches and the sources throws, at any level: from a
// filter on each logger, or from a handler on the logger of their package.
final class ThrowingLogging implements AutoCloseable {

    enum Kind {
        FILTER,
        HANDLER,
        // Not possible in plain Java, but in Kotlin or Scala, or with a generic rethrow.
        HANDLER_WITH_CHECKED_EXCEPTION
    }

    // Loggers are weakly referenced by the LogManager, so they are kept here with their settings.
    private static final Logger PACKAGE_LOGGER = Logger.getLogger("io.spiffe.workloadapi");
    private static final List<Logger> LOGGERS = Arrays.asList(
            Logger.getLogger(StreamObservers.class.getName()),
            Logger.getLogger(DefaultWorkloadApiClient.class.getName()),
            Logger.getLogger(DefaultX509Source.class.getName()),
            Logger.getLogger(DefaultJwtSource.class.getName()),
            Logger.getLogger(CachedJwtSource.class.getName()));

    private final Kind kind;
    private final List<LogRecord> failed = new CopyOnWriteArrayList<>();
    private final Level previousLevel = PACKAGE_LOGGER.getLevel();
    private final Handler handler = new Handler() {
        @Override
        public void publish(LogRecord record) {
            fail(record);
        }

        @Override
        public void flush() {
        }

        @Override
        public void close() {
        }
    };

    ThrowingLogging(Kind kind) {
        this.kind = kind;
        PACKAGE_LOGGER.setLevel(Level.ALL);
        if (kind == Kind.FILTER) {
            LOGGERS.forEach(logger -> logger.setFilter(this::fail));
        } else {
            PACKAGE_LOGGER.addHandler(handler);
        }
    }

    private boolean fail(LogRecord record) {
        failed.add(record);
        if (kind == Kind.HANDLER_WITH_CHECKED_EXCEPTION) {
            throw ThrowingLogging.<RuntimeException>unchecked(new IOException("logging failed"));
        }
        throw new IllegalStateException("logging failed");
    }

    @SuppressWarnings("unchecked")
    private static <E extends Throwable> E unchecked(Throwable t) throws E {
        throw (E) t;
    }

    void assertThrew() {
        assertFalse(failed.isEmpty(), "nothing was logged");
    }

    // Waits until a log call of the class at the level has thrown.
    void awaitThrew(Class<?> source, Level level) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!threw(source, level)) {
            assertTrue(System.nanoTime() - deadline < 0, source.getSimpleName() + " logged nothing at " + level);
            TimeUnit.MILLISECONDS.sleep(5);
        }
    }

    private boolean threw(Class<?> source, Level level) {
        return failed.stream()
                .anyMatch(r -> r.getLoggerName().equals(source.getName()) && r.getLevel().equals(level));
    }

    @Override
    public void close() {
        LOGGERS.forEach(logger -> logger.setFilter(null));
        PACKAGE_LOGGER.removeHandler(handler);
        PACKAGE_LOGGER.setLevel(previousLevel);
    }
}
