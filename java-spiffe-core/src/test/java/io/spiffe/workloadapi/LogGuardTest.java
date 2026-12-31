package io.spiffe.workloadapi;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LogGuardTest {

    @AfterEach
    void clearInterruptStatus() {
        Thread.interrupted();
    }

    @Test
    void dropsRuntimeException() {
        assertDoesNotThrow(() -> LogGuard.run(() -> {
            throw new IllegalStateException("logging failed");
        }));
        assertFalse(Thread.currentThread().isInterrupted());
    }

    @Test
    void dropsCheckedException() {
        assertDoesNotThrow(() -> LogGuard.run(() -> LogGuardTest.<RuntimeException>rethrow(new IOException("logging failed"))));
        assertFalse(Thread.currentThread().isInterrupted());
    }

    @Test
    void dropsInterruptedExceptionAndKeepsTheInterruptStatus() {
        assertDoesNotThrow(() -> LogGuard.run(() -> LogGuardTest.<RuntimeException>rethrow(new InterruptedException())));
        assertTrue(Thread.currentThread().isInterrupted());
    }

    @SuppressWarnings("unchecked")
    private static <E extends Throwable> void rethrow(Throwable t) throws E {
        throw (E) t;
    }

    @Test
    void propagatesError() {
        Error error = new NoClassDefFoundError("logging");

        assertSame(error, assertThrows(Error.class, () -> LogGuard.run(() -> {
            throw error;
        })));
    }
}
