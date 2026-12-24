package io.spiffe.workloadapi;

import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

class LogGuardTest {

    @Test
    void dropsRuntimeException() {
        assertDoesNotThrow(() -> LogGuard.run(() -> {
            throw new IllegalStateException("logging failed");
        }));
    }

    @Test
    void dropsCheckedException() {
        assertDoesNotThrow(() -> LogGuard.run(() -> LogGuardTest.<RuntimeException>rethrow(new IOException("logging failed"))));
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
