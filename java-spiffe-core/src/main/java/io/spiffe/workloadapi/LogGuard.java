package io.spiffe.workloadapi;

/**
 * Runs log calls so that an exception thrown by the application's logging doesn't reach the code that logs.
 */
final class LogGuard {

    private LogGuard() {
    }

    // A java.util.logging filter or handler can throw out of Logger.log, and an exception that escapes a gRPC stream
    // observer ends its watch. Only the log call goes in here: an exception from a watcher must still propagate.
    // Exception and not RuntimeException, because a handler written in Kotlin or Scala can throw a checked exception.
    // An Error is not caught: it reports a problem of the JVM or of the build, not of the logging.
    static void run(final Runnable logCall) {
        try {
            logCall.run();
        } catch (Exception e) {
            if (e instanceof InterruptedException) {
                // Throwing it cleared the thread's interrupt status.
                Thread.currentThread().interrupt();
            }
            // Dropped: logging it would call the same filter or handler again.
        }
    }
}
