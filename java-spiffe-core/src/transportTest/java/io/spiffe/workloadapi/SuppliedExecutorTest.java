package io.spiffe.workloadapi;

import io.spiffe.workloadapi.DefaultWorkloadApiClient.ClientOptions;
import io.spiffe.workloadapi.retry.ExponentialBackoffPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Runs the client on the platform's own {@code grpc-netty} module: the server's address isn't registered with
 * {@link TestChannelProvider}.
 */
class SuppliedExecutorTest {

    // The minimum documented in ClientOptions.
    private static final int MINIMUM_THREADS = 2;

    // More than Netty's default number of event loops, so that a client using that many would go through all of them.
    private static final int RESTARTS = 2 * Runtime.getRuntime().availableProcessors() + 2;

    @Test
    @Timeout(120)
    void watches_onTheSmallestDocumentedPool_receiveUpdatesAfterEveryServerRestart() throws Exception {
        assumeTrue(ClientTransport.unixSupported(), "no native transport for unix sockets");

        Semaphore updates = new Semaphore(0);
        try (WorkloadApiServer server = WorkloadApiServer.unix();
             WorkloadApiClient client = DefaultWorkloadApiClient.newClient(ClientOptions.builder()
                     .spiffeSocketPath(server.address().toString())
                     .executorService(Executors.newFixedThreadPool(MINIMUM_THREADS))
                     .exponentialBackoffPolicy(ExponentialBackoffPolicy.builder()
                             .initialDelay(Duration.ofMillis(100))
                             .maxDelay(Duration.ofMillis(100))
                             .build())
                     .build())) {
            client.watchX509Context(new UpdateCounter<>(updates));
            client.watchX509Bundles(new UpdateCounter<>(updates));
            client.watchJwtBundles(new UpdateCounter<>(updates));

            assertUpdateOfEveryWatch(updates, 0);
            for (int restarts = 1; restarts <= RESTARTS; restarts++) {
                server.restart();
                assertUpdateOfEveryWatch(updates, restarts);
            }
        }
    }

    private static void assertUpdateOfEveryWatch(Semaphore updates, int restarts) throws InterruptedException {
        assertTrue(updates.tryAcquire(3, 20, TimeUnit.SECONDS),
                "updates stopped after " + restarts + " of " + RESTARTS + " server restarts");
    }

    private static final class UpdateCounter<T> implements Watcher<T> {

        private final Semaphore updates;

        UpdateCounter(Semaphore updates) {
            this.updates = updates;
        }

        @Override
        public void onUpdate(T update) {
            updates.release();
        }

        @Override
        public void onError(Throwable error) {
            // a watch that ends stops counting updates, which fails the test
        }
    }
}
