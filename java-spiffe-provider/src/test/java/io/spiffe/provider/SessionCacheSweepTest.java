package io.spiffe.provider;

import io.spiffe.provider.TlsSessionResumptionTest.Authority;
import io.spiffe.provider.TlsSessionResumptionTest.Peer;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.X509TrustManager;
import java.lang.management.ManagementFactory;
import java.net.InetAddress;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * On real SunJSSE: after the client's SVID rotates, several connections find their sessions stale at once, and each
 * drops its session and sweeps the client session cache. SunJSSE's getIds() invalidates sessions that timed out while
 * it holds the cache's lock, and a session's invalidate() holds the session's lock while it removes the session from
 * the cache. Sweeps that meet on a session that timed out but is still cached must not deadlock.
 */
class SessionCacheSweepTest {

    private static final int SESSIONS = 16;
    private static final int ROUNDS = 5;
    private static final long TIMEOUT_SECONDS = 15;

    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.2", "TLSv1.3"})
    void concurrentSweepsOverSessionsThatTimedOutWhileCached_doNotDeadlock(String protocol) throws Exception {
        for (int round = 0; round < ROUNDS; round++) {
            Authority authority = new Authority();
            Instant notAfter = Instant.now().plus(1, ChronoUnit.HOURS);
            Peer server = new Peer(authority, authority.issueSvid("server", notAfter));
            Peer client = new Peer(authority, authority.issueSvid("client", notAfter));
            SSLContext serverContext = server.newContext(protocol);
            SSLContext clientContext = client.newContext(protocol);
            ExecutorService threads = Executors.newCachedThreadPool(runnable -> {
                Thread thread = new Thread(runnable);
                thread.setDaemon(true);
                return thread;
            });
            List<SSLServerSocket> listeners = new ArrayList<>();
            try {
                // One session per server, so that the client caches SESSIONS sessions.
                List<SSLSession> sessions = new ArrayList<>();
                for (int i = 0; i < SESSIONS; i++) {
                    SSLServerSocket listener = (SSLServerSocket) serverContext.getServerSocketFactory()
                            .createServerSocket(0, 5, InetAddress.getLoopbackAddress());
                    listener.setNeedClientAuth(true);
                    listener.setEnabledProtocols(new String[]{protocol});
                    listeners.add(listener);
                    threads.submit(() -> {
                        try (SSLSocket accepted = (SSLSocket) listener.accept()) {
                            accepted.getOutputStream().write(accepted.getInputStream().read());
                            accepted.getInputStream().read();
                        }
                        return null;
                    });
                    try (SSLSocket socket = (SSLSocket) clientContext.getSocketFactory()
                            .createSocket(InetAddress.getLoopbackAddress(), listener.getLocalPort())) {
                        socket.setEnabledProtocols(new String[]{protocol});
                        socket.getOutputStream().write(1);
                        socket.getInputStream().read();
                        sessions.add(socket.getSession());
                    }
                }
                // The SVID rotates. Lowering the timeout keeps the cache expiry of the sessions already cached, so
                // once it has passed they are timed out by their creation time while they are still cached.
                SSLSessionContext cache = clientContext.getClientSessionContext();
                client.svid = authority.issueSvid("client", notAfter);
                X509Certificate current = client.svid.getLeaf();
                cache.setSessionTimeout(1);
                Thread.sleep(1200);
                PeerRevalidator revalidator = new PeerRevalidator(new AcceptAll(), () -> current, cache);

                CyclicBarrier start = new CyclicBarrier(SESSIONS);
                CountDownLatch done = new CountDownLatch(SESSIONS);
                for (SSLSession session : sessions) {
                    threads.submit(() -> {
                        try {
                            start.await();
                            revalidator.dropIfStale(session);
                        } finally {
                            done.countDown();
                        }
                        return null;
                    });
                }
                boolean finished = done.await(TIMEOUT_SECONDS, TimeUnit.SECONDS);
                assertNull(ManagementFactory.getThreadMXBean().findDeadlockedThreads(),
                        "sweeps deadlocked in round " + (round + 1));
                assertTrue(finished, "sweeps did not finish in round " + (round + 1));
            } finally {
                for (SSLServerSocket listener : listeners) {
                    listener.close();
                }
                threads.shutdownNow();
            }
        }
    }

    private static final class AcceptAll implements X509TrustManager {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) {
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }
}
