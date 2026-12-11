package io.spiffe.provider;

import io.spiffe.provider.TlsSessionResumptionTest.Authority;
import io.spiffe.provider.TlsSessionResumptionTest.Peer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledForJreRange;
import org.junit.jupiter.api.condition.JRE;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import java.io.InputStream;
import java.lang.management.ManagementFactory;
import java.net.InetAddress;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * On real SunJSSE, TLS 1.2: a server socket's ALPN selector looks up the session of the socket it is handed, during a
 * renegotiation, while another thread checks the peer again. SunJSSE calls the selector on the reading thread, which
 * holds a lock of the provider; on JDK 8 and 11 the provider's getters, such as getUseClientMode(), take that lock
 * too. The check must not ask the provider for anything that waits for that lock while the lookup waits for the check.
 */
@EnabledForJreRange(max = JRE.JAVA_11)
class SocketSelectorLookupTest {

    private static final String PROTOCOL = "TLSv1.2";
    private static final long TIMEOUT_MILLIS = 10_000;

    @Test
    void selectorThatLooksTheSessionUp_duringARenegotiation_doesNotDeadlockWithARecheck() throws Exception {
        Authority authority = new Authority();
        Instant notAfter = Instant.now().plus(1, ChronoUnit.HOURS);
        Peer server = new Peer(authority, authority.issueSvid("server", notAfter));
        Peer client = new Peer(authority, authority.issueSvid("client", notAfter));
        AtomicInteger selectorCalls = new AtomicInteger();
        AtomicReference<String> selectorLookup = new AtomicReference<>("not called");
        AtomicReference<Throwable> recheckFailure = new AtomicReference<>();
        AtomicReference<Thread> recheck = new AtomicReference<>();
        AtomicReference<Throwable> serverFailure = new AtomicReference<>();
        try (SSLServerSocket listener = (SSLServerSocket) server.newContext(PROTOCOL).getServerSocketFactory()
                .createServerSocket(0, 5, InetAddress.getLoopbackAddress())) {
            listener.setNeedClientAuth(true);
            listener.setEnabledProtocols(new String[]{PROTOCOL});
            Thread reader = new Thread(() -> {
                try (SSLSocket socket = (SSLSocket) listener.accept()) {
                    socket.setHandshakeApplicationProtocolSelector((s, protocols) -> {
                        if (selectorCalls.incrementAndGet() == 2) {
                            // The renegotiation: another thread checks the peer again now, and the lookup below
                            // runs once that thread waits for a lock.
                            Thread thread = new Thread(() -> {
                                try {
                                    s.startHandshake();
                                } catch (Throwable t) {
                                    recheckFailure.set(t);
                                }
                            }, "recheck");
                            thread.setDaemon(true);
                            recheck.set(thread);
                            thread.start();
                            awaitWaitingOrDone(thread);
                            selectorLookup.set(s.getSession().getCipherSuite());
                        }
                        return "h2";
                    });
                    InputStream in = socket.getInputStream();
                    int value;
                    while ((value = in.read()) >= 0) {
                        socket.getOutputStream().write(value);
                    }
                } catch (Throwable t) {
                    serverFailure.set(t);
                }
            }, "reader");
            reader.setDaemon(true);
            reader.start();

            int echoed;
            try (HandDrivenTlsClient tls = new HandDrivenTlsClient(client.newContext(PROTOCOL, false), "localhost",
                    listener.getLocalPort(), PROTOCOL)) {
                SSLParameters parameters = tls.engine.getSSLParameters();
                parameters.setApplicationProtocols(new String[]{"h2"});
                tls.engine.setSSLParameters(parameters);
                tls.engine.beginHandshake();
                tls.handshake(false);
                tls.flush();
                tls.sendApplicationData(1);
                assertEquals(1, tls.readApplicationData());

                tls.engine.getSession().invalidate();
                tls.engine.beginHandshake();
                tls.handshake(false);
                tls.sendApplicationData(7);
                echoed = tls.readApplicationData();
            } finally {
                long[] deadlocked = ManagementFactory.getThreadMXBean().findDeadlockedThreads();
                assertNull(deadlocked, "threads deadlocked");
            }

            assertEquals(7, echoed);
            assertEquals(2, selectorCalls.get());
            assertFalse(selectorLookup.get().equals("not called"), "the selector's lookup did not return");
            Thread thread = recheck.get();
            thread.join(TIMEOUT_MILLIS);
            assertFalse(thread.isAlive(), "the recheck did not return");
            assertNull(recheckFailure.get(), "the recheck failed");
            reader.join(TIMEOUT_MILLIS);
            assertFalse(reader.isAlive(), "the server's reader did not end");
            assertNull(serverFailure.get(), "the server failed");
        }
    }

    // Waits, with a bound, until the thread waits for a lock or has ended.
    private static void awaitWaitingOrDone(Thread thread) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
        while (System.nanoTime() < deadline) {
            Thread.State state = thread.getState();
            if (state == Thread.State.WAITING || state == Thread.State.TIMED_WAITING
                    || state == Thread.State.BLOCKED || state == Thread.State.TERMINATED) {
                return;
            }
            Thread.yield();
        }
        assertTrue(false, "the recheck neither waited nor ended");
    }
}
