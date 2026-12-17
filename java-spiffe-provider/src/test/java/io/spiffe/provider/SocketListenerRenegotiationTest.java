package io.spiffe.provider;

import io.spiffe.provider.TlsSessionResumptionTest.Authority;
import io.spiffe.provider.TlsSessionResumptionTest.Peer;
import io.spiffe.svid.x509svid.X509Svid;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * On real SunJSSE: a {@link javax.net.ssl.HandshakeCompletedListener} of a server socket must not receive the
 * session of a renegotiation that was never checked.
 * <p>
 * A TLS 1.2 client holds a valid identity ("good") and a resumable session of an identity that the server stops
 * accepting ("bad"). On one connection it renegotiates three times, with no application data in between: #0 to a new
 * valid session, whose check after the handshake is slow, #1 resuming the "bad" session, which does not call the
 * trust manager, and #2 resuming a valid session. SunJSSE completes all three inside one read of the server and
 * delivers each event on a thread of its own. The events of #1 and #2 queue behind the check of #0, and by the time
 * the event of #1 gets its turn the server's session is that of #2.
 * <p>
 * The client is driven by hand on an {@link javax.net.ssl.SSLEngine}, so that it can choose the session each
 * renegotiation offers.
 * Instead of a fixed delay, the check of #0 is held until the server's read has completed #2 and waits for the check,
 * and the client starts #1 only once that check has read the session of #0. So that no other check can take the hold,
 * the server has checked the first handshake of every connection before the policy narrows. The test inspects the
 * listener's events once all four of Y's have been delivered.
 */
class SocketListenerRenegotiationTest {

    private static final String PROTOCOL = "TLSv1.2";
    private static final int TIMEOUT_MILLIS = 10_000;
    // The first handshake of Y and its three renegotiations.
    private static final int EVENTS_OF_Y = 4;

    // One accepted connection of the server, which echoes every byte it reads.
    private static final class Connection {
        final List<String> events = Collections.synchronizedList(new ArrayList<>());
        final List<Integer> read = Collections.synchronizedList(new ArrayList<>());
        volatile Thread reader;
        volatile Throwable failure;
        final CountDownLatch firstHandshakeChecked = new CountDownLatch(1);
        final Semaphore delivered = new Semaphore(0);
    }

    @Test
    void listenerReceivesNoSessionOfARenegotiationThatWasNotChecked() throws Exception {
        Authority authority = new Authority();
        Instant notAfter = Instant.now().plus(1, ChronoUnit.HOURS);
        Peer server = new Peer(authority, authority.issueSvid("server", notAfter));
        Peer client = new Peer(authority, authority.issueSvid("good", notAfter));
        X509Svid good = client.svid;
        X509Svid bad = authority.issueSvid("bad", notAfter);

        AtomicBoolean narrowed = new AtomicBoolean();
        AtomicInteger badChecks = new AtomicInteger();
        AtomicBoolean holdNextCheck = new AtomicBoolean();
        CountDownLatch checkOfZeroHasItsSession = new CountDownLatch(1);
        CountDownLatch clientSentData = new CountDownLatch(1);
        List<Connection> connections = Collections.synchronizedList(new ArrayList<>());
        server.verifier = (id, chain) -> {
            if (narrowed.get() && id.getPath().equals("/bad")) {
                badChecks.incrementAndGet();
                throw new SpiffeVerificationException("bad is no longer accepted");
            }
            // The first check after a handshake once the policy narrowed: that of renegotiation #0. It has read the
            // session it checks, so #1 can no longer replace that session under it.
            if (calledByTheCheckAfterTheHandshake() && holdNextCheck.compareAndSet(true, false)) {
                checkOfZeroHasItsSession.countDown();
                awaitReaderWaitingForTheCheck(clientSentData, connections.get(2));
            }
        };
        SSLContext serverContext = server.newContext(PROTOCOL, true);
        SSLContext clientContext = client.newContext(PROTOCOL, false);

        try (SSLServerSocket listener = (SSLServerSocket) serverContext.getServerSocketFactory()
                .createServerSocket(0, 10, InetAddress.getLoopbackAddress())) {
            listener.setNeedClientAuth(true);
            listener.setEnabledProtocols(new String[]{PROTOCOL});
            accept(listener, connections);
            int port = listener.getLocalPort();
            String host = "localhost";

            // X holds the "bad" identity, Z a valid one. Each stops before the server's last flight, so that the
            // client caches its session only when the test consumes that flight.
            client.svid = bad;
            try (HandDrivenTlsClient x = new HandDrivenTlsClient(clientContext, host, port, PROTOCOL);
                 HandDrivenTlsClient z = startHeld(clientContext, host, port, client, good, x, bad);
                 HandDrivenTlsClient y = new HandDrivenTlsClient(clientContext, host, port, PROTOCOL)) {
                // Y, the connection under test, with the valid identity.
                y.engine.beginHandshake();
                y.handshake(false);
                y.sendApplicationData(1);
                assertEquals(1, y.readApplicationData());
                Connection serverY = connections.get(2);
                SSLSession established = y.engine.getSession();
                // A check of X or Z that ran after the policy narrows could take the hold meant for #0, or count as a
                // check of the rejected peer.
                awaitFirstHandshakeChecked(connections.get(0), "X");
                awaitFirstHandshakeChecked(connections.get(1), "Z");
                awaitFirstHandshakeChecked(serverY, "Y");

                narrowed.set(true);
                holdNextCheck.set(true);

                // #0: a full renegotiation to a new valid session.
                established.invalidate();
                y.engine.beginHandshake();
                y.handshake(false);
                // The server checks #0 on the thread that delivers its event, which may start late. If #1 installed
                // the "bad" session first, that check would read it instead.
                assertTrue(checkOfZeroHasItsSession.await(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS),
                        "the server did not start the check of #0 after its handshake");
                // The client now caches the "bad" session for this server.
                x.handshake(false);
                SSLSession cachedBad = x.engine.getSession();
                // #1 offers the "bad" session. Before it completes, a valid session replaces it in the cache.
                y.engine.beginHandshake();
                y.wrap(HandDrivenTlsClient.EMPTY);
                cachedBad.invalidate();
                z.handshake(false);
                y.handshake(false);
                // #2 offers the valid session of Z. Then one byte, which the server reads after #2.
                y.engine.beginHandshake();
                y.handshake(false);
                y.sendApplicationData(7);
                clientSentData.countDown();
                int echoed = y.readApplicationData();
                // The listener may still be receiving the events of #1 and #2, which the echo does not wait for.
                assertTrue(serverY.delivered.tryAcquire(EVENTS_OF_Y, TIMEOUT_MILLIS, TimeUnit.MILLISECONDS),
                        () -> "the listener did not receive all " + EVENTS_OF_Y + " events of Y: " + serverY.events
                                + ", checks of the rejected peer: " + badChecks.get()
                                + ", server failure: " + serverY.failure);

                assertEquals(0, badChecks.get(), "the test did not resume the rejected session without a check");
                assertFalse(serverY.events.contains("CN=bad"),
                        () -> "a listener received the session of the rejected peer: " + serverY.events);
                assertNull(serverY.failure);
                assertEquals(7, echoed);
                assertEquals(java.util.Arrays.asList(1, 7), serverY.read);
            }
        }
    }

    // Starts Z with the valid identity, held before the server's last flight, after X was held with the "bad" one.
    private static HandDrivenTlsClient startHeld(SSLContext context, String host, int port, Peer client, X509Svid good,
                                          HandDrivenTlsClient x, X509Svid bad) throws IOException {
        x.engine.beginHandshake();
        assertFalse(x.handshake(true), "X finished early");
        client.svid = good;
        HandDrivenTlsClient z = new HandDrivenTlsClient(context, host, port, PROTOCOL);
        z.engine.beginHandshake();
        assertFalse(z.handshake(true), "Z finished early");
        return z;
    }

    private static void accept(SSLServerSocket listener, List<Connection> connections) {
        Thread acceptor = new Thread(() -> {
            try {
                while (true) {
                    SSLSocket socket = (SSLSocket) listener.accept();
                    Connection connection = new Connection();
                    Thread reader = new Thread(() -> serve(socket, connection));
                    connection.reader = reader;
                    connections.add(connection);
                    reader.setDaemon(true);
                    reader.start();
                }
            } catch (IOException closed) {
                // The test closed the listener.
            }
        });
        acceptor.setDaemon(true);
        acceptor.start();
    }

    private static void serve(SSLSocket socket, Connection connection) {
        try {
            socket.setSoTimeout(TIMEOUT_MILLIS);
            socket.addHandshakeCompletedListener(event -> {
                connection.events.add(peerOf(event.getSession()));
                connection.delivered.release();
            });
            socket.startHandshake();
            // The handshake and the check after it are done.
            connection.firstHandshakeChecked.countDown();
            InputStream in = socket.getInputStream();
            int value;
            while ((value = in.read()) >= 0) {
                connection.read.add(value);
                socket.getOutputStream().write(value);
            }
        } catch (Throwable t) {
            connection.failure = t;
        } finally {
            try {
                socket.close();
            } catch (IOException ignored) {
                // Closing.
            }
        }
    }

    private static void awaitFirstHandshakeChecked(Connection connection, String name) throws InterruptedException {
        assertTrue(connection.firstHandshakeChecked.await(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS),
                () -> "the server did not check the first handshake of " + name + ": " + connection.failure);
    }

    // Holds the check until the client sent its byte after #2 and the server's read, which completed #2 and read the
    // byte, waits for the check. Bounded, so that a change in the sequence fails the test instead of hanging it.
    private static void awaitReaderWaitingForTheCheck(CountDownLatch clientSentData, Connection connection) {
        try {
            clientSentData.await(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
            long deadline = System.currentTimeMillis() + TIMEOUT_MILLIS;
            while (connection.reader.getState() != Thread.State.WAITING && System.currentTimeMillis() < deadline) {
                Thread.sleep(10);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static boolean calledByTheCheckAfterTheHandshake() {
        for (StackTraceElement frame : new Throwable().getStackTrace()) {
            if (frame.getClassName().equals(PeerRevalidator.class.getName())) {
                return true;
            }
        }
        return false;
    }

    private static String peerOf(SSLSession session) {
        try {
            return ((X509Certificate) session.getPeerCertificates()[0]).getSubjectX500Principal().getName();
        } catch (Exception e) {
            return "none";
        }
    }
}
