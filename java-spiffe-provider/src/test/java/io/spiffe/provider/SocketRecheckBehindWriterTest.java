package io.spiffe.provider;

import io.spiffe.provider.TlsSessionResumptionTest.Authority;
import io.spiffe.provider.TlsSessionResumptionTest.Peer;
import io.spiffe.spiffeid.SpiffeId;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * On real SunJSSE: a server whose policy no longer accepts its client calls startHandshake() to have the peer checked
 * again, while one of its threads is blocked writing to the client, which does not read. SunJSSE's handshake has to
 * write, and waits for that writer. The check must not wait for the provider's handshake: the recheck rejects the
 * peer at once, no more of the peer's data reaches the application, and another thread's session lookup returns.
 */
class SocketRecheckBehindWriterTest {

    private static final long TIMEOUT_SECONDS = 10;

    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.2", "TLSv1.3"})
    void recheckOfAPeerNoLongerAccepted_rejectsItWithoutWaitingForABlockedWriter(String protocol) throws Exception {
        Authority authority = new Authority();
        Instant notAfter = Instant.now().plus(1, ChronoUnit.HOURS);
        Peer server = new Peer(authority, authority.issueSvid("server", notAfter));
        Peer client = new Peer(authority, authority.issueSvid("client", notAfter));
        ExecutorService threads = Executors.newCachedThreadPool();
        try (SSLServerSocket listener = (SSLServerSocket) server.newContext(protocol).getServerSocketFactory()
                .createServerSocket(0, 5, InetAddress.getLoopbackAddress());
             SSLSocket c = (SSLSocket) client.newContext(protocol, false).getSocketFactory()
                     .createSocket(InetAddress.getLoopbackAddress(), listener.getLocalPort())) {
            listener.setNeedClientAuth(true);
            listener.setEnabledProtocols(new String[]{protocol});
            c.setEnabledProtocols(new String[]{protocol});
            SSLSocket s = (SSLSocket) listener.accept();
            AtomicInteger readByApplication = new AtomicInteger();
            CountDownLatch firstByte = new CountDownLatch(1);
            Future<?> reading = threads.submit(() -> {
                InputStream in = s.getInputStream();
                while (in.read() >= 0) {
                    readByApplication.incrementAndGet();
                    firstByte.countDown();
                }
                return null;
            });
            OutputStream clientOut = c.getOutputStream();
            clientOut.write(1);
            clientOut.flush();
            assertTrue(firstByte.await(TIMEOUT_SECONDS, TimeUnit.SECONDS), "the connection was not set up");
            AtomicLong written = new AtomicLong();
            Future<?> writing = threads.submit(() -> {
                OutputStream out = s.getOutputStream();
                byte[] chunk = new byte[16384];
                while (true) {
                    out.write(chunk);
                    written.addAndGet(chunk.length);
                }
            });
            awaitBlocked(written, writing);

            server.verifier =
                    SpiffeIdVerifier.acceptId(SpiffeId.fromSegments(TlsSessionResumptionTest.DOMAIN, "nobody"));
            Future<?> recheck = threads.submit(() -> {
                s.startHandshake();
                return null;
            });

            ExecutionException rejection =
                    assertThrows(ExecutionException.class, () -> recheck.get(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            assertTrue(rejection.getCause() instanceof SSLHandshakeException, rejection.getCause().toString());
            SSLSession seen = threads.submit(s::getSession).get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            assertThrows(SSLPeerUnverifiedException.class, seen::getPeerCertificates);
            int before = readByApplication.get();
            try {
                clientOut.write(2);
                clientOut.flush();
            } catch (IOException e) {
                // The server has closed the connection.
            }
            // The server's reader ends with the rejection, or with the closed socket, without returning more data.
            ExecutionException readFailure =
                    assertThrows(ExecutionException.class, () -> reading.get(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            assertTrue(readFailure.getCause() instanceof IOException, readFailure.getCause().toString());
            assertEquals(before, readByApplication.get(), "the application read data after the rejection");

            // Once the client reads, the blocked writer is released: the provider socket ends up closed, and the
            // thread that closed it ends.
            threads.submit(() -> {
                InputStream in = c.getInputStream();
                byte[] buffer = new byte[65536];
                while (in.read(buffer) >= 0) {
                    // drained
                }
                return null;
            });
            awaitClosedWithoutCloseThreads(s);
        } finally {
            threads.shutdownNow();
        }
    }

    private static void awaitClosedWithoutCloseThreads(SSLSocket socket) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(TIMEOUT_SECONDS);
        while (!socket.isClosed() || closeThreadAlive()) {
            assertTrue(System.nanoTime() < deadline, "the socket was not closed, or the thread closing it did not end: "
                    + "closed=" + socket.isClosed());
            Thread.sleep(20);
        }
    }

    private static boolean closeThreadAlive() {
        for (Thread thread : Thread.getAllStackTraces().keySet()) {
            if (thread.getName().equals("SPIFFE TLS close after a rejection") && thread.isAlive()) {
                return true;
            }
        }
        return false;
    }

    // Waits, with a bound, until the writer has written something and then made no progress for a while: the client
    // does not read, and the socket buffers are full. Fails if the writer ended instead, for example with an
    // exception, or never wrote.
    private static void awaitBlocked(AtomicLong written, Future<?> writing) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(TIMEOUT_SECONDS);
        long last = -1;
        while (written.get() == 0 || written.get() != last) {
            assertTrue(System.nanoTime() < deadline, "the writer did not block: written=" + written.get());
            if (writing.isDone()) {
                writing.get();
                fail("the writer ended");
            }
            last = written.get();
            Thread.sleep(300);
        }
        assertFalse(writing.isDone(), "the writer ended");
    }
}
