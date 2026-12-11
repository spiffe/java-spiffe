package io.spiffe.provider;

import io.spiffe.provider.TlsSessionResumptionTest.Authority;
import io.spiffe.provider.TlsSessionResumptionTest.Peer;
import io.spiffe.svid.x509svid.X509Svid;
import org.junit.jupiter.api.Test;

import javax.net.ssl.HandshakeCompletedListener;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.SocketException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * On real SunJSSE: two threads read one server socket while a TLS 1.2 client renegotiates. Renegotiation #1
 * resumes the session of an identity the server no longer accepts ("bad"), which does not call the trust manager,
 * and the client sends one byte under it. The reader that returns that byte is held before its check, as a thread
 * descheduled there would be. Renegotiation #2 then resumes a valid session. If the other reader can complete #2 in
 * that window, the first reader's check sees the valid session and the byte of "bad" is returned unchecked.
 */
class SocketConcurrentReadersTest {

    private static final String PROTOCOL = "TLSv1.2";
    private static final int TIMEOUT_MILLIS = 10_000;
    private static final int GATED_VALUE = 66;

    @Test
    void byteOfARenegotiatedSession_isNotReturned_whenAnotherReaderReplacesTheSessionBeforeTheCheck()
            throws Exception {
        Authority authority = new Authority();
        Instant notAfter = Instant.now().plus(1, ChronoUnit.HOURS);
        Peer server = new Peer(authority, authority.issueSvid("server", notAfter));
        Peer client = new Peer(authority, authority.issueSvid("good", notAfter));
        X509Svid good = client.svid;
        X509Svid bad = authority.issueSvid("bad", notAfter);
        AtomicBoolean narrowed = new AtomicBoolean();
        AtomicInteger badChecks = new AtomicInteger();
        server.verifier = (id, chain) -> {
            if (narrowed.get() && id.getPath().equals("/bad")) {
                badChecks.incrementAndGet();
                throw new SpiffeVerificationException("bad is no longer accepted");
            }
        };
        // The server socket is built by hand, to put the gate between the wrapper and the provider socket.
        SSLContext providerContext = server.newContext(PROTOCOL, false);
        PeerRevalidator revalidator = new PeerRevalidator(
                new SpiffeTrustManager(server, (id, chain) -> server.verifier.verify(id, chain)));
        SSLContext clientContext = client.newContext(PROTOCOL, false);

        List<Integer> delivered = Collections.synchronizedList(new ArrayList<>());
        List<Throwable> failures = Collections.synchronizedList(new ArrayList<>());
        GatedSocket[] gatedY = new GatedSocket[1];
        CountDownLatch yAccepted = new CountDownLatch(1);
        ExecutorService threads = Executors.newCachedThreadPool();
        try (SSLServerSocket listener = (SSLServerSocket) providerContext.getServerSocketFactory()
                .createServerSocket(0, 10, InetAddress.getLoopbackAddress())) {
            listener.setNeedClientAuth(true);
            listener.setEnabledProtocols(new String[]{PROTOCOL});
            threads.submit(() -> {
                for (int accepted = 0; ; accepted++) {
                    SSLSocket provider = (SSLSocket) listener.accept();
                    provider.setSoTimeout(TIMEOUT_MILLIS);
                    if (accepted < 2) {
                        // X and Z only complete their handshakes.
                        threads.submit(() -> {
                            provider.startHandshake();
                            return provider.getInputStream().read();
                        });
                        continue;
                    }
                    gatedY[0] = new GatedSocket(provider);
                    SSLSocket wrapper = new RevalidatingSslSocket(gatedY[0], providerContext, revalidator);
                    Runnable reader = () -> {
                        try {
                            InputStream in = wrapper.getInputStream();
                            int value;
                            while ((value = in.read()) >= 0) {
                                delivered.add(value);
                                if (value == 1) {
                                    wrapper.getOutputStream().write(value);
                                }
                            }
                        } catch (Throwable t) {
                            failures.add(t);
                        }
                    };
                    threads.submit(reader);
                    threads.submit(reader);
                    yAccepted.countDown();
                }
            });
            int port = listener.getLocalPort();
            String host = "localhost";

            // X holds the "bad" identity, Z a valid one, each before the server's last flight.
            client.svid = bad;
            try (HandDrivenTlsClient x = new HandDrivenTlsClient(clientContext, host, port, PROTOCOL)) {
                x.engine.beginHandshake();
                assertFalse(x.handshake(true), "X finished early");
                client.svid = good;
                try (HandDrivenTlsClient z = new HandDrivenTlsClient(clientContext, host, port, PROTOCOL);
                     HandDrivenTlsClient y = startZ(z, clientContext, host, port)) {
                    y.engine.beginHandshake();
                    y.handshake(false);
                    y.sendApplicationData(1);
                    assertEquals(1, y.readApplicationData());
                    assertTrue(yAccepted.await(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS));
                    GatedSocket gated = gatedY[0];

                    narrowed.set(true);
                    // #1 offers the "bad" session, which the client caches only now.
                    x.handshake(false);
                    SSLSession cachedBad = x.engine.getSession();
                    y.engine.beginHandshake();
                    y.wrap(HandDrivenTlsClient.EMPTY);
                    cachedBad.invalidate();
                    z.handshake(false);
                    y.handshake(false);
                    gated.gateValue = GATED_VALUE;
                    y.sendApplicationData(GATED_VALUE);
                    assertTrue(gated.reached.await(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS),
                            "no reader returned the byte sent under the resumed session");

                    // #2 resumes the valid session of Z, from another thread: it completes only if the other reader
                    // can read while the first is held.
                    threads.submit(() -> {
                        y.engine.beginHandshake();
                        y.handshake(false);
                        // The client's Finished, which completes #2 on the server.
                        y.flush();
                        return null;
                    });
                    long deadline = System.currentTimeMillis() + 3_000;
                    while (!peerOf(gated.provider.getSession()).equals("CN=good")
                            && System.currentTimeMillis() < deadline) {
                        Thread.sleep(10);
                    }
                    gated.release.countDown();

                    long end = System.currentTimeMillis() + TIMEOUT_MILLIS;
                    while (failures.isEmpty() && !delivered.contains(GATED_VALUE)
                            && System.currentTimeMillis() < end) {
                        Thread.sleep(10);
                    }
                    assertFalse(delivered.contains(GATED_VALUE),
                            () -> "a reader returned the byte of the \"bad\" session; checks of it: " + badChecks);
                    assertEquals(1, badChecks.get(), "the session the byte arrived under was not checked");
                }
            }
        } finally {
            threads.shutdownNow();
        }
    }

    private static HandDrivenTlsClient startZ(HandDrivenTlsClient z, SSLContext context, String host, int port)
            throws IOException {
        z.engine.beginHandshake();
        assertFalse(z.handshake(true), "Z finished early");
        return new HandDrivenTlsClient(context, host, port, PROTOCOL);
    }

    private static String peerOf(SSLSession session) {
        try {
            return ((X509Certificate) session.getPeerCertificates()[0]).getSubjectX500Principal().getName();
        } catch (Exception e) {
            return "none";
        }
    }

    /**
     * Forwards to a provider socket. The thread whose read returned {@link #gateValue} waits in its next
     * {@link #getSession()}, the wrapper's check, until the test releases it.
     */
    private static final class GatedSocket extends SSLSocket {
        final SSLSocket provider;
        final CountDownLatch reached = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        volatile int gateValue = -2;
        private volatile Thread gated;

        GatedSocket(SSLSocket provider) {
            this.provider = provider;
        }

        @Override
        public SSLSession getSession() {
            if (Thread.currentThread() == gated) {
                gated = null;
                reached.countDown();
                try {
                    release.await(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            return provider.getSession();
        }

        @Override
        public InputStream getInputStream() throws IOException {
            InputStream in = provider.getInputStream();
            return new InputStream() {
                @Override
                public int read() throws IOException {
                    int value = in.read();
                    if (value == gateValue) {
                        gateValue = -2;
                        gated = Thread.currentThread();
                    }
                    return value;
                }

                @Override
                public int available() throws IOException {
                    return in.available();
                }

                @Override
                public void close() throws IOException {
                    in.close();
                }
            };
        }

        @Override
        public OutputStream getOutputStream() throws IOException {
            return provider.getOutputStream();
        }

        @Override
        public void startHandshake() throws IOException {
            provider.startHandshake();
        }

        @Override
        public SSLSession getHandshakeSession() {
            return provider.getHandshakeSession();
        }

        @Override
        public void close() throws IOException {
            provider.close();
        }

        @Override
        public boolean isClosed() {
            return provider.isClosed();
        }

        @Override
        public boolean isInputShutdown() {
            return provider.isInputShutdown();
        }

        @Override
        public boolean isConnected() {
            return provider.isConnected();
        }

        @Override
        public void setSoTimeout(int timeout) throws SocketException {
            provider.setSoTimeout(timeout);
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return provider.getSupportedCipherSuites();
        }

        @Override
        public String[] getEnabledCipherSuites() {
            return provider.getEnabledCipherSuites();
        }

        @Override
        public void setEnabledCipherSuites(String[] suites) {
            provider.setEnabledCipherSuites(suites);
        }

        @Override
        public String[] getSupportedProtocols() {
            return provider.getSupportedProtocols();
        }

        @Override
        public String[] getEnabledProtocols() {
            return provider.getEnabledProtocols();
        }

        @Override
        public void setEnabledProtocols(String[] protocols) {
            provider.setEnabledProtocols(protocols);
        }

        @Override
        public void addHandshakeCompletedListener(HandshakeCompletedListener listener) {
            provider.addHandshakeCompletedListener(listener);
        }

        @Override
        public void removeHandshakeCompletedListener(HandshakeCompletedListener listener) {
            provider.removeHandshakeCompletedListener(listener);
        }

        @Override
        public void setUseClientMode(boolean mode) {
            provider.setUseClientMode(mode);
        }

        @Override
        public boolean getUseClientMode() {
            return provider.getUseClientMode();
        }

        @Override
        public void setNeedClientAuth(boolean need) {
            provider.setNeedClientAuth(need);
        }

        @Override
        public boolean getNeedClientAuth() {
            return provider.getNeedClientAuth();
        }

        @Override
        public void setWantClientAuth(boolean want) {
            provider.setWantClientAuth(want);
        }

        @Override
        public boolean getWantClientAuth() {
            return provider.getWantClientAuth();
        }

        @Override
        public void setEnableSessionCreation(boolean flag) {
            provider.setEnableSessionCreation(flag);
        }

        @Override
        public boolean getEnableSessionCreation() {
            return provider.getEnableSessionCreation();
        }
    }
}
