package io.spiffe.provider;

import io.spiffe.provider.TlsSessionResumptionTest.Authority;
import io.spiffe.provider.TlsSessionResumptionTest.Peer;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import java.io.BufferedOutputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * On real SunJSSE: a flush on a socket whose handshake has not started has nothing to send, and SunJSSE's own flush
 * does nothing there. BufferedOutputStream.close() always flushes, so closing an unused buffered stream on a freshly
 * accepted socket must not start the handshake, which waits for a client that sends nothing for as long as the client
 * likes when SO_TIMEOUT is 0.
 */
class SocketFlushBeforeHandshakeTest {

    private static final long TIMEOUT_SECONDS = 10;

    @Test
    void closingAnUnusedBufferedStream_onAnAcceptedSocketWhoseClientSendsNothing_returns() throws Exception {
        Authority authority = new Authority();
        Peer server = new Peer(authority, authority.issueSvid("server", Instant.now().plus(1, ChronoUnit.HOURS)));
        ExecutorService threads = Executors.newCachedThreadPool(runnable -> {
            Thread thread = new Thread(runnable);
            thread.setDaemon(true);
            return thread;
        });
        try (SSLServerSocket listener = (SSLServerSocket) server.newContext("TLSv1.3").getServerSocketFactory()
                .createServerSocket(0, 5, InetAddress.getLoopbackAddress());
             Socket silentClient = new Socket(InetAddress.getLoopbackAddress(), listener.getLocalPort());
             SSLSocket accepted = (SSLSocket) listener.accept()) {
            accepted.setSoTimeout(0);
            OutputStream buffered = new BufferedOutputStream(accepted.getOutputStream());

            Future<?> close = threads.submit(() -> {
                buffered.close();
                return null;
            });

            close.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } finally {
            threads.shutdownNow();
        }
    }
}
