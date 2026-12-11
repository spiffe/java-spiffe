package io.spiffe.provider;

import io.spiffe.provider.TlsSessionResumptionTest.Authority;
import io.spiffe.provider.TlsSessionResumptionTest.Peer;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.net.ssl.SSLSocket;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * On real SunJSSE: a socket whose input was shut down before its first handshake, after its stream was obtained,
 * reads the end of the stream, as SunJSSE's own socket does, without starting a handshake. The socket asks the
 * provider whether it negotiated a session first, and SunJSSE answers with its null session without a handshake.
 */
class SocketShutdownBeforeHandshakeTest {

    private static final long TIMEOUT_SECONDS = 10;

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void readAfterTheInputWasShutDownBeforeTheHandshake_readsTheEndOfTheStream(boolean arrayRead) throws Exception {
        Authority authority = new Authority();
        Peer client = new Peer(authority, authority.issueSvid("client", Instant.now().plus(1, ChronoUnit.HOURS)));
        ExecutorService threads = Executors.newCachedThreadPool(runnable -> {
            Thread thread = new Thread(runnable);
            thread.setDaemon(true);
            return thread;
        });
        // A plain TCP server that never answers: a handshake would wait for it.
        try (ServerSocket silentServer = new ServerSocket(0, 5, InetAddress.getLoopbackAddress());
             SSLSocket socket = (SSLSocket) client.newContext("TLSv1.3").getSocketFactory()
                     .createSocket(InetAddress.getLoopbackAddress(), silentServer.getLocalPort());
             Socket accepted = silentServer.accept()) {
            // The stream was obtained before, as by a reader, and another thread shuts the input down.
            InputStream input = socket.getInputStream();
            socket.shutdownInput();

            Future<Integer> read = threads.submit(() -> arrayRead ? input.read(new byte[4], 0, 4) : input.read());

            assertEquals(-1, read.get(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            assertEquals(0, accepted.getInputStream().available(), "the client started a handshake");
        } finally {
            threads.shutdownNow();
        }
    }
}
