package io.spiffe.provider;

import io.spiffe.provider.SpiffeSslContextFactory.SslContextOptions;
import io.spiffe.provider.TlsSessionResumptionTest.Authority;
import io.spiffe.provider.TlsSessionResumptionTest.Peer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Every overload of the socket factories returns a socket that checks the peer by default, and the TLS
 * provider's socket with the opt-out. HTTP clients call different overloads: OkHttp, for one, layers TLS on a
 * connected socket with {@code createSocket(Socket, String, int, boolean)}.
 */
class SocketFactoryOverloadsTest {

    private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();

    // Accepts the connections of the overloads that connect. Nothing is read or written.
    private static ServerSocket listener;
    private static Peer peer;

    @BeforeAll
    static void listen() throws Exception {
        listener = new ServerSocket(0, 50, LOOPBACK);
        Authority authority = new Authority();
        peer = new Peer(authority, authority.issueSvid("client", Instant.now().plus(1, ChronoUnit.HOURS)));
    }

    @AfterAll
    static void close() throws IOException {
        listener.close();
    }

    private interface SocketOverload {
        Socket create(SSLSocketFactory factory, int port) throws IOException;
    }

    private interface ServerSocketOverload {
        ServerSocket create(SSLServerSocketFactory factory) throws IOException;
    }

    private enum Factory { CONTEXT, SPIFFE_SSL_SOCKET_FACTORY }

    static Stream<Arguments> socketOverloads() {
        List<Arguments> overloads = new ArrayList<>();
        overloads.add(Arguments.of("createSocket()", (SocketOverload) (factory, port) -> factory.createSocket()));
        overloads.add(Arguments.of("createSocket(Socket, String, int, boolean)", (SocketOverload) (factory, port) ->
                factory.createSocket(new Socket(LOOPBACK, port), "localhost", port, true)));
        overloads.add(Arguments.of("createSocket(Socket, InputStream, boolean)", (SocketOverload) (factory, port) ->
                factory.createSocket(new Socket(LOOPBACK, port), new ByteArrayInputStream(new byte[0]), true)));
        overloads.add(Arguments.of("createSocket(String, int)", (SocketOverload) (factory, port) ->
                factory.createSocket(LOOPBACK.getHostAddress(), port)));
        overloads.add(Arguments.of("createSocket(String, int, InetAddress, int)", (SocketOverload) (factory, port) ->
                factory.createSocket(LOOPBACK.getHostAddress(), port, LOOPBACK, 0)));
        overloads.add(Arguments.of("createSocket(InetAddress, int)", (SocketOverload) (factory, port) ->
                factory.createSocket(LOOPBACK, port)));
        overloads.add(Arguments.of("createSocket(InetAddress, int, InetAddress, int)",
                (SocketOverload) (factory, port) -> factory.createSocket(LOOPBACK, port, LOOPBACK, 0)));

        List<Arguments> cases = new ArrayList<>();
        for (Factory factory : Factory.values()) {
            for (Arguments overload : overloads) {
                // SpiffeSslSocketFactory does not override the server-mode overload: SSLSocketFactory throws
                // UnsupportedOperationException for it.
                if (factory == Factory.SPIFFE_SSL_SOCKET_FACTORY
                        && overload.get()[0].equals("createSocket(Socket, InputStream, boolean)")) {
                    continue;
                }
                for (boolean revalidate : new boolean[]{true, false}) {
                    cases.add(Arguments.of(factory, overload.get()[0], revalidate, overload.get()[1]));
                }
            }
        }
        return cases.stream();
    }

    static Stream<Arguments> serverSocketOverloads() {
        List<Arguments> overloads = new ArrayList<>();
        overloads.add(Arguments.of("createServerSocket()",
                (ServerSocketOverload) SSLServerSocketFactory::createServerSocket));
        overloads.add(Arguments.of("createServerSocket(int)",
                (ServerSocketOverload) factory -> factory.createServerSocket(0)));
        overloads.add(Arguments.of("createServerSocket(int, int)",
                (ServerSocketOverload) factory -> factory.createServerSocket(0, 1)));
        overloads.add(Arguments.of("createServerSocket(int, int, InetAddress)",
                (ServerSocketOverload) factory -> factory.createServerSocket(0, 1, LOOPBACK)));
        List<Arguments> cases = new ArrayList<>();
        for (Arguments overload : overloads) {
            for (boolean revalidate : new boolean[]{true, false}) {
                cases.add(Arguments.of(overload.get()[0], revalidate, overload.get()[1]));
            }
        }
        return cases.stream();
    }

    @ParameterizedTest(name = "{0} {1}, revalidate={2}")
    @MethodSource("socketOverloads")
    void everySocketOverload_returnsTheCheckingSocketByDefault_andTheProviderSocketWithTheOptOut(
            Factory kind, String overload, boolean revalidate, SocketOverload create) throws Exception {
        SslContextOptions options = options(revalidate);
        SSLSocketFactory factory = kind == Factory.CONTEXT
                ? SpiffeSslContextFactory.getSslContext(options).getSocketFactory()
                : new SpiffeSslSocketFactory(options);

        try (Socket socket = create.create(factory, listener.getLocalPort())) {
            assertTrue(socket instanceof SSLSocket, () -> socket.getClass().getName());
            assertEquals(revalidate, socket instanceof RevalidatingSslSocket,
                    () -> overload + " returned " + socket.getClass().getName());
        }
    }

    @ParameterizedTest(name = "{0}, revalidate={1}")
    @MethodSource("serverSocketOverloads")
    void everyServerSocketOverload_returnsTheCheckingServerSocketByDefault_andTheProviderOneWithTheOptOut(
            String overload, boolean revalidate, ServerSocketOverload create) throws Exception {
        SSLContext context = SpiffeSslContextFactory.getSslContext(options(revalidate));

        try (ServerSocket serverSocket = create.create(context.getServerSocketFactory())) {
            assertTrue(serverSocket instanceof SSLServerSocket, () -> serverSocket.getClass().getName());
            assertEquals(revalidate, serverSocket instanceof RevalidatingSslServerSocket,
                    () -> overload + " returned " + serverSocket.getClass().getName());
        }
    }

    private static SslContextOptions options(boolean revalidate) {
        return peer.options("TLSv1.3").revalidatePeerOnHandshake(revalidate).build();
    }
}
