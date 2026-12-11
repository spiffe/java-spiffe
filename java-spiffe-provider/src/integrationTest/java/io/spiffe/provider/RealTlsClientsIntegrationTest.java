package io.spiffe.provider;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import io.grpc.CallOptions;
import io.grpc.Grpc;
import io.grpc.ManagedChannel;
import io.grpc.Metadata;
import io.grpc.MethodDescriptor;
import io.grpc.Server;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.ServerInterceptors;
import io.grpc.ServerServiceDefinition;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;
import io.grpc.netty.shaded.io.netty.bootstrap.ServerBootstrap;
import io.grpc.netty.shaded.io.netty.buffer.Unpooled;
import io.grpc.netty.shaded.io.netty.channel.Channel;
import io.grpc.netty.shaded.io.netty.channel.ChannelHandlerContext;
import io.grpc.netty.shaded.io.netty.channel.ChannelInboundHandlerAdapter;
import io.grpc.netty.shaded.io.netty.channel.ChannelInitializer;
import io.grpc.netty.shaded.io.netty.channel.EventLoopGroup;
import io.grpc.netty.shaded.io.netty.channel.nio.NioEventLoopGroup;
import io.grpc.netty.shaded.io.netty.channel.socket.SocketChannel;
import io.grpc.netty.shaded.io.netty.channel.socket.nio.NioServerSocketChannel;
import io.grpc.netty.shaded.io.netty.handler.codec.http2.DefaultHttp2DataFrame;
import io.grpc.netty.shaded.io.netty.handler.codec.http2.DefaultHttp2Headers;
import io.grpc.netty.shaded.io.netty.handler.codec.http2.DefaultHttp2HeadersFrame;
import io.grpc.netty.shaded.io.netty.handler.codec.http2.Http2FrameCodecBuilder;
import io.grpc.netty.shaded.io.netty.handler.codec.http2.Http2HeadersFrame;
import io.grpc.netty.shaded.io.netty.handler.ssl.ApplicationProtocolConfig;
import io.grpc.netty.shaded.io.netty.handler.ssl.ApplicationProtocolNames;
import io.grpc.netty.shaded.io.netty.handler.ssl.ApplicationProtocolNegotiationHandler;
import io.grpc.netty.shaded.io.netty.handler.ssl.ClientAuth;
import io.grpc.netty.shaded.io.netty.handler.ssl.IdentityCipherSuiteFilter;
import io.grpc.netty.shaded.io.netty.handler.ssl.JdkSslContext;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContext;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslHandler;
import io.grpc.netty.shaded.io.netty.util.ReferenceCountUtil;
import io.grpc.stub.ClientCalls;
import io.grpc.stub.ServerCalls;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.provider.SpiffeSslContextFactory.SslContextOptions;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.x509svid.X509Svid;
import io.spiffe.workloadapi.DefaultX509Source;
import io.spiffe.workloadapi.X509Source;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URL;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * TLS clients and servers that applications use, on contexts from {@link SpiffeSslContextFactory} with default
 * options, with the X.509-SVID and bundle of a real SPIRE agent:
 * <ul>
 * <li>{@link HttpClient} over HTTP/2 against a Netty HTTP/2 server: engines on both ends, ALPN;</li>
 * <li>{@link HttpsURLConnection} against the JDK's {@link HttpsServer}: a client socket and a server engine;</li>
 * <li>gRPC on Netty with a {@link JdkSslContext} built from the context on both ends: engines, ALPN, and Netty's
 * order of {@code wrap} and {@code unwrap}.</li>
 * </ul>
 * Each request uses a new TLS connection. The client contexts keep their session caches, so later connections
 * resume. Requires the SPIRE setup of {@code .github/workflows/scripts/integration-tests.sh}.
 * <p>
 * Each end counts the verifier calls of its trust decisions, split by caller: the trust manager during a full
 * handshake, or the check after the handshake. A resumed handshake makes only the second.
 */
class RealTlsClientsIntegrationTest {

    private static final SpiffeId WORKLOAD = SpiffeId.parse("spiffe://example.org/myservice");
    private static final SpiffeId OTHER = SpiffeId.parse("spiffe://example.org/other");
    private static final InetAddress LOOPBACK = loopback();
    private static final int TIMEOUT_SECONDS = 10;
    private static final Duration MAX_ROTATION_TTL = Duration.ofMinutes(2);
    private static final String RESPONSE = "ok";

    private static DefaultX509Source source;

    @BeforeAll
    static void fetchSvid() throws Exception {
        source = DefaultX509Source.newSource();
        assertEquals(WORKLOAD, source.getX509Svid().getSpiffeId());
    }

    @AfterAll
    static void closeSource() {
        if (source != null) {
            source.close();
        }
    }

    enum Client { HTTP_CLIENT_HTTP2, HTTPS_URL_CONNECTION, GRPC_NETTY }

    enum Side { CLIENT, SERVER }

    static Stream<Arguments> clients() {
        List<Arguments> cases = new ArrayList<>();
        for (Client client : Client.values()) {
            for (String protocol : new String[]{"TLSv1.2", "TLSv1.3"}) {
                cases.add(Arguments.of(client, protocol));
            }
        }
        return cases.stream();
    }

    static Stream<Arguments> narrowings() {
        return clients().flatMap(arguments -> Stream.of(Side.values())
                .map(side -> Arguments.of(arguments.get()[0], arguments.get()[1], side)));
    }

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("clients")
    void connectionWorks_andAResumedConnectionIsCheckedAndAccepted(Client kind, String protocol) throws Exception {
        StableSvid.run(source, () -> {
            Party client = new Party();
            Party server = new Party();
            try (Endpoint endpoint = Endpoint.open(kind, client.context(protocol), server.context(protocol))) {
                Checks clientBefore = client.checks();
                Checks serverBefore = server.checks();
                assertEquals(RESPONSE, endpoint.request());
                assertEquals(1, endpoint.served.get());
                clientBefore.assertFullHandshake(client.checks(), "client, first connection");
                serverBefore.assertFullHandshake(server.checks(), "server, first connection");

                clientBefore = client.checks();
                serverBefore = server.checks();
                assertEquals(RESPONSE, endpoint.request());
                assertEquals(2, endpoint.served.get());
                clientBefore.assertResumedAndChecked(client.checks(), "client, second connection");
                serverBefore.assertResumedAndChecked(server.checks(), "server, second connection");
            }
        });
    }

    @ParameterizedTest(name = "{0} {1}, {2} narrows its verifier")
    @MethodSource("narrowings")
    void resumptionAfterTheVerifierNarrows_isRejected_andNoApplicationDataGetsThrough(Client kind, String protocol,
                                                                                      Side narrowing)
            throws Exception {
        StableSvid.run(source, () -> {
            Party client = new Party();
            Party server = new Party();
            Party checker = narrowing == Side.CLIENT ? client : server;
            try (Endpoint endpoint = Endpoint.open(kind, client.context(protocol), server.context(protocol))) {
                assertEquals(RESPONSE, endpoint.request());
                Checks before = checker.checks();
                assertEquals(RESPONSE, endpoint.request());
                before.assertResumedAndChecked(checker.checks(), "the second connection did not resume");

                checker.verifier = SpiffeIdVerifier.acceptId(OTHER);
                int callsBefore = checker.calls.size();
                Exception failure = assertThrows(Exception.class, endpoint::request,
                        "the resumed connection was accepted after the verifier narrowed");

                assertEquals(2, endpoint.served.get(), () -> "the server received the request: " + failure);
                // The first attempt resumed the session: the trust manager was not called, and the check after the
                // handshake rejected it. HttpsURLConnection sends a GET again on a new connection once when the server
                // closes the connection after the request, so a client can make a second attempt, also rejected.
                List<String> calls = checker.callsSince(callsBefore);
                assertTrue(!calls.isEmpty(), "the connection was rejected without a check");
                StableSvid.assertResumed(calls.get(0).equals(Party.AFTER_HANDSHAKE),
                        "the rejected connection was not a checked resumption: " + calls);
                assertTrue(calls.size() <= 2, () -> "more than one retry: " + calls);
            }
        });
    }

    // After SPIRE rotates the SVID, every client presents the rotated SVID by its second connection, whether its
    // first resumes the session of the old SVID (accepted while it is valid) or makes a full handshake.
    @Test
    void everyClient_presentsTheRotatedSvidByItsSecondConnection() throws Exception {
        X509Certificate leaf = source.getX509Svid().getLeaf();
        Duration ttl = Duration.ofMillis(leaf.getNotAfter().getTime() - leaf.getNotBefore().getTime());
        assumeTrue(ttl.compareTo(MAX_ROTATION_TTL) <= 0, "X.509-SVID TTL " + ttl + " is too long to wait for");

        List<Endpoint> endpoints = new ArrayList<>();
        try {
            // Every client makes its first connection with the same SVID. If SPIRE rotates the SVID while these
            // connections are made, the test starts over with new clients: it is about the rotation after them. A
            // client that presents another leaf while the SVID stayed the same fails the test at once.
            BigInteger before = null;
            for (int attempt = 1; before == null; attempt++) {
                assertTrue(attempt <= 3, "SPIRE rotated the SVID during the first connections three times in a row");
                for (Endpoint endpoint : endpoints) {
                    endpoint.close();
                }
                endpoints.clear();
                BigInteger atStart = source.getX509Svid().getLeaf().getSerialNumber();
                for (Client kind : Client.values()) {
                    for (String protocol : new String[]{"TLSv1.2", "TLSv1.3"}) {
                        Endpoint endpoint = Endpoint.open(kind, new Party().context(protocol),
                                new Party().context(protocol));
                        endpoint.label = kind + " " + protocol;
                        endpoints.add(endpoint);
                    }
                }
                Map<String, BigInteger> presented = new LinkedHashMap<>();
                for (Endpoint endpoint : endpoints) {
                    assertEquals(RESPONSE, endpoint.request(), endpoint.label);
                    presented.put(endpoint.label, endpoint.lastPeer.getSerialNumber());
                }
                BigInteger atEnd = source.getX509Svid().getLeaf().getSerialNumber();
                if (StableSvid.allPresentedTheSvid(atStart, atEnd, presented)) {
                    before = atStart;
                }
            }

            BigInteger old = before;
            BigInteger rotated = awaitRotationFrom(old);

            List<String> stale = new ArrayList<>();
            for (Endpoint endpoint : endpoints) {
                assertEquals(RESPONSE, endpoint.request(), endpoint.label + ", first connection after the rotation");
                assertEquals(RESPONSE, endpoint.request(), endpoint.label + ", second connection after the rotation");
                BigInteger seen = endpoint.lastPeer.getSerialNumber();
                BigInteger current = source.getX509Svid().getLeaf().getSerialNumber();
                if (seen.equals(old) || !(seen.equals(rotated) || seen.equals(current))) {
                    stale.add(endpoint.label + ": " + seen);
                }
            }
            assertTrue(stale.isEmpty(), () -> "the server saw the old SVID " + old + " on the second connection "
                    + "after the rotation to " + rotated + ": " + stale);
        } finally {
            for (Endpoint endpoint : endpoints) {
                endpoint.close();
            }
        }
    }

    // ----------------------------------------------------------------------------------------------------------
    // Ends of a connection
    // ----------------------------------------------------------------------------------------------------------

    /** SPIRE's SVID and bundle, with a verifier that tests can narrow, counting the calls of the verifier. */
    static final class Party implements X509Source {
        static final String DURING_HANDSHAKE = "trust manager";
        static final String AFTER_HANDSHAKE = "check after the handshake";

        final AtomicInteger duringHandshake = new AtomicInteger();
        final AtomicInteger afterHandshake = new AtomicInteger();
        // The caller of each verifier call, in order.
        final List<String> calls = java.util.Collections.synchronizedList(new ArrayList<>());
        volatile SpiffeIdVerifier verifier = SpiffeIdVerifier.acceptId(WORKLOAD);

        SSLContext context(String protocol) throws Exception {
            return SpiffeSslContextFactory.getSslContext(SslContextOptions.builder()
                    .sslProtocol(protocol)
                    .x509Source(this)
                    .spiffeIdVerifier((id, chain) -> {
                        boolean after = calledByTheCheckAfterTheHandshake();
                        (after ? afterHandshake : duringHandshake).incrementAndGet();
                        calls.add(after ? AFTER_HANDSHAKE : DURING_HANDSHAKE);
                        verifier.verify(id, chain);
                    })
                    .build());
        }

        Checks checks() {
            return new Checks(duringHandshake.get(), afterHandshake.get());
        }

        List<String> callsSince(int index) {
            synchronized (calls) {
                return new ArrayList<>(calls.subList(index, calls.size()));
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

        @Override
        public X509Svid getX509Svid() {
            return source.getX509Svid();
        }

        @Override
        public X509Bundle getBundleForTrustDomain(TrustDomain trustDomain) throws BundleNotFoundException {
            return source.getBundleForTrustDomain(trustDomain);
        }

        @Override
        public void close() {
        }
    }

    static final class Checks {
        final int duringHandshake;
        final int afterHandshake;

        Checks(int duringHandshake, int afterHandshake) {
            this.duringHandshake = duringHandshake;
            this.afterHandshake = afterHandshake;
        }

        void assertFullHandshake(Checks after, String message) {
            assertEquals(duringHandshake + 1, after.duringHandshake, message + ": trust manager");
            assertEquals(afterHandshake + 1, after.afterHandshake, message + ": check after the handshake");
        }

        // The check ran once, and the trust manager was not called, so the handshake resumed a session. That it
        // resumed is the premise of the scenario; that the check ran holds for a full handshake too, and comes first.
        void assertResumedAndChecked(Checks after, String message) {
            assertEquals(afterHandshake + 1, after.afterHandshake, message + ": check after the handshake");
            StableSvid.assertResumed(duringHandshake == after.duringHandshake,
                    message + ": the trust manager was called, so the handshake did not resume a session");
        }
    }

    /** A server, and requests to it, each on a new TLS connection. */
    abstract static class Endpoint implements AutoCloseable {
        final AtomicInteger served = new AtomicInteger();
        // The client certificate on the connection of the last request the server served.
        volatile X509Certificate lastPeer;
        String label;

        static Endpoint open(Client kind, SSLContext clientContext, SSLContext serverContext) throws Exception {
            switch (kind) {
                case HTTP_CLIENT_HTTP2:
                    return new Http2Endpoint(clientContext, serverContext);
                case HTTPS_URL_CONNECTION:
                    return new HttpsEndpoint(clientContext, serverContext);
                default:
                    return new GrpcEndpoint(clientContext, serverContext);
            }
        }

        // Makes one request on a new connection and returns the response.
        abstract String request() throws Exception;

        // Called by the server for each request it receives, before it responds.
        void served(SSLSession session) {
            try {
                lastPeer = (X509Certificate) session.getPeerCertificates()[0];
            } catch (SSLPeerUnverifiedException e) {
                throw new AssertionError("the server served a request without a client certificate", e);
            }
            served.incrementAndGet();
        }

        @Override
        public abstract void close() throws Exception;
    }

    // ALPN with h2 only, as gRPC requires.
    private static SslContext jdkSslContext(SSLContext context, boolean client) {
        ApplicationProtocolConfig alpn = new ApplicationProtocolConfig(ApplicationProtocolConfig.Protocol.ALPN,
                ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT, ApplicationProtocolNames.HTTP_2);
        return new JdkSslContext(context, client, null, IdentityCipherSuiteFilter.INSTANCE, alpn,
                client ? ClientAuth.NONE : ClientAuth.REQUIRE, null, false);
    }

    /** {@link HttpClient} over HTTP/2 against a Netty HTTP/2 server. */
    static final class Http2Endpoint extends Endpoint {
        private final SSLContext clientContext;
        private final EventLoopGroup group = new NioEventLoopGroup(1);
        private final Channel listener;

        Http2Endpoint(SSLContext clientContext, SSLContext serverContext) throws InterruptedException {
            this.clientContext = clientContext;
            SslContext tls = jdkSslContext(serverContext, false);
            listener = new ServerBootstrap().group(group).channel(NioServerSocketChannel.class)
                    .childHandler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel channel) {
                            SslHandler handler = tls.newHandler(channel.alloc());
                            channel.pipeline().addLast(handler, new ApplicationProtocolNegotiationHandler("none") {
                                @Override
                                protected void configurePipeline(ChannelHandlerContext context, String protocol) {
                                    if (!ApplicationProtocolNames.HTTP_2.equals(protocol)) {
                                        throw new IllegalStateException("ALPN selected " + protocol);
                                    }
                                    context.pipeline().addLast(Http2FrameCodecBuilder.forServer().build(),
                                            new Responder(handler));
                                }
                            });
                        }
                    })
                    .bind(LOOPBACK, 0).sync().channel();
        }

        // Answers each request, once its headers end the stream, with the response.
        private final class Responder extends ChannelInboundHandlerAdapter {
            private final SslHandler tls;

            Responder(SslHandler tls) {
                this.tls = tls;
            }

            @Override
            public void channelRead(ChannelHandlerContext context, Object message) {
                try {
                    if (message instanceof Http2HeadersFrame && ((Http2HeadersFrame) message).isEndStream()) {
                        Http2HeadersFrame request = (Http2HeadersFrame) message;
                        served(tls.engine().getSession());
                        context.write(new DefaultHttp2HeadersFrame(new DefaultHttp2Headers().status("200"))
                                .stream(request.stream()));
                        context.writeAndFlush(new DefaultHttp2DataFrame(Unpooled.copiedBuffer(RESPONSE, UTF_8), true)
                                .stream(request.stream()));
                    }
                } finally {
                    ReferenceCountUtil.release(message);
                }
            }
        }

        @Override
        String request() throws Exception {
            // A new client has no connection to reuse, but resumes through the session cache of the context.
            HttpClient client = HttpClient.newBuilder()
                    .version(HttpClient.Version.HTTP_2)
                    .sslContext(clientContext)
                    .connectTimeout(Duration.ofSeconds(TIMEOUT_SECONDS))
                    .build();
            int port = ((InetSocketAddress) listener.localAddress()).getPort();
            HttpResponse<String> response = client.send(
                    HttpRequest.newBuilder(URI.create("https://" + LOOPBACK.getHostAddress() + ":" + port + "/"))
                            .timeout(Duration.ofSeconds(TIMEOUT_SECONDS))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(HttpClient.Version.HTTP_2, response.version());
            assertEquals(200, response.statusCode());
            return response.body();
        }

        @Override
        public void close() throws InterruptedException {
            listener.close().sync();
            group.shutdownGracefully(0, TIMEOUT_SECONDS, TimeUnit.SECONDS).sync();
        }
    }

    /** {@link HttpsURLConnection} against the JDK's {@link HttpsServer}, which requires client authentication. */
    static final class HttpsEndpoint extends Endpoint {
        private final SSLContext clientContext;
        private final ExecutorService executor = Executors.newSingleThreadExecutor();
        private final HttpsServer server;

        HttpsEndpoint(SSLContext clientContext, SSLContext serverContext) throws IOException {
            this.clientContext = clientContext;
            server = HttpsServer.create(new InetSocketAddress(LOOPBACK, 0), 0);
            server.setHttpsConfigurator(new HttpsConfigurator(serverContext) {
                @Override
                public void configure(HttpsParameters parameters) {
                    SSLParameters ssl = getSSLContext().getDefaultSSLParameters();
                    ssl.setNeedClientAuth(true);
                    parameters.setSSLParameters(ssl);
                }
            });
            server.createContext("/", exchange -> {
                served(((HttpsExchange) exchange).getSSLSession());
                byte[] body = RESPONSE.getBytes(UTF_8);
                // The client does not keep the connection, so that the next request makes a new one.
                exchange.getResponseHeaders().set("Connection", "close");
                exchange.sendResponseHeaders(200, body.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(body);
                }
            });
            server.setExecutor(executor);
            server.start();
        }

        @Override
        String request() throws Exception {
            URL url = new URL("https://" + LOOPBACK.getHostAddress() + ":" + server.getAddress().getPort() + "/");
            HttpsURLConnection connection = (HttpsURLConnection) url.openConnection();
            connection.setSSLSocketFactory(clientContext.getSocketFactory());
            connection.setConnectTimeout(TIMEOUT_SECONDS * 1000);
            connection.setReadTimeout(TIMEOUT_SECONDS * 1000);
            try (InputStream in = connection.getInputStream()) {
                assertEquals(200, connection.getResponseCode());
                return new String(readAll(in), UTF_8);
            } finally {
                connection.disconnect();
            }
        }

        @Override
        public void close() {
            server.stop(0);
            executor.shutdownNow();
        }
    }

    /** gRPC on Netty, with a {@link JdkSslContext} built from the context on the client and the server. */
    static final class GrpcEndpoint extends Endpoint {
        private static final MethodDescriptor.Marshaller<String> TEXT = new MethodDescriptor.Marshaller<String>() {
            @Override
            public InputStream stream(String value) {
                return new ByteArrayInputStream(value.getBytes(UTF_8));
            }

            @Override
            public String parse(InputStream stream) {
                try {
                    return new String(readAll(stream), UTF_8);
                } catch (IOException e) {
                    throw new IllegalStateException(e);
                }
            }
        };
        private static final MethodDescriptor<String, String> ECHO = MethodDescriptor.<String, String>newBuilder()
                .setType(MethodDescriptor.MethodType.UNARY)
                .setFullMethodName("spiffe.test.Echo/Call")
                .setRequestMarshaller(TEXT)
                .setResponseMarshaller(TEXT)
                .build();

        private final SslContext clientTls;
        private final Server server;

        GrpcEndpoint(SSLContext clientContext, SSLContext serverContext) throws IOException {
            clientTls = jdkSslContext(clientContext, true);
            ServerServiceDefinition echo = ServerServiceDefinition.builder("spiffe.test.Echo")
                    .addMethod(ECHO, ServerCalls.asyncUnaryCall((request, response) -> {
                        response.onNext(RESPONSE);
                        response.onCompleted();
                    }))
                    .build();
            ServerInterceptor recorder = new ServerInterceptor() {
                @Override
                public <Q, R> ServerCall.Listener<Q> interceptCall(ServerCall<Q, R> call, Metadata headers,
                                                                   ServerCallHandler<Q, R> next) {
                    served(call.getAttributes().get(Grpc.TRANSPORT_ATTR_SSL_SESSION));
                    return next.startCall(call, headers);
                }
            };
            server = NettyServerBuilder.forAddress(new InetSocketAddress(LOOPBACK, 0))
                    .sslContext(jdkSslContext(serverContext, false))
                    .addService(ServerInterceptors.intercept(echo, recorder))
                    .build()
                    .start();
        }

        @Override
        String request() throws Exception {
            // A new channel makes a new connection, and resumes through the session cache of the context.
            ManagedChannel channel = NettyChannelBuilder.forAddress(LOOPBACK.getHostAddress(), server.getPort())
                    .sslContext(clientTls)
                    .build();
            try {
                return ClientCalls.blockingUnaryCall(channel, ECHO,
                        CallOptions.DEFAULT.withDeadlineAfter(TIMEOUT_SECONDS, TimeUnit.SECONDS), "request");
            } finally {
                channel.shutdownNow().awaitTermination(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            }
        }

        @Override
        public void close() throws InterruptedException {
            server.shutdownNow().awaitTermination(TIMEOUT_SECONDS, TimeUnit.SECONDS);
        }
    }

    // ----------------------------------------------------------------------------------------------------------
    // Helpers
    // ----------------------------------------------------------------------------------------------------------

    // SPIRE rotates an X.509-SVID after half of its lifetime; waits until one more TTL has passed.
    private static BigInteger awaitRotationFrom(BigInteger serial) throws InterruptedException {
        X509Certificate leaf = source.getX509Svid().getLeaf();
        long deadline = leaf.getNotAfter().getTime() + 30_000;
        while (System.currentTimeMillis() < deadline) {
            BigInteger current = source.getX509Svid().getLeaf().getSerialNumber();
            if (!current.equals(serial)) {
                assertNotEquals(serial, current);
                return current;
            }
            Thread.sleep(500);
        }
        throw new AssertionError("SPIRE did not rotate the X.509-SVID with serial " + serial);
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int count;
        while ((count = in.read(buffer)) != -1) {
            out.write(buffer, 0, count);
        }
        return out.toByteArray();
    }

    private static InetAddress loopback() {
        try {
            return InetAddress.getByName("127.0.0.1");
        } catch (UnknownHostException e) {
            throw new IllegalStateException(e);
        }
    }
}
