package io.spiffe.workloadapi;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jwt.SignedJWT;
import io.grpc.Attributes;
import io.grpc.Server;
import io.grpc.ServerTransportFilter;
import io.grpc.netty.NettyServerBuilder;
import io.grpc.stub.ServerCallStreamObserver;
import io.grpc.stub.StreamObserver;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.channel.unix.DomainSocketAddress;
import io.netty.util.concurrent.DefaultThreadFactory;
import io.spiffe.utils.TestUtils;
import io.spiffe.workloadapi.grpc.Workload;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.text.ParseException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.IntSupplier;

/**
 * A Workload API server on a real Netty transport, with its own event loops. Its watch streams send one
 * response and stay open, as an agent's do. It counts open streams and connections, and the streams that the
 * client cancelled.
 */
final class WorkloadApiServer implements AutoCloseable {

    private static final String JWT_SVID_SUBJECT = "spiffe://example.org/workload-server";

    private final AtomicInteger openStreams = new AtomicInteger();
    private final AtomicInteger cancelledStreams = new AtomicInteger();
    private final AtomicInteger openConnections = new AtomicInteger();
    private final AtomicInteger jwtSvidRequests = new AtomicInteger();
    private volatile CountDownLatch jwtSvidHold;

    private final EventLoopGroup group;
    private final NettyServerBuilder builder;
    private volatile Server server;
    private final URI address;
    private final Path socketDir;

    private WorkloadApiServer(boolean unix) throws IOException {
        if (unix) {
            socketDir = Files.createTempDirectory("wlapi");
            String socketPath = socketDir.resolve("api.sock").toString();
            group = new MultiThreadIoEventLoopGroup(1, new DefaultThreadFactory("test-server-unix", true),
                    ClientTransport.unixIoHandlerFactory());
            builder = NettyServerBuilder.forAddress(new DomainSocketAddress(socketPath))
                    .channelType(ClientTransport.unixServerChannelType());
            address = URI.create("unix:" + socketPath);
        } else {
            socketDir = null;
            group = new MultiThreadIoEventLoopGroup(1, new DefaultThreadFactory("test-server-tcp", true),
                    NioIoHandler.newFactory());
            builder = NettyServerBuilder.forAddress(new InetSocketAddress("127.0.0.1", 0))
                    .channelType(NioServerSocketChannel.class);
            address = null;
        }
        server = builder
                .bossEventLoopGroup(group)
                .workerEventLoopGroup(group)
                .addService(new KeepOpenWorkloadApi())
                .addTransportFilter(new ServerTransportFilter() {
                    @Override
                    public Attributes transportReady(Attributes attributes) {
                        openConnections.incrementAndGet();
                        return attributes;
                    }

                    @Override
                    public void transportTerminated(Attributes attributes) {
                        openConnections.decrementAndGet();
                    }
                })
                .build()
                .start();
    }

    static WorkloadApiServer tcp() throws IOException {
        return new WorkloadApiServer(false);
    }

    static WorkloadApiServer unix() throws IOException {
        return new WorkloadApiServer(true);
    }

    static WorkloadApiServer start(String scheme) throws IOException {
        return "unix".equals(scheme) ? unix() : tcp();
    }

    URI address() {
        if (address != null) {
            return address;
        }
        return URI.create("tcp://127.0.0.1:" + ((InetSocketAddress) server.getListenSockets().get(0)).getPort());
    }

    int openStreams() {
        return openStreams.get();
    }

    int cancelledStreams() {
        return cancelledStreams.get();
    }

    int openConnections() {
        return openConnections.get();
    }

    int jwtSvidRequests() {
        return jwtSvidRequests.get();
    }

    /**
     * Makes FetchJWTSVID calls wait for the latch before they are answered.
     */
    void holdJwtSvidRequests(CountDownLatch release) {
        jwtSvidHold = release;
    }

    /**
     * Stops the server, which closes its streams and connections, and starts it again as an agent restart does. Only
     * for {@code unix:}: a {@code tcp:} server would get another port.
     */
    void restart() throws IOException, InterruptedException {
        server.shutdownNow();
        if (!server.awaitTermination(5, TimeUnit.SECONDS)) {
            throw new AssertionError("server not terminated");
        }
        server = builder.build().start();
    }

    void awaitOpenStreams(int expected, Duration timeout) throws InterruptedException {
        if (!waitFor(openStreams::get, expected, timeout)) {
            throw new AssertionError("expected " + expected + " open streams, server has " + openStreams.get());
        }
    }

    /**
     * Waits until no stream and no connection is open, and returns whether that happened in time.
     */
    boolean awaitAllClosed(Duration timeout) throws InterruptedException {
        return waitFor(() -> openStreams.get() + openConnections.get(), 0, timeout);
    }

    private static boolean waitFor(IntSupplier value, int expected, Duration timeout) throws InterruptedException {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (value.getAsInt() != expected) {
            if (System.nanoTime() - deadline > 0) {
                return false;
            }
            Thread.sleep(10);
        }
        return true;
    }

    @Override
    public void close() throws IOException, InterruptedException {
        server.shutdownNow();
        server.awaitTermination(5, TimeUnit.SECONDS);
        group.shutdownGracefully(0, 0, TimeUnit.SECONDS);
        if (socketDir != null) {
            Files.deleteIfExists(socketDir.resolve("api.sock"));
            Files.deleteIfExists(socketDir);
        }
    }

    private final class KeepOpenWorkloadApi extends FakeWorkloadApi {

        private final KeyPair jwtSigningKey = TestUtils.generateECKeyPair(Curve.P_521);

        // Signs the claims, and checks that the token verifies against the signing key with the algorithm it
        // declares, so that a key that doesn't match the signer fails here.
        private String verifiedToken(Map<String, Object> claims) {
            String token = TestUtils.generateToken(claims, jwtSigningKey, "authority1");
            try {
                if (!SignedJWT.parse(token).verify(new ECDSAVerifier((ECPublicKey) jwtSigningKey.getPublic()))) {
                    throw new IllegalStateException("JWT-SVID signature doesn't verify");
                }
            } catch (ParseException | JOSEException e) {
                throw new IllegalStateException("JWT-SVID doesn't verify with its declared algorithm", e);
            }
            return token;
        }

        @Override
        public void fetchJWTSVID(Workload.JWTSVIDRequest request,
                                 StreamObserver<Workload.JWTSVIDResponse> responseObserver) {
            jwtSvidRequests.incrementAndGet();
            CountDownLatch hold = jwtSvidHold;
            if (hold != null) {
                try {
                    hold.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            // Unlike FakeWorkloadApi's, the JWT-SVID has an issue time, so CachedJwtSource can find it fresh or stale.
            Date issuedAt = new Date();
            Map<String, Object> claims = new HashMap<>();
            claims.put("sub", JWT_SVID_SUBJECT);
            claims.put("aud", new ArrayList<>(request.getAudienceList()));
            claims.put("iat", issuedAt);
            claims.put("exp", new Date(issuedAt.getTime() + TimeUnit.HOURS.toMillis(1)));
            responseObserver.onNext(Workload.JWTSVIDResponse.newBuilder()
                    .addSvids(Workload.JWTSVID.newBuilder()
                            .setSpiffeId(JWT_SVID_SUBJECT)
                            .setSvid(verifiedToken(claims)))
                    .build());
            responseObserver.onCompleted();
        }

        @Override
        public void fetchX509SVID(Workload.X509SVIDRequest request,
                                  StreamObserver<Workload.X509SVIDResponse> responseObserver) {
            track(responseObserver);
            super.fetchX509SVID(request, withoutCompletion(responseObserver));
        }

        @Override
        public void fetchX509Bundles(Workload.X509BundlesRequest request,
                                     StreamObserver<Workload.X509BundlesResponse> responseObserver) {
            track(responseObserver);
            super.fetchX509Bundles(request, withoutCompletion(responseObserver));
        }

        @Override
        public void fetchJWTBundles(Workload.JWTBundlesRequest request,
                                    StreamObserver<Workload.JWTBundlesResponse> responseObserver) {
            track(responseObserver);
            super.fetchJWTBundles(request, withoutCompletion(responseObserver));
        }

        private void track(StreamObserver<?> responseObserver) {
            openStreams.incrementAndGet();
            ((ServerCallStreamObserver<?>) responseObserver).setOnCancelHandler(() -> {
                openStreams.decrementAndGet();
                cancelledStreams.incrementAndGet();
            });
        }
    }
}
