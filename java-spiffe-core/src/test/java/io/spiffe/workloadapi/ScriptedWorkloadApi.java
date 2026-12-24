package io.spiffe.workloadapi;

import com.google.protobuf.ByteString;
import io.grpc.ManagedChannel;
import io.grpc.Server;
import io.grpc.Status;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.inprocess.InProcessServerBuilder;
import io.grpc.stub.ServerCallStreamObserver;
import io.grpc.stub.StreamObserver;
import io.spiffe.workloadapi.grpc.SpiffeWorkloadAPIGrpc;
import io.spiffe.workloadapi.grpc.Workload;
import io.spiffe.workloadapi.internal.ManagedChannelWrapper;
import io.spiffe.workloadapi.retry.ExponentialBackoffPolicy;

import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.function.IntFunction;

import static org.junit.jupiter.api.Assertions.assertTrue;

// An in-process Workload API server whose streams a test controls. Each new stream runs the script with its number,
// starting at 1, and stays open until the script or the test ends it.
final class ScriptedWorkloadApi extends SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIImplBase implements AutoCloseable {

    interface Script {
        void run(int number, ScriptedStream stream);
    }

    interface ScriptedStream {
        // Sends an update that carries its number: as the hint of the X.509-SVID, or as the trust domain
        // update-<number>.test in bundles.
        void update(int number);

        void fail(Status status);

        void complete();
    }

    private final Script script;
    private final List<ScriptedStream> streams = new CopyOnWriteArrayList<>();
    private final Server server;
    private final ManagedChannel channel;

    ScriptedWorkloadApi(Script script) throws IOException {
        this.script = script;
        String name = InProcessServerBuilder.generateName();
        this.server = InProcessServerBuilder.forName(name).directExecutor().addService(this).build().start();
        this.channel = InProcessChannelBuilder.forName(name).directExecutor().build();
    }

    // The client retries after 1 ms.
    DefaultWorkloadApiClient newClient(int maxRetries) {
        return new DefaultWorkloadApiClient(
                SpiffeWorkloadAPIGrpc.newStub(channel),
                SpiffeWorkloadAPIGrpc.newBlockingStub(channel),
                new ManagedChannelWrapper(channel),
                ExponentialBackoffPolicy.builder()
                        .initialDelay(Duration.ofMillis(1)).maxDelay(Duration.ofMillis(1)).maxRetries(maxRetries).build());
    }

    DefaultWorkloadApiClient newClient() {
        return newClient(ExponentialBackoffPolicy.UNLIMITED_RETRIES);
    }

    ScriptedStream lastStream() {
        return streams.get(streams.size() - 1);
    }

    int streamCount() {
        return streams.size();
    }

    boolean channelIsShutdown() {
        return channel.isShutdown();
    }

    @Override
    public void fetchX509SVID(Workload.X509SVIDRequest request, StreamObserver<Workload.X509SVIDResponse> observer) {
        open(observer, number -> Workload.X509SVIDResponse.newBuilder()
                .addSvids(Workload.X509SVID.newBuilder()
                        .setSpiffeId("spiffe://example.org/workload-server")
                        .setX509Svid(read("svid.der"))
                        .setX509SvidKey(read("svid.key.der"))
                        .setBundle(read("bundle.der"))
                        .setHint("update-" + number))
                .build());
    }

    @Override
    public void fetchX509Bundles(Workload.X509BundlesRequest request, StreamObserver<Workload.X509BundlesResponse> observer) {
        open(observer, number -> Workload.X509BundlesResponse.newBuilder()
                .putBundles("update-" + number + ".test", read("bundle.der"))
                .build());
    }

    @Override
    public void fetchJWTBundles(Workload.JWTBundlesRequest request, StreamObserver<Workload.JWTBundlesResponse> observer) {
        open(observer, number -> Workload.JWTBundlesResponse.newBuilder()
                .putBundles("update-" + number + ".test", read("bundle.json"))
                .build());
    }

    private <T> void open(StreamObserver<T> observer, IntFunction<T> response) {
        // With a cancel handler, sending on a stream that the client cancelled is ignored instead of throwing.
        ((ServerCallStreamObserver<T>) observer).setOnCancelHandler(() -> { });
        ScriptedStream stream = new ScriptedStream() {
            @Override
            public void update(int number) {
                observer.onNext(response.apply(number));
            }

            @Override
            public void fail(Status status) {
                observer.onError(status.asRuntimeException());
            }

            @Override
            public void complete() {
                observer.onCompleted();
            }
        };
        streams.add(stream);
        script.run(streams.size(), stream);
    }

    private static ByteString read(String file) {
        try {
            return ByteString.copyFrom(Files.readAllBytes(Paths.get(ScriptedWorkloadApi.class.getClassLoader()
                    .getResource("testdata/workloadapi/" + file).toURI())));
        } catch (IOException | URISyntaxException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public void close() throws InterruptedException {
        channel.shutdownNow();
        server.shutdownNow();
        assertTrue(channel.awaitTermination(5, TimeUnit.SECONDS), "in-process channel is still open");
        assertTrue(server.awaitTermination(5, TimeUnit.SECONDS), "in-process server is still running");
    }
}
