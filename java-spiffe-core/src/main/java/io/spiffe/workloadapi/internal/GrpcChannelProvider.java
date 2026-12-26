package io.spiffe.workloadapi.internal;

import java.net.URI;
import java.util.concurrent.ExecutorService;

/**
 * Creates the gRPC channels used to talk to the Workload API.
 * <p>
 * Implementations are registered in
 * {@code META-INF/services/io.spiffe.workloadapi.internal.GrpcChannelProvider} and found with
 * {@link java.util.ServiceLoader}. The platform specific {@code grpc-netty-*} modules provide one each.
 * <p>
 * Although it lives in an {@code internal} package, this interface, together with
 * {@link ManagedChannelWrapper}, is a supported extension point: applications and libraries may register
 * their own provider, for example one built on {@code grpc-netty-shaded} for every platform, and it is kept
 * compatible like the public API. The first provider whose {@link #isSupported()} returns true is used; if
 * none does, the first one that loads. Register a single provider: {@code java-spiffe-provider} brings in
 * {@code grpc-netty-linux} at runtime, so exclude it when you register your own.
 */
public interface GrpcChannelProvider {

    /**
     * Returns whether this provider can open Unix domain socket channels on the current OS and
     * architecture.
     *
     * @return true if this provider supports the current platform
     */
    boolean isSupported();

    /**
     * Returns a ManagedChannelWrapper that contains a {@link io.grpc.ManagedChannel} to the SPIFFE
     * Socket Endpoint provided.
     *
     * @param address         URI representing the Workload API endpoint
     * @param executorService the executor to configure the event loop group. Watcher callbacks run on it too, and it
     *                        may have only two threads, so the event loops should occupy only one
     * @return an instance of a {@link ManagedChannelWrapper}
     */
    ManagedChannelWrapper newChannel(URI address, ExecutorService executorService);
}
