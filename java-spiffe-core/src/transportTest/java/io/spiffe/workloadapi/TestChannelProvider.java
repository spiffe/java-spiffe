package io.spiffe.workloadapi;

import io.spiffe.workloadapi.internal.GrpcChannelProvider;
import io.spiffe.workloadapi.internal.ManagedChannelWrapper;

import java.net.URI;
import java.util.Map;
import java.util.ServiceLoader;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;

/**
 * The {@link GrpcChannelProvider} of the transport tests, registered with {@link ServiceLoader} like a custom
 * provider. Channels to an address registered by a test come from that test's {@link ClientTransport}, which can
 * occupy their event loops. Other addresses get a channel from the platform's {@code grpc-netty} module.
 */
public final class TestChannelProvider implements GrpcChannelProvider {

    private static final Map<URI, ClientTransport> TRANSPORTS = new ConcurrentHashMap<>();

    static void register(URI address, ClientTransport transport) {
        TRANSPORTS.put(address, transport);
    }

    static void unregister(URI address) {
        TRANSPORTS.remove(address);
    }

    @Override
    public boolean isSupported() {
        return true;
    }

    @Override
    public ManagedChannelWrapper newChannel(URI address, ExecutorService executorService) {
        ClientTransport transport = TRANSPORTS.get(address);
        if (transport != null) {
            return transport.newChannel(address, executorService);
        }
        return platformProvider().newChannel(address, executorService);
    }

    private static GrpcChannelProvider platformProvider() {
        for (GrpcChannelProvider provider : ServiceLoader.load(GrpcChannelProvider.class)) {
            if (!(provider instanceof TestChannelProvider) && provider.isSupported()) {
                return provider;
            }
        }
        throw new IllegalStateException("No grpc-netty module on the test classpath");
    }
}
