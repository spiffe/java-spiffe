package io.spiffe.workloadapi;

import io.spiffe.bundle.BundleSource;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.SocketEndpointAddressException;
import io.spiffe.exception.WatcherException;
import io.spiffe.exception.X509ContextException;
import io.spiffe.exception.X509SourceException;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.x509svid.X509Svid;
import io.spiffe.svid.x509svid.X509SvidSource;

import java.io.Closeable;
import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.stream.Collectors;

import static io.spiffe.workloadapi.internal.ThreadUtils.await;

/**
 * Represents a source of X.509 SVIDs and X.509 bundles maintained via the Workload API.
 * <p>
 * It handles a {@link X509Svid} and a {@link X509BundleSet} that are updated automatically
 * whenever there is an update from the Workload API.
 * <p>
 * Implements {@link X509SvidSource} and {@link BundleSource}.
 * <p>
 * Implements the {@link Closeable} interface. The {@link #close()} method closes the source,
 * dropping the connection to the Workload API. Other source methods will return an error
 * after close has been called.
 */
public final class DefaultX509Source implements X509Source {

    private static final Logger log =
            Logger.getLogger(DefaultX509Source.class.getName());

    private static final String TIMEOUT_SYSTEM_PROPERTY = "spiffe.newX509Source.timeout";
    private static final Duration DEFAULT_TIMEOUT = Duration.parse(System.getProperty(TIMEOUT_SYSTEM_PROPERTY, "PT0S"));

    private static final class X509Snapshot {
        final X509Svid svid;
        final X509BundleSet bundles;

        X509Snapshot(X509Svid svid, X509BundleSet bundles) {
            this.svid = svid;
            this.bundles = bundles;
        }
    }

    private volatile X509Snapshot snapshot;

    private final Function<List<X509Svid>, X509Svid> picker;
    private final WorkloadApiClient workloadApiClient;
    // true when this source created the client and is therefore responsible for closing it
    private final boolean ownsClient;

    private volatile boolean closed;

    // private constructor
    private DefaultX509Source(final Function<List<X509Svid>, X509Svid> svidPicker, final WorkloadApiClient workloadApiClient,
                              final boolean ownsClient) {
        this.picker = svidPicker;
        this.workloadApiClient = workloadApiClient;
        this.ownsClient = ownsClient;
    }

    /**
     * Creates a new X.509 source. It blocks until the initial update with the X.509 materials
     * has been received from the Workload API or until the timeout configured
     * through the system property `spiffe.newX509Source.timeout` expires.
     * If no timeout is configured, it blocks until it gets an X.509 update from the Workload API.
     * <p>
     * With the default client, {@code PERMISSION_DENIED} is retried with backoff, so an unregistered
     * workload can wait indefinitely. To bound this wait, use {@link #newSource(X509SourceOptions)}
     * with a nonzero {@code initTimeout}, or set the timeout system property.
     * <p>
     * It uses the default address socket endpoint from the environment variable to get the Workload API address.
     * <p>
     * It uses the default X.509 SVID (picks the first SVID that comes in the Workload API response).
     *
     * @return an instance of {@link DefaultX509Source}, with the SVID and bundles initialized
     * @throws SocketEndpointAddressException if the address to the Workload API is not valid
     * @throws X509SourceException            if the source could not be initialized, the timeout expired, or the
     *                                        calling thread was interrupted while waiting, in which case its interrupt
     *                                        status is set
     */
    public static DefaultX509Source newSource() throws SocketEndpointAddressException, X509SourceException {
        X509SourceOptions x509SourceOptions = X509SourceOptions.builder().initTimeout(DEFAULT_TIMEOUT).build();
        return newSource(x509SourceOptions);
    }

    /**
     * Creates a new X.509 source. It blocks until the initial update with the X.509 materials
     * has been received from the Workload API, doing retries with a backoff exponential policy,
     * or until the timeout has expired.
     * <p>
     * If the timeout is not provided in the options, the default timeout is read from the
     * system property `spiffe.newX509Source.timeout`. If none is configured, this method will
     * block until the X.509 materials can be retrieved from the Workload API.
     * <p>
     * With the default client, {@code PERMISSION_DENIED} is retried with backoff. Set a nonzero
     * {@code initTimeout} to bound the wait for an unregistered workload.
     * <p>
     * The {@link WorkloadApiClient} can be provided in the options, if it is not,
     * a new client is created.
     * <p>
     * If no SVID Picker is provided in the options, it uses the default X.509 SVID (picks the first SVID that comes
     * in the Workload API response).
     *
     * @param options {@link X509SourceOptions}
     * @return an instance of {@link DefaultX509Source}, with the SVID and bundles initialized
     * @throws SocketEndpointAddressException if the address to the Workload API is not valid
     * @throws X509SourceException            if the source could not be initialized, the timeout expired, or the
     *                                        calling thread was interrupted while waiting, in which case its interrupt
     *                                        status is set
     */
    public static DefaultX509Source newSource(X509SourceOptions options)
            throws SocketEndpointAddressException, X509SourceException {
        Objects.requireNonNull(options, "options must not be null");

        // The defaults are kept in local variables: storing them in the options would make a later
        // newSource call with the same options reuse a client that the failed or closed source has closed.
        final Duration initTimeout = options.initTimeout != null ? options.initTimeout : DEFAULT_TIMEOUT;
        final boolean ownsClient = options.workloadApiClient == null;
        final WorkloadApiClient workloadApiClient = ownsClient
                ? createClient(options)
                : options.workloadApiClient;

        DefaultX509Source x509Source = new DefaultX509Source(options.svidPicker, workloadApiClient, ownsClient);

        try {
            x509Source.init(initTimeout);
        } catch (Exception e) {
            x509Source.close();
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw new X509SourceException("Error creating X.509 source", e);
        }

        return x509Source;
    }

    /**
     * Returns the X.509 SVID handled by this source.
     *
     * @return a {@link X509Svid}
     * @throws IllegalStateException if the source is closed
     */
    @Override
    public X509Svid getX509Svid() {
        if (isClosed()) {
            throw new IllegalStateException("X.509 SVID source is closed");
        }
        X509Snapshot snap = snapshot;
        if (snap == null) {
            throw new IllegalStateException("X.509 SVID source not initialized");
        }
        return snap.svid;
    }

    /**
     * Returns the X.509 bundle for a given trust domain.
     *
     * @return an instance of a {@link X509Bundle}
     * @throws BundleNotFoundException is there is no bundle for the trust domain provided
     * @throws IllegalStateException   if the source is closed
     */
    @Override
    public X509Bundle getBundleForTrustDomain(TrustDomain trustDomain) throws BundleNotFoundException {
        if (isClosed()) {
            throw new IllegalStateException("X.509 bundle source is closed");
        }
        X509Snapshot snap = snapshot;
        if (snap == null) {
            throw new IllegalStateException("X.509 bundle source not initialized");
        }
        return snap.bundles.getBundleForTrustDomain(trustDomain);
    }

    /**
     * Closes this source. Other source methods throw an {@link IllegalStateException} after close has been
     * called.
     * <p>
     * The Workload API client is closed, dropping the connection to the Workload API, only if this source
     * created it, that is if no client was set in the options it was created with. A client supplied by the
     * caller is left open, along with the watch this source registered on it, and remains the caller's to
     * close. Closing the client waits for its connection to close, within the bound documented on
     * {@link DefaultWorkloadApiClient#close()}. Meanwhile, other source methods already throw, and calling
     * {@code close()} again returns without waiting.
     */
    @Override
    public void close() {
        // Only the first call closes the client, and it does so without the lock, which the other methods take:
        // closing the client can wait for its channel.
        synchronized (this) {
            if (closed) {
                return;
            }
            // Marked closed before the client is closed, so that the watcher recognizes the terminal error of the
            // watch that closing the client cancels.
            closed = true;
        }
        if (ownsClient) {
            try {
                workloadApiClient.close();
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        }
    }

    private static WorkloadApiClient createClient(final X509SourceOptions options)
            throws SocketEndpointAddressException {
        DefaultWorkloadApiClient.ClientOptions clientOptions = DefaultWorkloadApiClient.ClientOptions
                .builder()
                .spiffeSocketPath(options.spiffeSocketPath)
                .build();
        return DefaultWorkloadApiClient.newClient(clientOptions);
    }

    private void init(final Duration timeout) throws TimeoutException, InterruptedException {
        CountDownLatch done = new CountDownLatch(1);
        AtomicReference<Throwable> initError = new AtomicReference<>();
        setX509ContextWatcher(done, initError);

        if (!await(done, timeout)) {
            throw new TimeoutException("Timeout waiting for X.509 Context update");
        }
        Throwable error = initError.get();
        if (error != null) {
            throw new WatcherException("Error in X509Context watcher", error);
        }
    }

    private void setX509ContextWatcher(final CountDownLatch done, final AtomicReference<Throwable> initError) {
        workloadApiClient.watchX509Context(new Watcher<X509Context>() {
            @Override
            public void onUpdate(final X509Context update) {
                LogGuard.run(() -> {
                    String spiffeIds = update.getX509Svids().stream().map(s -> s.getSpiffeId().toString()).collect(Collectors.joining(", "));
                    log.log(Level.INFO, String.format("Received X509Context update: %s", spiffeIds));
                });
                try {
                    setX509Context(update);
                } catch (RuntimeException e) {
                    // Rejected like a malformed update: an exception escaping here would cancel the gRPC watch,
                    // and later rotations would never be applied.
                    onError(new X509ContextException("Error applying X.509 Context update", e));
                    return;
                }
                done.countDown();
            }

            @Override
            public void onError(final Throwable error) {
                if (closed) {
                    LogGuard.run(() -> log.log(Level.FINE, "X509Context watch ended after the source was closed", error));
                } else {
                    LogGuard.run(() -> log.log(Level.SEVERE, "Error in X509Context watcher", error));
                }
                // An error before the first update fails the initialization. After that, the current SVID and
                // bundles are kept: throwing here would escape the gRPC stream observer and cancel the watch, so
                // later X.509 context updates (SVID rotations) would never be applied.
                if (done.getCount() > 0) {
                    initError.compareAndSet(null, error);
                    done.countDown();
                }
            }
        });
    }

    private void setX509Context(final X509Context update) {
        final X509Svid svidUpdate;
        if (picker == null) {
            svidUpdate = update.getDefaultSvid();
        } else {
            svidUpdate = picker.apply(update.getX509Svids());
        }
        if (svidUpdate == null) {
            throw new IllegalStateException("No X.509 SVID was selected from the X.509 Context update");
        }

        X509BundleSet bundleSet = update.getX509BundleSet();
        if (bundleSet == null) {
            throw new IllegalArgumentException("X509Context bundle set cannot be null");
        }

        this.snapshot = new X509Snapshot(svidUpdate, bundleSet);
    }

    private boolean isClosed() {
        synchronized (this) {
            return closed;
        }
    }

    /**
     * Options for creating a new {@link DefaultX509Source}
     * <p>
     * <code>spiffeSocketPath</code> Address to the Workload API, if it is not set, the default address will be used.
     * <p>
     * <code>initTimeout</code> Timeout for initializing the instance. If it is not defined, the timeout is read
     * from the System property `spiffe.newX509Source.timeout'. If this is also not defined, no default timeout is applied.
     * <p>
     * <code>svidPicker</code>  Function to choose the X.509 SVID from the list returned by the Workload API.
     * If it is not set, the default SVID is picked. An update for which the picker returns null, or throws a
     * {@link RuntimeException}, is rejected: the source keeps its current SVID and bundles, or fails to initialize
     * if it is the first update.
     * <p>
     * <code>workloadApiClient</code> A custom instance of a {@link WorkloadApiClient}, if it is not set, a new client
     * will be created. A client set here stays owned by the caller: the source does not close it, so it can be
     * shared with other sources and reused after the source is closed. A client the source creates itself is
     * closed with the source.
     */
    public static class X509SourceOptions {

        private String spiffeSocketPath;
        private Duration initTimeout;
        private Function<List<X509Svid>, X509Svid> svidPicker;
        private WorkloadApiClient workloadApiClient;

        public X509SourceOptions(String spiffeSocketPath,
                                 Duration initTimeout,
                                 Function<List<X509Svid>, X509Svid> svidPicker,
                                 WorkloadApiClient workloadApiClient) {
            this.spiffeSocketPath = spiffeSocketPath;
            this.initTimeout = initTimeout;
            this.svidPicker = svidPicker;
            this.workloadApiClient = workloadApiClient;
        }

        public String getSpiffeSocketPath() {
            return spiffeSocketPath;
        }

        public Duration getInitTimeout() {
            return initTimeout;
        }

        public Function<List<X509Svid>, X509Svid> getSvidPicker() {
            return svidPicker;
        }

        public WorkloadApiClient getWorkloadApiClient() {
            return workloadApiClient;
        }

        public void setSpiffeSocketPath(String spiffeSocketPath) {
            this.spiffeSocketPath = spiffeSocketPath;
        }

        public void setInitTimeout(Duration initTimeout) {
            this.initTimeout = initTimeout;
        }

        public void setSvidPicker(Function<List<X509Svid>, X509Svid> svidPicker) {
            this.svidPicker = svidPicker;
        }

        public void setWorkloadApiClient(WorkloadApiClient workloadApiClient) {
            this.workloadApiClient = workloadApiClient;
        }

        public static Builder builder() {
            return new Builder();
        }

        public static final class Builder {
            private String spiffeSocketPath;
            private Duration initTimeout;
            private Function<List<X509Svid>, X509Svid> svidPicker;
            private WorkloadApiClient workloadApiClient;

            public Builder spiffeSocketPath(String spiffeSocketPath) {
                this.spiffeSocketPath = spiffeSocketPath;
                return this;
            }

            public Builder initTimeout(Duration initTimeout) {
                this.initTimeout = initTimeout;
                return this;
            }

            public Builder svidPicker(Function<List<X509Svid>, X509Svid> svidPicker) {
                this.svidPicker = svidPicker;
                return this;
            }

            public Builder workloadApiClient(WorkloadApiClient workloadApiClient) {
                this.workloadApiClient = workloadApiClient;
                return this;
            }

            public X509SourceOptions build() {
                return new X509SourceOptions(
                        spiffeSocketPath,
                        initTimeout,
                        svidPicker,
                        workloadApiClient
                );
            }
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof X509SourceOptions)) return false;
            X509SourceOptions that = (X509SourceOptions) o;
            return Objects.equals(spiffeSocketPath, that.spiffeSocketPath) &&
                    Objects.equals(initTimeout, that.initTimeout) &&
                    Objects.equals(svidPicker, that.svidPicker) &&
                    Objects.equals(workloadApiClient, that.workloadApiClient);
        }

        @Override
        public int hashCode() {
            return Objects.hash(spiffeSocketPath, initTimeout, svidPicker, workloadApiClient);
        }

        @Override
        public String toString() {
            return "X509SourceOptions(" +
                    "spiffeSocketPath='" + spiffeSocketPath + '\'' +
                    ", initTimeout=" + initTimeout +
                    ", svidPicker=" + svidPicker +
                    ", workloadApiClient=" + workloadApiClient +
                    ')';
        }
    }
}
