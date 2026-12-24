package io.spiffe.workloadapi;

import io.grpc.Context;
import io.grpc.ManagedChannel;
import io.grpc.stub.StreamObserver;
import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.exception.JwtBundleException;
import io.spiffe.exception.JwtSvidException;
import io.spiffe.exception.SocketEndpointAddressException;
import io.spiffe.exception.X509BundleException;
import io.spiffe.exception.X509ContextException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.svid.jwtsvid.JwtSvid;
import io.spiffe.workloadapi.grpc.SpiffeWorkloadAPIGrpc;
import io.spiffe.workloadapi.grpc.SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIBlockingStub;
import io.spiffe.workloadapi.grpc.SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIStub;
import io.spiffe.workloadapi.grpc.Workload;
import io.spiffe.workloadapi.internal.GrpcManagedChannelFactory;
import io.spiffe.workloadapi.internal.ManagedChannelWrapper;
import io.spiffe.workloadapi.internal.SecurityHeaderInterceptor;
import io.spiffe.workloadapi.retry.ExponentialBackoffPolicy;
import io.spiffe.workloadapi.retry.RetryHandler;
import org.apache.commons.lang3.StringUtils;

import java.net.URI;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;

import static io.spiffe.workloadapi.StreamObservers.getJwtBundleStreamObserver;
import static io.spiffe.workloadapi.StreamObservers.getX509BundlesStreamObserver;
import static io.spiffe.workloadapi.StreamObservers.getX509ContextStreamObserver;
import static org.apache.commons.lang3.StringUtils.EMPTY;

/**
 * Represents a client to interact with the Workload API.
 * <p>
 * Supports one-shot calls and watch updates for X.509 and JWT SVIDs and bundles.
 * <p>
 * The watch methods retry eligible errors with exponential backoff. A stream that the server completes
 * without an error is retried the same way, and a terminal error for it has an {@code EOFException} cause.
 * <p>
 * Before the first successfully delivered update, {@code PERMISSION_DENIED} is not reported while
 * retries can be scheduled.
 * After an update, the first denial is reported immediately to {@link Watcher#onError(Throwable)};
 * retries continue if the callback returns normally and the retry policy permits them.
 * Repeated denials are not reported again until another update is successfully delivered.
 * <p>
 * Retry exhaustion or scheduling failure always reports a terminal error with a {@code Cancelling}
 * message, including when a permission denial has already been reported. A denial can therefore
 * produce both an immediate withdrawal notification and a terminal error if no retry can be scheduled.
 * <p>
 * Rejected updates are reported to {@code onError}; if that callback returns normally, the watch
 * remains active. An exception thrown by {@code onError} escapes the callback and prevents further retries.
 * <p>
 * A {@code CANCELLED} status sent by the server, for example when it resets the stream while shutting down, is
 * retried like other retryable errors. {@code CANCELLED} ends the watch when the client cancelled the call, for
 * example by closing the client, or when gRPC cancelled it because the watcher threw while handling an update;
 * the exception thrown by the watcher is then in the cause chain of the error passed to {@code onError}.
 * <p>
 * Closing the client cancels its watches. A watch with an open stream reports a terminal error with a
 * {@code CANCELLED} cause. A watch that is waiting to retry has its pending retry cancelled and normally
 * reports nothing. A retry that is already running when the client is closed can still report a
 * {@code CANCELLED} error.
 * <p>
 * An {@link Exception} that a {@code java.util.logging} filter or handler throws when the client logs doesn't affect
 * its watches, but a filter or handler that blocks also blocks the watch that is logging.
 */
public final class DefaultWorkloadApiClient implements WorkloadApiClient {

    private static final Logger log =
            Logger.getLogger(DefaultWorkloadApiClient.class.getName());

    // How long close() waits for the channel to terminate, then for a forced shutdown. Documented on close().
    private static final long CLOSE_TIMEOUT_MILLIS = 5000;
    private static final long FORCED_CLOSE_TIMEOUT_MILLIS = 1000;

    private final SpiffeWorkloadAPIStub workloadApiAsyncStub;
    private final SpiffeWorkloadAPIBlockingStub workloadApiBlockingStub;
    private final ManagedChannelWrapper managedChannel;
    private final List<Context.CancellableContext> cancellableContexts;
    private final List<RetryHandler> retryHandlers = Collections.synchronizedList(new ArrayList<>());
    private final ExponentialBackoffPolicy exponentialBackoffPolicy;

    // using a scheduled executor service to be able to schedule retries
    // it is injected in each of the retryHandlers in the watch methods
    private final ScheduledExecutorService retryExecutor;

    private final ExecutorService executorService;

    private volatile boolean closed;

    private DefaultWorkloadApiClient(final SpiffeWorkloadAPIStub workloadApiAsyncStub,
                                     final SpiffeWorkloadAPIBlockingStub workloadApiBlockingStub,
                                     final ManagedChannelWrapper managedChannel,
                                     final ExponentialBackoffPolicy exponentialBackoffPolicy,
                                     final ScheduledExecutorService retryExecutor,
                                     final ExecutorService executorService) {
        this.workloadApiAsyncStub = workloadApiAsyncStub;
        this.workloadApiBlockingStub = workloadApiBlockingStub;
        this.managedChannel = managedChannel;
        this.cancellableContexts = Collections.synchronizedList(new ArrayList<>());
        this.exponentialBackoffPolicy = exponentialBackoffPolicy;
        this.retryExecutor = retryExecutor;
        this.executorService = executorService;
    }

    DefaultWorkloadApiClient(final SpiffeWorkloadAPIStub workloadApiAsyncStub,
                             final SpiffeWorkloadAPIBlockingStub workloadApiBlockingStub,
                             final ManagedChannelWrapper managedChannel,
                             final ExponentialBackoffPolicy backoffPolicy) {

        this.workloadApiAsyncStub = workloadApiAsyncStub;
        this.workloadApiBlockingStub = workloadApiBlockingStub;
        this.exponentialBackoffPolicy = backoffPolicy;
        this.executorService = Executors.newCachedThreadPool();
        this.retryExecutor = Executors.newSingleThreadScheduledExecutor();
        this.cancellableContexts = Collections.synchronizedList(new ArrayList<>());
        this.managedChannel = managedChannel;
    }

    /**
     * Creates a new Workload API client using the default socket endpoint address.
     * {@link Address#getDefaultAddress()}
     *
     * @return a {@link WorkloadApiClient}, the instance concrete type is {@link DefaultWorkloadApiClient}
     * @throws SocketEndpointAddressException if the Workload API socket endpoint address is not valid
     */
    public static WorkloadApiClient newClient() throws SocketEndpointAddressException {
        final ClientOptions options = ClientOptions.builder().build();
        return newClient(options);
    }

    /**
     * Creates a new Workload API client configured with the given client options.
     * <p>
     * If the SPIFFE socket endpoint address is not provided in the options, it uses the default address.
     * {@link Address#getDefaultAddress()}
     *
     * @param options {@link ClientOptions}
     * @return a {@link WorkloadApiClient}, the instance concrete type is {@link DefaultWorkloadApiClient}
     * @throws SocketEndpointAddressException if the Workload API socket endpoint address is not valid
     */
    public static WorkloadApiClient newClient(ClientOptions options) throws SocketEndpointAddressException {
        Objects.requireNonNull(options, "options must not be null");

        final String spiffeSocketPath = StringUtils.isNotBlank(options.spiffeSocketPath)
                ? options.spiffeSocketPath
                : Address.getDefaultAddress();

        final ExponentialBackoffPolicy exponentialBackoffPolicy = options.exponentialBackoffPolicy != null
                ? options.exponentialBackoffPolicy
                : ExponentialBackoffPolicy.DEFAULT;

        final ExecutorService executorService = options.executorService != null
                ? options.executorService
                : Executors.newCachedThreadPool();

        final URI socketEndpointAddress = Address.parseAddress(spiffeSocketPath);
        final ManagedChannelWrapper managedChannel = GrpcManagedChannelFactory.newChannel(socketEndpointAddress, executorService);
        final SecurityHeaderInterceptor securityHeaderInterceptor = new SecurityHeaderInterceptor();
        final SpiffeWorkloadAPIStub workloadAPIAsyncStub = SpiffeWorkloadAPIGrpc
                .newStub(managedChannel.getChannel())
                .withExecutor(executorService)
                .withInterceptors(securityHeaderInterceptor);

        final SpiffeWorkloadAPIBlockingStub workloadAPIBlockingStub = SpiffeWorkloadAPIGrpc
                .newBlockingStub(managedChannel.getChannel())
                .withExecutor(executorService)
                .withInterceptors(securityHeaderInterceptor);

        final ScheduledExecutorService retryExecutor = options.retryExecutorService != null
                ? options.retryExecutorService
                : Executors.newSingleThreadScheduledExecutor();

        return new DefaultWorkloadApiClient(
                workloadAPIAsyncStub,
                workloadAPIBlockingStub,
                managedChannel,
                exponentialBackoffPolicy,
                retryExecutor,
                executorService);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public X509Context fetchX509Context() throws X509ContextException {
        try (final Context.CancellableContext cancellableContext = Context.current().withCancellation()) {
            return cancellableContext.call(this::callFetchX509Context);
        } catch (Exception e) {
            throw new X509ContextException("Error fetching X509Context", e);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void watchX509Context(Watcher<X509Context> watcher) {
        Objects.requireNonNull(watcher, "watcher must not be null");

        synchronized (this) {
            assertOpen();

            final RetryHandler retryHandler = new RetryHandler(exponentialBackoffPolicy, retryExecutor);

            this.retryHandlers.add(retryHandler);
            final Context.CancellableContext cancellableContext = Context.current().withCancellation();

            final StreamObserver<Workload.X509SVIDResponse> streamObserver =
                    getX509ContextStreamObserver(watcher, retryHandler, cancellableContext, workloadApiAsyncStub);

            cancellableContext.run(() -> workloadApiAsyncStub.fetchX509SVID(newX509SvidRequest(), streamObserver));
            this.cancellableContexts.add(cancellableContext);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public X509BundleSet fetchX509Bundles() throws X509BundleException {
        try (final Context.CancellableContext cancellableContext = Context.current().withCancellation()) {
            return cancellableContext.call(this::callFetchX509Bundles);
        } catch (Exception e) {
            throw new X509BundleException("Error fetching X.509 bundles", e);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void watchX509Bundles(Watcher<X509BundleSet> watcher) {
        Objects.requireNonNull(watcher, "watcher must not be null");

        synchronized (this) {
            assertOpen();

            final RetryHandler retryHandler = new RetryHandler(exponentialBackoffPolicy, retryExecutor);

            this.retryHandlers.add(retryHandler);
            final Context.CancellableContext cancellableContext = Context.current().withCancellation();

            final StreamObserver<Workload.X509BundlesResponse> streamObserver =
                    getX509BundlesStreamObserver(watcher, retryHandler, cancellableContext, workloadApiAsyncStub);

            cancellableContext.run(() -> workloadApiAsyncStub.fetchX509Bundles(newX509BundlesRequest(), streamObserver));
            this.cancellableContexts.add(cancellableContext);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public JwtSvid fetchJwtSvid(String audience, String... extraAudience) throws JwtSvidException {
        Objects.requireNonNull(audience, "audience must not be null");

        Set<String> audParam = createAudienceSet(audience, extraAudience);
        try (Context.CancellableContext cancellableContext = Context.current().withCancellation()) {
            return cancellableContext.call(() -> callFetchJwtSvid(audParam));
        } catch (Exception e) {
            throw new JwtSvidException("Error fetching JWT SVID", e);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public JwtSvid fetchJwtSvid(SpiffeId subject,
                                String audience,
                                String... extraAudience)
            throws JwtSvidException {

        Objects.requireNonNull(subject, "subject must not be null");
        Objects.requireNonNull(audience, "audience must not be null");

        Set<String> audParam = createAudienceSet(audience, extraAudience);

        try (Context.CancellableContext cancellableContext = Context.current().withCancellation()) {
            return cancellableContext.call(() -> callFetchJwtSvid(subject, audParam));
        } catch (Exception e) {
            throw new JwtSvidException("Error fetching JWT SVID", e);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public List<JwtSvid> fetchJwtSvids(String audience, String... extraAudience) throws JwtSvidException {
        Objects.requireNonNull(audience, "audience must not be null");

        Set<String> audParam = createAudienceSet(audience, extraAudience);
        try (final Context.CancellableContext cancellableContext = Context.current().withCancellation()) {
            return cancellableContext.call(() -> callFetchJwtSvids(audParam));
        } catch (Exception e) {
            throw new JwtSvidException("Error fetching JWT SVID", e);
        }
    }

    /**
     * {@inheritDoc}
     *
     * @return
     */
    @Override
    public List<JwtSvid> fetchJwtSvids(SpiffeId subject,
                                       String audience,
                                       final String... extraAudience)
            throws JwtSvidException {

        Objects.requireNonNull(subject, "subject must not be null");
        Objects.requireNonNull(audience, "audience must not be null");

        Set<String> audParam = createAudienceSet(audience, extraAudience);

        try (final Context.CancellableContext cancellableContext = Context.current().withCancellation()) {
            return cancellableContext.call(() -> callFetchJwtSvids(subject, audParam));
        } catch (Exception e) {
            throw new JwtSvidException("Error fetching JWT SVID", e);
        }
    }


    /**
     * {@inheritDoc}
     */
    @Override
    public JwtBundleSet fetchJwtBundles() throws JwtBundleException {
        try (Context.CancellableContext cancellableContext = Context.current().withCancellation()) {
            return cancellableContext.call(this::callFetchBundles);
        } catch (Exception e) {
            throw new JwtBundleException("Error fetching JWT Bundles", e);
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public JwtSvid validateJwtSvid(String token, String audience)
            throws JwtSvidException {

        Objects.requireNonNull(token, "token must not be null");
        Objects.requireNonNull(audience, "audience must not be null");

        Objects.requireNonNull(token, "token must not be null");

        final Workload.ValidateJWTSVIDRequest request = createJwtSvidRequest(token, audience);

        Workload.ValidateJWTSVIDResponse response;
        try (final Context.CancellableContext cancellableContext = Context.current().withCancellation()) {
            response = cancellableContext.call(() -> workloadApiBlockingStub.validateJWTSVID(request));
        } catch (Exception e) {
            throw new JwtSvidException("Error validating JWT SVID", e);
        }

        if (response == null || StringUtils.isBlank(response.getSpiffeId())) {
            throw new JwtSvidException("Error validating JWT SVID. Empty response from Workload API");
        }
        return JwtSvid.parseInsecure(token, Collections.singleton(audience), EMPTY);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void watchJwtBundles(Watcher<JwtBundleSet> watcher) {
        Objects.requireNonNull(watcher, "watcher must not be null");

        synchronized (this) {
            assertOpen();

            RetryHandler retryHandler = new RetryHandler(exponentialBackoffPolicy, retryExecutor);

            this.retryHandlers.add(retryHandler);
            Context.CancellableContext cancellableContext = Context.current().withCancellation();

            StreamObserver<Workload.JWTBundlesResponse> streamObserver = getJwtBundleStreamObserver(watcher, retryHandler, cancellableContext, workloadApiAsyncStub);

            cancellableContext.run(() -> workloadApiAsyncStub.fetchJWTBundles(newJwtBundlesRequest(), streamObserver));
            this.cancellableContexts.add(cancellableContext);
        }
    }

    /**
     * Closes this client: cancels its watches and pending retries, shuts down the channel to the Workload API and
     * then the executors, including executors supplied in the {@link ClientOptions}.
     * <p>
     * This method blocks until the channel has terminated, so that every stream and connection the client opened
     * is closed when it returns. That normally takes a few milliseconds. If the channel hasn't terminated after
     * 5 seconds, it is shut down forcefully, and this method waits up to 1 more second. It therefore returns within
     * about 6 seconds.
     * <p>
     * If the channel still hasn't terminated after the forced wait, this method logs a warning, shuts down the
     * executors and returns anyway. Streams and connections then stay open until the transport processes the
     * forced shutdown, and a watch whose cancellation the transport hadn't processed may not report its terminal
     * error.
     * <p>
     * The executors are shut down but not awaited: tasks already submitted to them, such as a watch's terminal
     * callback, still run, and their threads end after this method returns.
     * <p>
     * Interrupting the calling thread, before or during the wait, doesn't end the wait early, and the thread's
     * interrupt status is still set when this method returns.
     * <p>
     * This method can be called from a watcher callback. Calling it again, or while another thread is closing the
     * client, has no effect and returns without waiting.
     */
    @Override
    public void close() {
        LogGuard.run(() -> log.log(Level.FINE, "Closing WorkloadAPI client"));
        final List<Context.CancellableContext> contexts;
        synchronized (this) {
            if (closed) {
                return;
            }
            closed = true;

            // Retries that are waiting for their delay are cancelled first, so that no
            // watch reconnects while the client is closing. Only the client's own retries
            // are cancelled. Other tasks of a supplied retry executor still run.
            final List<RetryHandler> handlers;
            synchronized (retryHandlers) {
                handlers = new ArrayList<>(retryHandlers);
                retryHandlers.clear();
            }
            for (RetryHandler handler : handlers) {
                handler.cancel();
            }

            synchronized (cancellableContexts) {
                contexts = new ArrayList<>(cancellableContexts);
                cancellableContexts.clear();
            }
        }

        // The rest runs without the lock, so that a callback or another thread calling the client while it waits for
        // the channel fails fast instead of blocking. No watch can be added: the client is already marked closed.
        for (Context.CancellableContext context : contexts) {
            context.close();
        }

        // The cancellations only reach the transport when its event loop processes them, and the transport then
        // hands the terminal callbacks to the executor. The executors are shut down only after the channel has
        // terminated, or after the timeouts, so that the transport never finds the executor shut down. A rejected
        // callback would stop it before it resets the stream, leaving the stream and connection open.
        if (managedChannel != null) {
            managedChannel.close();
            awaitChannelTermination(managedChannel.getChannel());
        }

        retryExecutor.shutdown();
        executorService.shutdown();
        LogGuard.run(() -> log.log(Level.INFO, "WorkloadAPI client is closed"));
    }

    private static void awaitChannelTermination(final ManagedChannel channel) {
        if (awaitTermination(channel, CLOSE_TIMEOUT_MILLIS)) {
            return;
        }
        LogGuard.run(() -> log.log(Level.WARNING, "Workload API channel did not terminate within "
                + CLOSE_TIMEOUT_MILLIS + " ms, shutting it down forcefully"));
        channel.shutdownNow();
        if (!awaitTermination(channel, FORCED_CLOSE_TIMEOUT_MILLIS)) {
            LogGuard.run(() -> log.log(Level.WARNING, "Workload API channel did not terminate within "
                    + FORCED_CLOSE_TIMEOUT_MILLIS + " ms of the forced shutdown"));
        }
    }

    // Waits for the channel to terminate, at most the given time even if the thread is interrupted, and preserves the
    // interrupt status. The deadline is checked before each wait: awaitTermination throws at once while an interrupt
    // is pending, whatever the timeout, so a thread interrupted again and again would otherwise never pass it.
    private static boolean awaitTermination(final ManagedChannel channel, final long timeoutMillis) {
        boolean interrupted = false;
        try {
            final long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
            while (true) {
                final long remaining = deadline - System.nanoTime();
                if (remaining <= 0) {
                    return channel.isTerminated();
                }
                try {
                    return channel.awaitTermination(remaining, TimeUnit.NANOSECONDS);
                } catch (InterruptedException e) {
                    interrupted = true;
                }
            }
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }


    private void assertOpen() {
        if (closed) {
            throw new IllegalStateException("Cannot register watch on closed Workload API client");
        }
    }

    private X509Context callFetchX509Context() throws X509ContextException {
        Iterator<Workload.X509SVIDResponse> x509SvidResponse = workloadApiBlockingStub.fetchX509SVID(newX509SvidRequest());
        return GrpcConversionUtils.toX509Context(x509SvidResponse);
    }

    private X509BundleSet callFetchX509Bundles() throws X509BundleException {
        Iterator<Workload.X509BundlesResponse> x509BundlesResponse = workloadApiBlockingStub.fetchX509Bundles(newX509BundlesRequest());
        return GrpcConversionUtils.toX509BundleSet(x509BundlesResponse);
    }

    private JwtSvid callFetchJwtSvid(SpiffeId subject, Set<String> audience) throws JwtSvidException {
        Workload.JWTSVIDRequest jwtSvidRequest = Workload.JWTSVIDRequest.newBuilder()
                .setSpiffeId(subject.toString())
                .addAllAudience(audience)
                .build();
        Workload.JWTSVIDResponse response = workloadApiBlockingStub.fetchJWTSVID(jwtSvidRequest);
        return processJwtSvidResponse(response, audience, true).get(0);
    }

    private JwtSvid callFetchJwtSvid(Set<String> audience) throws JwtSvidException {
        Workload.JWTSVIDRequest jwtSvidRequest = Workload.JWTSVIDRequest.newBuilder()
                .addAllAudience(audience)
                .build();
        Workload.JWTSVIDResponse response = workloadApiBlockingStub.fetchJWTSVID(jwtSvidRequest);
        return processJwtSvidResponse(response, audience, true).get(0);
    }

    private List<JwtSvid> callFetchJwtSvids(SpiffeId subject, Set<String> audience) throws JwtSvidException {
        Workload.JWTSVIDRequest jwtSvidRequest = Workload.JWTSVIDRequest.newBuilder()
                .setSpiffeId(subject.toString())
                .addAllAudience(audience)
                .build();
        Workload.JWTSVIDResponse response = workloadApiBlockingStub.fetchJWTSVID(jwtSvidRequest);
        return processJwtSvidResponse(response, audience, false);
    }

    private List<JwtSvid> callFetchJwtSvids(Set<String> audience) throws JwtSvidException {
        Workload.JWTSVIDRequest jwtSvidRequest = Workload.JWTSVIDRequest.newBuilder()
                .addAllAudience(audience)
                .build();
        Workload.JWTSVIDResponse response = workloadApiBlockingStub.fetchJWTSVID(jwtSvidRequest);
        return processJwtSvidResponse(response, audience, false);
    }

    private List<JwtSvid> processJwtSvidResponse(Workload.JWTSVIDResponse response, Set<String> audience, boolean firstOnly) throws JwtSvidException {
        if (response.getSvidsList() == null || response.getSvidsList().isEmpty()) {
            throw new JwtSvidException("JWT SVID response from the Workload API is empty");
        }
        int n = response.getSvidsCount();
        if (firstOnly) {
            n = 1;
        }
        ArrayList<JwtSvid> svids = new ArrayList<>(n);
        HashSet<String> hints = new HashSet<>();
        for (int i = 0; i < n; i++) {
            final String hint = response.getSvids(i).getHint();
            // In the event of more than one JWTSVID message with the same hint value set, then the first message in the
            // list SHOULD be selected. JWT-SVIDs without a hint are all kept.
            if (!hint.isEmpty() && !hints.add(hint)) {
                continue;
            }
            svids.add(JwtSvid.parseInsecure(response.getSvids(i).getSvid(), audience, hint));
        }
        return svids;
    }

    private JwtBundleSet callFetchBundles() throws JwtBundleException {
        Workload.JWTBundlesRequest request = Workload.JWTBundlesRequest.newBuilder().build();
        Iterator<Workload.JWTBundlesResponse> bundlesResponse = workloadApiBlockingStub.fetchJWTBundles(request);
        return GrpcConversionUtils.toJwtBundleSet(bundlesResponse);
    }

    private Set<String> createAudienceSet(final String audience, final String[] extraAudience) {
        Set<String> audParam = new HashSet<>();
        audParam.add(audience);
        Collections.addAll(audParam, extraAudience);
        return audParam;
    }

    private Workload.X509SVIDRequest newX509SvidRequest() {
        return Workload.X509SVIDRequest.newBuilder().build();
    }

    private Workload.X509BundlesRequest newX509BundlesRequest() {
        return Workload.X509BundlesRequest.newBuilder().build();
    }

    private Workload.JWTBundlesRequest newJwtBundlesRequest() {
        return Workload.JWTBundlesRequest.newBuilder().build();
    }

    private Workload.ValidateJWTSVIDRequest createJwtSvidRequest(final String token, final String audience) {
        return Workload.ValidateJWTSVIDRequest
                .newBuilder()
                .setSvid(token)
                .setAudience(audience)
                .build();
    }

    /**
     * Options for creating a new {@link DefaultWorkloadApiClient}.
     * <p>
     * <code>spiffeSocketPath</code> Workload API Socket Endpoint address.
     * <p>
     * <code>backoffPolicy</code> A custom instance of a {@link ExponentialBackoffPolicy} to configure the retries to reconnect
     * to the Workload API.
     * <p>
     * <code>executorService</code> A custom {@link ExecutorService} to configure the Grpc stubs and channels.
     * If it is not provided, an <code>Executors.newCachedThreadPool()</code> is used by default.
     * The executorService provided will be shutdown when the WorkloadApiClient instance is closed.
     * For a {@code unix:} address, it must be able to run at least two tasks at the same time: the connection occupies
     * one thread until the client is closed, and watcher callbacks need another. With a single thread, watchers receive
     * neither updates nor errors while the client is open, and creating a source times out, or blocks if it has no
     * timeout. Provide more threads if callbacks block, or if the executor runs other tasks or serves other clients,
     * which occupy one thread each.
     * <p>
     * <code>retryExecutorService</code> A custom {@link ScheduledExecutorService} to schedule the retries to reconnect
     * to the Workload API. If it is not provided, an <code>Executors.newSingleThreadScheduledExecutor()</code> is used
     * by default. The retryExecutorService provided will be shutdown when the WorkloadApiClient instance is closed.
     * The client cancels its own pending retries first. Other tasks submitted to the executor are not cancelled.
     */
    public final static class ClientOptions {

        private String spiffeSocketPath;
        private ExponentialBackoffPolicy exponentialBackoffPolicy;
        private ExecutorService executorService;
        private ScheduledExecutorService retryExecutorService;

        public ClientOptions(String spiffeSocketPath,
                             ExponentialBackoffPolicy exponentialBackoffPolicy,
                             ExecutorService executorService) {
            this(spiffeSocketPath, exponentialBackoffPolicy, executorService, null);
        }

        public ClientOptions(String spiffeSocketPath,
                             ExponentialBackoffPolicy exponentialBackoffPolicy,
                             ExecutorService executorService,
                             ScheduledExecutorService retryExecutorService) {
            this.spiffeSocketPath = spiffeSocketPath;
            this.exponentialBackoffPolicy = exponentialBackoffPolicy;
            this.executorService = executorService;
            this.retryExecutorService = retryExecutorService;
        }

        public String getSpiffeSocketPath() {
            return spiffeSocketPath;
        }

        public ExponentialBackoffPolicy getExponentialBackoffPolicy() {
            return exponentialBackoffPolicy;
        }

        public ExecutorService getExecutorService() {
            return executorService;
        }

        public ScheduledExecutorService getRetryExecutorService() {
            return retryExecutorService;
        }

        public static Builder builder() {
            return new Builder();
        }

        public static final class Builder {
            private String spiffeSocketPath;
            private ExponentialBackoffPolicy exponentialBackoffPolicy;
            private ExecutorService executorService;
            private ScheduledExecutorService retryExecutorService;

            public Builder spiffeSocketPath(String spiffeSocketPath) {
                this.spiffeSocketPath = spiffeSocketPath;
                return this;
            }

            public Builder exponentialBackoffPolicy(ExponentialBackoffPolicy exponentialBackoffPolicy) {
                this.exponentialBackoffPolicy = exponentialBackoffPolicy;
                return this;
            }

            public Builder executorService(ExecutorService executorService) {
                this.executorService = executorService;
                return this;
            }

            public Builder retryExecutorService(ScheduledExecutorService retryExecutorService) {
                this.retryExecutorService = retryExecutorService;
                return this;
            }

            public ClientOptions build() {
                return new ClientOptions(
                        spiffeSocketPath,
                        exponentialBackoffPolicy,
                        executorService,
                        retryExecutorService
                );
            }
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof ClientOptions)) return false;
            ClientOptions that = (ClientOptions) o;
            return Objects.equals(spiffeSocketPath, that.spiffeSocketPath)
                    && Objects.equals(exponentialBackoffPolicy, that.exponentialBackoffPolicy)
                    && Objects.equals(executorService, that.executorService)
                    && Objects.equals(retryExecutorService, that.retryExecutorService);
        }

        @Override
        public int hashCode() {
            return Objects.hash(spiffeSocketPath, exponentialBackoffPolicy, executorService, retryExecutorService);
        }

        @Override
        public String toString() {
            return "ClientOptions{" +
                    "spiffeSocketPath='" + spiffeSocketPath + '\'' +
                    ", exponentialBackoffPolicy=" + exponentialBackoffPolicy +
                    ", executorService=" + executorService +
                    ", retryExecutorService=" + retryExecutorService +
                    '}';
        }
    }
}
