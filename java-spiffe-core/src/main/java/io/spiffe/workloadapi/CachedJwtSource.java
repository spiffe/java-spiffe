package io.spiffe.workloadapi;


import io.spiffe.bundle.jwtbundle.JwtBundle;
import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.exception.*;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.jwtsvid.JwtSvid;
import org.apache.commons.lang3.tuple.ImmutablePair;

import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.logging.Level;
import java.util.logging.Logger;

import static io.spiffe.workloadapi.internal.ThreadUtils.await;

/**
 * Represents a source of SPIFFE JWT SVIDs and JWT bundles maintained via the Workload API.
 * The JWT SVIDs are cached and fetchJwtSvid methods return from cache
 * checking that the JWT SVID has still at least half of its lifetime.
 * <p>
 * Fetches run one at a time and have no deadline, so a call that the cache can't serve can block until the Workload API
 * answers it and any fetch it waits for. With a client supplied by the caller, that is so even after {@link #close()}.
 */
public class CachedJwtSource implements JwtSource {

    private static final Logger log =
            Logger.getLogger(CachedJwtSource.class.getName());

    static final String TIMEOUT_SYSTEM_PROPERTY = "spiffe.newJwtSource.timeout";

    static final Duration DEFAULT_TIMEOUT =
            Duration.parse(System.getProperty(TIMEOUT_SYSTEM_PROPERTY, "PT0S"));

    // Synchronized map of JWT SVIDs, keyed by a pair of SPIFFE ID and a Set of audiences strings.
    // This map is used to cache the JWT SVIDs and avoid fetching them from the Workload API.
    private final
    Map<ImmutablePair<SpiffeId, Set<String>>, List<JwtSvid>> jwtSvids = new ConcurrentHashMap<>();

    private volatile JwtBundleSet bundles;

    private final WorkloadApiClient workloadApiClient;
    private final Function<List<JwtSvid>, JwtSvid> picker;
    // true when this source created the client and is therefore responsible for closing it
    private final boolean ownsClient;
    private volatile boolean closed;
    // Held while a fetch waits for the Workload API, which can be indefinitely, so nothing but a fetch may take it.
    private final Object fetchLock = new Object();
    // Guards the bundles, the closed flag and adding to the cache. A fetch takes it while it holds fetchLock, never the
    // other way around, and never runs the client's code with it held, the methods of a returned list included. It isn't
    // the source's monitor: an application that synchronizes on the source and waits for fetchLock would deadlock with
    // the fetch.
    private final Object stateLock = new Object();
    private Clock clock;

    // private constructor
    private CachedJwtSource(final WorkloadApiClient workloadApiClient, final Function<List<JwtSvid>, JwtSvid> svidPicker,
                            final boolean ownsClient) {
        this.clock = Clock.systemDefaultZone();
        this.workloadApiClient = workloadApiClient;
        this.picker = svidPicker;
        this.ownsClient = ownsClient;
    }

    /**
     * Creates a new Cached JWT source. It blocks until the initial update with the JWT bundles
     * has been received from the Workload API or until the timeout configured
     * through the system property `spiffe.newJwtSource.timeout` expires.
     * If no timeout is configured, it blocks until it gets a JWT update from the Workload API.
     * <p>
     * With the default client, {@code PERMISSION_DENIED} is retried with backoff, so an unregistered
     * workload can wait indefinitely. To bound this wait, use {@link #newSource(JwtSourceOptions)}
     * with a nonzero {@code initTimeout}, or set the timeout system property.
     * <p>
     * It uses the default address socket endpoint from the environment variable to get the Workload API address.
     * <p>
     * The <code>fetchJwtSvid</code> methods return the first JWT SVID that comes in the Workload API response.
     *
     * @return an instance of {@link DefaultJwtSource}, with the JWT bundles initialized
     * @throws SocketEndpointAddressException if the address to the Workload API is not valid
     * @throws JwtSourceException             if the source could not be initialized, the timeout expired, or the
     *                                        calling thread was interrupted while waiting, in which case its interrupt
     *                                        status is set
     */
    public static JwtSource newSource() throws JwtSourceException, SocketEndpointAddressException {
        JwtSourceOptions options = JwtSourceOptions.builder().initTimeout(DEFAULT_TIMEOUT).build();
        return newSource(options);
    }

    /**
     * Creates a new JWT source. It blocks until the initial update with the JWT bundles
     * has been received from the Workload API, doing retries with an exponential backoff policy,
     * or until the initTimeout has expired.
     * <p>
     * If the timeout is not provided in the options, the default timeout is read from the
     * system property `spiffe.newJwtSource.timeout`. If none is configured, this method will
     * block until the JWT bundles can be retrieved from the Workload API.
     * <p>
     * With the default client, {@code PERMISSION_DENIED} is retried with backoff. Set a nonzero
     * {@code initTimeout} to bound the wait for an unregistered workload.
     * <p>
     * The {@link WorkloadApiClient} can be provided in the options, if it is not,
     * a new client is created.
     * <p>
     * If no SVID picker is provided in the options, the <code>fetchJwtSvid</code> methods return the first JWT SVID
     * that comes in the Workload API response.
     *
     * @param options {@link JwtSourceOptions}
     * @return an instance of {@link CachedJwtSource}, with the JWT bundles initialized
     * @throws SocketEndpointAddressException if the address to the Workload API is not valid
     * @throws JwtSourceException             if the source could not be initialized, the timeout expired, or the
     *                                        calling thread was interrupted while waiting, in which case its interrupt
     *                                        status is set
     */
    public static JwtSource newSource(JwtSourceOptions options)
            throws SocketEndpointAddressException, JwtSourceException {
        Objects.requireNonNull(options, "options must not be null");

        // The defaults are kept in local variables: storing them in the options would make a later
        // newSource call with the same options reuse a client that the failed or closed source has closed.
        final Duration initTimeout = options.getInitTimeout() != null ? options.getInitTimeout() : DEFAULT_TIMEOUT;
        final boolean ownsClient = options.getWorkloadApiClient() == null;
        final WorkloadApiClient workloadApiClient = ownsClient
                ? createClient(options)
                : options.getWorkloadApiClient();

        CachedJwtSource jwtSource = new CachedJwtSource(workloadApiClient, options.getSvidPicker(), ownsClient);

        try {
            jwtSource.init(initTimeout);
        } catch (Exception e) {
            jwtSource.close();
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw new JwtSourceException("Error creating JWT source", e);
        }

        return jwtSource;
    }

    /**
     * Fetches a JWT SVID for the given audiences. The JWT SVID is cached and
     * returned from the cache if it still has at least half of its lifetime.
     * <p>
     * If the source has an SVID picker, it chooses the JWT SVID from all the cached JWT SVIDs for the audiences.
     * Otherwise, the first one is returned.
     *
     * @param audience       the audience
     * @param extraAudiences a list of extra audiences as an array of String
     * @return a {@link JwtSvid}
     * @throws JwtSvidException      if there is an error fetching the JWT SVID, or if the SVID picker returns null
     *                               or throws
     * @throws IllegalStateException if the source is closed, or is closed before the Workload API answers the fetch
     */
    @Override
    public JwtSvid fetchJwtSvid(final String audience, final String... extraAudiences) throws JwtSvidException {
        if (isClosed()) {
            throw new IllegalStateException("JWT SVID source is closed");
        }

        return pickJwtSvid(getJwtSvids(audience, extraAudiences));
    }

    /**
     * Fetches a JWT SVID for the given subject and audience. The JWT SVID is cached and
     * returned from cache if it has still at least half of its lifetime.
     * <p>
     * If the source has an SVID picker, it chooses the JWT SVID from all the cached JWT SVIDs for the subject and
     * audiences. Otherwise, the first one is returned.
     *
     * @return a {@link JwtSvid}
     * @throws JwtSvidException      if there is an error fetching the JWT SVID, or if the SVID picker returns null
     *                               or throws
     * @throws IllegalStateException if the source is closed, or is closed before the Workload API answers the fetch
     */
    @Override
    public JwtSvid fetchJwtSvid(final SpiffeId subject, final String audience, final String... extraAudiences)
            throws JwtSvidException {
        if (isClosed()) {
            throw new IllegalStateException("JWT SVID source is closed");
        }

        return pickJwtSvid(getJwtSvids(subject, audience, extraAudiences));
    }

    /**
     * Fetches a list of JWT SVIDs for the given audience. The JWT SVIDs are cached and
     * returned from cache if they have still at least half of their lifetime.
     *
     * @return a list of {@link JwtSvid}s
     * @throws IllegalStateException if the source is closed, or is closed before the Workload API answers the fetch
     */
    @Override
    public List<JwtSvid> fetchJwtSvids(final String audience, final String... extraAudiences) throws JwtSvidException {
        if (isClosed()) {
            throw new IllegalStateException("JWT SVID source is closed");
        }

        return getJwtSvids(audience, extraAudiences);
    }

    /**
     * Fetches a list of JWT SVIDs for the given subject and audience. The JWT SVIDs are cached and
     * returned from cache if they have still at least half of their lifetime.
     *
     * @return a list of {@link JwtSvid}s
     * @throws IllegalStateException if the source is closed, or is closed before the Workload API answers the fetch
     */
    @Override
    public List<JwtSvid> fetchJwtSvids(final SpiffeId subject, final String audience, final String... extraAudiences)
            throws JwtSvidException {
        if (isClosed()) {
            throw new IllegalStateException("JWT SVID source is closed");
        }

        return getJwtSvids(subject, audience, extraAudiences);
    }

    /**
     * Returns the JWT bundle for a given trust domain.
     *
     * @return an instance of a {@link X509Bundle}
     * @throws BundleNotFoundException is there is no bundle for the trust domain provided
     * @throws IllegalStateException   if the source is closed
     */
    @Override
    public JwtBundle getBundleForTrustDomain(TrustDomain trustDomain) throws BundleNotFoundException {
        if (isClosed()) {
            throw new IllegalStateException("JWT bundle source is closed");
        }
        return bundles.getBundleForTrustDomain(trustDomain);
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
     * <p>
     * A JWT SVID fetch that the Workload API hasn't answered when the source is closed throws an
     * {@link IllegalStateException} when it ends. Closing a client that this source created ends it.
     */
    @Override
    public void close() {
        // Only the first call closes the client, and it does so without the lock, which the other methods take:
        // closing the client can wait for its channel.
        synchronized (stateLock) {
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

    // Check if the jwtSvids map contains the cacheKey, returns it if it does and none of its JWT SVIDs has passed its half lifetime.
    // If the cache does not contain the key or the JWT SVID has passed its half lifetime, make a new FetchJWTSVID call to the Workload API,
    // adds the JWT SVIDs to the cache map and returns them.
    // Only one thread can fetch new JWT SVIDs and update the cache at a time.
    private List<JwtSvid> getJwtSvids(SpiffeId subject, String audience, String... extraAudiences) throws JwtSvidException {
        Set<String> audiencesSet = getAudienceSet(audience, extraAudiences);
        ImmutablePair<SpiffeId, Set<String>> cacheKey = new ImmutablePair<>(subject, audiencesSet);

        List<JwtSvid> svidList = jwtSvids.get(cacheKey);
        if (isFresh(svidList)) {
            return svidList;
        }

        // even using ConcurrentHashMap, there is a possibility of multiple threads trying to fetch new JWT SVIDs at the same time.
        synchronized (fetchLock) {
            // Check again if the jwtSvids map contains the cacheKey, and return the entry if it exists and the JWT SVID has not passed its half lifetime.
            // If it does not exist or the JWT-SVID has passed half its lifetime, call the Workload API to fetch new JWT-SVIDs,
            // add them to the cache map, and return the list of JWT-SVIDs.
            svidList = jwtSvids.get(cacheKey);
            final boolean fresh = isFresh(svidList);
            // The source may have been closed since the caller checked, while this thread waited for another fetch or
            // read the cache. close() can still come between this check and the call to the client. That is harmless:
            // as with any fetch in progress at that point, the result is neither cached nor returned.
            if (isClosed()) {
                throw new IllegalStateException("JWT SVID source is closed");
            }
            if (fresh) {
                return svidList;
            }

            final boolean empty;
            try {
                if (cacheKey.left == null) {
                    svidList = workloadApiClient.fetchJwtSvids(audience, extraAudiences);
                } else {
                    svidList = workloadApiClient.fetchJwtSvids(cacheKey.left, audience, extraAudiences);
                }
                empty = svidList == null || svidList.isEmpty();
            } catch (JwtSvidException | RuntimeException e) {
                // close() doesn't wait for this fetch, and closing an owned client makes it fail.
                if (isClosed()) {
                    throw new IllegalStateException("JWT SVID source is closed", e);
                }
                throw e;
            }
            // The check and the put are atomic with close(), so that nothing is cached or returned after it.
            synchronized (stateLock) {
                if (closed) {
                    throw new IllegalStateException("JWT SVID source is closed");
                }
                if (empty) {
                    throw new JwtSvidException("Workload API returned empty JWT SVID list");
                }
                jwtSvids.put(cacheKey, svidList);
            }
            return svidList;
        }
    }

    private List<JwtSvid> getJwtSvids(String audience, String... extraAudiences) throws JwtSvidException {
        return getJwtSvids(null, audience, extraAudiences);
    }

    // The picker gets an unmodifiable view, so that it cannot change the cached list of JWT SVIDs.
    // An exception from the picker is wrapped in a JwtSvidException, the only exception that fetchJwtSvid declares.
    private JwtSvid pickJwtSvid(final List<JwtSvid> svids) throws JwtSvidException {
        if (picker == null) {
            return svids.get(0);
        }

        final JwtSvid svid;
        try {
            svid = picker.apply(Collections.unmodifiableList(svids));
        } catch (RuntimeException e) {
            throw new JwtSvidException("Error selecting a JWT SVID from the JWT SVIDs returned by the Workload API", e);
        }
        if (svid == null) {
            throw new JwtSvidException("No JWT SVID was selected from the JWT SVIDs returned by the Workload API");
        }
        return svid;
    }

    private static Set<String> getAudienceSet(String audience, String[] extraAudiences) {
        Set<String> audiencesString;
        if (extraAudiences != null && extraAudiences.length > 0) {
            audiencesString = new HashSet<>(Arrays.asList(extraAudiences));
            audiencesString.add(audience);
        } else {
            audiencesString = Collections.singleton(audience);
        }
        return audiencesString;
    }

    // A cached list is only served while every JWT SVID in it is within the first half of its lifetime. The SVIDs
    // can have different lifetimes, so checking only the first one could return an SVID that is about to expire,
    // or already has.
    private boolean isFresh(List<JwtSvid> svidList) {
        if (svidList == null || svidList.isEmpty()) {
            return false;
        }
        for (JwtSvid svid : svidList) {
            if (isTokenPastHalfLifetime(svid)) {
                return false;
            }
        }
        return true;
    }

    private boolean isTokenPastHalfLifetime(JwtSvid jwtSvid) {
        Date issuedAt = jwtSvid.getIssuedAt();
        if (issuedAt == null) {
            return true;
        }

        long expiryTime = jwtSvid.getExpiry().getTime();
        long issuedAtTime = issuedAt.getTime();
        long halfLifeTime = expiryTime - (expiryTime - issuedAtTime) / 2;

        return clock.instant().toEpochMilli() > halfLifeTime;
    }

    private void init(final Duration timeout) throws TimeoutException, InterruptedException {
        CountDownLatch done = new CountDownLatch(1);
        AtomicReference<Throwable> initError = new AtomicReference<>();
        setJwtBundlesWatcher(done, initError);

        if (!await(done, timeout)) {
            throw new TimeoutException("Timeout waiting for JWT bundles update");
        }
        Throwable error = initError.get();
        if (error != null) {
            throw new WatcherException("Error fetching JwtBundleSet", error);
        }
    }

    private void setJwtBundlesWatcher(final CountDownLatch done, final AtomicReference<Throwable> initError) {
        workloadApiClient.watchJwtBundles(new Watcher<JwtBundleSet>() {
            @Override
            public void onUpdate(final JwtBundleSet update) {
                log.log(Level.INFO, "Received JwtBundleSet update");
                setJwtBundleSet(update);
                done.countDown();
            }

            @Override
            public void onError(final Throwable error) {
                if (closed) {
                    log.log(Level.FINE, "JwtBundleSet watch ended after the source was closed", error);
                } else {
                    log.log(Level.SEVERE, "Error in JwtBundleSet watcher", error);
                }
                // An error before the first update fails the initialization. After that, the current bundles
                // are kept: throwing here would escape the gRPC stream observer and cancel the watch, so later
                // bundle updates would never be applied.
                if (done.getCount() > 0) {
                    initError.compareAndSet(null, error);
                    done.countDown();
                }
            }
        });
    }

    private void setJwtBundleSet(final JwtBundleSet update) {
        synchronized (stateLock) {
            this.bundles = update;
        }
    }

    private boolean isClosed() {
        synchronized (stateLock) {
            return closed;
        }
    }

    private static WorkloadApiClient createClient(JwtSourceOptions options)
            throws SocketEndpointAddressException {
        DefaultWorkloadApiClient.ClientOptions clientOptions = DefaultWorkloadApiClient.ClientOptions
                .builder()
                .spiffeSocketPath(options.getSpiffeSocketPath())
                .build();
        return DefaultWorkloadApiClient.newClient(clientOptions);
    }

    void setClock(Clock clock) {
        this.clock = clock;
    }

    // Visible for testing only.
    // This method exists to allow deterministic testing of cache edge cases
    // (e.g. empty cached lists) without relying on reflection or timing-based
    // behavior, which would be more brittle and less safe.
    void putCachedJwtSvidsForTest(SpiffeId subject, Set<String> audiences, List<JwtSvid> svids) {
        Objects.requireNonNull(subject, "subject must not be null");
        Objects.requireNonNull(audiences, "audiences must not be null");
        Objects.requireNonNull(svids, "svids must not be null");
        ImmutablePair<SpiffeId, Set<String>> cacheKey = new ImmutablePair<>(subject, new HashSet<>(audiences));
        jwtSvids.put(cacheKey, new ArrayList<>(svids));
    }

    // Visible for testing only: the cache can't be read through the public methods once the source is closed.
    List<JwtSvid> getCachedJwtSvidsForTest(SpiffeId subject, Set<String> audiences) {
        return jwtSvids.get(new ImmutablePair<>(subject, audiences));
    }
}
